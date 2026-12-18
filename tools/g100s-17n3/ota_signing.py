# SPDX-License-Identifier: GPL-2.0-only
"""Offline signing and release gate helpers. No keys are ever generated here."""

import base64
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zlib

MAX_IMAGE = 64 * 1024 * 1024
MAX_MANIFEST = 256 * 1024
MAX_SIGNATURE = 4096
LAYOUTS = {
    "zte,g100s-17n3": "2.0",
    "zte,g100p-17n3-256m": "1.0",
    "zte,g100p-17n6": "2.0",
}
# Public basenames only. The signed descriptor, fwtool and tar use board IDs.
ASSET_STEMS = {
    "zte,g100s-17n3": "G100SP-17N3-512M",
    "zte,g100p-17n3-256m": "G100SP-17N3-256M",
    "zte,g100p-17n6": "G100SP-17N6-512M",
}
ID = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "Duplicate JSON member")
        obj[key] = value
    return obj


def _wire(data, size):
    require(isinstance(data, bytes) and 0 < len(data) <= MAX_SIGNATURE, "Invalid usign record length")
    lines = data.splitlines()
    require(len(lines) == 2 and lines[0].startswith(b"untrusted comment: "), "Invalid usign header")
    raw = base64.b64decode(lines[1], validate=True)
    require(len(raw) == size and raw[:2] == b"Ed" and base64.b64encode(raw) == lines[1],
            "Invalid usign Ed25519 record")
    return raw


def validate_public_key(data: bytes) -> bytes:
    raw = _wire(data, 42)
    head = data.splitlines()[0].lower()
    require(not any(s in head for s in (b"placeholder", b"dummy", b"example", b"test key")),
            "Placeholder public key prohibited")
    require(raw[2:10] != bytes(8) and len(set(raw[10:])) > 1, "Invalid or placeholder public key")
    try:
        from nacl.bindings import crypto_core_ed25519_is_valid_point
    except ImportError:
        require(shutil.which("usign"), "Need PyNaCl or usign to validate release keys")
    else:
        require(crypto_core_ed25519_is_valid_point(raw[10:]), "Invalid Ed25519 public key")
    return raw


def _usign(*args):
    exe = shutil.which("usign")
    require(exe, "usign is not installed")
    res = subprocess.run([exe, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    require(res.returncode == 0, "usign operation failed")


def verify_bytes(data: bytes, signature: bytes, public: bytes) -> None:
    key = validate_public_key(public)
    sig = _wire(signature, 74)
    require(sig[:10] == key[:10], "Signature key identifier mismatch")
    try:
        from nacl.signing import VerifyKey
        from nacl.exceptions import BadSignatureError
    except ImportError:
        with tempfile.TemporaryDirectory() as tmp:
            msg, pub, signed = (Path(tmp) / p for p in ("message", "public", "signature"))
            msg.write_bytes(data)
            pub.write_bytes(public)
            signed.write_bytes(signature)
            _usign("-V", "-p", pub, "-m", msg, "-x", signed)
    else:
        try:
            VerifyKey(key[10:]).verify(data, sig[10:])
        except BadSignatureError as exc:
            raise ValueError("Invalid release signature") from exc


def sign_bytes(data: bytes, secret: Path, public: bytes, backend: str) -> bytes:
    key = validate_public_key(public)
    require(0 < len(data) <= MAX_MANIFEST, "Invalid signing input length")
    if backend == "usign":
        with tempfile.TemporaryDirectory() as tmp:
            message, sig = Path(tmp) / "message", Path(tmp) / "signature"
            message.write_bytes(data)
            _usign("-S", "-s", secret.resolve(), "-m", message, "-x", sig)
            result = sig.read_bytes()
    else:
        require(backend == "pynacl", "Unsupported signing backend")
        from nacl.signing import SigningKey
        require(0 < secret.stat().st_size <= MAX_SIGNATURE, "Invalid offline key length")
        raw = secret.read_bytes()
        if len(raw) not in (32, 64):
            # OpenWrt usign: Ed | BK | rounds | salt | checksum | key ID | seed | public.
            blob = _wire(raw, 104)
            require(blob[2:8] == b"BK" + bytes(4) and blob[32:40] == key[2:10],
                    "Unsupported or mismatched usign secret key")
            raw = blob[40:]
            require(hashlib.sha512(raw).digest()[:8] == blob[24:32], "Offline key checksum mismatch")
        signer = SigningKey(raw[:32])
        require(bytes(signer.verify_key) == key[10:] and (len(raw) == 32 or raw[32:] == key[10:]),
                "Public and private keys do not match")
        encoded = base64.b64encode(key[:10] + signer.sign(data).signature)
        result = b"untrusted comment: signed by key " + key[2:10].hex().encode() + b"\n" + encoded + b"\n"
    verify_bytes(data, result, public)
    return result


def image_board(meta):
    """Accept aliases of a single board, never two boards sharing a layout."""
    def canonical(name):
        if name.startswith("zte_"):
            name = "zte," + name[4:]
        return "zte,g100s-17n3" if name == "zte,zxen-g100s-17n3" else name

    require(isinstance(meta, dict), "Invalid fwtool metadata")
    compat = meta.get("compat_version")
    field = "new_supported_devices" if compat == "2.0" else "supported_devices"
    boards = meta.get(field)
    require(isinstance(boards, list) and boards and all(isinstance(x, str) for x in boards),
            "Invalid supported devices")
    ids = {canonical(n) for n in boards}
    require(len(ids) == 1 and ids <= LAYOUTS.keys(), "Ambiguous or unsupported board")
    board = ids.pop()
    require(compat == LAYOUTS[board], "Layout mismatch")
    require(board in boards, "Missing canonical board in platform metadata")
    if compat == "1.0":
        require("new_supported_devices" not in meta, "Conflicting platform metadata")
    elif "supported_devices" in meta:
        # OpenWrt emits one legacy warning containing the list of aliases.
        legacy = meta["supported_devices"]
        require(isinstance(legacy, list) and len(legacy) == 1 and isinstance(legacy[0], str),
                "Invalid legacy device list")
        labels, _, _ = legacy[0].partition(" - Image version mismatch:")
        require({canonical(n) for n in labels.split()} == {board}, "Conflicting legacy device list")
    if "version" in meta:
        version = meta["version"]
        require(isinstance(version, dict) and version.get("board") == board.replace(",", "_")
                and version.get("target") == "zte/zx279133", "Wrong fwtool profile")
    return board


def _parts(image, *, signed, replace_fwtool=False):
    path = Path(image)
    require(24 < path.stat().st_size <= MAX_IMAGE, "Invalid image size")
    data = path.read_bytes()
    end = len(data)
    while True:
        require(end >= 24, "Missing fwtool metadata")
        magic, crc, kind, length = struct.unpack_from(">4I", data, end - 16)
        require(magic == 0x46577830 and 24 < length <= min(end, MAX_MANIFEST), "Bad fwtool record")
        require((zlib.crc32(memoryview(data)[:end - 16]) ^ 0xffffffff) == crc, "Bad fwtool CRC")
        if kind == 0x01000000:
            break
        require(kind == 0 and (signed or replace_fwtool),
                "Existing outer signature: sign before appending ucert or explicitly replace and re-sign ucert")
        end -= length
    metadata = data[end - length:end - 16]
    meta = json.loads(metadata[8:].decode(), object_pairs_hook=unique)
    board = image_board(meta)
    stem = "sysupgrade-" + board.replace(",", "_")
    wanted = {"CONTROL", "kernel", "root"}
    if signed:
        wanted.update(("ZWRT.release", "ZWRT.release.sig"))
    entries = {}
    payload = data[:end - length]
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        directory = False
        for entry in archive:
            if entry.name == stem and entry.isdir() and not directory:
                directory = True
                continue
            name = entry.name.removeprefix(stem + "/")
            require(entry.name == stem + "/" + name and name in wanted and name not in entries
                    and entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not entry.pax_headers
                    and not entry.sparse and 0 < entry.size <= MAX_IMAGE, "Unexpected archive member")
            limit = {"kernel": 15728640, "CONTROL": 4096, "ZWRT.release": 4096,
                     "ZWRT.release.sig": MAX_SIGNATURE}.get(name, MAX_IMAGE)
            require(entry.size <= limit, "Archive member too large")
            entries[name] = archive.extractfile(entry).read()
        require(len(payload) - archive.offset >= 1024 and not any(payload[archive.offset:]),
                "Truncated tar or unexpected trailing data")
    require(entries.keys() == wanted, "Missing archive member")
    require(entries["CONTROL"].strip() == ("BOARD=" + stem[11:]).encode(), "Board mismatch in CONTROL")
    require(entries["kernel"].startswith(b"\xd0\x0d\xfe\xed") and entries["root"].startswith(b"hsqs"),
            "Invalid kernel or root filesystem")
    return board, stem, entries, metadata


def _descriptor(board, entries, version, build_id, sequence):
    require(isinstance(version, str) and VERSION.fullmatch(version), "Invalid version")
    require(isinstance(build_id, str) and ID.fullmatch(build_id) and build_id != "0" * 40, "Invalid build ID")
    require(type(sequence) is int and 0 < sequence < 2**63, "Invalid sequence")
    result = dict(schema="zwrt-release/v1", board=board, compat_version=LAYOUTS[board],
                  version=version, build_id=build_id, release_sequence=sequence)
    for name in ("kernel", "root"):
        result[name + "_size"] = len(entries[name])
        result[name + "_sha256"] = hashlib.sha256(entries[name]).hexdigest()
    return result


def verify_image(image: Path, public: bytes) -> dict:
    board, _, entries, _ = _parts(image, signed=True)
    raw = entries["ZWRT.release"]
    verify_bytes(raw, entries["ZWRT.release.sig"], public)
    desc = json.loads(raw.decode(), object_pairs_hook=unique)
    require(isinstance(desc, dict), "Invalid signed descriptor")
    expected = _descriptor(board, entries, desc.get("version"), desc.get("build_id"), desc.get("release_sequence"))
    require(desc == expected and all(type(desc[k]) is type(v) for k, v in expected.items()),
            "Signed descriptor does not match this image")
    return desc


def sign_image(image, output, public, secret, backend, version, build_id, sequence, replace_fwtool=False):
    board, stem, entries, metadata = _parts(image, signed=False, replace_fwtool=replace_fwtool)
    desc = _descriptor(board, entries, version, build_id, sequence)
    raw = (json.dumps(desc, sort_keys=True, separators=(",", ":")) + "\n").encode()
    entries["ZWRT.release"] = raw
    entries["ZWRT.release.sig"] = sign_bytes(raw, secret, public, backend)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        directory = tarfile.TarInfo(stem)
        directory.type, directory.mode = tarfile.DIRTYPE, 0o755
        archive.addfile(directory)
        for name, data in entries.items():
            info = tarfile.TarInfo(stem + "/" + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    stream.write(metadata)
    crc = zlib.crc32(stream.getbuffer()) ^ 0xffffffff
    stream.write(struct.pack(">4I", 0x46577830, crc, 0x01000000, len(metadata) + 16))
    output.write_bytes(stream.getvalue())
    require(verify_image(output, public) == desc, "Signed image roundtrip failed")
