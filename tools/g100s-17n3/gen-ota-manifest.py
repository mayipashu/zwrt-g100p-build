#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate and validate ZWRT OTA manifests (zwrt-ota-manifest/v1)."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
from urllib.parse import urlsplit
import zlib

SCHEMA_VERSION = "zwrt-ota-manifest/v1"
SIGNED_CHANNEL_FIELDS = ("build_id", "release_sequence", "expires_at")


def signing():
    # Also works for callers loading this script via importlib or runpy.
    import runpy
    return runpy.run_path(str(Path(__file__).with_name("ota_signing.py")))

DEFAULT_BASE_URL_TEMPLATE = (
    "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/{tag}"
)
VALID_CHANNELS = ("stable", "beta")

FWTOOL_MAGIC = 0x46577830  # "FWx0"
FWTOOL_TYPE_SIGNATURE = 0x00000000
FWTOOL_TYPE_INFO = 0x01000000
FWTOOL_HEADER_SIZE = 8
FWTOOL_TRAILER_SIZE = 16
FWTOOL_MIN_RECORD_SIZE = FWTOOL_HEADER_SIZE + FWTOOL_TRAILER_SIZE

BOARD_ALIASES = {
    "zte,zxen-g100s-17n3": "zte,g100s-17n3",
    "zte_zxen-g100s-17n3": "zte,g100s-17n3",
    "zte_g100s-17n3": "zte,g100s-17n3",
    "zte_g100p-17n3-256m": "zte,g100p-17n3-256m",
    "zte_g100p-17n6": "zte,g100p-17n6",
    "zte_f7715tv3": "zte,f7715tv3",
}

SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMPAT_RE = re.compile(r"^\d+\.\d+$")
BOARD_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*,[a-z0-9][a-z0-9._-]*$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+~-]*\.bin$")
CHECKSUM_LINE_RE = re.compile(
    r"^([0-9a-fA-F]{64}) [ *](?:\./)?([A-Za-z0-9_][A-Za-z0-9_.+~-]*)$"
)
ISO8601_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
UNSAFE_URL_CHARS = set(" \t\r\n'\"`$;|&<>\\(){}*?!")


class ManifestError(ValueError):
    """Raised when image inspection, checksum verification, or schema validation fails."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestError(message)


def normalize_version(raw: str, label: str = "version") -> str:
    require(isinstance(raw, str) and bool(raw.strip()), f"Empty {label}")
    ver = raw.strip()
    if ver.startswith(("v", "V")):
        ver = ver[1:]
    require(bool(SEMVER_RE.fullmatch(ver)), f"Invalid semver for {label}: {raw!r}")
    return ver


def normalize_board(raw: str) -> str:
    require(isinstance(raw, str) and bool(raw.strip()), "Empty board name in fwtool metadata")
    token = raw.strip()
    board = BOARD_ALIASES.get(token, token)
    require(bool(BOARD_RE.fullmatch(board)), f"Invalid board identifier: {board!r}")
    return board


def validate_https_url(url: str, label: str = "url", allow_root_path: bool = False) -> str:
    require(isinstance(url, str) and bool(url), f"Missing or empty {label}")
    require(len(url) <= 2048, f"{label} exceeds 2048 characters")
    for ch in url:
        code = ord(ch)
        require(
            0x21 <= code <= 0x7E and ch not in UNSAFE_URL_CHARS,
            f"Unsafe character in {label}: {url!r}",
        )
    require(url.startswith("https://"), f"{label} must start with lowercase https://: {url!r}")
    parsed = urlsplit(url)
    require(parsed.scheme == "https", f"{label} must use https:// scheme: {url!r}")
    require(
        bool(parsed.netloc)
        and "@" not in parsed.netloc
        and not parsed.netloc.startswith(("-", "."))
        and bool(parsed.hostname),
        f"Invalid host in {label}: {url!r}",
    )
    require(not parsed.fragment, f"Fragment not allowed in {label}: {url!r}")
    if not allow_root_path:
        require(
            bool(parsed.path) and parsed.path != "/",
            f"Missing path in {label}: {url!r}",
        )
    segments = [seg for seg in parsed.path.split("/") if seg]
    require(".." not in segments and "." not in segments, f"Path traversal in {label}: {url!r}")
    return url


def validate_timestamp(value: str, label: str) -> None:
    require(isinstance(value, str) and bool(ISO8601_RE.fullmatch(value)), f"Invalid {label}: {value!r}")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ManifestError(f"Invalid ISO-8601 {label}: {value!r}") from exc


def parse_sha256sums(path: Path) -> dict[str, str]:
    """Parse SHA256SUMS.txt matching tools/g100s-17n3/verify-dual-images.py."""
    entries: dict[str, str] = {}
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.rstrip("\r")
        if not line:
            continue
        match = CHECKSUM_LINE_RE.fullmatch(line)
        require(match is not None, f"Invalid SHA256SUMS.txt entry at line {lineno}: {line!r}")
        digest, name = match.groups()
        require(name not in entries, f"Duplicate SHA256SUMS.txt entry: {name}")
        entries[name] = digest.lower()
    return entries


def _crc32_prefix(path: Path, byte_count: int) -> int:
    crc = 0
    remaining = byte_count
    with path.open("rb") as fh:
        while remaining > 0:
            chunk = fh.read(min(262144, remaining))
            if not chunk:
                break
            crc = zlib.crc32(chunk, crc)
            remaining -= len(chunk)
    require(remaining == 0, f"Unexpected EOF while computing CRC32 for {path.name}")
    return crc ^ 0xFFFFFFFF


def inspect_sysupgrade_image(path: Path) -> dict:
    """Compute byte size, SHA-256, and parse OpenWrt fwtool JSON metadata trailer."""
    require(path.is_file(), f"Not a regular file: {path}")
    size = path.stat().st_size
    require(size > FWTOOL_MIN_RECORD_SIZE, f"Sysupgrade image too small for fwtool trailer: {path.name}")

    # Single streaming pass computes SHA-256 over the whole file and fwtool CRC32 over [0, size - 16).
    sha = hashlib.sha256()
    crc = 0
    crc_remaining = size - FWTOOL_TRAILER_SIZE
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(262144)
            if not chunk:
                break
            sha.update(chunk)
            if crc_remaining > 0:
                if len(chunk) <= crc_remaining:
                    crc = zlib.crc32(chunk, crc)
                    crc_remaining -= len(chunk)
                else:
                    crc = zlib.crc32(chunk[:crc_remaining], crc)
                    crc_remaining = 0

    sha256_hex = sha.hexdigest()
    eof_crc = crc ^ 0xFFFFFFFF

    # Walk trailing fwtool records from EOF until FWIMAGE_INFO (0x01000000).
    meta = None
    with path.open("rb") as fh:
        end = size
        while end >= FWTOOL_TRAILER_SIZE:
            fh.seek(end - FWTOOL_TRAILER_SIZE)
            trailer = fh.read(FWTOOL_TRAILER_SIZE)
            magic, expected_crc, kind, length = struct.unpack(">4I", trailer)
            require(
                magic == FWTOOL_MAGIC,
                f"Invalid fwtool trailer magic in {path.name}: 0x{magic:08x}",
            )
            require(
                FWTOOL_MIN_RECORD_SIZE <= length <= end,
                f"Invalid fwtool trailer length in {path.name}: {length}",
            )
            actual_crc = eof_crc if end == size else _crc32_prefix(path, end - FWTOOL_TRAILER_SIZE)
            require(
                actual_crc == expected_crc,
                f"Invalid fwtool trailer CRC in {path.name}: "
                f"expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}",
            )
            if kind == FWTOOL_TYPE_INFO:
                payload_len = length - FWTOOL_HEADER_SIZE - FWTOOL_TRAILER_SIZE
                require(payload_len > 0, f"Empty fwtool metadata payload in {path.name}")
                fh.seek(end - length + FWTOOL_HEADER_SIZE)
                raw_json = fh.read(payload_len)
                try:
                    meta = json.loads(raw_json.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ManifestError(f"Malformed fwtool JSON in {path.name}: {exc}") from exc
                break
            if kind == FWTOOL_TYPE_SIGNATURE:
                end -= length
                continue
            raise ManifestError(f"Unsupported fwtool trailer type in {path.name}: 0x{kind:08x}")

    require(isinstance(meta, dict), f"Missing fwtool metadata trailer in {path.name}")

    devices = meta.get("new_supported_devices")
    if not devices:
        devices = meta.get("supported_devices")
    require(
        isinstance(devices, list) and len(devices) > 0 and isinstance(devices[0], str),
        f"Missing supported_devices in fwtool metadata for {path.name}",
    )
    identities = {normalize_board(device) for device in devices}
    require(len(identities) == 1, f"Ambiguous supported devices in {path.name}")
    board = identities.pop()
    if isinstance(meta.get("version"), dict) and "board" in meta["version"]:
        require(normalize_board(meta["version"]["board"]) == board,
                f"Conflicting board profile in {path.name}")

    raw_compat = meta.get("compat_version", "1.0")
    require(isinstance(raw_compat, str), f"Invalid compat_version in {path.name}: {raw_compat!r}")
    compat_version = raw_compat.strip()
    require(
        bool(COMPAT_RE.fullmatch(compat_version)),
        f"Invalid compat_version format in {path.name}: {compat_version!r}",
    )
    layout = signing()["LAYOUTS"].get(board)
    require(layout is None or compat_version == layout, f"Layout mismatch for {board}")

    return {
        "board": board,
        "filename": path.name,
        "size": size,
        "sha256": sha256_hex,
        "compat_version": compat_version,
        "fwtool_meta": meta,
    }


def validate_channel(channel_name: str, channel: object) -> None:
    if channel is None:
        return
    require(isinstance(channel, dict), f"Channel {channel_name!r} must be an object or null")

    for req_key in ("version", "published_at", "notes", "min_version", "boards"):
        require(req_key in channel, f"Channel {channel_name!r} missing required field {req_key!r}")

    ver = channel["version"]
    require(
        isinstance(ver, str) and bool(SEMVER_RE.fullmatch(ver)),
        f"Channel {channel_name!r} has invalid semver version: {ver!r}",
    )
    validate_timestamp(channel["published_at"], f"channels.{channel_name}.published_at")
    require(
        isinstance(channel["notes"], str),
        f"Channel {channel_name!r} field 'notes' must be a string",
    )
    min_ver = channel["min_version"]
    require(
        isinstance(min_ver, str) and bool(SEMVER_RE.fullmatch(min_ver)),
        f"Channel {channel_name!r} has invalid semver min_version: {min_ver!r}",
    )

    boards = channel["boards"]
    require(
        isinstance(boards, dict) and len(boards) > 0,
        f"Channel {channel_name!r} must contain a non-empty 'boards' map",
    )

    for board_name, info in boards.items():
        require(
            isinstance(board_name, str) and bool(BOARD_RE.fullmatch(board_name)),
            f"Channel {channel_name!r} has invalid board key: {board_name!r}",
        )
        if board_name in BOARD_ALIASES:
            raise ManifestError(
                f"Channel {channel_name!r} uses non-canonical board alias {board_name!r}; "
                f"use {BOARD_ALIASES[board_name]!r}"
            )
        require(
            isinstance(info, dict),
            f"Board {board_name!r} in channel {channel_name!r} must be an object",
        )
        for field in ("filename", "size", "sha256", "compat_version", "url"):
            require(
                field in info,
                f"Board {board_name!r} in channel {channel_name!r} missing required field {field!r}",
            )

        filename = info["filename"]
        require(
            isinstance(filename, str) and bool(FILENAME_RE.fullmatch(filename)),
            f"Board {board_name!r} has invalid filename: {filename!r}",
        )
        if filename.startswith("G100SP-") and not has_signed_metadata(channel):
            stem = signing()["ASSET_STEMS"].get(board_name)
            require(stem and filename == stem + "-sysupgrade.bin",
                    f"Wrong release artifact for {board_name}")
        size = info["size"]
        require(
            isinstance(size, int) and not isinstance(size, bool) and size > 0,
            f"Board {board_name!r} has invalid size: {size!r}",
        )
        sha256 = info["sha256"]
        require(
            isinstance(sha256, str) and bool(SHA256_RE.fullmatch(sha256)),
            f"Board {board_name!r} has invalid SHA-256 hex digest: {sha256!r}",
        )
        compat = info["compat_version"]
        require(
            isinstance(compat, str) and bool(COMPAT_RE.fullmatch(compat)),
            f"Board {board_name!r} has invalid compat_version: {compat!r}",
        )
        validate_https_url(info["url"], label=f"boards.{board_name}.url")


def has_signed_metadata(entry: dict) -> bool:
    return any(k in entry for k in SIGNED_CHANNEL_FIELDS)


def validate_signed_channel_fields(channel_name: str, entry: dict) -> None:
    ota = signing()
    layouts = ota["LAYOUTS"]
    # A previously signed channel may be preserved by --merge-existing.
    legacy = (entry["version"], entry.get("release_sequence")) in (("2.2.0", 220), ("2.2.1", 221))
    if legacy:
        require(set(entry["boards"]) == {"zte,g100s-17n3", "zte,g100p-17n3-256m"},
                "Both legacy production boards are required")
    else:
        require(set(entry["boards"]) == set(layouts), "All three production boards are required")
    for board in entry["boards"]:
        image = entry["boards"][board]
        require(image["compat_version"] == layouts[board], f"Layout mismatch for {board}")
        name = ("istoreos-zte-zx279133-" + board.replace(",", "_") + "-squashfs-sysupgrade.bin"
                if legacy else ota["ASSET_STEMS"][board] + "-sysupgrade.bin")
        require(image["filename"] == name and image["url"].endswith("/" + name),
                f"Wrong signed artifact for {board}")
    require(
        isinstance(entry.get("build_id"), str)
        and bool(re.fullmatch(r"[0-9a-f]{40}", entry["build_id"]))
        and entry["build_id"] != "0" * 40,
        f"Channel {channel_name!r} has invalid build_id",
    )
    for k in ("release_sequence", "expires_at"):
        require(
            type(entry.get(k)) is int and 0 < entry[k] < 2**63,
            f"Channel {channel_name!r} has invalid {k}",
        )
    require(
        entry["expires_at"] > datetime.fromisoformat(
            entry["published_at"].replace("Z", "+00:00")
        ).timestamp(),
        "Release expiry predates publication",
    )
    require(
        all(b["size"] <= 64 * 1024 * 1024 for b in entry["boards"].values()),
        "Image over 64 MiB",
    )


def validate_manifest(data: object, *, signed: bool = False) -> None:
    require(isinstance(data, dict), "Manifest root must be a JSON object")
    require(
        data.get("schema") == SCHEMA_VERSION,
        f"Unsupported or missing schema: {data.get('schema')!r} (expected {SCHEMA_VERSION!r})",
    )
    require("generated_at" in data, "Manifest missing required field 'generated_at'")
    validate_timestamp(data["generated_at"], "generated_at")

    channels = data.get("channels")
    require(isinstance(channels, dict), "Manifest missing 'channels' object")
    unknown_channels = set(channels.keys()) - set(VALID_CHANNELS)
    require(not unknown_channels, f"Unknown manifest channels: {sorted(unknown_channels)}")
    for ch in VALID_CHANNELS:
        require(ch in channels, f"Manifest channels missing key {ch!r}")
        validate_channel(ch, channels[ch])
        entry = channels[ch]
        if entry is not None and (signed or has_signed_metadata(entry)):
            validate_signed_channel_fields(ch, entry)

    require(
        any(channels[ch] is not None for ch in VALID_CHANNELS),
        "Manifest must contain at least one non-null channel (stable or beta)",
    )


def load_manifest(path: Path, *, signed: bool = False) -> dict:
    require(path.is_file(), f"Manifest file not found: {path}")
    try:
        require(path.stat().st_size <= 256 * 1024, "Manifest exceeds 256 KiB")
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=signing()["unique"])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Invalid JSON in {path}: {exc}") from exc
    validate_manifest(data, signed=signed)
    return data


def build_manifest(
    release_dir: Path,
    tag: str,
    channel: str = "stable",
    base_url: str | None = None,
    notes: str = "",
    min_version: str = "1.0.0",
    merge_existing: Path | None = None,
    now_iso: str | None = None,
    signed: bool = False,
    public: Path | None = None,
    build_id: str | None = None,
    sequence: int | None = None,
    expires_at: int | None = None,
) -> dict:
    require(release_dir.is_dir(), f"Release directory not found: {release_dir}")
    require(channel in VALID_CHANNELS, f"Unsupported channel: {channel!r}")

    clean_tag = tag.strip()
    require(bool(clean_tag), "Empty --tag")
    version = normalize_version(clean_tag, label="--tag")
    if signed:
        require(public is not None and public.is_file(), "Missing --public")
        require(sequence is not None and build_id is not None, "Missing --sequence or --build-id")
        require(
            expires_at is not None and expires_at > datetime.now(timezone.utc).timestamp(),
            "Missing or expired --expires-at",
        )
    norm_min_version = normalize_version(min_version, label="--min-version")

    resolved_base_url = (
        base_url.strip()
        if base_url is not None
        else DEFAULT_BASE_URL_TEMPLATE.format(tag=clean_tag)
    ).rstrip("/")
    validate_https_url(resolved_base_url, label="--base-url", allow_root_path=True)

    if now_iso is None:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        validate_timestamp(now_iso, "timestamp")

    images = sorted(release_dir.glob("*-sysupgrade.bin"))
    require(bool(images), f"No *-sysupgrade.bin files found in {release_dir}")

    sums_path = release_dir / "SHA256SUMS.txt"
    expected_sums = parse_sha256sums(sums_path) if sums_path.is_file() else None

    inspected: dict[str, dict] = {}
    for image_path in images:
        require(
            bool(FILENAME_RE.fullmatch(image_path.name)),
            f"Unsupported image filename: {image_path.name!r}",
        )
        info = inspect_sysupgrade_image(image_path)
        if signed:
            desc = signing()["verify_image"](image_path, public.read_bytes())
            require((desc["board"], desc["compat_version"], desc["version"], desc["build_id"],
                     desc["release_sequence"]) == (info["board"], info["compat_version"], version,
                     build_id, sequence), "Signed image does not match publication metadata")
        if expected_sums is not None:
            require(
                image_path.name in expected_sums,
                f"Image {image_path.name!r} is missing from SHA256SUMS.txt",
            )
            require(
                info["sha256"] == expected_sums[image_path.name],
                f"SHA-256 mismatch for {image_path.name}: "
                f"computed {info['sha256']} != SHA256SUMS.txt {expected_sums[image_path.name]}",
            )

        board = info["board"]
        if board in inspected:
            raise ManifestError(
                f"Duplicate sysupgrade image for board {board!r}: "
                f"{inspected[board]['filename']} and {info['filename']}"
            )
        inspected[board] = {
            "filename": info["filename"],
            "size": info["size"],
            "sha256": info["sha256"],
            "compat_version": info["compat_version"],
            "url": f"{resolved_base_url}/{info['filename']}",
        }

    boards_sorted = {board: inspected[board] for board in sorted(inspected)}
    channel_payload = {
        "version": version,
        "published_at": now_iso,
        "notes": notes,
        "min_version": norm_min_version,
        "boards": boards_sorted,
    }

    if signed:
        channel_payload.update(build_id=build_id, release_sequence=sequence, expires_at=expires_at)

    channels_map: dict[str, dict | None] = {"stable": None, "beta": None}
    if merge_existing is not None:
        if signed:
            require(merge_existing.is_file(), f"Manifest file not found: {merge_existing}")
            require(merge_existing.stat().st_size <= 256 * 1024, "Manifest exceeds 256 KiB")
            signing()["verify_bytes"](
                merge_existing.read_bytes(),
                Path(str(merge_existing) + ".sig").read_bytes(),
                public.read_bytes(),
            )
            prev = load_manifest(merge_existing, signed=True)
        else:
            prev = load_manifest(merge_existing)
            require(
                not any(
                    r is not None and has_signed_metadata(r)
                    for r in prev["channels"].values()
                ),
                "Use --signed --public when merging a signed manifest",
            )
        other_channel = "beta" if channel == "stable" else "stable"
        channels_map[other_channel] = prev["channels"][other_channel]

    channels_map[channel] = channel_payload

    manifest = {
        "schema": SCHEMA_VERSION,
        "generated_at": now_iso,
        "channels": channels_map,
    }
    validate_manifest(manifest, signed=signed)
    require(len((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode()) <= 256 * 1024,
            "Manifest exceeds 256 KiB")
    return manifest


def write_bytes_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ota-manifest-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def write_manifest_atomic(path: Path, manifest: dict) -> bytes:
    payload = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    write_bytes_atomic(path, payload)
    return payload


def format_summary(manifest: dict) -> str:
    parts = []
    for ch in VALID_CHANNELS:
        entry = manifest["channels"][ch]
        if entry is None:
            parts.append(f"{ch}=null")
        else:
            parts.append(f"{ch}={entry['version']} ({len(entry['boards'])} boards)")
    return f"schema={manifest['schema']}, " + ", ".join(parts)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate and validate ZWRT OTA manifests (zwrt-ota-manifest/v1)."
    )
    parser.add_argument(
        "--verify",
        type=Path,
        metavar="LATEST_JSON",
        help="Validate an existing latest.json file and exit.",
    )
    parser.add_argument(
        "--release-dir",
        type=Path,
        help="Staged release directory containing *-sysupgrade.bin images.",
    )
    parser.add_argument(
        "--tag",
        help="Release tag (e.g. v2.0.0); version strips any leading 'v'.",
    )
    parser.add_argument(
        "--channel",
        choices=VALID_CHANNELS,
        default="stable",
        help="Target release channel (default: stable).",
    )
    parser.add_argument(
        "--output",
        type=str,
        help="Output manifest path (use '-' or omit to print JSON to stdout).",
    )
    parser.add_argument(
        "--base-url",
        help=(
            "HTTPS base URL prefix for firmware downloads "
            "(default: https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/<tag>)."
        ),
    )
    notes_group = parser.add_mutually_exclusive_group()
    notes_group.add_argument("--notes", help="Plain-language release notes text.")
    notes_group.add_argument(
        "--notes-file",
        type=Path,
        help="UTF-8 file containing plain-language release notes.",
    )
    parser.add_argument(
        "--min-version",
        default="1.0.0",
        help="Minimum firmware version eligible for OTA upgrade (default: 1.0.0).",
    )
    parser.add_argument(
        "--merge-existing",
        type=Path,
        metavar="PREV_LATEST_JSON",
        help="Preserve the other channel from an existing latest.json when publishing.",
    )
    parser.add_argument(
        "--signed",
        action="store_true",
        help="Require signed images/keys and emit signed release metadata (release_sequence, build_id, expires_at).",
    )
    parser.add_argument("--public", type=Path, help="Trusted usign public key")
    parser.add_argument(
        "--secret",
        type=Path,
        help="Optional offline usign secret key to also emit <output>.sig in --signed mode.",
    )
    parser.add_argument(
        "--backend",
        choices=("usign", "pynacl"),
        default="usign",
        help="Signing backend used when --secret is provided (default: usign).",
    )
    parser.add_argument("--build-id", help="Full lowercase source commit")
    parser.add_argument("--sequence", type=int)
    parser.add_argument("--expires-at", type=int, help="UTC expiry, Unix seconds")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.verify is not None:
        require(args.secret is None, "--secret cannot be used with --verify")
        if args.signed or args.public:
            require(args.signed, "--verify --public requires --signed")
            require(args.public is not None, "--verify --signed requires --public")
            require(args.verify.stat().st_size <= 256 * 1024, "Manifest exceeds 256 KiB")
            signing()["verify_bytes"](
                args.verify.read_bytes(),
                Path(str(args.verify) + ".sig").read_bytes(),
                args.public.read_bytes(),
            )
        manifest = load_manifest(args.verify, signed=args.signed)
        is_signed = any(
            r is not None and has_signed_metadata(r)
            for r in manifest["channels"].values()
        )
        require(is_signed == args.signed, "Use --signed --public for signed manifests")
        if args.signed:
            require(
                all(
                    r is None or r["expires_at"] > datetime.now(timezone.utc).timestamp()
                    for r in manifest["channels"].values()
                ),
                "Expired signed manifest",
            )
        print(f"OK: {args.verify} ({format_summary(manifest)})")
        return 0

    if args.release_dir is None or args.tag is None:
        parser.error("--release-dir and --tag are required unless --verify is specified")
    if args.secret is not None:
        require(args.signed, "--secret requires --signed")
        require(
            args.output is not None and args.output != "-",
            "--secret requires a file path in --output",
        )

    if args.notes_file is not None:
        require(args.notes_file.is_file(), f"Notes file not found: {args.notes_file}")
        notes = args.notes_file.read_text(encoding="utf-8").strip()
    elif args.notes is not None:
        notes = args.notes
    else:
        notes = ""

    manifest = build_manifest(
        release_dir=args.release_dir,
        tag=args.tag,
        channel=args.channel,
        base_url=args.base_url,
        notes=notes,
        min_version=args.min_version,
        merge_existing=args.merge_existing,
        signed=args.signed,
        public=args.public,
        build_id=args.build_id,
        sequence=args.sequence,
        expires_at=args.expires_at,
    )

    if args.output is None or args.output == "-":
        sys.stdout.write(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    else:
        out_path = Path(args.output)
        payload = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        if args.secret is not None:
            sig_path = Path(str(out_path) + ".sig")
            sig_bytes = signing()["sign_bytes"](
                payload, args.secret, args.public.read_bytes(), args.backend
            )
            write_bytes_atomic(out_path, payload)
            write_bytes_atomic(sig_path, sig_bytes)
            print(f"Wrote {out_path} and {sig_path} ({format_summary(manifest)})")
        else:
            write_bytes_atomic(out_path, payload)
            print(f"Wrote {out_path} ({format_summary(manifest)})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, struct.error) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        raise SystemExit(1)
