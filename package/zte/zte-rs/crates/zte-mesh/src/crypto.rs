// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust zero-dependency cryptographic primitives for `zte-mesh`:
//! - FIPS 180-4 SHA-256
//! - RFC 2104 HMAC-SHA-256
//! - Constant-time MAC verification
//! - Authenticated Encrypt-then-MAC stream cipher (SHA-256-CTR + HMAC-SHA-256)
//!   for zero-cloud Master -> Slave Wi-Fi PSK & 802.11r R0KH/R1KH config sync
//! - Per-peer replay-nonce guard window

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use zte_sys::libc_ffi::monotonic_ns;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Overwrites `buf` with zeroes using volatile writes so key material is never elided.
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time equality check over equal-length byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub struct Sha256 {
    state: [u32; 8],
    total_bits: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            total_bits: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);

        for word in &mut w {
            unsafe { ptr::write_volatile(word, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut off = 0usize;
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }

        while off + 64 <= data.len() {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[off..off + 64]);
            self.compress(&blk);
            off += 64;
        }

        if off < data.len() {
            let rem = data.len() - off;
            self.buf[..rem].copy_from_slice(&data[off..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut digest = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        secure_zero(&mut self.buf);
        digest
    }
}

/// Computes FIPS 180-4 SHA-256 digest of `msg`.
pub fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut ctx = Sha256::new();
    ctx.update(msg);
    ctx.finalize()
}

/// Computes RFC 2104 HMAC-SHA-256 over `msg` with `key`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut kblk = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        kblk[..32].copy_from_slice(&h);
    } else if !key.is_empty() {
        kblk[..key.len()].copy_from_slice(key);
    }

    let mut pad = [0u8; 64];
    for i in 0..64 {
        pad[i] = kblk[i] ^ 0x36;
    }
    let mut inner_ctx = Sha256::new();
    inner_ctx.update(&pad);
    inner_ctx.update(msg);
    let mut inner = inner_ctx.finalize();

    for i in 0..64 {
        pad[i] = kblk[i] ^ 0x5c;
    }
    let mut outer_ctx = Sha256::new();
    outer_ctx.update(&pad);
    outer_ctx.update(&inner);
    let mac = outer_ctx.finalize();

    secure_zero(&mut kblk);
    secure_zero(&mut pad);
    secure_zero(&mut inner);
    mac
}

/// Derives two domain-separated 32-byte keys `(enc_key, mac_key)` from a cluster PSK.
pub fn derive_cluster_keys(cluster_secret: &[u8]) -> ([u8; 32], [u8; 32]) {
    let enc_key = hmac_sha256(cluster_secret, b"zwrt-mesh-v2-enc-key");
    let mac_key = hmac_sha256(cluster_secret, b"zwrt-mesh-v2-mac-key");
    (enc_key, mac_key)
}

/// Applies SHA-256-CTR keystream XOR in-place using `(enc_key, nonce)` (symmetric enc/dec).
pub fn stream_xor(enc_key: &[u8; 32], nonce: &[u8; 16], buf: &mut [u8]) {
    let mut counter = 0u32;
    let mut off = 0usize;
    while off < buf.len() {
        let mut ctr_in = [0u8; 20];
        ctr_in[..16].copy_from_slice(nonce);
        ctr_in[16..20].copy_from_slice(&counter.to_be_bytes());
        let mut block = hmac_sha256(enc_key, &ctr_in);
        let take = (buf.len() - off).min(32);
        for i in 0..take {
            buf[off + i] ^= block[i];
        }
        secure_zero(&mut block);
        off += take;
        counter = counter.wrapping_add(1);
    }
}

/// Encrypt-then-MAC (`SHA-256-CTR` + `HMAC-SHA-256`) over `plaintext` with `aad` + `nonce`.
/// Returns `(ciphertext, tag)`.
pub fn seal_payload(
    cluster_secret: &[u8],
    nonce: &[u8; 16],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 32]) {
    let (mut enc_key, mut mac_key) = derive_cluster_keys(cluster_secret);
    let mut ciphertext = plaintext.to_vec();
    stream_xor(&enc_key, nonce, &mut ciphertext);

    let mut mac_input = Vec::with_capacity(aad.len() + nonce.len() + ciphertext.len() + 8);
    mac_input.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    mac_input.extend_from_slice(aad);
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    mac_input.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&mac_key, &mac_input);

    secure_zero(&mut enc_key);
    secure_zero(&mut mac_key);
    (ciphertext, tag)
}

/// Verifies `HMAC-SHA-256` tag in constant time and decrypts `ciphertext` in-place.
pub fn open_payload(
    cluster_secret: &[u8],
    nonce: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 32],
) -> Option<Vec<u8>> {
    let (mut enc_key, mut mac_key) = derive_cluster_keys(cluster_secret);

    let mut mac_input = Vec::with_capacity(aad.len() + nonce.len() + ciphertext.len() + 8);
    mac_input.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    mac_input.extend_from_slice(aad);
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    mac_input.extend_from_slice(&ciphertext);
    let expected = hmac_sha256(&mac_key, &mac_input);

    let ok = ct_eq(&expected, tag);
    let res = if ok {
        let mut plain = ciphertext.to_vec();
        stream_xor(&enc_key, nonce, &mut plain);
        Some(plain)
    } else {
        None
    };

    secure_zero(&mut enc_key);
    secure_zero(&mut mac_key);
    res
}

static FALLBACK_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a 16-byte cryptographic nonce from `/dev/urandom`, falling back to
/// SHA-256(monotonic_ns || pid || seq) if `/dev/urandom` is unavailable.
pub fn generate_nonce() -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut out).is_ok() {
            return out;
        }
    }
    let seq = FALLBACK_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut seed = [0u8; 24];
    seed[0..8].copy_from_slice(&monotonic_ns().to_le_bytes());
    seed[8..16].copy_from_slice(&seq.to_le_bytes());
    seed[16..20].copy_from_slice(&std::process::id().to_le_bytes());
    let digest = sha256(&seed);
    out.copy_from_slice(&digest[..16]);
    out
}

/// Generates a 32-byte random cluster PSK / pairing secret (never static hardcoded keys).
pub fn generate_random_key_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut out).is_ok() {
            return out;
        }
    }
    let a = generate_nonce();
    let b = generate_nonce();
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(&a);
    seed[16..].copy_from_slice(&b);
    sha256(&seed)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex)
        .trim();
    if clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let b = clean.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = hex_nibble(b[i])?;
        let lo = hex_nibble(b[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Bounded per-peer replay-nonce & timestamp-skew guard.
#[derive(Clone, Debug)]
pub struct ReplayGuard {
    max_skew_ms: u64,
    max_nonces_per_peer: usize,
    seen: HashMap<String, VecDeque<([u8; 16], u64)>>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(60_000, 256)
    }
}

impl ReplayGuard {
    pub fn new(max_skew_ms: u64, max_nonces_per_peer: usize) -> Self {
        Self {
            max_skew_ms,
            max_nonces_per_peer: max_nonces_per_peer.max(8),
            seen: HashMap::new(),
        }
    }

    /// Returns `true` iff `(peer_id, nonce, msg_ts_ms)` is fresh and unseen within `max_skew_ms`.
    pub fn check_and_record(
        &mut self,
        peer_id: &str,
        nonce: [u8; 16],
        msg_ts_ms: u64,
        now_ms: u64,
    ) -> bool {
        let skew = now_ms.abs_diff(msg_ts_ms);
        if skew > self.max_skew_ms {
            return false;
        }
        let ring = self.seen.entry(peer_id.to_string()).or_default();
        // Expire stale entries older than 2x skew window
        let expire_before = now_ms.saturating_sub(self.max_skew_ms.saturating_mul(2));
        while let Some(&(_, ts)) = ring.front() {
            if ts < expire_before {
                ring.pop_front();
            } else {
                break;
            }
        }
        if ring.iter().any(|(n, _)| *n == nonce) {
            return false;
        }
        if ring.len() >= self.max_nonces_per_peer {
            ring.pop_front();
        }
        ring.push_back((nonce, msg_ts_ms));
        true
    }

    pub fn tracked_peers(&self) -> usize {
        self.seen.len()
    }
}
