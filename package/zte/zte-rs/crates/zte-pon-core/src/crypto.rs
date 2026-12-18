// SPDX-License-Identifier: GPL-2.0-only
//! Pure zero-dependency cryptographic primitives and byte-encoding helpers
//! ported faithfully from `uci_cfg.c` (AES-128, RFC 4493 AES-CMAC, FIPS 180-4
//! SHA-256, RFC 2104 HMAC-SHA-256, constant-time/volatile secure zeroing, hex).

use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

/// Overwrites `buf` with zeroes using volatile writes and a compiler fence so
/// secret material (keys, passwords, round keys) cannot be dead-store elided.
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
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

/// Decodes an exact-length hex string (optional `0x`/`0X` prefix) into `out`.
pub fn hex_to_bytes(hex: &str, out: &mut [u8]) -> bool {
    let s = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    let bytes = s.as_bytes();
    if bytes.len() != out.len() * 2 {
        return false;
    }
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = match hex_nibble(bytes[i * 2]) {
            Some(v) => v,
            None => return false,
        };
        let lo = match hex_nibble(bytes[i * 2 + 1]) {
            Some(v) => v,
            None => return false,
        };
        *dst = (hi << 4) | lo;
    }
    true
}

/// Encodes `input` bytes to lowercase or uppercase hex string.
pub fn bytes_to_hex(input: &[u8], upper: bool) -> String {
    const LO: &[u8; 16] = b"0123456789abcdef";
    const HI: &[u8; 16] = b"0123456789ABCDEF";
    let lut = if upper { HI } else { LO };
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(lut[((b >> 4) & 0x0f) as usize] as char);
        out.push(lut[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes `input` into a fixed NUL-terminated byte buffer (like C `zte_bytes_to_hex`).
pub fn bytes_to_hex_buf(input: &[u8], dst: &mut [u8], upper: bool) {
    const LO: &[u8; 16] = b"0123456789abcdef";
    const HI: &[u8; 16] = b"0123456789ABCDEF";
    let lut = if upper { HI } else { LO };
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_bytes = (dst.len() - 1) / 2;
    let n = input.len().min(max_bytes);
    for i in 0..n {
        dst[i * 2] = lut[((input[i] >> 4) & 0x0f) as usize];
        dst[i * 2 + 1] = lut[(input[i] & 0x0f) as usize];
    }
    dst[n * 2] = 0;
}

// --- AES-128 & RFC 4493 AES-CMAC ---

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn gf_xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0x00 }
}

/// Encrypts a single 16-byte block with AES-128.
pub fn aes128_encrypt(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut rk = [0u8; 176];
    let mut st = [0u8; 16];

    rk[..16].copy_from_slice(key);
    for i in 4..44usize {
        let mut tmp = [
            rk[(i - 1) * 4],
            rk[(i - 1) * 4 + 1],
            rk[(i - 1) * 4 + 2],
            rk[(i - 1) * 4 + 3],
        ];
        if (i & 3) == 0 {
            let t = tmp[0];
            tmp[0] = AES_SBOX[tmp[1] as usize] ^ RCON[(i / 4) - 1];
            tmp[1] = AES_SBOX[tmp[2] as usize];
            tmp[2] = AES_SBOX[tmp[3] as usize];
            tmp[3] = AES_SBOX[t as usize];
        }
        for c in 0..4usize {
            rk[i * 4 + c] = rk[(i - 4) * 4 + c] ^ tmp[c];
        }
    }

    for i in 0..16 {
        st[i] = input[i] ^ rk[i];
    }

    for r in 1..=10usize {
        for b in &mut st {
            *b = AES_SBOX[*b as usize];
        }

        // ShiftRows
        let t = st[1];
        st[1] = st[5];
        st[5] = st[9];
        st[9] = st[13];
        st[13] = t;

        st.swap(2, 10);
        st.swap(6, 14);

        let t = st[15];
        st[15] = st[11];
        st[11] = st[7];
        st[7] = st[3];
        st[3] = t;

        if r < 10 {
            for c in 0..4usize {
                let idx = c * 4;
                let a0 = st[idx];
                let a1 = st[idx + 1];
                let a2 = st[idx + 2];
                let a3 = st[idx + 3];
                let xr = a0 ^ a1 ^ a2 ^ a3;
                st[idx] ^= xr ^ gf_xtime(a0 ^ a1);
                st[idx + 1] ^= xr ^ gf_xtime(a1 ^ a2);
                st[idx + 2] ^= xr ^ gf_xtime(a2 ^ a3);
                st[idx + 3] ^= xr ^ gf_xtime(a3 ^ a0);
            }
        }

        for i in 0..16 {
            st[i] ^= rk[r * 16 + i];
        }
    }

    let out = st;
    secure_zero(&mut rk);
    secure_zero(&mut st);
    out
}

fn cmac_subkey(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let next = if (input[i] & 0x80) != 0 { 1 } else { 0 };
        out[i] = (input[i] << 1) | carry;
        carry = next;
    }
    if (input[0] & 0x80) != 0 {
        out[15] ^= 0x87;
    }
    out
}

/// Computes RFC 4493 AES-128-CMAC over `msg`.
pub fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let zero = [0u8; 16];
    let mut l = aes128_encrypt(key, &zero);
    let mut k1 = cmac_subkey(&l);
    let mut k2 = cmac_subkey(&k1);
    let mut x = [0u8; 16];
    let mut y = [0u8; 16];
    let mut m_last = [0u8; 16];

    let len = msg.len();
    let (n, complete) = if len == 0 {
        (1usize, false)
    } else {
        (len.div_ceil(16), (len % 16) == 0)
    };

    if complete {
        let base = (n - 1) * 16;
        for i in 0..16 {
            m_last[i] = msg[base + i] ^ k1[i];
        }
    } else {
        let rem = len % 16;
        let base = (n - 1) * 16;
        if rem > 0 {
            m_last[..rem].copy_from_slice(&msg[base..base + rem]);
        }
        m_last[rem] = 0x80;
        for i in 0..16 {
            m_last[i] ^= k2[i];
        }
    }

    for i in 0..(n - 1) {
        let base = i * 16;
        for j in 0..16 {
            y[j] = x[j] ^ msg[base + j];
        }
        x = aes128_encrypt(key, &y);
    }
    for j in 0..16 {
        y[j] = x[j] ^ m_last[j];
    }
    let mac = aes128_encrypt(key, &y);

    secure_zero(&mut l);
    secure_zero(&mut k1);
    secure_zero(&mut k2);
    secure_zero(&mut x);
    secure_zero(&mut y);
    secure_zero(&mut m_last);
    mac
}

// --- FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA-256 ---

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

struct Sha256Ctx {
    state: [u32; 8],
    total_bits: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256Ctx {
    fn new() -> Self {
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

        // Zero message schedule
        for word in &mut w {
            unsafe { ptr::write_volatile(word, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }

    fn update(&mut self, data: &[u8]) {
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

    fn finalize(mut self) -> [u8; 32] {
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
    let mut ctx = Sha256Ctx::new();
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
    let mut inner_ctx = Sha256Ctx::new();
    inner_ctx.update(&pad);
    inner_ctx.update(msg);
    let mut inner = inner_ctx.finalize();

    for i in 0..64 {
        pad[i] = kblk[i] ^ 0x5c;
    }
    let mut outer_ctx = Sha256Ctx::new();
    outer_ctx.update(&pad);
    outer_ctx.update(&inner);
    let mac = outer_ctx.finalize();

    secure_zero(&mut kblk);
    secure_zero(&mut pad);
    secure_zero(&mut inner);
    mac
}
