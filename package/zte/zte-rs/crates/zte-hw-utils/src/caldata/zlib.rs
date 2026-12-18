// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust, zero-dependency RFC 1950 (zlib) + RFC 1951 (DEFLATE) decompressor
//! for JFFS2 `JFFS2_COMPR_ZLIB` inode fragments (zero `unsafe`).

const MAX_BITS: usize = 15;
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZlibError {
    Truncated,
    BadHeader,
    UnsupportedDict,
    InvalidBlockType,
    InvalidStoredLen,
    InvalidHuffman,
    InvalidSymbol,
    InvalidDistance,
    OutputOverflow,
    BadChecksum,
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u32) -> Result<(), ZlibError> {
        while self.bit_cnt < n {
            if self.pos >= self.data.len() {
                return Err(ZlibError::Truncated);
            }
            self.bit_buf |= (self.data[self.pos] as u64) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, ZlibError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    #[inline]
    fn read_bit(&mut self) -> Result<u32, ZlibError> {
        self.read_bits(1)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_aligned_u8(&mut self) -> Result<u8, ZlibError> {
        if self.bit_cnt >= 8 {
            let b = (self.bit_buf & 0xff) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            Ok(b)
        } else {
            if self.pos >= self.data.len() {
                return Err(ZlibError::Truncated);
            }
            let b = self.data[self.pos];
            self.pos += 1;
            Ok(b)
        }
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, ZlibError> {
        let lo = self.read_aligned_u8()? as u16;
        let hi = self.read_aligned_u8()? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_u32_be(&mut self) -> Result<u32, ZlibError> {
        let b0 = self.read_aligned_u8()? as u32;
        let b1 = self.read_aligned_u8()? as u32;
        let b2 = self.read_aligned_u8()? as u32;
        let b3 = self.read_aligned_u8()? as u32;
        Ok((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }
}

/// Canonical Huffman table supporting up to 15-bit codes (RFC 1951 Section 3.2.2).
struct HuffmanTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ZlibError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            if (len as usize) > MAX_BITS {
                return Err(ZlibError::InvalidHuffman);
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }

        // Check for oversubscribed tree (unless completely empty, e.g. unused dist tree).
        let total: usize = counts[1..].iter().map(|&c| c as usize).sum();
        if total > 0 {
            let mut left: i32 = 1;
            for &c in &counts[1..] {
                left = (left << 1) - (c as i32);
                if left < 0 {
                    return Err(ZlibError::InvalidHuffman);
                }
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut sum = 0usize;
        for bits in 1..=MAX_BITS {
            offsets[bits] = sum;
            sum += counts[bits] as usize;
        }

        let mut symbols = vec![0u16; sum];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize];
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, ZlibError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;

        for bits in 1..=MAX_BITS {
            code |= br.read_bit()? as i32;
            let count = self.counts[bits] as i32;
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self.symbols.get(sym_idx).copied().ok_or(ZlibError::InvalidHuffman);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ZlibError::InvalidHuffman)
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), ZlibError> {
    let mut lit_lens = [0u8; 288];
    lit_lens[0..144].fill(8);
    lit_lens[144..256].fill(9);
    lit_lens[256..280].fill(7);
    lit_lens[280..288].fill(8);
    let dist_lens = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lens)?,
        HuffmanTree::from_lengths(&dist_lens)?,
    ))
}

fn read_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), ZlibError> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(ZlibError::InvalidHuffman);
    }

    let mut code_lens = [0u8; 19];
    for i in 0..hclen {
        code_lens[CODE_LEN_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&code_lens)?;

    let total = hlit + hdist;
    let mut all_lens = Vec::with_capacity(total);
    while all_lens.len() < total {
        let sym = cl_tree.decode(br)?;
        match sym {
            0..=15 => all_lens.push(sym as u8),
            16 => {
                let prev = *all_lens.last().ok_or(ZlibError::InvalidHuffman)?;
                let rep = br.read_bits(2)? as usize + 3;
                if all_lens.len() + rep > total {
                    return Err(ZlibError::InvalidHuffman);
                }
                all_lens.resize(all_lens.len() + rep, prev);
            }
            17 => {
                let rep = br.read_bits(3)? as usize + 3;
                if all_lens.len() + rep > total {
                    return Err(ZlibError::InvalidHuffman);
                }
                all_lens.resize(all_lens.len() + rep, 0);
            }
            18 => {
                let rep = br.read_bits(7)? as usize + 11;
                if all_lens.len() + rep > total {
                    return Err(ZlibError::InvalidHuffman);
                }
                all_lens.resize(all_lens.len() + rep, 0);
            }
            _ => return Err(ZlibError::InvalidHuffman),
        }
    }

    let lit_tree = HuffmanTree::from_lengths(&all_lens[..hlit])?;
    let dist_tree = HuffmanTree::from_lengths(&all_lens[hlit..])?;
    Ok((lit_tree, dist_tree))
}

fn decode_huffman_block(
    br: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), ZlibError> {
    loop {
        let sym = lit_tree.decode(br)? as usize;
        if sym < 256 {
            if out.len() >= max_out {
                return Err(ZlibError::OutputOverflow);
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else if sym <= 285 {
            let lidx = sym - 257;
            let extra_l = br.read_bits(LEN_EXTRA[lidx] as u32)? as usize;
            let length = LEN_BASE[lidx] as usize + extra_l;

            let dsym = dist_tree.decode(br)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(ZlibError::InvalidDistance);
            }
            let extra_d = br.read_bits(DIST_EXTRA[dsym] as u32)? as usize;
            let dist = DIST_BASE[dsym] as usize + extra_d;

            if dist == 0 || dist > out.len() {
                return Err(ZlibError::InvalidDistance);
            }
            if out.len().checked_add(length).map_or(true, |n| n > max_out) {
                return Err(ZlibError::OutputOverflow);
            }
            let mut src = out.len() - dist;
            for _ in 0..length {
                let b = out[src];
                out.push(b);
                src += 1;
            }
        } else {
            return Err(ZlibError::InvalidSymbol);
        }
    }
}

/// RFC 1950 Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

/// Decompress a standard RFC 1950 zlib stream, bounding output to `max_out` bytes.
pub fn decompress_zlib(input: &[u8], max_out: usize) -> Result<Vec<u8>, ZlibError> {
    if input.len() < 6 {
        return Err(ZlibError::Truncated);
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return Err(ZlibError::BadHeader);
    }
    if ((((cmf as u16) << 8) | (flg as u16)) % 31) != 0 {
        return Err(ZlibError::BadHeader);
    }
    if (flg & 0x20) != 0 {
        return Err(ZlibError::UnsupportedDict);
    }

    let mut br = BitReader::new(&input[2..]);
    let mut out = Vec::with_capacity(max_out.min(65536));

    loop {
        let bfinal = br.read_bit()?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_aligned_u16_le()?;
                let nlen = br.read_aligned_u16_le()?;
                if len != !nlen {
                    return Err(ZlibError::InvalidStoredLen);
                }
                let len_usize = len as usize;
                if out.len().checked_add(len_usize).map_or(true, |n| n > max_out) {
                    return Err(ZlibError::OutputOverflow);
                }
                for _ in 0..len_usize {
                    out.push(br.read_aligned_u8()?);
                }
            }
            1 => {
                let (lit_tree, dist_tree) = fixed_trees()?;
                decode_huffman_block(&mut br, &lit_tree, &dist_tree, &mut out, max_out)?;
            }
            2 => {
                let (lit_tree, dist_tree) = read_dynamic_trees(&mut br)?;
                decode_huffman_block(&mut br, &lit_tree, &dist_tree, &mut out, max_out)?;
            }
            _ => return Err(ZlibError::InvalidBlockType),
        }
        if bfinal != 0 {
            break;
        }
    }

    br.align_byte();
    let expected = br.read_aligned_u32_be()?;
    if adler32(&out) != expected {
        return Err(ZlibError::BadChecksum);
    }
    Ok(out)
}
