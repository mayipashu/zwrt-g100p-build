// SPDX-License-Identifier: GPL-2.0-only
//! ZX279201 SPI Register Bus (`/dev/peripheral` ioctl `0x35`/`0x36`/`0x37`),
//! `InMemoryBus` hardware simulator, `mini-olt` `0x0701` OMCI wire framing,
//! `fttr0` `0x0702` GEM table management, and RAII dual-register [`LaserSafetyGuard`].

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::hal::{OltError, Result};
use crate::regs::{self, gpon, top, xgpon, IndirBase};

/// `/dev/peripheral` SPI ioctl command numbers for ZX279201 companion register access.
pub const ZX201_IOC_READ: u32 = 0x35;
pub const ZX201_IOC_WRITE: u32 = 0x36;
pub const ZX201_IOC_READ1: u32 = 0x37;

/// Low-byte flag bits placed in `Zx201SpiRequest::addr[3]`.
pub const SPI_FLAG_READ: u8 = 0x00;
pub const SPI_FLAG_READ1: u8 = 0x20;
pub const SPI_FLAG_WRITE: u8 = 0x40;

/// Maximum poll loops matching `fpp_pon_ind_write` (5000) and `fpp_pon_ind_read` (50).
pub const INDIR_WRITE_POLL_MAX: usize = 5_000;
pub const INDIR_READ_POLL_MAX: usize = 50;

/// Default device and sysfs paths on G100S-17N3 Linux target.
pub const DEFAULT_PERIPHERAL_DEV: &str = "/dev/peripheral";
pub const DEFAULT_FTTR_GEM_LIST_PATH: &str = "/sys/class/net/fttr0/fttr_gem_list";
pub const DEFAULT_MINIOLT_IFACE: &str = "mini-olt";
pub const MAX_FTTR_GEMS: usize = 100;
/// Default bounded receive timeout for `mini-olt` raw OMCI sockets (never blocks indefinitely).
pub const DEFAULT_OMCI_RECV_TIMEOUT_MS: u64 = 1_500;

/// Exact 16-byte `/dev/peripheral` ioctl payload (`struct zx201_miniolt_request`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Zx201SpiRequest {
    pub bus: u8,
    pub mode: u8,
    pub addr: [u8; 4],
    pub write_data: [u8; 4],
    pub reserved: [u8; 2],
    pub read_data: [u8; 4],
}

const _: () = assert!(std::mem::size_of::<Zx201SpiRequest>() == 16);

impl Zx201SpiRequest {
    /// Encodes a 25-bit SPI word address + operation flags into bytes `2..6`.
    #[inline]
    pub const fn encode_addr(spi_word_addr: u32, flags: u8) -> [u8; 4] {
        let reg = spi_word_addr & 0x01ff_ffff;
        [
            ((reg >> 17) & 0xff) as u8,
            ((reg >> 9) & 0xff) as u8,
            ((reg >> 1) & 0xff) as u8,
            (((reg & 1) << 7) as u8) | flags,
        ]
    }

    /// Decodes the 25-bit SPI word address back out of `self.addr`.
    #[inline]
    pub const fn decode_addr(&self) -> u32 {
        ((self.addr[0] as u32) << 17)
            | ((self.addr[1] as u32) << 9)
            | ((self.addr[2] as u32) << 1)
            | (((self.addr[3] >> 7) & 1) as u32)
    }

    /// Builds a `0x35` standard SPI read request.
    #[inline]
    pub const fn new_read(spi_word_addr: u32) -> Self {
        Self {
            bus: 0,
            mode: 0,
            addr: Self::encode_addr(spi_word_addr, SPI_FLAG_READ),
            write_data: [0; 4],
            reserved: [0; 2],
            read_data: [0; 4],
        }
    }

    /// Builds a `0x37` alternate SPI read request (`flags = 0x20`).
    #[inline]
    pub const fn new_read1(spi_word_addr: u32) -> Self {
        Self {
            bus: 0,
            mode: 0,
            addr: Self::encode_addr(spi_word_addr, SPI_FLAG_READ1),
            write_data: [0; 4],
            reserved: [0; 2],
            read_data: [0; 4],
        }
    }

    /// Builds a `0x36` SPI write request with Big-Endian `write_data`.
    #[inline]
    pub const fn new_write(spi_word_addr: u32, val: u32) -> Self {
        Self {
            bus: 0,
            mode: 0,
            addr: Self::encode_addr(spi_word_addr, SPI_FLAG_WRITE),
            write_data: val.to_be_bytes(),
            reserved: [0; 2],
            read_data: [0; 4],
        }
    }

    /// Reads the host-order Little-Endian 32-bit value populated by the kernel on read.
    #[inline]
    pub const fn read_value_le(&self) -> u32 {
        u32::from_le_bytes(self.read_data)
    }

    /// Reads the Big-Endian 32-bit write value encoded in `write_data`.
    #[inline]
    pub const fn write_value_be(&self) -> u32 {
        u32::from_be_bytes(self.write_data)
    }
}

/// Checks whether a SPI word address is permitted by the kernel `/dev/peripheral` ioctl allowlist.
pub const fn is_kernel_ioctl_allowed(reg: u32, write: bool) -> bool {
    if (reg >= 0x030000 && reg <= 0x030fff)
        || (reg >= 0x040000 && reg <= 0x041fff)
        || (reg >= 0x050000 && reg <= 0x050fff)
        || reg == top::REG_XMAC_ERR_MASK1
    {
        return true;
    }
    // Only GPIO6 direction/output (`0x000038`, masked by kernel patch 765) is writable in TOP.
    // Never allow writes to `0x000003/04/07/08`: ZX279201 TOP `0x000000..0x0000ff` is 4-byte
    // aligned CRM/SYSCTRL (`0x000003` aliases `0x000000` and kills the chip clock/reset domain).
    if reg == top::REG_GPIO_DIR_OUT {
        return true;
    }
    if write {
        return false;
    }
    reg <= top::REG_OPTICAL_STATE
        || reg == top::REG_CHIP_ID
        || reg == top::REG_MINIOLT_TX_DIS
        || reg == top::REG_XMAC1_ERR
        || reg == 0x090000
        || reg == 0x090001
        || reg == 0x090009
        || (reg >= 0x09081c && reg <= 0x0909a0)
        || (reg >= 0x0a081c && reg <= 0x0a09a0)
}

/// Layer-1 board-agnostic ZX279201 register & indirect RAM bus trait.
pub trait Zx279201Bus: Send + Sync {
    /// Reads a 32-bit direct register at a 25-bit SPI word address (ioctl `0x35`).
    fn read32(&self, spi_word_addr: u32) -> Result<u32>;

    /// Reads a 32-bit direct register via alternate read ioctl `0x37` (`flags = 0x20`).
    fn read32_alt(&self, spi_word_addr: u32) -> Result<u32> {
        self.read32(spi_word_addr)
    }

    /// Writes a 32-bit direct register at a 25-bit SPI word address (ioctl `0x36`).
    fn write32(&self, spi_word_addr: u32, val: u32) -> Result<()>;

    /// Atomically reads, clears `clear_mask`, sets `set_mask`, writes back, and returns new value.
    fn modify32(&self, spi_word_addr: u32, clear_mask: u32, set_mask: u32) -> Result<u32> {
        let cur = self.read32(spi_word_addr)?;
        let next = (cur & !clear_mask) | set_mask;
        self.write32(spi_word_addr, next)?;
        Ok(next)
    }

    /// Reads `words` 32-bit words from an indirect PON/PUB RAM entry.
    ///
    /// Returned vector order matches `fpp_pon_ind_read`: `out[0]` is the highest bits,
    /// `out[words - 1]` is `[31:0]` (read from `dat0`).
    fn pon_indir_read(
        &self,
        base: IndirBase,
        pon: u8,
        sub: u8,
        idx: u32,
        words: usize,
    ) -> Result<Vec<u32>> {
        self.indir_read_mem(base, pon, sub as u16, idx, words)
    }

    /// Writes `words` 32-bit words to an indirect PON/PUB RAM entry in reverse offset order
    /// (`dat0` written LAST to commit hardware write, followed by status poll up to 5000 loops).
    fn pon_indir_write(
        &self,
        base: IndirBase,
        pon: u8,
        sub: u8,
        idx: u32,
        words: &[u32],
    ) -> Result<()> {
        self.indir_write_mem(base, pon, sub as u16, idx, words)
    }

    /// Generalized indirect read supporting 9-bit PUB URSM/MOPC `mem_id` and bit-28/bit-29 read flags.
    fn indir_read_mem(
        &self,
        base: IndirBase,
        pon: u8,
        mem_id: u16,
        idx: u32,
        words: usize,
    ) -> Result<Vec<u32>> {
        if words == 0 || words > base.max_words() {
            return Err(OltError::InvalidArg(format!(
                "间接读取字数 {words} 超出引擎 {:?} 上限 {}",
                base,
                base.max_words()
            )));
        }
        let cmd = base.encode_cmd(true, mem_id, idx);
        self.write32(base.cmd_reg(pon), cmd)?;

        let sta_reg = base.sta_reg(pon);
        let mut ready = false;
        for _ in 0..INDIR_READ_POLL_MAX {
            let sta = self.read32(sta_reg)?;
            if sta == 0xffff_ffff {
                return Err(OltError::Bus(format!(
                    "间接读取状态寄存器读到全 1 异常值 (0x{sta_reg:06x}=0xffffffff)，疑似 SPI 总线挂死"
                )));
            }
            if sta != 0 {
                ready = true;
                break;
            }
        }
        if !ready {
            return Err(OltError::Timeout(format!(
                "间接读取超时: 引擎 {:?} mem_id=0x{mem_id:x} idx={idx}",
                base
            )));
        }

        let dat0 = base.dat0_reg(pon);
        let mut out = vec![0u32; words];
        for i in 0..words {
            out[words - 1 - i] = self.read32(dat0 + i as u32)?;
        }
        Ok(out)
    }

    /// Generalized indirect write supporting 9-bit PUB URSM/MOPC `mem_id` and reverse-order commit.
    fn indir_write_mem(
        &self,
        base: IndirBase,
        pon: u8,
        mem_id: u16,
        idx: u32,
        words: &[u32],
    ) -> Result<()> {
        if words.is_empty() || words.len() > base.max_words() {
            return Err(OltError::InvalidArg(format!(
                "间接写入字数 {} 超出引擎 {:?} 上限 {}",
                words.len(),
                base,
                base.max_words()
            )));
        }
        let cmd = base.encode_cmd(false, mem_id, idx);
        self.write32(base.cmd_reg(pon), cmd)?;

        // Hardware commits the indirect write when `dat0` is written LAST.
        let dat0 = base.dat0_reg(pon);
        let n = words.len();
        for (i, &word) in words.iter().enumerate() {
            self.write32(dat0 + (n - 1 - i) as u32, word)?;
        }

        let sta_reg = base.sta_reg(pon);
        for _ in 0..INDIR_WRITE_POLL_MAX {
            let sta = self.read32(sta_reg)?;
            if sta == 0xffff_ffff {
                return Err(OltError::Bus(format!(
                    "间接写入状态寄存器读到全 1 异常值 (0x{sta_reg:06x}=0xffffffff)，疑似 SPI 总线挂死"
                )));
            }
            if sta != 0 {
                return Ok(());
            }
        }
        Err(OltError::Timeout(format!(
            "间接写入超时: 引擎 {:?} mem_id=0x{mem_id:x} idx={idx}",
            base
        )))
    }

    /// Writes a single 32-bit word into PUB URSM IRAM (`0x041005/6/7`, 9-bit `mem_id`, read bit = 29).
    fn ursm_indir_write(&self, pon: u8, mem_id: u16, idx: u32, val: u32) -> Result<()> {
        self.indir_write_mem(IndirBase::PubUrsm, pon, mem_id, idx, &[val])
    }

    /// Reads a single 32-bit word from PUB URSM IRAM (`0x041005/6/7`, bit 29 = 1).
    fn ursm_indir_read(&self, pon: u8, mem_id: u16, idx: u32) -> Result<u32> {
        let v = self.indir_read_mem(IndirBase::PubUrsm, pon, mem_id, idx, 1)?;
        Ok(v[0])
    }

    /// Returns whether the dual-register laser safety interlock currently permits optical emission.
    fn is_laser_allowed(&self) -> bool;

    /// Passive diagnostics have no safety guard, but can still read the kernel interlock.
    fn fttr_status_path(&self) -> Option<&Path> {
        None
    }

    /// Synchronizes the software laser-allowed mirror after verified sysfs readback or safe shutdown.
    fn set_laser_allowed_state(&self, _allowed: bool) {}

    /// Count reset assertions through this bus, including pulses between GPIO samples.
    fn ux3326_reset_epoch(&self) -> usize {
        0
    }

    /// Checks hardware readback of the dual-register TXDisable interlock (`0x004400` + `0x030400`).
    /// Returns `true` when laser emission is safely disabled (either register asserts TXDisable=1).
    /// Rejects `0xffff_ffff` all-ones SPI bus-hang sentinel values instead of treating bit 0 as safe.
    fn is_laser_disabled_hw(&self) -> Result<bool> {
        let legacy = self.read32(top::REG_MINIOLT_TX_DIS)?;
        let gpon_tx = self.read32(gpon::GDTX_TX_CFG)?;
        if legacy == 0xffff_ffff || gpon_tx == 0xffff_ffff {
            return Err(OltError::Bus(format!(
                "读取硬件激光关断状态寄存器异常 (0x{:06x}=0x{legacy:08x}, 0x{:06x}=0x{gpon_tx:08x})，疑似 SPI 总线挂死",
                top::REG_MINIOLT_TX_DIS,
                gpon::GDTX_TX_CFG
            )));
        }
        Ok((legacy & top::MINIOLT_TX_DIS_BIT) != 0
            || (gpon_tx & gpon::GDTX_TX_CFG_PONDIS_SOFT) != 0)
    }
}

/// Validates that Linux `ioctl(I2C_RDWR)` completed the exact requested number of `i2c_msg` transfers.
pub fn validate_i2c_rdwr_rc(rc: i32, expected_nmsgs: u32) -> std::io::Result<()> {
    if rc == expected_nmsgs as i32 {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("I2C_RDWR 事务返回消息数不足或异常: 期望 {expected_nmsgs}，实际 {rc}"),
        ))
    }
}

// ============================================================================
// Linux `/dev/peripheral` SPI Bus Implementation (Zero External Dependencies)
// ============================================================================

#[cfg(target_os = "linux")]
mod linux_ffi {
    use std::ffi::CString;
    use std::io;
    use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
    use std::path::Path;

    pub const O_RDONLY: c_int = 0;
    pub const O_RDWR: c_int = 2;
    pub const O_SYNC: c_int = 0o4010000;
    pub const O_CLOEXEC: c_int = 0o2000000;
    pub const AF_PACKET: c_int = 17;
    pub const SOCK_RAW: c_int = 3;
    pub const ETH_P_ALL: u16 = 0x0003;
    pub const I2C_SLAVE: c_ulong = 0x0703;
    pub const I2C_SLAVE_FORCE: c_ulong = 0x0706;
    pub const I2C_RDWR: c_ulong = 0x0707;
    pub const I2C_M_RD: u16 = 0x0001;
    pub const POLLIN: i16 = 0x0001;
    pub const POLLERR: i16 = 0x0008;
    pub const POLLHUP: i16 = 0x0010;
    pub const POLLNVAL: i16 = 0x0020;
    pub const MSG_DONTWAIT: c_int = 0x40;

    pub const EINTR: i32 = 4;
    pub const EAGAIN: i32 = 11;
    const EBUSY: i32 = 16;
    const ENOTTY: i32 = 25;
    const ENOSYS: i32 = 38;
    const EOPNOTSUPP: i32 = 95;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: c_int,
        pub events: i16,
        pub revents: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct I2cMsg {
        pub addr: u16,
        pub flags: u16,
        pub len: u16,
        pub buf: *mut u8,
    }

    #[repr(C)]
    pub struct I2cRdwrIoctlData {
        pub msgs: *mut I2cMsg,
        pub nmsgs: u32,
    }

    #[allow(non_camel_case_types)]
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct sockaddr_ll {
        pub sll_family: u16,
        pub sll_protocol: u16,
        pub sll_ifindex: c_int,
        pub sll_hatype: u16,
        pub sll_pkttype: u8,
        pub sll_halen: u8,
        pub sll_addr: [u8; 8],
    }

    extern "C" {
        pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        pub fn close(fd: c_int) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        pub fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
        pub fn sendto(
            fd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            dest_addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        pub fn recvfrom(
            fd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            src_addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
        pub fn if_nametoindex(ifname: *const c_char) -> c_uint;
    }

    pub fn open_dev_flags(path: &Path, flags: c_int) -> io::Result<c_int> {
        let s = path
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid path"))?;
        let c = CString::new(s)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))?;
        let fd = unsafe { open(c.as_ptr(), flags, 0) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(fd)
        }
    }

    pub fn open_dev(path: &Path) -> io::Result<c_int> {
        open_dev_flags(path, O_RDONLY | O_SYNC | O_CLOEXEC)
    }

    fn set_i2c_slave(fd: c_int, addr: u16) -> io::Result<()> {
        let rc = unsafe { ioctl(fd, I2C_SLAVE, addr as c_ulong) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EBUSY) {
            let force_rc = unsafe { ioctl(fd, I2C_SLAVE_FORCE, addr as c_ulong) };
            if force_rc >= 0 {
                return Ok(());
            }
            return Err(io::Error::last_os_error());
        }
        Err(err)
    }

    /// Reads `buf.len()` bytes starting at `start_reg` in `<= 16`-byte chunks
    /// (matching `ux3326s_fttr.c` below ZX279133's 32B I2C hardware FIFO).
    pub fn do_i2c_read_block(
        path: &Path,
        addr: u16,
        start_reg: u8,
        buf: &mut [u8],
    ) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let fd = open_dev_flags(path, O_RDWR | O_CLOEXEC)?;
        let mut off = 0usize;
        let mut res = Ok(());

        while off < buf.len() {
            let chunk = (buf.len() - off).min(super::UX3326_I2C_READ_CHUNK);
            let mut cur_reg = start_reg.wrapping_add(off as u8);
            let mut msgs = [
                I2cMsg {
                    addr,
                    flags: 0,
                    len: 1,
                    buf: &mut cur_reg as *mut u8,
                },
                I2cMsg {
                    addr,
                    flags: I2C_M_RD,
                    len: chunk as u16,
                    buf: buf[off..off + chunk].as_mut_ptr(),
                },
            ];
            let mut data = I2cRdwrIoctlData {
                msgs: msgs.as_mut_ptr(),
                nmsgs: 2,
            };
            let rc = unsafe { ioctl(fd, I2C_RDWR, &mut data as *mut I2cRdwrIoctlData) };
            if rc >= 0 {
                if let Err(se) = super::validate_i2c_rdwr_rc(rc, data.nmsgs) {
                    res = Err(se);
                    break;
                }
            } else {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(ENOTTY) | Some(EOPNOTSUPP) | Some(ENOSYS)) {
                    if let Err(se) = set_i2c_slave(fd, addr) {
                        res = Err(se);
                        break;
                    }
                    let wn = unsafe { write(fd, &cur_reg as *const u8 as *const c_void, 1) };
                    if wn < 0 {
                        res = Err(io::Error::last_os_error());
                        break;
                    } else if wn != 1 {
                        res = Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short i2c register address write",
                        ));
                        break;
                    }
                    let rn = unsafe {
                        read(
                            fd,
                            buf[off..off + chunk].as_mut_ptr() as *mut c_void,
                            chunk,
                        )
                    };
                    if rn < 0 {
                        res = Err(io::Error::last_os_error());
                        break;
                    } else if rn != chunk as isize {
                        res = Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "short i2c block read",
                        ));
                        break;
                    }
                } else {
                    res = Err(err);
                    break;
                }
            }
            off += chunk;
        }

        unsafe {
            close(fd);
        }
        res
    }

    pub fn do_i2c_read_reg(path: &Path, addr: u16, reg: u8) -> io::Result<u8> {
        let mut val = [0u8; 1];
        do_i2c_read_block(path, addr, reg, &mut val)?;
        Ok(val[0])
    }

    pub fn do_i2c_write_reg(path: &Path, addr: u16, reg: u8, val: u8) -> io::Result<()> {
        let fd = open_dev_flags(path, O_RDWR | O_CLOEXEC)?;
        let mut buf = [reg, val];
        let mut msg = I2cMsg {
            addr,
            flags: 0,
            len: 2,
            buf: buf.as_mut_ptr(),
        };
        let mut data = I2cRdwrIoctlData {
            msgs: &mut msg as *mut I2cMsg,
            nmsgs: 1,
        };
        let rc = unsafe { ioctl(fd, I2C_RDWR, &mut data as *mut I2cRdwrIoctlData) };
        let res = if rc >= 0 {
            super::validate_i2c_rdwr_rc(rc, data.nmsgs)
        } else {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(ENOTTY) | Some(EOPNOTSUPP) | Some(ENOSYS)) {
                set_i2c_slave(fd, addr).and_then(|()| {
                    let wn = unsafe { write(fd, buf.as_ptr() as *const c_void, 2) };
                    if wn < 0 {
                        Err(io::Error::last_os_error())
                    } else if wn != 2 {
                        Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short i2c register write",
                        ))
                    } else {
                        Ok(())
                    }
                })
            } else {
                Err(err)
            }
        };
        unsafe {
            close(fd);
        }
        res
    }

    /// Strictly read-only I2C slave presence probe (reads 1 byte from UX3326S reg `0x2c`).
    pub fn do_i2c_probe_addr(path: &Path, addr: u16) -> bool {
        do_i2c_read_reg(path, addr, 0x2c).is_ok()
    }

    pub fn do_spi_ioctl(path: &Path, cmd: u32, req: &mut super::Zx201SpiRequest) -> io::Result<()> {
        let fd = open_dev(path)?;
        let rc = unsafe { ioctl(fd, cmd as c_ulong, req as *mut super::Zx201SpiRequest) };
        let err = if rc < 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            close(fd);
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Parsed snapshot of kernel `fttr_status` / `fttr_ctrl` sysfs attributes (patch `765`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FttrSysfsStatus {
    pub ready: Option<bool>,
    pub pon_abs: Option<bool>,
    pub laser_allowed: Option<bool>,
    pub tx_disable: Option<bool>,
    pub bob_reset_n: Option<bool>,
    pub fttr_ctrl_en: Option<bool>,
    pub pon_configured: Option<bool>,
    pub compat_active: Option<bool>,
}

impl FttrSysfsStatus {
    /// Without independent I2C evidence an asserted SFP absence pin is a hard veto.
    pub fn confirms_laser_allowed(&self) -> bool {
        self.confirms_laser_allowed_for(None)
    }

    fn module_present(&self, bob: Option<&crate::ux3326::Ux3326Transceiver>) -> bool {
        match self.pon_abs {
            Some(false) => true,
            // Only full UX3326S programming verifies the I2C chip ID and all seven
            // calibration regions. A passive probe can set init_verified alone.
            Some(true) => bob.is_some_and(|x| {
                x.pages_verified() == 7
                    && x.is_init_verified()
                    && x.is_calibrated()
                    && x.is_hw_ready()
                    && x.is_gpio6_released()
                    && !x.has_brownout_alarm()
            }),
            None => false,
        }
    }

    pub(crate) fn confirms_laser_allowed_for(
        &self,
        bob: Option<&crate::ux3326::Ux3326Transceiver>,
    ) -> bool {
        self.ready == Some(true)
            && self.module_present(bob)
            && self.bob_reset_n == Some(true)
            && self.tx_disable == Some(false)
            && self.fttr_ctrl_en == Some(true)
            && self.pon_configured == Some(true)
            && self.compat_active == Some(true)
            && self.laser_allowed == Some(true)
    }

    /// Returns `true` ONLY when kernel `fttr_status` explicitly confirms laser is OFF
    /// (`tx_disable=1` AND `laser_allowed=0`).
    pub fn confirms_laser_off(&self) -> bool {
        self.ready != Some(false)
            && self.tx_disable == Some(true)
            && self.laser_allowed == Some(false)
    }

    pub(crate) fn verify_shutdown(&self) -> Result<()> {
        if !self.confirms_laser_off() {
            return Err(OltError::SafetyInterlock(format!(
                "未确认下行激光已关闭 (tx_disable={:?}, laser_allowed={:?})",
                self.tx_disable, self.laser_allowed
            )));
        }
        if self.bob_reset_n != Some(false) {
            return Err(OltError::SafetyInterlock(format!(
                "未确认 GPIO6 硬件复位脚拉低 (bob_reset_n={:?})", self.bob_reset_n
            )));
        }
        Ok(())
    }
}

/// Parses whitespace-separated `key=0`/`key=1` tokens from ZX279201 `fttr_status` / `fttr_ctrl`.
pub fn parse_fttr_sysfs_status(text: &str) -> FttrSysfsStatus {
    let mut out = FttrSysfsStatus::default();
    let mut dtx_disable = None;
    for tok in text.split_ascii_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        let bit = match v {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
        match k {
            // Never accept stale-looking interlock bits alongside a failed snapshot.
            "read_error" if bit != Some(false) => return FttrSysfsStatus::default(),
            "ready" if bit.is_none() => return FttrSysfsStatus::default(),
            "dtx_tx_cfg" => {
                let raw = v.strip_prefix("0x").and_then(|s| u32::from_str_radix(s, 16).ok());
                match raw {
                    None | Some(u32::MAX) => return FttrSysfsStatus::default(),
                    Some(cfg) => dtx_disable = Some(cfg & gpon::GDTX_TX_CFG_PONDIS_SOFT != 0),
                }
            }
            "ready" => out.ready = bit,
            "pon_abs" => out.pon_abs = bit,
            "laser_allowed" => out.laser_allowed = bit,
            "tx_disable" => out.tx_disable = bit,
            "bob_reset_n" => out.bob_reset_n = bit,
            "fttr_ctrl_en" => out.fttr_ctrl_en = bit,
            "pon_configured" => out.pon_configured = bit,
            "compat_active" => out.compat_active = bit,
            _ => {}
        }
    }
    if dtx_disable.is_some() && dtx_disable != out.tx_disable {
        return FttrSysfsStatus::default();
    }
    out
}

/// Reads and parses a kernel `fttr_status` sysfs file from disk.
pub fn read_fttr_sysfs_status(path: &Path) -> Result<FttrSysfsStatus> {
    let text = fs::read_to_string(path).map_err(|e| {
        OltError::Io(format!(
            "读取内核 fttr_status 节点 {} 失败: {e}",
            path.display()
        ))
    })?;
    Ok(parse_fttr_sysfs_status(&text))
}

/// Real Linux SPI register bus talking to `/dev/peripheral` via 16-byte ioctls `0x35`/`0x36`/`0x37`.
pub struct LinuxSpiBus {
    dev_path: PathBuf,
    fttr_ctrl_path: Option<PathBuf>,
    fttr_status_path: Option<PathBuf>,
    laser_allowed: AtomicBool,
    reset_epoch: AtomicUsize,
    io_lock: Mutex<()>,
}

impl LinuxSpiBus {
    /// Creates a SPI bus targeting `/dev/peripheral` with laser emission locked OFF by default.
    pub fn new(
        dev_path: impl Into<PathBuf>,
        fttr_ctrl_path: Option<PathBuf>,
        fttr_status_path: Option<PathBuf>,
    ) -> Self {
        Self {
            dev_path: dev_path.into(),
            fttr_ctrl_path,
            fttr_status_path,
            laser_allowed: AtomicBool::new(false),
            reset_epoch: AtomicUsize::new(0),
            io_lock: Mutex::new(()),
        }
    }

    /// Creates a bus using default `/dev/peripheral` and auto-discovered ZX279201 sysfs control nodes.
    pub fn open_default() -> Self {
        let (mut ctrl, mut status) =
            discover_fttr_sysfs_paths(Path::new("/sys/bus/spi/drivers/zx279201"));
        if ctrl.is_none() && status.is_none() {
            let (d_ctrl, d_status) =
                discover_fttr_sysfs_paths_in_spi_devices(Path::new("/sys/bus/spi/devices"));
            ctrl = d_ctrl;
            status = d_status;
        }
        Self::new(DEFAULT_PERIPHERAL_DEV, ctrl, status)
    }

    pub fn dev_path(&self) -> &Path {
        &self.dev_path
    }

    pub fn fttr_ctrl_path(&self) -> Option<&Path> {
        self.fttr_ctrl_path.as_deref()
    }

    pub fn fttr_status_path(&self) -> Option<&Path> {
        self.fttr_status_path.as_deref()
    }

    /// Updates software laser-allowed gate after kernel `fttr_ctrl` coordination.
    pub fn set_laser_allowed(&self, allowed: bool) {
        self.laser_allowed.store(allowed, Ordering::SeqCst);
    }

    /// Reads `laser_allowed=1` (and verifies `tx_disable!=1`) from kernel `fttr_status` when available.
    pub fn refresh_laser_allowed_from_sysfs(&self) -> Result<bool> {
        let Some(ref path) = self.fttr_status_path else {
            return Ok(self.laser_allowed.load(Ordering::SeqCst));
        };
        let status = read_fttr_sysfs_status(path)?;
        let allowed = status.confirms_laser_allowed();
        self.laser_allowed.store(allowed, Ordering::SeqCst);
        Ok(allowed)
    }

    #[cfg(target_os = "linux")]
    fn exec_ioctl(&self, cmd: u32, req: &mut Zx201SpiRequest) -> Result<()> {
        linux_ffi::do_spi_ioctl(&self.dev_path, cmd, req)
            .map_err(|e| OltError::Bus(format!("SPI ioctl 0x{cmd:02x} 失败: {e}")))
    }

    #[cfg(not(target_os = "linux"))]
    fn exec_ioctl(&self, cmd: u32, _req: &mut Zx201SpiRequest) -> Result<()> {
        Err(OltError::Io(format!(
            "当前宿主机非 Linux 环境，无法访问 {} (ioctl 0x{cmd:02x})",
            self.dev_path.display()
        )))
    }
}

impl Zx279201Bus for LinuxSpiBus {
    fn fttr_status_path(&self) -> Option<&Path> {
        self.fttr_status_path.as_deref()
    }

    fn read32(&self, spi_word_addr: u32) -> Result<u32> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("SPI 总线互斥锁异常".to_string()))?;
        let mut req = Zx201SpiRequest::new_read(spi_word_addr);
        self.exec_ioctl(ZX201_IOC_READ, &mut req)?;
        Ok(req.read_value_le())
    }

    fn read32_alt(&self, spi_word_addr: u32) -> Result<u32> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("SPI 总线互斥锁异常".to_string()))?;
        let mut req = Zx201SpiRequest::new_read1(spi_word_addr);
        self.exec_ioctl(ZX201_IOC_READ1, &mut req)?;
        Ok(req.read_value_le())
    }

    fn write32(&self, spi_word_addr: u32, mut val: u32) -> Result<()> {
        if spi_word_addr == top::REG_GUARDED_NOOP_WRITE {
            return Ok(());
        }
        // Defense-in-depth: block writes to ZX279201 TOP CRM/SYSCTRL (`0x000000..=0x00000a`),
        // where `0x000003` aliases `0x000000` and kills the chip clock/reset domain.
        if spi_word_addr <= top::REG_OPTICAL_STATE {
            return Err(OltError::SafetyInterlock(format!(
                "拒绝写入 ZX279201 TOP 只读/CRM 寄存器 0x{spi_word_addr:06x}"
            )));
        }
        // Fail-safe mirror of the kernel dual-register laser interlock before sending over SPI:
        if !self.is_laser_allowed() {
            if spi_word_addr == gpon::GDTX_TX_CFG {
                val |= gpon::GDTX_TX_CFG_PONDIS_SOFT;
            } else if spi_word_addr == xgpon::XGDTX_TX_CFG {
                val |= xgpon::XGDTX_TX_CFG_PONDIS;
            }
        }
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("SPI 总线互斥锁异常".to_string()))?;
        let mut req = Zx201SpiRequest::new_write(spi_word_addr, val);
        if spi_word_addr == top::REG_GPIO_DIR_OUT && val & top::GPIO6_UX3326_RST_N_BIT == 0 {
            self.reset_epoch.fetch_add(1, Ordering::SeqCst);
        }
        self.exec_ioctl(ZX201_IOC_WRITE, &mut req)
    }

    fn ux3326_reset_epoch(&self) -> usize {
        self.reset_epoch.load(Ordering::SeqCst)
    }

    fn is_laser_allowed(&self) -> bool {
        self.laser_allowed.load(Ordering::SeqCst)
    }

    fn set_laser_allowed_state(&self, allowed: bool) {
        self.set_laser_allowed(allowed);
    }
}

/// Discovers `(fttr_ctrl, fttr_status)` sysfs paths under `/sys/bus/spi/drivers/zx279201`.
pub fn discover_fttr_sysfs_paths(driver_root: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let Ok(entries) = fs::read_dir(driver_root) else {
        return (None, None);
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let ctrl = dir.join("fttr_ctrl");
        let status = dir.join("fttr_status");
        if ctrl.exists() || status.exists() {
            return (
                ctrl.exists().then_some(ctrl),
                status.exists().then_some(status),
            );
        }
    }
    (None, None)
}

/// Discovers `(fttr_ctrl, fttr_status)` sysfs paths under `/sys/bus/spi/devices` by matching
/// `spi*` entries whose `of_node/compatible` contains `zte,zx279201` (matching `ux3326s_fttr.c`).
pub fn discover_fttr_sysfs_paths_in_spi_devices(
    spi_devices_root: &Path,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let Ok(entries) = fs::read_dir(spi_devices_root) else {
        return (None, None);
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map_or(false, |s| s.starts_with("spi"))
        })
        .collect();
    dirs.sort();
    for dir in dirs {
        let compat_path = dir.join("of_node").join("compatible");
        if let Ok(compat) = fs::read(&compat_path) {
            let matches_zx201 = compat.split(|&b| b == 0).any(|c| c == b"zte,zx279201");
            if !matches_zx201 {
                continue;
            }
        }
        let ctrl = dir.join("fttr_ctrl");
        let status = dir.join("fttr_status");
        if ctrl.exists() || status.exists() {
            return (
                ctrl.exists().then_some(ctrl),
                status.exists().then_some(status),
            );
        }
    }
    (None, None)
}

// ============================================================================
// In-Memory Hardware-Simulating SPI Bus (For Unit Tests & Offline Verification)
// ============================================================================

/// Recorded bus transaction for exact register-sequence assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusOp {
    Read { addr: u32, val: u32 },
    ReadAlt { addr: u32, val: u32 },
    Write { addr: u32, val: u32 },
}

/// Captured GPON or XG-PON PLOAMd transmitted via SPI FIFO registers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedPloamTx {
    pub pon: u8,
    pub repeat: u8,
    pub words: Vec<u32>,
}

/// Queued upstream GPON PLOAMu fixture injected into `upppfdt0..5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedGponPloamRx {
    pub data0: u32,
    pub data1: u32,
    pub data2: u32,
    pub info3: u32,
    pub info4: u32,
    pub info5: u32,
}

/// Queued upstream XG/XGS-PON PLOAMu fixture injected into `uplm_data0..13`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedXgponPloamRx {
    pub words: [u32; 12],
    pub data12: u32,
    pub data13: u32,
}

#[derive(Debug, Clone, Default)]
struct IndirEngineState {
    pending_cmd: u32,
    staging: [u32; 8],
    staged_mask: u8,
    last_write_offsets: Vec<u32>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    reset_epoch: usize,
    regs: HashMap<u32, u32>,
    ops: Vec<BusOp>,
    indir_mem: HashMap<(u32, u16, u32), Vec<u32>>,
    engines: HashMap<u32, IndirEngineState>,
    gpon_rx_fifo: HashMap<u8, VecDeque<SimulatedGponPloamRx>>,
    xgpon_rx_fifo: HashMap<u8, VecDeque<SimulatedXgponPloamRx>>,
    gpon_tx_log: Vec<SimulatedPloamTx>,
    xgpon_tx_log: Vec<SimulatedPloamTx>,
}

/// Deterministic in-memory ZX279201 silicon register & indirect RAM simulator.
///
/// Emulates:
/// - Exact register read/write logging (`ops()`)
/// - All PON & PUB indirect RAM engines (including reverse-order commit on `dat0` write,
///   bit-28 vs bit-29 read flag, and 9-bit PUB URSM `mem_id`)
/// - GPON TDBA & XG-PON ODBA Ping-Pong BWmap switching (`cbac.swovr` -> toggles `cbas.actmap`)
/// - GPON & XG-PON SPI PLOAMd/PLOAMu FIFOs
/// - Dual-register laser safety interlock (`0x004400` + `0x030400`) & GPIO6 reset masking
pub struct InMemoryBus {
    state: Mutex<InMemoryState>,
    laser_allowed: AtomicBool,
    enforce_interlock_mask: AtomicBool,
}

impl Default for InMemoryBus {
    fn default() -> Self {
        Self::new_zx279201()
    }
}

impl InMemoryBus {
    /// Creates a cold-boot ZX279201 (`chip_id = 0x201d_0001`) simulator with laser locked OFF.
    pub fn new_zx279201() -> Self {
        let mut st = InMemoryState::default();
        st.regs.insert(top::REG_CHIP_ID, ((top::CHIP_ID_ZX279201 as u32) << 16) | 0x0001);
        st.regs.insert(top::REG_VERSION_DATA, 0x2026_0101);
        st.regs.insert(top::REG_INIT_STA, 0x0000_0015);
        st.regs.insert(top::REG_SERDES_RST_STATE, 0x0000_0003);
        st.regs.insert(top::REG_OPTICAL_STATE, 0x0000_0000);
        // Active-low UX3326S GPIO6 reset held LOW on cold boot; inner link up.
        st.regs.insert(top::REG_GPIO_DIR_OUT, 0x0000_0000);
        st.regs.insert(top::REG_INNER_LINK, 0x0000_0003);
        // Fail-safe boot defaults: all laser TXDisable bits = 1
        st.regs.insert(top::REG_MINIOLT_TX_DIS, top::MINIOLT_TX_DIS_BIT);
        st.regs.insert(gpon::GDTX_TX_CFG, gpon::GDTX_TX_CFG_PONDIS_SOFT);
        st.regs.insert(xgpon::XGDTX_TX_CFG, xgpon::XGDTX_TX_CFG_PONDIS);
        st.regs.insert(regs::pub_fabric::PUB_INIT_DONE, 1);
        st.regs.insert(regs::pub_fabric::MOPC_INIT_DONE, 1);
        st.regs.insert(gpon::GURX_INIT_DONE, gpon::GURX_INIT_DONE_MASK);
        st.regs.insert(gpon::GURX_PON_201, 0x07f9_03fd); // FPP REG 0x553 reset fields
        // DBA ready status bits & silicon reset defaults (`reg2asc_last_gapmode1_cut[1]=1`)
        st.regs.insert(gpon::TDBA_CBAC, 1 << 16); // cbardy_g = 1
        st.regs.insert(gpon::TDBA_TCONT_EN, 1 << 1); // tcont_func_en = 0 at reset
        st.regs.insert(xgpon::ODBA_CBAC, 1 << 16); // cbardy = 1
        st.regs.insert(xgpon::ODBA_TCONT_EN, 1 << 1); // tcont_func_en = 0 at reset
        Self {
            state: Mutex::new(st),
            laser_allowed: AtomicBool::new(false),
            enforce_interlock_mask: AtomicBool::new(true),
        }
    }

    /// Sets the simulated kernel `zx201_laser_allowed` interlock state and mirrors `0x004400`.
    pub fn set_laser_allowed(&self, allowed: bool) {
        self.laser_allowed.store(allowed, Ordering::SeqCst);
        let mut st = self.state.lock().unwrap();
        if allowed {
            st.regs.insert(top::REG_MINIOLT_TX_DIS, 0);
        } else {
            st.regs.insert(top::REG_MINIOLT_TX_DIS, top::MINIOLT_TX_DIS_BIT);
            let cur = st.regs.get(&gpon::GDTX_TX_CFG).copied().unwrap_or(0);
            st.regs
                .insert(gpon::GDTX_TX_CFG, cur | gpon::GDTX_TX_CFG_PONDIS_SOFT);
            let xcur = st.regs.get(&xgpon::XGDTX_TX_CFG).copied().unwrap_or(0);
            st.regs
                .insert(xgpon::XGDTX_TX_CFG, xcur | xgpon::XGDTX_TX_CFG_PONDIS);
        }
    }

    /// Directly seeds a register value without logging an op (for test setup).
    pub fn seed_reg(&self, addr: u32, val: u32) {
        let mut st = self.state.lock().unwrap();
        if addr == top::REG_GPIO_DIR_OUT && val & top::GPIO6_UX3326_RST_N_BIT == 0 {
            st.reset_epoch = st.reset_epoch.wrapping_add(1);
        }
        st.regs.insert(addr, val);
    }

    /// Reads the raw simulated register map value without logging an op.
    pub fn peek_reg(&self, addr: u32) -> u32 {
        self.state.lock().unwrap().regs.get(&addr).copied().unwrap_or(0)
    }

    /// Returns a snapshot of all recorded bus operations.
    pub fn ops(&self) -> Vec<BusOp> {
        self.state.lock().unwrap().ops.clone()
    }

    /// Clears the recorded operation log.
    pub fn clear_ops(&self) {
        self.state.lock().unwrap().ops.clear();
    }

    /// Peeks stored words from a simulated indirect RAM slot.
    pub fn peek_indir(&self, base: IndirBase, pon: u8, mem_id: u16, idx: u32) -> Option<Vec<u32>> {
        self.state
            .lock()
            .unwrap()
            .indir_mem
            .get(&(base.cmd_reg(pon), mem_id, idx))
            .cloned()
    }

    /// Seeds words into a simulated indirect RAM slot (big-word-first, matching `pon_indir_write`).
    pub fn seed_indir(&self, base: IndirBase, pon: u8, mem_id: u16, idx: u32, words: Vec<u32>) {
        self.state
            .lock()
            .unwrap()
            .indir_mem
            .insert((base.cmd_reg(pon), mem_id, idx), words);
    }

    /// Returns the last data-register offset write sequence committed to an indirect engine.
    pub fn last_indir_write_offsets(&self, base: IndirBase, pon: u8) -> Vec<u32> {
        self.state
            .lock()
            .unwrap()
            .engines
            .get(&base.cmd_reg(pon))
            .map(|e| e.last_write_offsets.clone())
            .unwrap_or_default()
    }

    /// Pushes an upstream GPON PLOAMu message into the simulated `upppfdt0..5` FIFO.
    pub fn push_gpon_ploamu(&self, pon: u8, rx: SimulatedGponPloamRx) {
        let mut st = self.state.lock().unwrap();
        let fifo = st.gpon_rx_fifo.entry(pon).or_default();
        fifo.push_back(rx);
        if fifo.len() == 1 {
            Self::load_gpon_ploamu_head(&mut st, pon);
        }
    }

    /// Pushes an upstream XG/XGS-PON PLOAMu message into the simulated `uplm_data0..13` FIFO.
    pub fn push_xgpon_ploamu(&self, pon: u8, rx: SimulatedXgponPloamRx) {
        let mut st = self.state.lock().unwrap();
        let fifo = st.xgpon_rx_fifo.entry(pon).or_default();
        fifo.push_back(rx);
        if fifo.len() == 1 {
            Self::load_xgpon_ploamu_head(&mut st, pon);
        }
    }

    /// Returns all GPON PLOAMd frames transmitted via `dplm_ctl` / `dplm_data0..2`.
    pub fn gpon_tx_ploams(&self) -> Vec<SimulatedPloamTx> {
        self.state.lock().unwrap().gpon_tx_log.clone()
    }

    #[cfg(any(test, feature = "sim"))]
    pub(crate) fn take_gpon_tx(&self) -> Option<SimulatedPloamTx> {
        self.state.lock().unwrap().gpon_tx_log.pop()
    }

    /// Returns all XG-PON PLOAMd frames transmitted via `dplm_sta` / `dplm_dat0..11`.
    pub fn xgpon_tx_ploams(&self) -> Vec<SimulatedPloamTx> {
        self.state.lock().unwrap().xgpon_tx_log.clone()
    }

    fn load_gpon_ploamu_head(st: &mut InMemoryState, pon: u8) {
        let head = st.gpon_rx_fifo.get(&pon).and_then(|q| q.front().copied());
        let off = (pon as u32) * regs::PON_SPI_STRIDE;
        if let Some(rx) = head {
            st.regs.insert(gpon::GURX_UPPPFDT0 + off, rx.data0);
            st.regs.insert(gpon::GURX_UPPPFDT1 + off, rx.data1);
            st.regs.insert(gpon::GURX_UPPPFDT2 + off, rx.data2);
            st.regs.insert(gpon::GURX_UPPPFDT3 + off, rx.info3);
            st.regs.insert(gpon::GURX_UPPPFDT4 + off, rx.info4);
            st.regs.insert(gpon::GURX_UPPPFDT5 + off, rx.info5);
            st.regs.insert(gpon::GURX_UPPPFDTS + off, 1);
        } else {
            st.regs.insert(gpon::GURX_UPPPFDTS + off, 0);
        }
    }

    fn load_xgpon_ploamu_head(st: &mut InMemoryState, pon: u8) {
        let head = st.xgpon_rx_fifo.get(&pon).and_then(|q| q.front().copied());
        let off = (pon as u32) * regs::PON_SPI_STRIDE;
        if let Some(rx) = head {
            for (i, &w) in rx.words.iter().enumerate() {
                st.regs.insert(xgpon::XGURX_UPLM_DATA0 + off + i as u32, w);
            }
            st.regs.insert(xgpon::XGURX_UPLM_DATA12 + off, rx.data12);
            st.regs.insert(xgpon::XGURX_UPLM_DATA13 + off, rx.data13);
            st.regs.insert(xgpon::XGURX_UPLM_STA + off, 1);
        } else {
            st.regs.insert(xgpon::XGURX_UPLM_STA + off, 0);
        }
    }

    /// Identifies `(cmd_reg, read_bit_shift, mem_id_mask, max_words, kind)` if `addr` belongs to an indirect engine.
    fn match_indir_reg(addr: u32) -> Option<(u32, u32, u32, usize, u32)> {
        // Check PON range 0x030000..0x03ffff
        if (0x030000..0x040000).contains(&addr) {
            let pon_base = addr & !0x0fff;
            let local = addr & 0x0fff;
            let blk = local & 0x0f00;
            let off = local & 0x00ff;
            let max_w = match blk {
                0x0000 => 3,
                0x0200 | 0x0400 | 0x0600 | 0x0700 | 0x0800 | 0x0900 | 0x0e00 => 5,
                0x0a00 | 0x0c00 => 7,
                _ => return None,
            };
            if off >= 0x05 && off < 0x07 + max_w as u32 {
                return Some((pon_base + blk + 0x05, 28, 0xff, max_w, off));
            }
        }
        // Check PUB URSM / MPMG / MOPC / MIPC
        let pub_engines: &[(u32, u32, u32, u32, usize)] = &[
            (0x041005, regs::PUB_URSM_SPI_STRIDE, 29, 0x1ff, 1),
            (0x040305, regs::PUB_URSM_SPI_STRIDE, 29, 0x1ff, 2),
            (0x041105, regs::PUB_URSM_SPI_STRIDE, 28, 0xff, 1),
            (0x040105, 0, 28, 0xff, 1),
            (0x040705, 0, 28, 0xff, 2),
        ];
        for &(base_cmd, stride, rd_shift, mem_mask, max_w) in pub_engines {
            if stride == 0 {
                if addr >= base_cmd && addr < base_cmd + 2 + max_w as u32 {
                    return Some((base_cmd, rd_shift, mem_mask, max_w, 0x05 + (addr - base_cmd)));
                }
            } else {
                for pon in 0..=regs::SILICON_MAX_PON_PORT as u32 {
                    let cmd = base_cmd + pon * stride;
                    if addr >= cmd && addr < cmd + 2 + max_w as u32 {
                        return Some((cmd, rd_shift, mem_mask, max_w, 0x05 + (addr - cmd)));
                    }
                }
            }
        }
        None
    }

    fn handle_side_effects(&self, st: &mut InMemoryState, addr: u32, val: u32) {
        // 1. Indirect RAM engines
        if let Some((cmd_reg, rd_shift, mem_mask, max_w, off)) = Self::match_indir_reg(addr) {
            let sta_reg = cmd_reg + 1;
            let dat0_reg = cmd_reg + 2;
            if off == 0x05 {
                let is_read = ((val >> rd_shift) & 1) != 0;
                let mem_id = ((val >> 20) & mem_mask) as u16;
                let idx = val & 0x000f_ffff;
                let eng = st.engines.entry(cmd_reg).or_default();
                eng.pending_cmd = val;
                eng.staged_mask = 0;
                eng.last_write_offsets.clear();
                if is_read {
                    let stored = st
                        .indir_mem
                        .get(&(cmd_reg, mem_id, idx))
                        .cloned()
                        .unwrap_or_else(|| vec![0u32; max_w]);
                    let n = stored.len().min(max_w);
                    for i in 0..n {
                        st.regs.insert(dat0_reg + i as u32, stored[n - 1 - i]);
                    }
                    st.regs.insert(sta_reg, 1);
                } else {
                    st.regs.insert(sta_reg, 0);
                }
            } else if off >= 0x07 {
                let dat_idx = (off - 0x07) as usize;
                let (commit, cmd_val, words_to_store) = {
                    let eng = st.engines.entry(cmd_reg).or_default();
                    if dat_idx < eng.staging.len() {
                        eng.staging[dat_idx] = val;
                        eng.staged_mask |= 1u8 << dat_idx;
                        eng.last_write_offsets.push(dat_idx as u32);
                    }
                    if dat_idx == 0 {
                        // Writing dat0 commits the indirect entry!
                        let highest = (0..max_w)
                            .rev()
                            .find(|&k| (eng.staged_mask & (1u8 << k)) != 0)
                            .unwrap_or(0);
                        let word_cnt = highest + 1;
                        let mut out = vec![0u32; word_cnt];
                        for i in 0..word_cnt {
                            out[i] = eng.staging[word_cnt - 1 - i];
                        }
                        (true, eng.pending_cmd, out)
                    } else {
                        (false, 0, Vec::new())
                    }
                };
                if commit && ((cmd_val >> rd_shift) & 1) == 0 {
                    let mem_id = ((cmd_val >> 20) & mem_mask) as u16;
                    let idx = cmd_val & 0x000f_ffff;
                    st.indir_mem.insert((cmd_reg, mem_id, idx), words_to_store);
                    st.regs.insert(sta_reg, 1);
                }
            }
            return;
        }

        // 2. Per-PON MAC side effects (0x030000..0x03ffff)
        if (0x030000..0x040000).contains(&addr) {
            let pon = ((addr - 0x030000) / regs::PON_SPI_STRIDE) as u8;
            let local = 0x030000 + ((addr - 0x030000) % regs::PON_SPI_STRIDE);
            let pon_off = (pon as u32) * regs::PON_SPI_STRIDE;

            match local {
                // GPON PLOAMd TX trigger (`dplm_ctl` bit 0)
                gpon::GDTX_DPLM_CTL if (val & 1) != 0 => {
                    let repeat = ((val >> 1) & 0x3) as u8;
                    let d0 = st.regs.get(&(gpon::GDTX_DPLM_DATA0 + pon_off)).copied().unwrap_or(0);
                    let d1 = st.regs.get(&(gpon::GDTX_DPLM_DATA1 + pon_off)).copied().unwrap_or(0);
                    let d2 = st.regs.get(&(gpon::GDTX_DPLM_DATA2 + pon_off)).copied().unwrap_or(0);
                    st.gpon_tx_log.push(SimulatedPloamTx {
                        pon,
                        repeat,
                        words: vec![d0, d1, d2],
                    });
                    // Clear busy bit immediately (transmission complete)
                    st.regs.insert(addr, val & !1);
                }
                // GPON PLOAMu FIFO pop (`upppfdts = 1`)
                gpon::GURX_UPPPFDTS if (val & 1) != 0 => {
                    if let Some(q) = st.gpon_rx_fifo.get_mut(&pon) {
                        q.pop_front();
                    }
                    Self::load_gpon_ploamu_head(st, pon);
                }
                // XG-PON PLOAMd TX trigger (`dplm_sta` bit 0)
                xgpon::XGDTX_DPLM_STA if (val & 1) != 0 => {
                    let repeat = ((val >> 1) & 0xff) as u8;
                    let mut words = Vec::with_capacity(12);
                    for i in 0..12u32 {
                        words.push(
                            st.regs
                                .get(&(xgpon::XGDTX_DPLM_DAT0 + pon_off + i))
                                .copied()
                                .unwrap_or(0),
                        );
                    }
                    st.xgpon_tx_log.push(SimulatedPloamTx { pon, repeat, words });
                    st.regs.insert(addr, val & !1);
                }
                // XG-PON PLOAMu FIFO pop (`uplm_sta = 1`)
                xgpon::XGURX_UPLM_STA if (val & 1) != 0 => {
                    if let Some(q) = st.xgpon_rx_fifo.get_mut(&pon) {
                        q.pop_front();
                    }
                    Self::load_xgpon_ploamu_head(st, pon);
                }
                // GPON TDBA CBAC (`0x030a44`): keep cbardy_g=1; swovr[8] toggles actmap[16] in 0x030a80
                gpon::TDBA_CBAC => {
                    st.regs.insert(addr, (val & !(1 << 8)) | (1 << 16));
                    if (val & (1 << 8)) != 0 {
                        let cbas_addr = gpon::TDBA_CBAS + pon_off;
                        let cur = st.regs.get(&cbas_addr).copied().unwrap_or(0);
                        st.regs.insert(cbas_addr, cur ^ (1 << 16));
                    }
                }
                // GPON TDBA CPU CTRL (`0x030aca`): update `dba_chs` (`0x030b00`) ack bits
                gpon::TDBA_CPU_CTRL => {
                    let mut chs = 0u32;
                    if (val & (1 << 1)) != 0 {
                        chs |= 1 << 0; // ctrl2reg_ch_sel
                    }
                    if (val & (1 << 2)) != 0 {
                        chs |= 1 << 1; // ctrl2reg_tbl_ack
                    }
                    if val & gpon::TDBA_SN_START != 0 {
                        // Complete the one-shot SN RAM transfer immediately in the simulator.
                        st.regs.insert(addr, val & !gpon::TDBA_SN_START);
                        chs |= 1 << 2; // ctrl2reg_sn_end
                    }
                    st.regs.insert(gpon::TDBA_CHS + pon_off, chs);
                }
                // XG-PON ODBA CBAC (`0x030c42`): keep cbardy=1; swovr[8] toggles actmap[16] in 0x030c43
                xgpon::ODBA_CBAC => {
                    st.regs.insert(addr, (val & !(1 << 8)) | (1 << 16));
                    if (val & (1 << 8)) != 0 {
                        let cbas_addr = xgpon::ODBA_CBAS + pon_off;
                        let cur = st.regs.get(&cbas_addr).copied().unwrap_or(0);
                        st.regs.insert(cbas_addr, cur ^ (1 << 16));
                    }
                }
                // XG-PON ODBA CPU CTRL (`0x030cca`): update `odba dba_chs` (`0x030d00`)
                xgpon::ODBA_CPU_CTRL => {
                    let mut chs = 0u32;
                    if (val & (1 << 1)) != 0 {
                        chs |= 1 << 0;
                    }
                    if (val & (1 << 2)) != 0 {
                        chs |= 1 << 1;
                    }
                    if (val & (1 << 4)) != 0 {
                        chs |= 1 << 2;
                    }
                    st.regs.insert(xgpon::ODBA_CHS + pon_off, chs);
                }
                // EPON EDBA CPU CTRL (`0x030a1e`): update `edba dba_chs` (`0x030a40`)
                regs::epon::EDBA_CPU_CTRL => {
                    let chs = if (val & 1) != 0 { 0x3 } else { 0 };
                    st.regs.insert(regs::epon::EDBA_CHS + pon_off, chs);
                }
                _ => {}
            }
        }
    }
}

impl Zx279201Bus for InMemoryBus {
    fn ux3326_reset_epoch(&self) -> usize {
        self.state.lock().unwrap().reset_epoch
    }

    fn read32(&self, spi_word_addr: u32) -> Result<u32> {
        let mut st = self.state.lock().unwrap();
        let val = st.regs.get(&spi_word_addr).copied().unwrap_or(0);
        st.ops.push(BusOp::Read {
            addr: spi_word_addr,
            val,
        });
        Ok(val)
    }

    fn read32_alt(&self, spi_word_addr: u32) -> Result<u32> {
        let mut st = self.state.lock().unwrap();
        let val = st.regs.get(&spi_word_addr).copied().unwrap_or(0);
        st.ops.push(BusOp::ReadAlt {
            addr: spi_word_addr,
            val,
        });
        Ok(val)
    }

    fn write32(&self, spi_word_addr: u32, mut val: u32) -> Result<()> {
        if spi_word_addr == top::REG_GUARDED_NOOP_WRITE {
            return Ok(());
        }
        // Defense-in-depth: block writes to ZX279201 TOP CRM/SYSCTRL (`0x000000..=0x00000a`),
        // where `0x000003` aliases `0x000000` and kills the chip clock/reset domain.
        if spi_word_addr <= top::REG_OPTICAL_STATE {
            return Err(OltError::SafetyInterlock(format!(
                "拒绝写入 ZX279201 TOP 只读/CRM 寄存器 0x{spi_word_addr:06x}"
            )));
        }
        if spi_word_addr == top::REG_GPIO_DIR_OUT {
            // Mirror kernel GPIO6-only mask: clear BIT22 (output) and update BIT6 (RST_N).
            let mut st = self.state.lock().unwrap();
            let cur = st.regs.get(&spi_word_addr).copied().unwrap_or(0);
            let next = (cur & !top::GPIO6_UX3326_MASK) | (val & top::GPIO6_UX3326_RST_N_BIT);
            if next & top::GPIO6_UX3326_RST_N_BIT == 0 {
                st.reset_epoch = st.reset_epoch.wrapping_add(1);
            }
            st.regs.insert(spi_word_addr, next);
            st.ops.push(BusOp::Write {
                addr: spi_word_addr,
                val: next,
            });
            return Ok(());
        }
        if self.enforce_interlock_mask.load(Ordering::SeqCst) && !self.is_laser_allowed() {
            if spi_word_addr == gpon::GDTX_TX_CFG {
                val |= gpon::GDTX_TX_CFG_PONDIS_SOFT;
            } else if spi_word_addr == xgpon::XGDTX_TX_CFG {
                val |= xgpon::XGDTX_TX_CFG_PONDIS;
            }
        }
        let mut st = self.state.lock().unwrap();
        st.regs.insert(spi_word_addr, val);
        st.ops.push(BusOp::Write {
            addr: spi_word_addr,
            val,
        });
        self.handle_side_effects(&mut st, spi_word_addr, val);
        Ok(())
    }

    fn is_laser_allowed(&self) -> bool {
        self.laser_allowed.load(Ordering::SeqCst)
    }

    fn set_laser_allowed_state(&self, allowed: bool) {
        if allowed {
            self.laser_allowed.store(true, Ordering::SeqCst);
        } else {
            self.set_laser_allowed(false);
        }
    }
}

// ============================================================================
// `mini-olt` `0x0701` OMCI Wire Frame Codec (+60B GPON / +64B XG-PON)
// ============================================================================

pub const OMCI_FRAME_DA: [u8; 6] = [0x00, 0xd0, 0xd0, 0xff, 0xff, 0xff];
pub const OMCI_FRAME_SA: [u8; 6] = [0x00, 0xd0, 0xd0, 0xff, 0xff, 0xfe];
pub const OMCI_TPID: u16 = 0x0701;
pub const OMCI_INNER_TYPE: u16 = 0x0800;
pub const OMCI_WIRE_HEADER_LEN: usize = 64;
pub const OMCI_MAX_PAYLOAD_LEN: usize = 1984;

/// Exact wire frame carried over netdev `mini-olt` (`AF_PACKET` `SOCK_RAW`, TPID `0x0701`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmciWireFrame {
    pub onu_id: u16,
    pub payload: Vec<u8>,
}

impl OmciWireFrame {
    /// Packs an OMCI payload for **GPON downstream TX** (`fpp_convertDrvPkt2CpuPkt` `+60` rule).
    ///
    /// Standard 48-byte GPON baseline OMCI frames carry a trailing 4-byte CRC32 that ZX279201
    /// GPON hardware strips/regenerates on TX, yielding `48 - 4 + 64 = 108` (`len + 60`) bytes
    /// on the `mini-olt` wire.
    pub fn encode_gpon_tx(onu_id: u16, omci_with_crc32: &[u8]) -> Result<Vec<u8>> {
        if omci_with_crc32.len() < 4 || omci_with_crc32.len() > OMCI_MAX_PAYLOAD_LEN {
            return Err(OltError::InvalidArg(format!(
                "GPON OMCI 帧长度非法: {} 字节",
                omci_with_crc32.len()
            )));
        }
        let body = &omci_with_crc32[..omci_with_crc32.len() - 4];
        Ok(Self::build_wire(onu_id, body))
    }

    /// Packs an OMCI payload for **XG-PON / XGS-PON downstream TX** (`+64` rule).
    ///
    /// In XG/XGS-PON, software computes the 4-byte AES-CMAC MIC and sends all bytes intact,
    /// yielding `48 + 64 = 112` (`len + 64`) bytes on the `mini-olt` wire.
    pub fn encode_xgpon_tx(onu_id: u16, omci_with_mic: &[u8]) -> Result<Vec<u8>> {
        if omci_with_mic.is_empty() || omci_with_mic.len() > OMCI_MAX_PAYLOAD_LEN {
            return Err(OltError::InvalidArg(format!(
                "XG-PON OMCI 帧长度非法: {} 字节",
                omci_with_mic.len()
            )));
        }
        Ok(Self::build_wire(onu_id, omci_with_mic))
    }

    fn build_wire(onu_id: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(OMCI_WIRE_HEADER_LEN + body.len());
        frame.extend_from_slice(&OMCI_FRAME_DA);
        frame.extend_from_slice(&OMCI_FRAME_SA);
        frame.extend_from_slice(&OMCI_TPID.to_be_bytes());
        frame.extend_from_slice(&onu_id.to_be_bytes());
        frame.extend_from_slice(&OMCI_INNER_TYPE.to_be_bytes());
        frame.resize(OMCI_WIRE_HEADER_LEN, 0u8);
        frame.extend_from_slice(body);
        frame
    }

    /// Decodes an upstream `0x0701` OMCI Ethernet frame received from netdev `mini-olt`.
    pub fn decode_rx(wire: &[u8]) -> Result<Self> {
        if wire.len() <= OMCI_WIRE_HEADER_LEN {
            return Err(OltError::Protocol(format!(
                "OMCI 原始帧过短 ({} 字节，需大于 64 字节)",
                wire.len()
            )));
        }
        let tpid = u16::from_be_bytes([wire[12], wire[13]]);
        if tpid != OMCI_TPID {
            return Err(OltError::Protocol(format!(
                "OMCI 帧以太网类型不匹配: 收到 0x{tpid:04x}，期望 0x0701"
            )));
        }
        let onu_id = u16::from_be_bytes([wire[14], wire[15]]);
        let payload = wire[OMCI_WIRE_HEADER_LEN..].to_vec();
        Ok(Self { onu_id, payload })
    }
}

/// Raw `AF_PACKET` socket bound to netdev `mini-olt` for `0x0701` OMCI TX/RX.
pub struct MiniOltRawSocket {
    #[cfg(target_os = "linux")]
    fd: std::os::raw::c_int,
    #[cfg(target_os = "linux")]
    ifindex: std::os::raw::c_int,
    iface: String,
}

impl MiniOltRawSocket {
    /// Opens and binds an `AF_PACKET` `SOCK_RAW` (`ETH_P_ALL`) socket on `iface` (e.g. `"mini-olt"`).
    #[cfg(target_os = "linux")]
    pub fn bind(iface: &str) -> Result<Self> {
        use std::ffi::CString;
        let c_if = CString::new(iface)
            .map_err(|_| OltError::InvalidArg("接口名包含非法字符".to_string()))?;
        let ifindex = unsafe { linux_ffi::if_nametoindex(c_if.as_ptr()) } as std::os::raw::c_int;
        if ifindex <= 0 {
            return Err(OltError::Io(format!("未找到管理网口 {iface}")));
        }
        let proto = linux_ffi::ETH_P_ALL.to_be() as std::os::raw::c_int;
        let fd = unsafe { linux_ffi::socket(linux_ffi::AF_PACKET, linux_ffi::SOCK_RAW, proto) };
        if fd < 0 {
            return Err(OltError::Io(format!(
                "创建原始报文套接字失败: {}",
                std::io::Error::last_os_error()
            )));
        }
        let sll = linux_ffi::sockaddr_ll {
            sll_family: linux_ffi::AF_PACKET as u16,
            sll_protocol: linux_ffi::ETH_P_ALL.to_be(),
            sll_ifindex: ifindex,
            ..Default::default()
        };
        let rc = unsafe {
            linux_ffi::bind(
                fd,
                &sll as *const _ as *const std::os::raw::c_void,
                std::mem::size_of::<linux_ffi::sockaddr_ll>() as u32,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                linux_ffi::close(fd);
            }
            return Err(OltError::Io(format!("绑定管理网口 {iface} 失败: {err}")));
        }
        Ok(Self {
            fd,
            ifindex,
            iface: iface.to_string(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn bind(iface: &str) -> Result<Self> {
        Err(OltError::Io(format!(
            "当前宿主机非 Linux 环境，无法绑定原始套接字到 {iface}"
        )))
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    #[cfg(target_os = "linux")]
    pub fn send_wire(&self, frame: &[u8]) -> Result<usize> {
        let sll = linux_ffi::sockaddr_ll {
            sll_family: linux_ffi::AF_PACKET as u16,
            sll_protocol: linux_ffi::ETH_P_ALL.to_be(),
            sll_ifindex: self.ifindex,
            ..Default::default()
        };
        let n = unsafe {
            linux_ffi::sendto(
                self.fd,
                frame.as_ptr() as *const std::os::raw::c_void,
                frame.len(),
                0,
                &sll as *const _ as *const std::os::raw::c_void,
                std::mem::size_of::<linux_ffi::sockaddr_ll>() as u32,
            )
        };
        if n < 0 {
            Err(OltError::Io(format!(
                "发送管理报文失败: {}",
                std::io::Error::last_os_error()
            )))
        } else {
            Ok(n as usize)
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn send_wire(&self, _frame: &[u8]) -> Result<usize> {
        Err(OltError::Io("非 Linux 平台不支持原始报文发送".to_string()))
    }

    /// Receives a single raw Ethernet frame with a hard wall-clock deadline and cooperative cancellation.
    #[cfg(target_os = "linux")]
    pub fn recv_wire_deadline(
        &self,
        buf: &mut [u8],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<usize> {
        loop {
            if cancel.map_or(false, |c| c.load(Ordering::SeqCst)) {
                return Err(OltError::Io("管理报文接收已取消".to_string()));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(OltError::Timeout("等待管理报文接收超时".to_string()));
            }
            let rem_ms = deadline.saturating_duration_since(now).as_millis();
            let slice_ms = rem_ms.clamp(1, 50) as std::os::raw::c_int;
            let mut pfd = linux_ffi::PollFd {
                fd: self.fd,
                events: linux_ffi::POLLIN,
                revents: 0,
            };
            let prc = unsafe { linux_ffi::poll(&mut pfd as *mut linux_ffi::PollFd, 1, slice_ms) };
            if prc == 0 {
                continue;
            }
            if prc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(linux_ffi::EINTR) {
                    continue;
                }
                return Err(OltError::Io(format!("等待管理报文 poll 失败: {err}")));
            }
            if (pfd.revents & (linux_ffi::POLLERR | linux_ffi::POLLHUP | linux_ffi::POLLNVAL)) != 0
            {
                return Err(OltError::Io(format!(
                    "管理网口 {} 套接字异常断开 (revents=0x{:x})",
                    self.iface, pfd.revents
                )));
            }
            if (pfd.revents & linux_ffi::POLLIN) == 0 {
                continue;
            }
            let n = unsafe {
                linux_ffi::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut std::os::raw::c_void,
                    buf.len(),
                    linux_ffi::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(linux_ffi::EINTR) | Some(linux_ffi::EAGAIN)
                ) {
                    continue;
                }
                return Err(OltError::Io(format!("接收管理报文失败: {err}")));
            }
            return Ok(n as usize);
        }
    }

    /// Receives a single raw Ethernet frame with a hard wall-clock deadline and cooperative cancellation.
    #[cfg(not(target_os = "linux"))]
    pub fn recv_wire_deadline(
        &self,
        _buf: &mut [u8],
        _deadline: Instant,
        _cancel: Option<&AtomicBool>,
    ) -> Result<usize> {
        Err(OltError::Io("非 Linux 平台不支持原始报文接收".to_string()))
    }

    /// Receives a single raw Ethernet frame using the default bounded deadline (`DEFAULT_OMCI_RECV_TIMEOUT_MS`).
    pub fn recv_wire(&self, buf: &mut [u8]) -> Result<usize> {
        self.recv_wire_deadline(
            buf,
            Instant::now() + Duration::from_millis(DEFAULT_OMCI_RECV_TIMEOUT_MS),
            None,
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for MiniOltRawSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                linux_ffi::close(self.fd);
            }
        }
    }
}

// ============================================================================
// `fttr0` `0x0702` Subscriber GEM List Manager (Kernel `fttr_gem_list` Sysfs)
// ============================================================================

/// Manages active downstream/upstream subscriber GEM Port-IDs (`1..=4095`, max 100)
/// synchronized with `/sys/class/net/fttr0/fttr_gem_list`.
#[derive(Debug, Clone)]
pub struct FttrGemTable {
    sysfs_path: PathBuf,
    gems: Vec<u16>,
}

impl Default for FttrGemTable {
    fn default() -> Self {
        Self::new(DEFAULT_FTTR_GEM_LIST_PATH)
    }
}

impl FttrGemTable {
    pub fn new(sysfs_path: impl Into<PathBuf>) -> Self {
        Self {
            sysfs_path: sysfs_path.into(),
            gems: Vec::new(),
        }
    }

    pub fn sysfs_path(&self) -> &Path {
        &self.sysfs_path
    }

    pub fn gems(&self) -> &[u16] {
        &self.gems
    }

    /// Adds a GEM Port-ID (`1..=4095`), maintaining sorted deduplicated order within `MAX_FTTR_GEMS`.
    pub fn add_gem(&mut self, gem_id: u16) -> Result<bool> {
        if !(1..=4095).contains(&gem_id) {
            return Err(OltError::InvalidArg(format!(
                "GEM 端口编号超出范围 (1..=4095): {gem_id}"
            )));
        }
        if self.gems.contains(&gem_id) {
            return Ok(false);
        }
        if self.gems.len() >= MAX_FTTR_GEMS {
            return Err(OltError::InvalidArg(format!(
                "活跃 GEM 数量已达上限 ({MAX_FTTR_GEMS})"
            )));
        }
        self.gems.push(gem_id);
        self.gems.sort_unstable();
        Ok(true)
    }

    /// Removes a GEM Port-ID if present.
    pub fn remove_gem(&mut self, gem_id: u16) -> bool {
        if let Some(pos) = self.gems.iter().position(|&g| g == gem_id) {
            self.gems.remove(pos);
            true
        } else {
            false
        }
    }

    /// Clears all in-memory GEM entries.
    pub fn clear(&mut self) {
        self.gems.clear();
    }

    /// Formats the GEM list in kernel `fttr_gem_list_store` whitespace-separated decimal syntax.
    /// Always emits a trailing newline (`"\n"` when empty) so Linux sysfs `vfs_write()` invokes
    /// `fttr_gem_list_store` with `count = 1` instead of being a 0-byte no-op.
    pub fn format_sysfs_value(&self) -> String {
        if self.gems.is_empty() {
            return String::from("\n");
        }
        let mut out = String::new();
        for (i, g) in self.gems.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&g.to_string());
        }
        out.push('\n');
        out
    }

    /// Parses whitespace/comma-separated GEM IDs (`1..=4095`) as exposed by `fttr_gem_list_show`.
    pub fn parse_sysfs_value(text: &str) -> Result<Vec<u16>> {
        let mut out = Vec::new();
        for tok in text.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            if tok.is_empty() {
                continue;
            }
            let gem: u16 = tok
                .parse()
                .map_err(|_| OltError::InvalidArg(format!("无效的 GEM 列表项: {tok}")))?;
            if !(1..=4095).contains(&gem) {
                return Err(OltError::InvalidArg(format!("GEM 端口超出范围: {gem}")));
            }
            if !out.contains(&gem) {
                if out.len() >= MAX_FTTR_GEMS {
                    return Err(OltError::InvalidArg(format!(
                        "GEM 列表条目超过上限 ({MAX_FTTR_GEMS})"
                    )));
                }
                out.push(gem);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Writes the current GEM table to the kernel sysfs file.
    pub fn sync_to_sysfs(&self) -> Result<()> {
        fs::write(&self.sysfs_path, self.format_sysfs_value()).map_err(|e| {
            OltError::Io(format!(
                "写入数据通道 GEM 列表 {} 失败: {e}",
                self.sysfs_path.display()
            ))
        })
    }

    /// Reads and replaces the in-memory GEM list from the kernel sysfs file.
    pub fn load_from_sysfs(&mut self) -> Result<&[u16]> {
        let text = fs::read_to_string(&self.sysfs_path).map_err(|e| {
            OltError::Io(format!(
                "读取数据通道 GEM 列表 {} 失败: {e}",
                self.sysfs_path.display()
            ))
        })?;
        self.gems = Self::parse_sysfs_value(&text)?;
        Ok(&self.gems)
    }
}

/// Clears kernel `/sys/class/net/fttr0/fttr_gem_list` using newline-terminated semantics (`"\n"`),
/// matching [`crate::policy::LinuxFttrSysfs::sync_gem_list`] so Linux sysfs always runs the store hook.
pub fn clear_fttr_gem_list_sysfs(path: &Path) -> Result<()> {
    fs::write(path, "\n").map_err(|e| {
        OltError::Io(format!(
            "清空数据通道 GEM 列表 {} 失败: {e}",
            path.display()
        ))
    })
}

// ============================================================================
// UX3326S BOSA I2C Bus Abstraction (Linux `/dev/i2c-*` + Offline Mock Model)
// ============================================================================

/// Live-verified 7-bit I2C slave address of the UX3326S BOSA transceiver (`0x60`).
pub const UX3326_I2C_ADDR: u16 = 0x60;
/// Live-verified default Linux I2C bus number on G100S-17N3 / G100P-17N3 (`/dev/i2c-1`).
pub const UX3326_DEFAULT_I2C_BUS: u32 = 1;
/// Maximum I2C read chunk size (`<= 16 B`, safely below ZX279133 32 B hardware FIFO).
pub const UX3326_I2C_READ_CHUNK: usize = 16;

/// Device-tree fallback paths for resolving `zte,fttr-i2c` across ZX279133 & ZX279132 boards.
pub const UX3326_DT_FALLBACK_PATHS: &[&str] = &[
    "/sys/firmware/devicetree/base/soc/spi@14f05000/ethernet-switch@0/zte,fttr-i2c",
    "/proc/device-tree/soc/spi@14f05000/ethernet-switch@0/zte,fttr-i2c",
    "/sys/firmware/devicetree/base/soc/ssp@14f05000/ethernet-switch@0/zte,fttr-i2c",
    "/proc/device-tree/soc/ssp@14f05000/ethernet-switch@0/zte,fttr-i2c",
    "/sys/firmware/devicetree/base/soc/spi@10e06000/ethernet-switch@0/zte,fttr-i2c",
    "/proc/device-tree/soc/spi@10e06000/ethernet-switch@0/zte,fttr-i2c",
    "/proc/device-tree/soc/ssp@10e06000/ethernet-switch@0/zte,fttr-i2c",
];

/// Abstract I2C register bus for the UX3326S BOSA optical transceiver (`addr = 0x60`).
pub trait Ux3326I2cBus: Send + Sync {
    /// Reads a single 8-bit register from 7-bit I2C slave `addr`.
    fn read_reg(&self, addr: u16, reg: u8) -> Result<u8>;

    /// Writes a single 8-bit register to 7-bit I2C slave `addr`.
    fn write_reg(&self, addr: u16, reg: u8, val: u8) -> Result<()>;

    /// Reads `buf.len()` consecutive registers starting at `start_reg`.
    /// Linux implementations chunk to `<= 16` bytes via `I2C_RDWR` (matching `ux3326s_fttr.c`).
    fn read_block(&self, addr: u16, start_reg: u8, buf: &mut [u8]) -> Result<()> {
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = self.read_reg(addr, start_reg.wrapping_add(i as u8))?;
        }
        Ok(())
    }

    /// Reads a big-endian 16-bit ADC value from consecutive registers `(reg_hi, reg_hi + 1)`.
    fn read_be16(&self, addr: u16, reg_hi: u8) -> Result<u16> {
        let mut raw = [0u8; 2];
        self.read_block(addr, reg_hi, &mut raw)?;
        Ok(u16::from_be_bytes(raw))
    }

    /// Human-readable bus identifier for diagnostics.
    fn bus_label(&self) -> String {
        String::from("i2c")
    }
}

fn read_be32_file(path: &Path) -> Option<u32> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_dt_string_file(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(idx) => &bytes[..idx],
        None => &bytes[..],
    };
    let s = std::str::from_utf8(trimmed).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn list_i2c_sysfs_buses(i2c_devices_dir: &Path) -> Vec<(u32, PathBuf)> {
    let Ok(entries) = fs::read_dir(i2c_devices_dir) else {
        return Vec::new();
    };
    let mut devs = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(num_str) = name.strip_prefix("i2c-") else {
            continue;
        };
        if let Ok(bus_num) = num_str.parse::<u32>() {
            devs.push((bus_num, entry.path()));
        }
    }
    devs.sort_by_key(|(n, _)| *n);
    devs
}

fn resolve_i2c_bus_by_phandle(i2c_devices_dir: &Path, want_ph: u32) -> Option<u32> {
    for (bus_num, dev_dir) in list_i2c_sysfs_buses(i2c_devices_dir) {
        let ph_path = dev_dir.join("of_node").join("phandle");
        if read_be32_file(&ph_path) == Some(want_ph) {
            return Some(bus_num);
        }
    }
    None
}

fn resolve_dt_alias_i2c1(
    dt_base_dir: &Path,
    i2c_devices_dir: &Path,
    dev_dir: &Path,
) -> Option<u32> {
    let alias_val = read_dt_string_file(&dt_base_dir.join("aliases").join("i2c1"))?;
    let rel_node = alias_val.trim_start_matches('/');
    if !rel_node.is_empty() {
        let alias_node_dir = dt_base_dir.join(rel_node);
        if let Some(ph) = read_be32_file(&alias_node_dir.join("phandle")) {
            if ph != 0 {
                if let Some(bus_num) = resolve_i2c_bus_by_phandle(i2c_devices_dir, ph) {
                    return Some(bus_num);
                }
            }
        }

        // Match by DT node basename (e.g. `i2c@14f04000`) when phandle is absent.
        if let Some(alias_base) = Path::new(rel_node).file_name().and_then(|s| s.to_str()) {
            for (bus_num, dev_sys_dir) in list_i2c_sysfs_buses(i2c_devices_dir) {
                let of_node = dev_sys_dir.join("of_node");
                if let Ok(canon) = fs::canonicalize(&of_node) {
                    if canon.file_name().and_then(|s| s.to_str()) == Some(alias_base) {
                        return Some(bus_num);
                    }
                }
                if let Some(node_name) = read_dt_string_file(&of_node.join("name")) {
                    if alias_base == node_name || alias_base.starts_with(&format!("{node_name}@")) {
                        if bus_num == UX3326_DEFAULT_I2C_BUS {
                            return Some(bus_num);
                        }
                    }
                }
            }
        }
    }

    // Alias `i2c1` is explicitly present in DT: bind bus 1 when `/dev/i2c-1` or sysfs `i2c-1` exists.
    if dev_dir.join(format!("i2c-{UX3326_DEFAULT_I2C_BUS}")).exists()
        || i2c_devices_dir
            .join(format!("i2c-{UX3326_DEFAULT_I2C_BUS}"))
            .exists()
    {
        return Some(UX3326_DEFAULT_I2C_BUS);
    }
    None
}

/// Resolves the Linux I2C bus number for UX3326S (`@0x60`), matching `ux3326s_fttr.c` and G100S-17N3 DTS:
/// 1. `zte,fttr-i2c` DT phandle (legacy/custom boards);
/// 2. DT alias `i2c1` (`aliases/i2c1`, live G100S-17N3 / G100P-17N3 DTS);
/// 3. Live read-only `@0x60` probe on `/dev/i2c-1` first, then scanning remaining `/dev/i2c-*`;
/// 4. Direct `/dev/i2c-1` fallback (cold boot when GPIO6 holds UX3326S in reset before `bob_reset=1`).
pub fn discover_ux3326_i2c_bus() -> Option<u32> {
    let fallbacks: Vec<&Path> = UX3326_DT_FALLBACK_PATHS.iter().map(Path::new).collect();
    let dt_base = if Path::new("/sys/firmware/devicetree/base").exists() {
        Path::new("/sys/firmware/devicetree/base")
    } else {
        Path::new("/proc/device-tree")
    };
    #[cfg(target_os = "linux")]
    let probe_fn = linux_ffi::do_i2c_probe_addr;
    #[cfg(not(target_os = "linux"))]
    let probe_fn = |_path: &Path, _addr: u16| -> bool { false };

    discover_ux3326_i2c_bus_full(
        Path::new("/sys/bus/spi/devices"),
        Path::new("/sys/bus/i2c/devices"),
        dt_base,
        Path::new("/dev"),
        &fallbacks,
        probe_fn,
    )
}

/// Full testable UX3326S I2C discovery supporting DT `zte,fttr-i2c`, DT alias `i2c1`,
/// live `@0x60` bus scanning (prioritizing `i2c-1`), and cold-boot `/dev/i2c-1` fallback.
pub fn discover_ux3326_i2c_bus_full<F>(
    spi_devices_dir: &Path,
    i2c_devices_dir: &Path,
    dt_base_dir: &Path,
    dev_dir: &Path,
    fallback_dt_paths: &[&Path],
    mut probe_fn: F,
) -> Option<u32>
where
    F: FnMut(&Path, u16) -> bool,
{
    // N6 board wiring has not been confirmed. Never probe the upstream BOSA
    // or GPIO expander bus when the board-specific FTTR route is absent.
    if fs::read(dt_base_dir.join("compatible")).is_ok_and(|raw| {
        raw.split(|&b| b == 0).next() == Some(b"zte,g100p-17n6".as_slice())
    }) {
        let alias = read_dt_string_file(&dt_base_dir.join("aliases/i2c1"))?;
        if !alias.ends_with("/i2c@14f04000") {
            return None;
        }
        return resolve_dt_alias_i2c1(dt_base_dir, i2c_devices_dir, dev_dir)
            .filter(|&bus| bus == UX3326_DEFAULT_I2C_BUS);
    }

    // 1. Preserve `zte,fttr-i2c` DT phandle compatibility path.
    if let Some(bus_num) = discover_ux3326_i2c_bus_in(spi_devices_dir, i2c_devices_dir, fallback_dt_paths) {
        return Some(bus_num);
    }

    // 2. Resolve DT alias `i2c1` (G100S-17N3 / G100P-17N3 / G7715V5).
    if let Some(bus_num) = resolve_dt_alias_i2c1(dt_base_dir, i2c_devices_dir, dev_dir) {
        return Some(bus_num);
    }

    // 3. Scan `/dev/i2c-*` for live UX3326S `@0x60` response, strictly prioritizing `i2c-1` first,
    //    then buses >= 2 in ascending order, and bus 0 last (bus 0 holds upstream GN28L95 BOSA).
    let mut candidates: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(dev_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let Some(num_str) = name.strip_prefix("i2c-") else {
                continue;
            };
            if let Ok(bus_num) = num_str.parse::<u32>() {
                candidates.push((bus_num, entry.path()));
            }
        }
    }
    candidates.sort_by_key(|(n, _)| {
        if *n == UX3326_DEFAULT_I2C_BUS {
            (0u8, *n)
        } else if *n == 0 {
            (2u8, *n)
        } else {
            (1u8, *n)
        }
    });
    for (bus_num, dev_path) in &candidates {
        if probe_fn(dev_path, UX3326_I2C_ADDR) {
            return Some(*bus_num);
        }
    }

    // 4. Cold-boot fallback: if `/dev/i2c-1` exists (UX3326S may still be in GPIO6 reset prior to
    //    `bob_reset=1`), return bus 1 so bring-up can release GPIO6 and initialize `@0x60`.
    if dev_dir
        .join(format!("i2c-{UX3326_DEFAULT_I2C_BUS}"))
        .exists()
    {
        return Some(UX3326_DEFAULT_I2C_BUS);
    }

    None
}

/// Testable phandle resolver matching `zte,fttr-i2c` against `i2c-<N>/of_node/phandle`.
pub fn discover_ux3326_i2c_bus_in(
    spi_devices_dir: &Path,
    i2c_devices_dir: &Path,
    fallback_dt_paths: &[&Path],
) -> Option<u32> {
    let mut target_phandle: Option<u32> = None;

    if let Ok(entries) = fs::read_dir(spi_devices_dir) {
        let mut names: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        names.sort();
        for dev_dir in names {
            let prop = dev_dir.join("of_node").join("zte,fttr-i2c");
            if let Some(ph) = read_be32_file(&prop) {
                if ph != 0 {
                    target_phandle = Some(ph);
                    break;
                }
            }
        }
    }

    if target_phandle.is_none() {
        for path in fallback_dt_paths {
            if let Some(ph) = read_be32_file(path) {
                if ph != 0 {
                    target_phandle = Some(ph);
                    break;
                }
            }
        }
    }

    let want_ph = target_phandle?;
    resolve_i2c_bus_by_phandle(i2c_devices_dir, want_ph)
}

/// Real Linux `/dev/i2c-*` bus talking to UX3326S via `I2C_RDWR` (with `I2C_SLAVE`/`I2C_SLAVE_FORCE` fallback).
pub struct LinuxUx3326I2c {
    dev_path: PathBuf,
    io_lock: Mutex<()>,
}

impl LinuxUx3326I2c {
    pub fn new(dev_path: impl Into<PathBuf>) -> Self {
        Self {
            dev_path: dev_path.into(),
            io_lock: Mutex::new(()),
        }
    }

    pub fn from_bus_num(bus_num: u32) -> Self {
        Self::new(format!("/dev/i2c-{bus_num}"))
    }

    pub fn discover() -> Option<Self> {
        discover_ux3326_i2c_bus().map(Self::from_bus_num)
    }

    pub fn dev_path(&self) -> &Path {
        &self.dev_path
    }
}

impl Ux3326I2cBus for LinuxUx3326I2c {
    #[cfg(target_os = "linux")]
    fn read_reg(&self, addr: u16, reg: u8) -> Result<u8> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("I2C 总线互斥锁异常".to_string()))?;
        linux_ffi::do_i2c_read_reg(&self.dev_path, addr, reg).map_err(|e| {
            OltError::Bus(format!(
                "I2C 读取 {} @0x{addr:02x} reg 0x{reg:02x} 失败: {e}",
                self.dev_path.display()
            ))
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn read_reg(&self, addr: u16, reg: u8) -> Result<u8> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("I2C 总线互斥锁异常".to_string()))?;
        Err(OltError::Io(format!(
            "当前宿主机非 Linux 环境，无法读取 {} @0x{addr:02x} reg 0x{reg:02x}",
            self.dev_path.display()
        )))
    }

    #[cfg(target_os = "linux")]
    fn read_block(&self, addr: u16, start_reg: u8, buf: &mut [u8]) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("I2C 总线互斥锁异常".to_string()))?;
        linux_ffi::do_i2c_read_block(&self.dev_path, addr, start_reg, buf).map_err(|e| {
            OltError::Bus(format!(
                "I2C 块读取 {} @0x{addr:02x} reg 0x{start_reg:02x} ({}B) 失败: {e}",
                self.dev_path.display(),
                buf.len()
            ))
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn read_block(&self, addr: u16, start_reg: u8, buf: &mut [u8]) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("I2C 总线互斥锁异常".to_string()))?;
        Err(OltError::Io(format!(
            "当前宿主机非 Linux 环境，无法块读取 {} @0x{addr:02x} reg 0x{start_reg:02x} ({}B)",
            self.dev_path.display(),
            buf.len()
        )))
    }

    #[cfg(target_os = "linux")]
    fn write_reg(&self, addr: u16, reg: u8, val: u8) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("I2C 总线互斥锁异常".to_string()))?;
        linux_ffi::do_i2c_write_reg(&self.dev_path, addr, reg, val).map_err(|e| {
            OltError::Bus(format!(
                "I2C 写入 {} @0x{addr:02x} reg 0x{reg:02x}=0x{val:02x} 失败: {e}",
                self.dev_path.display()
            ))
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn write_reg(&self, addr: u16, reg: u8, val: u8) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| OltError::Bus("I2C 总线互斥锁异常".to_string()))?;
        Err(OltError::Io(format!(
            "当前宿主机非 Linux 环境，无法写入 {} @0x{addr:02x} reg 0x{reg:02x}=0x{val:02x}",
            self.dev_path.display()
        )))
    }

    fn bus_label(&self) -> String {
        self.dev_path.display().to_string()
    }
}

const MOCK_UX3326_UNLOCK_SEQ: [u8; 4] = [0x66, 0x99, 0x55, 0xaa];
const MOCK_UX3326_CHIP_ID: [u8; 7] = *b"UX3326S";

#[derive(Debug)]
struct MockUx3326State {
    expected_addr: u16,
    lower: [u8; 128],
    upper_pages: HashMap<u8, [u8; 128]>,
    chip_id: [u8; 7],
    unlocked: bool,
    latch_high: bool,
    latch_pulses: u32,
    stuck_lower: HashMap<u8, u8>,
    stuck_upper: HashMap<(u8, u8), u8>,
    nack_all: bool,
    writes: Vec<(u16, u8, u8)>,
    paged_writes: Vec<(u8, u8, u8)>,
}

impl MockUx3326State {
    fn new() -> Self {
        let mut st = Self {
            expected_addr: UX3326_I2C_ADDR,
            lower: [0u8; 128],
            upper_pages: HashMap::new(),
            chip_id: MOCK_UX3326_CHIP_ID,
            unlocked: false,
            latch_high: false,
            latch_pulses: 0,
            stuck_lower: HashMap::new(),
            stuck_upper: HashMap::new(),
            nack_all: false,
            writes: Vec::new(),
            paged_writes: Vec::new(),
        };
        st.seed_page80_chip_id();
        st
    }

    fn seed_page80_chip_id(&mut self) {
        let p80 = self.upper_pages.entry(0x80).or_insert([0u8; 128]);
        p80[0x44..0x4b].copy_from_slice(&self.chip_id); // 0xC4..=0xCA
    }

    fn current_page(&self) -> u8 {
        self.lower[0x7f]
    }
}

/// Deterministic in-memory paged UX3326S I2C register model for offline unit tests.
///
/// Models real UX3326S silicon:
/// - Lower Page `0x00..=0x7F` (Lower A2 `0x00..=0x6B`, DDM `0x6D..=0x76`,
///   unlock password `0x7B..=0x7E`, page select `0x7F`);
/// - Upper Pages `0x80..=0x85` (Page `0x80` chip ID `"UX3326S"` at `0xC4..=0xCA`,
///   commit latch bit 3 at `0x90`, and LUT pages `0x81..=0x85`);
/// - Optional coupling to [`InMemoryBus`] GPIO6 (`0x000038 BIT6` active-low `RST_N`),
///   which wipes RAM calibration tables and silences I2C while held LOW.
pub struct MockUx3326I2c {
    state: Mutex<MockUx3326State>,
    gpio_bus: Option<Arc<InMemoryBus>>,
}

impl Default for MockUx3326I2c {
    fn default() -> Self {
        Self::new()
    }
}

impl MockUx3326I2c {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockUx3326State::new()),
            gpio_bus: None,
        }
    }

    /// Creates a mock UX3326S coupled to `bus` GPIO6 (`0x000038 BIT6` active-low `RST_N`).
    pub fn with_gpio6_bus(bus: Arc<InMemoryBus>) -> Self {
        Self {
            state: Mutex::new(MockUx3326State::new()),
            gpio_bus: Some(bus),
        }
    }

    /// Forces all I2C transfers to NACK (simulates missing/unpowered hardware).
    pub fn set_nack_all(&self, nack: bool) {
        self.state.lock().unwrap().nack_all = nack;
    }

    /// Seeds a single register directly into the lower bank (or current upper page if `reg >= 0x80`).
    pub fn seed_reg(&self, reg: u8, val: u8) {
        let mut st = self.state.lock().unwrap();
        if reg < 0x80 {
            st.lower[reg as usize] = val;
        } else {
            let page = st.current_page();
            st.upper_pages.entry(page).or_insert([0u8; 128])[(reg - 0x80) as usize] = val;
        }
    }

    /// Seeds a big-endian 16-bit ADC/DDM value into `(reg_hi, reg_hi + 1)` on the lower bank.
    pub fn seed_be16(&self, reg_hi: u8, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        let mut st = self.state.lock().unwrap();
        if reg_hi < 0x7f {
            st.lower[reg_hi as usize] = hi;
            st.lower[(reg_hi + 1) as usize] = lo;
        }
    }

    /// Seeds the 10-byte live SFF-8472 DDM window (`0x6D..=0x76`: Temp/Vcc/Bias/Tx/Rx).
    pub fn seed_ddm_6d(&self, raw_6d: [u8; 10]) {
        let mut st = self.state.lock().unwrap();
        st.lower[0x6d..0x77].copy_from_slice(&raw_6d);
    }

    /// Overrides the 7-byte Page `0x80` `0xC4..=0xCA` chip ID (default `"UX3326S"`).
    pub fn seed_chip_id(&self, id: [u8; 7]) {
        let mut st = self.state.lock().unwrap();
        st.chip_id = id;
        st.seed_page80_chip_id();
    }

    /// Injects a stuck lower-page register (writes are logged, reads always return `stuck_val`).
    pub fn inject_stuck_reg(&self, reg: u8, stuck_val: u8) {
        self.state
            .lock()
            .unwrap()
            .stuck_lower
            .insert(reg, stuck_val);
    }

    /// Clears a previously injected stuck lower-page register fault.
    pub fn clear_stuck_reg(&self, reg: u8) {
        self.state.lock().unwrap().stuck_lower.remove(&reg);
    }

    /// Injects a stuck upper-page register on `(page, reg)` (`reg >= 0x80`).
    pub fn inject_stuck_page_reg(&self, page: u8, reg: u8, stuck_val: u8) {
        self.state
            .lock()
            .unwrap()
            .stuck_upper
            .insert((page, reg), stuck_val);
    }

    /// Clears a previously injected stuck upper-page register fault.
    pub fn clear_stuck_page_reg(&self, page: u8, reg: u8) {
        self.state.lock().unwrap().stuck_upper.remove(&(page, reg));
    }

    /// Simulates a brown-out POR corruption on lower-page register `reg`.
    pub fn inject_brownout(&self, reg: u8, corrupted_val: u8) {
        let mut st = self.state.lock().unwrap();
        if reg < 0x80 {
            st.lower[reg as usize] = corrupted_val;
        }
    }

    /// Simulates a full UX3326S POR brown-out wiping calibration RAM `0x00..=0x6B` and upper pages.
    pub fn inject_full_por_wipe(&self) {
        let mut st = self.state.lock().unwrap();
        st.lower[..0x6c].fill(0);
        st.lower[0x7b..=0x7f].fill(0);
        st.unlocked = false;
        st.upper_pages.clear();
        st.seed_page80_chip_id();
    }

    /// Peeks a lower-page register value from the mock bank.
    pub fn peek_reg(&self, reg: u8) -> u8 {
        let st = self.state.lock().unwrap();
        if reg < 0x80 {
            st.lower[reg as usize]
        } else {
            let page = st.current_page();
            st.upper_pages
                .get(&page)
                .map_or(0, |p| p[(reg - 0x80) as usize])
        }
    }

    /// Peeks an upper-page register value (`reg >= 0x80`) on `page`.
    pub fn peek_page_reg(&self, page: u8, reg: u8) -> u8 {
        if reg < 0x80 {
            return self.peek_reg(reg);
        }
        let st = self.state.lock().unwrap();
        st.upper_pages
            .get(&page)
            .map_or(0, |p| p[(reg - 0x80) as usize])
    }

    /// Returns whether the unlock password sequence `[0x66, 0x99, 0x55, 0xAA]` has been written.
    pub fn is_unlocked(&self) -> bool {
        self.state.lock().unwrap().unlocked
    }

    /// Returns how many complete Page `0x80` reg `0x90` bit 3 latch pulses (`1 -> 0`) occurred.
    pub fn latch_pulse_count(&self) -> u32 {
        self.state.lock().unwrap().latch_pulses
    }

    /// Returns all recorded `(addr, reg, val)` writes.
    pub fn write_log(&self) -> Vec<(u16, u8, u8)> {
        self.state.lock().unwrap().writes.clone()
    }

    /// Returns all recorded `(current_page, reg, val)` writes.
    pub fn paged_write_log(&self) -> Vec<(u8, u8, u8)> {
        self.state.lock().unwrap().paged_writes.clone()
    }

    /// Clears the recorded write logs.
    pub fn clear_write_log(&self) {
        let mut st = self.state.lock().unwrap();
        st.writes.clear();
        st.paged_writes.clear();
    }

    fn sync_gpio6(&self, st: &mut MockUx3326State) -> Result<()> {
        if st.nack_all {
            return Err(OltError::Bus("模拟 I2C 无应答 (NACK)".to_string()));
        }
        if let Some(ref bus) = self.gpio_bus {
            let high = (bus.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT) != 0;
            if !high {
                // Holding active-low RST_N LOW resets RAM tables `0x00..=0x6B` & upper pages,
                // locks the device, and silences I2C (preserving seeded DDM ADC window `0x6D..=0x76`).
                st.lower[..0x6c].fill(0);
                st.lower[0x7b..=0x7f].fill(0);
                st.unlocked = false;
                st.latch_high = false;
                st.upper_pages.clear();
                st.seed_page80_chip_id();
                return Err(OltError::Bus(
                    "UX3326S GPIO6 处于低电平复位态，I2C 不可访问".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn read_reg_locked(st: &MockUx3326State, reg: u8) -> u8 {
        if reg < 0x80 {
            if let Some(&stuck) = st.stuck_lower.get(&reg) {
                return stuck;
            }
            st.lower[reg as usize]
        } else {
            if !st.unlocked {
                return 0x00;
            }
            let page = st.current_page();
            if let Some(&stuck) = st.stuck_upper.get(&(page, reg)) {
                return stuck;
            }
            st.upper_pages
                .get(&page)
                .map_or(0, |p| p[(reg - 0x80) as usize])
        }
    }
}

impl Ux3326I2cBus for MockUx3326I2c {
    fn read_reg(&self, addr: u16, reg: u8) -> Result<u8> {
        let mut st = self.state.lock().unwrap();
        self.sync_gpio6(&mut st)?;
        if addr != st.expected_addr {
            return Err(OltError::Bus(format!(
                "UX3326S I2C 地址不匹配: 访问 0x{addr:02x}，硬件实测地址为 0x{:02x}",
                st.expected_addr
            )));
        }
        Ok(Self::read_reg_locked(&st, reg))
    }

    fn read_block(&self, addr: u16, start_reg: u8, buf: &mut [u8]) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        self.sync_gpio6(&mut st)?;
        if addr != st.expected_addr {
            return Err(OltError::Bus(format!(
                "UX3326S I2C 地址不匹配: 访问 0x{addr:02x}，硬件实测地址为 0x{:02x}",
                st.expected_addr
            )));
        }
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = Self::read_reg_locked(&st, start_reg.wrapping_add(i as u8));
        }
        Ok(())
    }

    fn write_reg(&self, addr: u16, reg: u8, val: u8) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        self.sync_gpio6(&mut st)?;
        if addr != st.expected_addr {
            return Err(OltError::Bus(format!(
                "UX3326S I2C 地址不匹配: 访问 0x{addr:02x}，硬件实测地址为 0x{:02x}",
                st.expected_addr
            )));
        }
        let cur_page = st.current_page();
        st.writes.push((addr, reg, val));
        st.paged_writes.push((cur_page, reg, val));

        if reg < 0x80 {
            st.lower[reg as usize] = val;
            if (0x7b..=0x7e).contains(&reg) && st.lower[0x7b..=0x7e] == MOCK_UX3326_UNLOCK_SEQ {
                st.unlocked = true;
            }
        } else if st.unlocked {
            let page = st.current_page();
            // Keep Page 0x80 read-only chip ID `0xC4..=0xCA` immutable.
            if !(page == 0x80 && (0xc4..=0xca).contains(&reg)) {
                st.upper_pages.entry(page).or_insert([0u8; 128])[(reg - 0x80) as usize] = val;
            }
            if page == 0x80 && reg == 0x90 {
                if (val & 0x08) != 0 {
                    st.latch_high = true;
                } else if st.latch_high {
                    st.latch_pulses = st.latch_pulses.saturating_add(1);
                    st.latch_high = false;
                }
            }
        }
        Ok(())
    }

    fn bus_label(&self) -> String {
        String::from("mock-i2c-ux3326")
    }
}

// ============================================================================
// RAII Dual-Register + GPIO6 Laser Safety Interlock Guard
// ============================================================================

fn infer_fttr_status_path(ctrl_path: &Path) -> Option<PathBuf> {
    let fname = ctrl_path.file_name()?.to_str()?;
    let cand = match fname {
        "fttr_ctrl" => ctrl_path.with_file_name("fttr_status"),
        "zx279201_fttr_ctrl" => ctrl_path.with_file_name("zx279201_fttr"),
        _ => return None,
    };
    cand.exists().then_some(cand)
}

/// RAII laser safety guard enforcing the dual-register TXDisable interlock
/// (`0x004400` bit 0 + `0x030400` bit 0, plus `0x030800` bit 0 for 10G modes),
/// verified `fttr_status` `laser_allowed=1` sysfs readback (kernel patch `765`),
/// and ZX279201 GPIO6 active-low UX3326S reset (`0x000038 BIT6`).
///
/// On [`Drop`] (including unwind or early exit), this guard **unconditionally**
/// forces the downstream optical laser OFF (`tx_disable=1`, `pondis_soft=1`/`txen=0`,
/// `pondis=1`/`txen=0`), pulls `GPIO6` LOW (`BIT6=0`) to hold UX3326S in safe reset,
/// clears `fttr_gem_list`, and deactivates `fttr_ctrl` (`disable=1`) when enabled.
pub struct LaserSafetyGuard {
    bus: Arc<dyn Zx279201Bus>,
    pon: u8,
    fttr_ctrl_path: Option<PathBuf>,
    fttr_status_path: Option<PathBuf>,
    fttr_gem_list_path: Option<PathBuf>,
    deactivate_ctrl_on_shutdown: AtomicBool,
    laser_active: AtomicBool,
    gpio6_released: AtomicBool,
}

impl LaserSafetyGuard {
    /// Arms a new fail-safe guard and immediately asserts laser OFF + GPIO6 reset LOW.
    pub fn arm(
        bus: Arc<dyn Zx279201Bus>,
        pon: u8,
        fttr_ctrl_path: Option<PathBuf>,
        fttr_gem_list_path: Option<PathBuf>,
    ) -> Result<Self> {
        crate::fabric::validate_pon_port(pon)?;
        let inferred_status = fttr_ctrl_path.as_deref().and_then(infer_fttr_status_path);
        let guard = Self {
            bus,
            pon,
            fttr_ctrl_path,
            fttr_status_path: inferred_status,
            fttr_gem_list_path,
            deactivate_ctrl_on_shutdown: AtomicBool::new(false),
            laser_active: AtomicBool::new(false),
            gpio6_released: AtomicBool::new(false),
        };
        guard.assert_laser_off()?;
        Ok(guard)
    }

    /// Explicitly binds the kernel `fttr_status` sysfs path for verified `laser_allowed=1` readback.
    pub fn with_fttr_status_path(mut self, path: Option<PathBuf>) -> Self {
        self.fttr_status_path = path;
        self
    }

    /// Marks whether `shutdown_safe_off` / `Drop` should also emit `disable=1\n` to `fttr_ctrl`
    /// (matching kernel patch `765` to set `zx201_fttr_ctrl_active = false`).
    pub fn with_deactivate_ctrl_on_shutdown(self, deactivate: bool) -> Self {
        self.deactivate_ctrl_on_shutdown
            .store(deactivate, Ordering::SeqCst);
        self
    }

    pub fn fttr_ctrl_path(&self) -> Option<&Path> {
        self.fttr_ctrl_path.as_deref()
    }

    pub fn fttr_status_path(&self) -> Option<&Path> {
        self.fttr_status_path.as_deref()
    }

    /// Activates kernel `fttr_ctrl` (`enable=1\n`) while keeping the laser strictly OFF
    /// (`tx_disable=1`, `laser_allowed=0`). Registers `/dev/peripheral` and unlocks `bob_reset=1`.
    pub fn enable_fttr_ctrl(&self) -> Result<()> {
        self.laser_active.store(false, Ordering::SeqCst);
        self.bus.set_laser_allowed_state(false);
        if let Some(ref ctrl) = self.fttr_ctrl_path {
            fs::write(ctrl, "enable=1\n").map_err(|e| {
                OltError::SafetyInterlock(format!(
                    "激活内核 fttr_ctrl (enable=1) 失败: {e}"
                ))
            })?;
            self.deactivate_ctrl_on_shutdown
                .store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Reads the live kernel `fttr_status` sysfs snapshot when configured.
    pub fn read_sysfs_status(&self) -> Result<Option<FttrSysfsStatus>> {
        let Some(ref path) = self.fttr_status_path else {
            return Ok(None);
        };
        read_fttr_sysfs_status(path).map(Some)
    }

    /// Returns `Some(true)` only when kernel `fttr_status` confirms `laser_allowed=1` and `tx_disable!=1`.
    pub fn is_sysfs_laser_allowed(&self) -> Option<bool> {
        let path = self.fttr_status_path.as_deref()?;
        Some(
            read_fttr_sysfs_status(path)
                .map(|st| st.confirms_laser_allowed())
                .unwrap_or(false),
        )
    }

    /// Returns whether this guard currently considers optical emission active.
    pub fn is_laser_active(&self) -> bool {
        self.laser_active.load(Ordering::SeqCst)
    }

    /// Returns whether GPIO6 active-low reset (`BIT6`) is currently released HIGH.
    pub fn is_gpio6_released(&self) -> bool {
        self.gpio6_released.load(Ordering::SeqCst)
    }

    /// Proactively releases ZX279201 GPIO6 (`0x000038 BIT6 = 1`, `BIT22 = 0`) if currently held low.
    ///
    /// Returns `Ok(true)` when GPIO6 transitioned `0 -> 1` (caller should allow chip settle time),
    /// or `Ok(false)` if BIT6 was already HIGH (avoiding reset glitches on warm restart).
    pub fn release_ux3326_reset(&self) -> Result<bool> {
        let cur = self.bus.read32(top::REG_GPIO_DIR_OUT)?;
        if (cur & top::GPIO6_UX3326_RST_N_BIT) != 0 {
            self.gpio6_released.store(true, Ordering::SeqCst);
            return Ok(false);
        }
        self.bus
            .write32(top::REG_GPIO_DIR_OUT, top::GPIO6_UX3326_RST_N_BIT)?;
        self.gpio6_released.store(true, Ordering::SeqCst);
        Ok(true)
    }

    /// Pulls ZX279201 GPIO6 (`0x000038 BIT6 = 0`) LOW to force UX3326S into safe hardware reset.
    pub fn assert_ux3326_reset_low(&self) -> Result<()> {
        self.gpio6_released.store(false, Ordering::SeqCst);
        self.bus.write32(top::REG_GPIO_DIR_OUT, 0)
    }

    /// Unconditionally forces the downstream optical laser OFF across GPON/10G MACs,
    /// kernel `fttr_ctrl` (`tx_disable=1`), AND ZX279201 GPIO6 hardware reset LOW (`0x000038 BIT6=0`).
    pub fn assert_laser_off(&self) -> Result<()> {
        self.laser_active.store(false, Ordering::SeqCst);
        self.gpio6_released.store(false, Ordering::SeqCst);
        self.bus.set_laser_allowed_state(false);

        let mut first_err: Option<OltError> = None;

        if let Some(ref ctrl) = self.fttr_ctrl_path {
            if let Err(e) = fs::write(ctrl, "tx_disable=1\n") {
                first_err.get_or_insert_with(|| {
                    OltError::SafetyInterlock(format!("写入关光控制节点失败: {e}"))
                });
            }
        }

        // GPON laser-off: BIT0=1 (pondis_soft), BIT1=0 (txen)
        let gpon_cfg = regs::pon_reg(gpon::GDTX_TX_CFG, self.pon);
        if let Err(e) = self.bus.modify32(
            gpon_cfg,
            gpon::GDTX_TX_CFG_TXEN,
            gpon::GDTX_TX_CFG_PONDIS_SOFT,
        ) {
            first_err.get_or_insert(e);
        }

        // 10G laser-off: BIT0=1 (pondis), BIT1=0 (txen)
        let xg_cfg = regs::pon_reg(xgpon::XGDTX_TX_CFG, self.pon);
        if let Err(e) = self.bus.modify32(
            xg_cfg,
            xgpon::XGDTX_TX_CFG_TXEN,
            xgpon::XGDTX_TX_CFG_PONDIS,
        ) {
            first_err.get_or_insert(e);
        }

        // Hardware UX3326S reset LOW: clear GPIO6 BIT6 (0x000038, allowed by kernel patch 765)
        if let Err(e) = self.bus.write32(top::REG_GPIO_DIR_OUT, 0) {
            first_err.get_or_insert(e);
        }

        if let Some(ref gem_list) = self.fttr_gem_list_path {
            if gem_list.exists() {
                if let Err(e) = clear_fttr_gem_list_sysfs(gem_list) {
                    first_err.get_or_insert(e);
                }
            }
        }

        // Verify resulting hardware state after deactivation writes (fail-closed if stuck ON).
        match self.bus.read32(gpon_cfg) {
            Ok(v) if v == 0xffff_ffff => {
                first_err.get_or_insert_with(|| {
                    OltError::Bus(format!(
                        "关光后回读 GPON TX 配置异常 (0x{gpon_cfg:06x}=0xffffffff)"
                    ))
                });
            }
            Ok(v)
                if (v & gpon::GDTX_TX_CFG_PONDIS_SOFT) == 0
                    || (v & gpon::GDTX_TX_CFG_TXEN) != 0 =>
            {
                first_err.get_or_insert_with(|| {
                    OltError::SafetyInterlock(format!(
                        "关光后 GPON 发射寄存器未确认关断 (0x{gpon_cfg:06x}=0x{v:08x})"
                    ))
                });
            }
            Ok(_) => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }

        match self.bus.read32(xg_cfg) {
            Ok(v) if v == 0xffff_ffff => {
                first_err.get_or_insert_with(|| {
                    OltError::Bus(format!(
                        "关光后回读 10G TX 配置异常 (0x{xg_cfg:06x}=0xffffffff)"
                    ))
                });
            }
            Ok(v)
                if (v & xgpon::XGDTX_TX_CFG_PONDIS) == 0
                    || (v & xgpon::XGDTX_TX_CFG_TXEN) != 0 =>
            {
                first_err.get_or_insert_with(|| {
                    OltError::SafetyInterlock(format!(
                        "关光后 10G 发射寄存器未确认关断 (0x{xg_cfg:06x}=0x{v:08x})"
                    ))
                });
            }
            Ok(_) => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }

        match self.bus.read32(top::REG_GPIO_DIR_OUT) {
            Ok(v) if v == 0xffff_ffff => {
                first_err.get_or_insert_with(|| {
                    OltError::Bus("关光后回读 GPIO6 寄存器异常 (0xffffffff)".to_string())
                });
            }
            Ok(v) if (v & top::GPIO6_UX3326_RST_N_BIT) != 0 => {
                first_err.get_or_insert_with(|| {
                    OltError::SafetyInterlock(format!(
                        "关光后 GPIO6 硬件复位脚未确认拉低 (0x{:06x}=0x{v:08x})",
                        top::REG_GPIO_DIR_OUT
                    ))
                });
            }
            Ok(_) => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }

        match self.bus.read32(top::REG_MINIOLT_TX_DIS) {
            Ok(v) if v == 0xffff_ffff => {
                first_err.get_or_insert_with(|| {
                    OltError::Bus("关光后回读主关光位 0x004400 异常 (0xffffffff)".to_string())
                });
            }
            Ok(v) if (v & top::MINIOLT_TX_DIS_BIT) == 0 => {
                first_err.get_or_insert_with(|| {
                    OltError::SafetyInterlock(format!(
                        "关光后主关光位 0x004400 未置 1 (0x{v:08x})"
                    ))
                });
            }
            Ok(_) => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }

        if let Some(ref status_path) = self.fttr_status_path {
            match read_fttr_sysfs_status(status_path) {
                Ok(st) if !st.confirms_laser_off() => {
                    first_err.get_or_insert_with(|| {
                        OltError::SafetyInterlock(format!(
                            "关光后回读内核 fttr_status 未确认关光 (tx_disable={:?}, laser_allowed={:?})",
                            st.tx_disable, st.laser_allowed
                        ))
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    /// Full safe teardown: asserts laser OFF (`tx_disable=1`), pulls GPIO6 LOW (`0x000038=0`),
    /// clears active GEM list (`"\n"`), deactivates kernel `fttr_ctrl` (`disable=1\n`, patch `765`),
    /// and propagates ANY deactivation or readback verification error.
    pub fn shutdown_safe_off(&self) -> Result<()> {
        let mut first_err = self.assert_laser_off().err();
        if self.deactivate_ctrl_on_shutdown.swap(false, Ordering::SeqCst) {
            if let Some(ref ctrl) = self.fttr_ctrl_path {
                if let Err(e) = fs::write(ctrl, "disable=1\n") {
                    first_err.get_or_insert_with(|| {
                        OltError::SafetyInterlock(format!(
                            "停用内核 fttr_ctrl (disable=1) 失败: {e}"
                        ))
                    });
                }
            }
            if let Some(ref status_path) = self.fttr_status_path {
                match read_fttr_sysfs_status(status_path) {
                    Ok(st) if !st.confirms_laser_off() => {
                        first_err.get_or_insert_with(|| {
                            OltError::SafetyInterlock(format!(
                                "停用后回读内核 fttr_status 未确认关光 (tx_disable={:?}, laser_allowed={:?})",
                                st.tx_disable, st.laser_allowed
                            ))
                        });
                    }
                    Ok(_) => {}
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    /// Requests laser emission ONLY when explicitly authorized by caller AND verified by hardware/sysfs:
    /// - When `fttr_ctrl` is bound: writes `"tx_disable=0\n"`, then MUST read back `laser_allowed=1`
    ///   (and `tx_disable != 1`) from `fttr_status` sysfs AND `0x004400 bit 0 == 0` via SPI.
    /// - Never fakes `laser_allowed=true` if readback fails; immediately forces safe laser OFF.
    pub fn request_laser_on(
        &self,
        operator_authorized: bool,
        xcvr: &mut crate::ux3326::Ux3326Transceiver,
    ) -> Result<()> {
        self.try_laser_on(operator_authorized, xcvr)
            .map_err(|e| crate::with_shutdown_error(e, self.assert_laser_off()))
    }

    fn try_laser_on(
        &self,
        operator_authorized: bool,
        xcvr: &mut crate::ux3326::Ux3326Transceiver,
    ) -> Result<()> {
        if !operator_authorized {
            return Err(OltError::SafetyInterlock(
                "未获得明确开光授权，拒绝开启下行激光器".to_string(),
            ));
        }

        // Never release reset here. Even a short pulse invalidates the earlier calibration.
        xcvr.verify_for_transmit(self.bus.as_ref())?;
        self.gpio6_released.store(true, Ordering::SeqCst);

        if let Some(ref ctrl) = self.fttr_ctrl_path {
            let status_path = self.fttr_status_path.as_deref().ok_or_else(|| {
                OltError::SafetyInterlock(
                    "缺少内核 fttr_status 回读路径，拒绝假装开启下行激光器".to_string(),
                )
            })?;

            if !matches!(read_fttr_sysfs_status(status_path),
                Ok(st) if st.bob_reset_n == Some(true) && st.module_present(Some(xcvr)))
            {
                xcvr.invalidate_calibration();
                return Err(OltError::SafetyInterlock(
                    "未确认光模块在位并解除复位，拒绝开光".to_string(),
                ));
            }

            fs::write(ctrl, "tx_disable=0\n").map_err(|e| {
                OltError::SafetyInterlock(format!("解锁内核激光控制节点失败: {e}"))
            })?;

            let st = read_fttr_sysfs_status(status_path).map_err(|e| {
                OltError::SafetyInterlock(format!("回读内核 fttr_status 失败: {e}"))
            })?;
            if !st.confirms_laser_allowed_for(Some(xcvr)) {
                return Err(OltError::SafetyInterlock(format!(
                    "内核 fttr_status 完整回读未确认允许开光 (ready={:?}, pon_abs={:?}, bob_reset_n={:?}, tx_disable={:?}, fttr_ctrl_en={:?}, pon_configured={:?}, compat_active={:?}, laser_allowed={:?})",
                    st.ready,
                    st.pon_abs,
                    st.bob_reset_n,
                    st.tx_disable,
                    st.fttr_ctrl_en,
                    st.pon_configured,
                    st.compat_active,
                    st.laser_allowed
                )));
            }

            let tx_dis = self.bus.read32(top::REG_MINIOLT_TX_DIS)?;
            if tx_dis == 0xffff_ffff {
                return Err(OltError::Bus(
                    "读取硬件主关光位 0x004400 返回全 1 异常 (0xffffffff)".to_string(),
                ));
            }
            if (tx_dis & top::MINIOLT_TX_DIS_BIT) != 0 {
                return Err(OltError::SafetyInterlock(
                    "硬件主关光位 0x004400 仍处于关断状态".to_string(),
                ));
            }

            self.bus.set_laser_allowed_state(true);
            self.laser_active.store(true, Ordering::SeqCst);
            return Ok(());
        }

        // Offline / sysfs-less mode (e.g. InMemoryBus tests): still fail-closed unless unlocked.
        if let Some(ref status_path) = self.fttr_status_path {
            let st = read_fttr_sysfs_status(status_path).map_err(|e| {
                OltError::SafetyInterlock(format!("回读 fttr_status 失败: {e}"))
            })?;
            if !st.confirms_laser_allowed_for(Some(xcvr)) {
                return Err(OltError::SafetyInterlock(
                    "fttr_status 回读未确认 laser_allowed=1".to_string(),
                ));
            }
            self.bus.set_laser_allowed_state(true);
        } else if !self.bus.is_laser_allowed() {
            return Err(OltError::SafetyInterlock(
                "底层激光安全联锁未解锁".to_string(),
            ));
        }

        let tx_dis = self.bus.read32(top::REG_MINIOLT_TX_DIS)?;
        if tx_dis == 0xffff_ffff {
            return Err(OltError::Bus(
                "读取硬件主关光位 0x004400 返回全 1 异常 (0xffffffff)，拒绝解除 MAC 激光静默"
                    .to_string(),
            ));
        }
        if (tx_dis & top::MINIOLT_TX_DIS_BIT) != 0 {
            return Err(OltError::SafetyInterlock(
                "硬件主关光位仍处于关断状态，拒绝解除 MAC 激光静默".to_string(),
            ));
        }

        self.laser_active.store(true, Ordering::SeqCst);
        Ok(())
    }
}

impl Drop for LaserSafetyGuard {
    fn drop(&mut self) {
        // Fail-safe invariant: unconditionally force laser OFF + GPIO6 reset LOW + disable ctrl on drop.
        let _ = self.shutdown_safe_off();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calibrated_xcvr(bus: &Arc<InMemoryBus>) -> crate::ux3326::Ux3326Transceiver {
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
        let mut xcvr = crate::ux3326::Ux3326Transceiver::new(
            i2c,
            Some(crate::integration_tests::make_v2_cal()),
        )
        .with_sleep_enabled(false);
        xcvr.initialize(bus.as_ref(), false).unwrap();
        xcvr
    }

    #[test]
    fn spi_request_16b_encoding_matches_spec() {
        assert_eq!(std::mem::size_of::<Zx201SpiRequest>(), 16);

        let w = Zx201SpiRequest::new_write(0x030a44, 0x1234_5678);
        assert_eq!(w.decode_addr(), 0x030a44);
        assert_eq!(w.addr[3] & 0x7f, SPI_FLAG_WRITE);
        assert_eq!(w.write_data, [0x12, 0x34, 0x56, 0x78]);
        assert_eq!(w.write_value_be(), 0x1234_5678);

        let mut r = Zx201SpiRequest::new_read(0x00004c);
        assert_eq!(r.decode_addr(), 0x00004c);
        assert_eq!(r.addr[3] & 0x7f, SPI_FLAG_READ);
        // Kernel writes Little-Endian u32 into read_data
        r.read_data = 0x201d_0001u32.to_le_bytes();
        assert_eq!(r.read_value_le(), 0x201d_0001);

        let r1 = Zx201SpiRequest::new_read1(0x041005);
        assert_eq!(r1.decode_addr(), 0x041005);
        assert_eq!(r1.addr[3] & 0x7f, SPI_FLAG_READ1);
    }

    #[test]
    fn reverse_order_indirect_write_and_pub_bit29_read() {
        let bus = InMemoryBus::new_zx279201();

        // 2-word GPON TDBA write: must write dat1 FIRST, then dat0 LAST!
        bus.pon_indir_write(IndirBase::GponTdba, 0, gpon::SUB_TDBA_MAPA, 7, &[0xaaaa_bbbb, 0xcccc_dddd])
            .unwrap();
        assert_eq!(
            bus.last_indir_write_offsets(IndirBase::GponTdba, 0),
            vec![1, 0],
            "dat1 must be written before dat0 to commit on hardware"
        );
        let readback = bus
            .pon_indir_read(IndirBase::GponTdba, 0, gpon::SUB_TDBA_MAPA, 7, 2)
            .unwrap();
        assert_eq!(readback, vec![0xaaaa_bbbb, 0xcccc_dddd]);

        // PUB URSM indirect write & read uses bit 29 for read and 9-bit mem_id (0x01 / 0x11)
        bus.clear_ops();
        bus.ursm_indir_write(0, regs::pub_fabric::URSM_MEM_ID_RSM_DES_1, 12, 1)
            .unwrap();
        let val = bus
            .ursm_indir_read(0, regs::pub_fabric::URSM_MEM_ID_RSM_DES_1, 12)
            .unwrap();
        assert_eq!(val, 1);

        let ops = bus.ops();
        assert!(ops.contains(&BusOp::Write {
            addr: 0x041005,
            val: (0x11 << 20) | 12
        }));
        assert!(ops.contains(&BusOp::Write {
            addr: 0x041005,
            val: (1 << 29) | (0x11 << 20) | 12
        }));
    }

    #[test]
    fn omci_wire_frame_gpon_plus60_and_xgpon_plus64() {
        let mut baseline_48 = vec![0xab; 48];
        baseline_48[44..48].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let gpon_wire = OmciWireFrame::encode_gpon_tx(7, &baseline_48).unwrap();
        assert_eq!(gpon_wire.len(), 48 + 60);
        assert_eq!(&gpon_wire[0..6], &OMCI_FRAME_DA);
        assert_eq!(&gpon_wire[6..12], &OMCI_FRAME_SA);
        assert_eq!(&gpon_wire[12..14], &[0x07, 0x01]);
        assert_eq!(&gpon_wire[14..16], &[0x00, 0x07]);
        assert_eq!(&gpon_wire[16..18], &[0x08, 0x00]);
        assert!(gpon_wire[18..64].iter().all(|&b| b == 0));

        let decoded_g = OmciWireFrame::decode_rx(&gpon_wire).unwrap();
        assert_eq!(decoded_g.onu_id, 7);
        assert_eq!(decoded_g.payload.len(), 44);

        let xg_wire = OmciWireFrame::encode_xgpon_tx(0x0123, &baseline_48).unwrap();
        assert_eq!(xg_wire.len(), 48 + 64);
        let decoded_xg = OmciWireFrame::decode_rx(&xg_wire).unwrap();
        assert_eq!(decoded_xg.onu_id, 0x0123);
        assert_eq!(decoded_xg.payload, baseline_48);
    }

    #[test]
    fn fttr_gem_table_parse_format_and_sync() {
        let tmp = std::env::temp_dir().join(format!(
            "zwrt_olt_gem_test_{}.txt",
            std::process::id()
        ));
        let mut tbl = FttrGemTable::new(&tmp);
        assert!(tbl.add_gem(256).unwrap());
        assert!(!tbl.add_gem(256).unwrap());
        assert!(tbl.add_gem(512).unwrap());
        assert!(tbl.add_gem(0).is_err());
        assert!(tbl.add_gem(4096).is_err());
        assert_eq!(tbl.format_sysfs_value(), "256 512\n");

        let empty_tbl = FttrGemTable::new(&tmp);
        assert_eq!(empty_tbl.format_sysfs_value(), "\n");

        tbl.sync_to_sysfs().unwrap();
        let mut tbl2 = FttrGemTable::new(&tmp);
        assert_eq!(tbl2.load_from_sysfs().unwrap(), &[256, 512]);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn laser_safety_guard_enforces_interlock_and_forces_off_on_drop() {
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_ctrl_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tmp_ctrl = dir.join("fttr_ctrl");
        let tmp_status = dir.join("fttr_status");
        let tmp_gems = dir.join("fttr_gem_list");
        fs::write(
            &tmp_status,
            "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
        )
        .unwrap();
        fs::write(&tmp_gems, "256 257\n").unwrap();

        {
            let guard = LaserSafetyGuard::arm(
                bus.clone(),
                0,
                Some(tmp_ctrl.clone()),
                Some(tmp_gems.clone()),
            )
            .unwrap();
            assert!(!guard.is_laser_active());
            assert_eq!(guard.fttr_status_path(), Some(tmp_status.as_path()));
            assert_eq!(fs::read_to_string(&tmp_ctrl).unwrap(), "tx_disable=1\n");

            // Kernel fttr_status still reports laser_allowed=0 -> MUST refuse and force tx_disable=1!
            let mut xcvr = calibrated_xcvr(&bus);
            fs::write(&tmp_status, "bob_reset_n=1 tx_disable=1 laser_allowed=0\n").unwrap();
            assert!(matches!(
                guard.request_laser_on(true, &mut xcvr),
                Err(OltError::SafetyInterlock(_))
            ));
            assert!(!guard.is_laser_active());
            assert!(!bus.is_laser_allowed());
            assert_eq!(fs::read_to_string(&tmp_ctrl).unwrap(), "tx_disable=1\n");

            // Kernel reports full complete fttr_status with laser_allowed=1 AND tx_disable=0, AND 0x004400 cleared -> succeeds!
            xcvr.initialize(bus.as_ref(), false).unwrap();
            fs::write(
                &tmp_status,
                "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n",
            )
            .unwrap();
            bus.seed_reg(top::REG_MINIOLT_TX_DIS, 0);
            guard.request_laser_on(true, &mut xcvr).unwrap();
            assert!(guard.is_laser_active());
            assert!(bus.is_laser_allowed());
            assert_eq!(fs::read_to_string(&tmp_ctrl).unwrap(), "tx_disable=0\n");

            // Clear pondis_soft to simulate live laser
            bus.write32(gpon::GDTX_TX_CFG, gpon::GDTX_TX_CFG_BASE | gpon::GDTX_TX_CFG_TXEN)
                .unwrap();
            assert_eq!(bus.peek_reg(gpon::GDTX_TX_CFG) & 1, 0);
        }

        // Guard dropped -> laser MUST be forced OFF (BIT0=1, BIT1=0), GPIO6 reset LOW, and GEM list cleared!
        assert_eq!(fs::read_to_string(&tmp_ctrl).unwrap(), "tx_disable=1\n");
        assert!(!bus.is_laser_allowed());
        assert_eq!(bus.peek_reg(gpon::GDTX_TX_CFG) & gpon::GDTX_TX_CFG_PONDIS_SOFT, 1);
        assert_eq!(bus.peek_reg(gpon::GDTX_TX_CFG) & gpon::GDTX_TX_CFG_TXEN, 0);
        assert_eq!(bus.peek_reg(xgpon::XGDTX_TX_CFG) & xgpon::XGDTX_TX_CFG_PONDIS, 1);
        assert_eq!(bus.peek_reg(xgpon::XGDTX_TX_CFG) & xgpon::XGDTX_TX_CFG_TXEN, 0);
        assert_eq!(
            bus.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );
        assert_eq!(fs::read_to_string(&tmp_gems).unwrap(), "\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn laser_guard_enable_ctrl_keeps_laser_off_and_deactivates_on_drop() {
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_ctrl_lifecycle_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tmp_ctrl = dir.join("fttr_ctrl");
        let tmp_status = dir.join("fttr_status");
        fs::write(
            &tmp_status,
            "ready=1 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
        )
        .unwrap();

        {
            let guard = LaserSafetyGuard::arm(
                bus.clone(),
                0,
                Some(tmp_ctrl.clone()),
                None,
            )
            .unwrap()
            .with_fttr_status_path(Some(tmp_status.clone()));

            // enable=1 activates fttr_ctrl but MUST leave laser_allowed=false!
            guard.enable_fttr_ctrl().unwrap();
            assert_eq!(fs::read_to_string(&tmp_ctrl).unwrap(), "enable=1\n");
            assert!(!guard.is_laser_active());
            assert!(!bus.is_laser_allowed());
            assert_eq!(guard.is_sysfs_laser_allowed(), Some(false));

            // If fttr_status falsely has tx_disable=1 alongside laser_allowed=1 -> MUST reject!
            let mut xcvr = calibrated_xcvr(&bus);
            fs::write(&tmp_status, "pon_abs=0 bob_reset_n=1 tx_disable=1 laser_allowed=1\n").unwrap();
            bus.seed_reg(top::REG_MINIOLT_TX_DIS, 0);
            let err = guard.request_laser_on(true, &mut xcvr).unwrap_err().to_string();
            assert!(err.contains("完整回读未确认允许开光"));
            assert!(err.contains("安全关光校验失败"));
            assert!(!err.contains("已强制关光"));
            assert!(!guard.is_laser_active());
            assert!(!bus.is_laser_allowed());
        }

        // Dropping a guard whose fttr_ctrl was enabled MUST emit disable=1\n after tx_disable=1\n
        // and force GPIO6 LOW!
        assert_eq!(fs::read_to_string(&tmp_ctrl).unwrap(), "disable=1\n");
        assert_eq!(
            bus.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn n6_fttr_requires_hardware_i2c1_alias_and_never_scans_other_buses() {
        let root = std::env::temp_dir().join(format!("zwrt-olt-n6-{}", std::process::id()));
        fs::create_dir_all(root.join("aliases")).unwrap();
        fs::write(root.join("compatible"), b"zte,g100p-17n6\0zte,zx279133\0").unwrap();
        for i in 0..=2 {
            fs::write(root.join(format!("i2c-{i}")), []).unwrap();
        }
        let discover = || {
            discover_ux3326_i2c_bus_full(&root, &root, &root, &root, &[], |_, _| {
                panic!("unexpected N6 bus probe")
            })
        };
        assert_eq!(discover(), None);
        fs::write(root.join("aliases/i2c1"), b"/soc/i2c@14f03000\0").unwrap();
        assert_eq!(discover(), None);
        fs::write(root.join("aliases/i2c1"), b"/soc/i2c@14f04000\0").unwrap();
        assert_eq!(discover(), Some(1));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ux3326_i2c_discovery_supports_dt_alias_i2c1_probe_and_fallback() {
        let root = std::env::temp_dir().join(format!(
            "zwrt_olt_i2c_full_disc_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let spi_dir = root.join("spi");
        let i2c_dir = root.join("i2c");
        let dt_dir = root.join("dt");
        let dev_dir = root.join("dev");

        // Case 1: G100S-17N3 DTS layout — no `zte,fttr-i2c`, has `aliases/i2c1 = "/soc/i2c@14f04000"`
        fs::create_dir_all(spi_dir.join("spi0.0/of_node")).unwrap();
        fs::create_dir_all(i2c_dir.join("i2c-0/of_node")).unwrap();
        fs::create_dir_all(i2c_dir.join("i2c-1/of_node")).unwrap();
        fs::create_dir_all(dt_dir.join("aliases")).unwrap();
        fs::create_dir_all(dt_dir.join("soc/i2c@14f04000")).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();

        fs::write(dt_dir.join("aliases/i2c1"), b"/soc/i2c@14f04000\0").unwrap();
        fs::write(
            dt_dir.join("soc/i2c@14f04000/phandle"),
            0x0000_0077u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            i2c_dir.join("i2c-0/of_node/phandle"),
            0x0000_0066u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            i2c_dir.join("i2c-1/of_node/phandle"),
            0x0000_0077u32.to_be_bytes(),
        )
        .unwrap();

        let bus_alias = discover_ux3326_i2c_bus_full(
            &spi_dir,
            &i2c_dir,
            &dt_dir,
            &dev_dir,
            &[],
            |_, _| false,
        );
        assert_eq!(bus_alias, Some(1));

        // Case 2: No DT alias, live 0x60 probe prioritizes i2c-1, or falls back to scanning i2c-*
        let empty_dt = root.join("dt_empty");
        fs::create_dir_all(&empty_dt).unwrap();
        fs::write(dev_dir.join("i2c-0"), b"").unwrap();
        fs::write(dev_dir.join("i2c-1"), b"").unwrap();
        fs::write(dev_dir.join("i2c-3"), b"").unwrap();

        let mut probed: Vec<String> = Vec::new();
        let bus_probe_3 = discover_ux3326_i2c_bus_full(
            &spi_dir,
            &i2c_dir,
            &empty_dt,
            &dev_dir,
            &[],
            |p, addr| {
                assert_eq!(addr, UX3326_I2C_ADDR);
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                probed.push(name.clone());
                name == "i2c-3"
            },
        );
        assert_eq!(bus_probe_3, Some(3));
        assert_eq!(probed, vec!["i2c-1".to_string(), "i2c-3".to_string()]);

        // Case 3: Cold boot (GPIO6 low -> 0x60 NACKs on all buses), `/dev/i2c-1` fallback returns Some(1)
        let bus_fallback = discover_ux3326_i2c_bus_full(
            &spi_dir,
            &i2c_dir,
            &empty_dt,
            &dev_dir,
            &[],
            |_, _| false,
        );
        assert_eq!(bus_fallback, Some(1));

        // Case 4: No DT, no `/dev/i2c-*` -> None
        let empty_dev = root.join("dev_empty");
        fs::create_dir_all(&empty_dev).unwrap();
        let bus_none = discover_ux3326_i2c_bus_full(
            &spi_dir,
            &i2c_dir,
            &empty_dt,
            &empty_dev,
            &[],
            |_, _| false,
        );
        assert_eq!(bus_none, None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gpio6_masked_allowlist_and_mock_i2c_reset_coupling() {
        assert!(is_kernel_ioctl_allowed(top::REG_GPIO_DIR_OUT, false));
        assert!(is_kernel_ioctl_allowed(top::REG_GPIO_DIR_OUT, true));
        assert!(is_kernel_ioctl_allowed(top::REG_PON_IRQ_MASK, false));
        assert!(!is_kernel_ioctl_allowed(top::REG_PON_IRQ_MASK, true));
        assert!(!is_kernel_ioctl_allowed(top::REG_PON_IRQ_STA, true));
        assert!(!is_kernel_ioctl_allowed(top::REG_OLT_LED0, true));
        assert!(!is_kernel_ioctl_allowed(top::REG_OLT_LED1, true));
        assert!(!is_kernel_ioctl_allowed(top::REG_GPIO_IN, true));
        assert!(!is_kernel_ioctl_allowed(top::REG_MINIOLT_TX_DIS, true));

        let bus = Arc::new(InMemoryBus::new_zx279201());
        // Seed unrelated GPIO pins (bits 0..2 + bit 22 input dir) to verify GPIO6-only mask.
        bus.seed_reg(top::REG_GPIO_DIR_OUT, 0x0040_0005);
        let i2c = MockUx3326I2c::with_gpio6_bus(bus.clone());

        // While GPIO6 BIT6 is LOW, UX3326S is in hardware reset -> I2C access fails.
        assert!(i2c.read_reg(UX3326_I2C_ADDR, 0x00).is_err());

        {
            let guard = LaserSafetyGuard::arm(bus.clone(), 0, None, None).unwrap();
            assert!(!guard.is_gpio6_released());
            // Release GPIO6 HIGH -> transitions 0 -> 1, clears BIT22 (output), preserves bits 0..2.
            assert!(guard.release_ux3326_reset().unwrap());
            assert!(guard.is_gpio6_released());
            assert_eq!(bus.peek_reg(top::REG_GPIO_DIR_OUT), 0x0000_0045);
            // Second release is a no-op (returns false, no reset pulse).
            assert!(!guard.release_ux3326_reset().unwrap());

            // Now I2C @ 0x60 responds cleanly, while wrong slave address is rejected.
            i2c.write_reg(UX3326_I2C_ADDR, 0x08, 0x5a).unwrap();
            assert_eq!(i2c.read_reg(UX3326_I2C_ADDR, 0x08).unwrap(), 0x5a);
            assert!(i2c.read_reg(0x50, 0x00).is_err());
        }

        // Guard dropped -> GPIO6 BIT6 pulled LOW (bits 0..2 preserved), I2C silenced again.
        assert_eq!(bus.peek_reg(top::REG_GPIO_DIR_OUT), 0x0000_0005);
        assert!(i2c.read_reg(UX3326_I2C_ADDR, 0x00).is_err());
    }

    #[test]
    fn ux3326_dt_phandle_discovery_resolves_matching_i2c_bus() {
        let root = std::env::temp_dir().join(format!(
            "zwrt_olt_i2c_dt_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let spi_dir = root.join("spi");
        let i2c_dir = root.join("i2c");
        fs::create_dir_all(spi_dir.join("spi0.0/of_node")).unwrap();
        fs::create_dir_all(i2c_dir.join("i2c-0/of_node")).unwrap();
        fs::create_dir_all(i2c_dir.join("i2c-2/of_node")).unwrap();

        fs::write(
            spi_dir.join("spi0.0/of_node/zte,fttr-i2c"),
            0x0000_0042u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            i2c_dir.join("i2c-0/of_node/phandle"),
            0x0000_0011u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            i2c_dir.join("i2c-2/of_node/phandle"),
            0x0000_0042u32.to_be_bytes(),
        )
        .unwrap();

        let found = discover_ux3326_i2c_bus_in(&spi_dir, &i2c_dir, &[]);
        assert_eq!(found, Some(2));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p0_01_fttr_status_fails_closed_on_any_missing_or_ambiguous_field() {
        let full = "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n";
        let ok_st = parse_fttr_sysfs_status(full);
        assert!(ok_st.confirms_laser_allowed());
        assert!(!ok_st.confirms_laser_off());

        let bob = full.replace("pon_abs=0", "pon_abs=1");
        assert!(!parse_fttr_sysfs_status(&bob).confirms_laser_allowed());

        for bad in [
            "ready=0 read_error=1",
            "ready=0 tx_disable=1 laser_allowed=0",
            "read_error=1 tx_disable=1 laser_allowed=0",
            "tx_disable=unknown laser_allowed=0",
            "tx_disable=1 laser_allowed=unknown",
            "tx_disable=1 laser_allowed=0 dtx_tx_cfg=0xffffffff",
            "tx_disable=1 laser_allowed=0 dtx_tx_cfg=unknown",
            "tx_disable=1 laser_allowed=0 dtx_tx_cfg=0x00000000",
        ] {
            assert!(!parse_fttr_sysfs_status(bad).confirms_laser_off(), "{bad}");
        }

        // Dropping ANY single required field must fail closed (never treat missing tx_disable as off).
        for drop_tok in [
            "ready=1",
            "pon_abs=0",
            "bob_reset_n=1",
            "tx_disable=0",
            "fttr_ctrl_en=1",
            "pon_configured=1",
            "compat_active=1",
            "laser_allowed=1",
        ] {
            let partial = full.replace(drop_tok, "");
            assert!(
                !parse_fttr_sysfs_status(&partial).confirms_laser_allowed(),
                "missing '{drop_tok}' must fail closed"
            );
        }

        // Invalid/ambiguous or unsafe values must also fail closed.
        for bad in [
            "ready=0 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=maybe bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=0 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=maybe fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=0 pon_configured=1 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=0 compat_active=1 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=0 laser_allowed=1",
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0",
        ] {
            assert!(
                !parse_fttr_sysfs_status(bad).confirms_laser_allowed(),
                "invalid status must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn pon_abs_requires_identified_and_calibrated_bob() {
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
        let mut xcvr = crate::ux3326::Ux3326Transceiver::new(
            i2c.clone(),
            Some(crate::integration_tests::make_v2_cal()),
        )
        .with_sleep_enabled(false);
        let st = parse_fttr_sysfs_status(
            "ready=1 pon_abs=1 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1",
        );
        assert!(!st.confirms_laser_allowed());
        assert!(!st.confirms_laser_allowed_for(Some(&xcvr)));
        i2c.seed_chip_id(*b"NOT-BOB");
        assert!(xcvr.initialize(bus.as_ref(), false).is_err());
        assert!(!st.confirms_laser_allowed_for(Some(&xcvr)));

        // A lookalike can echo the lower-page coefficients without passing ID verification.
        let v2 = xcvr.calibration().unwrap().v2().unwrap();
        for (reg, byte) in v2.lower_a2.iter().enumerate() {
            i2c.seed_reg(reg as u8, *byte);
        }
        assert!(xcvr.probe_readonly(Some(bus.as_ref()), false).init_verified);
        assert!(!st.confirms_laser_allowed_for(Some(&xcvr)));

        let mut bob = calibrated_xcvr(&bus);
        assert!(st.confirms_laser_allowed_for(Some(&bob)));
        for bad in [
            FttrSysfsStatus { pon_abs: None, ..st },
            FttrSysfsStatus { bob_reset_n: Some(false), ..st },
            FttrSysfsStatus { tx_disable: Some(true), ..st },
            FttrSysfsStatus { laser_allowed: Some(false), ..st },
        ] {
            assert!(!bad.confirms_laser_allowed_for(Some(&bob)));
        }
        bob.assert_hw_reset_low(bus.as_ref()).unwrap();
        assert!(!st.confirms_laser_allowed_for(Some(&bob)));
    }

    #[test]
    fn p1_i2c_rdwr_count_validation_rejects_short_transfers() {
        assert!(validate_i2c_rdwr_rc(2, 2).is_ok());
        assert!(validate_i2c_rdwr_rc(1, 1).is_ok());
        assert!(validate_i2c_rdwr_rc(1, 2).is_err());
        assert!(validate_i2c_rdwr_rc(0, 2).is_err());
        assert!(validate_i2c_rdwr_rc(0, 1).is_err());
        assert!(validate_i2c_rdwr_rc(3, 2).is_err());
        assert!(validate_i2c_rdwr_rc(-1, 1).is_err());
    }

    #[test]
    fn p1_shutdown_propagates_errors_verifies_hw_and_rejects_bad_ports_and_all_ones() {
        let bus = Arc::new(InMemoryBus::new_zx279201());
        // Unsupported board port rejected immediately
        assert!(matches!(
            LaserSafetyGuard::arm(bus.clone(), 1, None, None),
            Err(OltError::InvalidArg(_))
        ));

        // All-ones SPI sentinel on TXDisable / indirect status must fail as Bus error
        let dead_bus = Arc::new(InMemoryBus::new_zx279201());
        dead_bus.seed_reg(top::REG_MINIOLT_TX_DIS, 0xffff_ffff);
        assert!(matches!(
            dead_bus.is_laser_disabled_hw(),
            Err(OltError::Bus(_))
        ));

        struct AllOnesStaBus {
            inner: Arc<InMemoryBus>,
            sta_addr: u32,
        }
        impl Zx279201Bus for AllOnesStaBus {
            fn read32(&self, spi_word_addr: u32) -> Result<u32> {
                if spi_word_addr == self.sta_addr {
                    return Ok(0xffff_ffff);
                }
                self.inner.read32(spi_word_addr)
            }
            fn write32(&self, spi_word_addr: u32, val: u32) -> Result<()> {
                self.inner.write32(spi_word_addr, val)
            }
            fn is_laser_allowed(&self) -> bool {
                self.inner.is_laser_allowed()
            }
        }
        let sta_bus = AllOnesStaBus {
            inner: Arc::new(InMemoryBus::new_zx279201()),
            sta_addr: IndirBase::GponGurx.sta_reg(0),
        };
        assert!(matches!(
            sta_bus.pon_indir_read(IndirBase::GponGurx, 0, gpon::SUB_GURX_TCONT_ENTRY, 0, 1),
            Err(OltError::Bus(_))
        ));
        assert!(matches!(
            sta_bus.pon_indir_write(IndirBase::GponGurx, 0, gpon::SUB_GURX_TCONT_ENTRY, 0, &[1]),
            Err(OltError::Bus(_))
        ));

        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_shutdown_err_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Unwritable fttr_ctrl (directory path) during disable=1 MUST propagate Err!
        let ctrl_file = dir.join("fttr_ctrl");
        let status_file = dir.join("fttr_status");
        let gem_file = dir.join("fttr_gem_list");
        fs::write(&ctrl_file, "tx_disable=1\n").unwrap();
        fs::write(
            &status_file,
            "ready=1 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
        )
        .unwrap();
        fs::write(&gem_file, "256 257\n").unwrap();

        let guard = LaserSafetyGuard::arm(
            bus.clone(),
            0,
            Some(ctrl_file.clone()),
            Some(gem_file.clone()),
        )
        .unwrap()
        .with_fttr_status_path(Some(status_file.clone()))
        .with_deactivate_ctrl_on_shutdown(true);
        // Clearing GEM list wrote "\n" (1 byte, invoking kernel store hook)
        assert_eq!(fs::read_to_string(&gem_file).unwrap(), "\n");

        // Replace fttr_ctrl with a directory so disable=1 write fails -> MUST propagate Err!
        fs::remove_file(&ctrl_file).unwrap();
        fs::create_dir(&ctrl_file).unwrap();
        assert!(guard.shutdown_safe_off().is_err());
        fs::write(&status_file, "ready=0 read_error=1\n").unwrap();
        assert!(!guard.read_sysfs_status().unwrap().unwrap().confirms_laser_off());
        assert!(guard.assert_laser_off().is_err());

        let mut xcvr = calibrated_xcvr(&bus);
        fs::write(&status_file, "pon_abs=0 bob_reset_n=1 tx_disable=1 laser_allowed=0").unwrap();
        let err = guard.request_laser_on(true, &mut xcvr).unwrap_err().to_string();
        assert!(err.contains("解锁内核激光控制节点失败"));
        assert!(err.contains("安全关光校验失败"));
        assert!(err.contains("写入关光控制节点失败"));
        assert!(!err.contains("已强制关光"));

        // 2. fttr_status still claiming laser active after assert_laser_off -> MUST return SafetyInterlock!
        fs::remove_dir(&ctrl_file).unwrap();
        fs::write(&ctrl_file, "tx_disable=1\n").unwrap();
        let guard2 = LaserSafetyGuard::arm(
            bus.clone(),
            0,
            Some(ctrl_file.clone()),
            None,
        )
        .unwrap()
        .with_fttr_status_path(Some(status_file.clone()));
        fs::write(
            &status_file,
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n",
        )
        .unwrap();
        assert!(matches!(
            guard2.assert_laser_off(),
            Err(OltError::SafetyInterlock(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
