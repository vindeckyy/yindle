//! Terminal line settings and modem control for serial ports
//! (`tcgetattr`/`tcsetattr` + DTR/DSR modem control ioctls).

use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Mutex;

/// Terminal line settings for serial ports (`tcgetattr`/`tcsetattr`) —
/// owned copy of `libc::termios` with named setters so callers stay
/// `unsafe`-free.
#[derive(Clone)]
pub struct Termios {
    raw: libc::termios,
    dtrdsr: bool,
}

fn tcdrain_retry(fd: RawFd) -> io::Result<()> {
    loop {
        // SAFETY: `fd` may be any fd; `tcdrain` fails harmlessly with `EBADF`/`ENOTTY`.
        if unsafe { libc::tcdrain(fd) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

pub(crate) fn tcsetattr_retry(fd: RawFd, raw: &libc::termios) -> io::Result<()> {
    loop {
        // SAFETY: `raw` is a valid `libc::termios`; `fd` may be any fd.
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, raw) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

impl Termios {
    /// `tcgetattr(fd)` → the current settings, `None` on error.
    #[must_use]
    pub fn get(fd: RawFd) -> Option<Self> {
        // SAFETY: `termios` is a POD; all-zero is valid before `tcgetattr` fills it.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `t` is a valid out-param; `fd` may be any fd (fails harmlessly).
        if unsafe { libc::tcgetattr(fd, &raw mut t) } == 0 {
            Some(Self {
                raw: t,
                dtrdsr: false,
            })
        } else {
            None
        }
    }

    /// `tcdrain` (retrying `EINTR`) + `tcsetattr(fd, TCSADRAIN, self)` — apply
    /// after draining. When `dtrdsr` flow control was requested via
    /// [`Self::set_flow`], also asserts DTR via `TIOCMBIS` (best-effort on
    /// devices without modem lines).
    #[must_use]
    pub fn set(&self, fd: RawFd) -> bool {
        let ok = tcdrain_retry(fd).is_ok() && tcsetattr_retry(fd, &self.raw).is_ok();
        if ok && self.dtrdsr {
            let _ = Self::set_dtr(fd, true);
        }
        ok
    }

    /// Configure raw binary mode (`cfmakeraw` + `CLOCAL | CREAD`, also
    /// explicitly clearing `IXOFF | IXANY`, `ONLCR`, and `ECHOE`) so binary
    /// print streams (PCL, ESC/P, ZPL, raster, PostScript) pass unmodified
    /// without `OPOST`/`ONLCR` newline expansion, canonical line buffering,
    /// flow-control restarts, or echoing (BUG-BINS-08 / BUG-43).
    pub fn set_raw(&mut self) {
        // SAFETY: `&mut self.raw` is a valid initialized `libc::termios`.
        unsafe {
            libc::cfmakeraw(&raw mut self.raw);
        }
        self.raw.c_iflag &= !(libc::IXOFF | libc::IXANY);
        self.raw.c_oflag &= !libc::ONLCR;
        self.raw.c_lflag &= !libc::ECHOE;
        self.raw.c_cflag |= libc::CLOCAL | libc::CREAD;
    }

    /// Map a numeric baud rate to a `B*` constant; `None` if unsupported.
    #[must_use]
    pub fn baud(rate: u32) -> Option<libc::speed_t> {
        Some(match rate {
            50 => libc::B50,
            75 => libc::B75,
            110 => libc::B110,
            134 => libc::B134,
            150 => libc::B150,
            200 => libc::B200,
            300 => libc::B300,
            600 => libc::B600,
            1200 => libc::B1200,
            1800 => libc::B1800,
            2400 => libc::B2400,
            4800 => libc::B4800,
            9600 => libc::B9600,
            19200 => libc::B19200,
            38_400 => libc::B38400,
            57_600 => libc::B57600,
            115_200 => libc::B115200,
            230_400 => libc::B230400,
            _ => return None,
        })
    }

    /// `cfsetispeed`/`cfsetospeed` for a `B*` constant, returning `true` only
    /// if both calls succeed (BUG-BINS-25).
    ///
    /// See [`Self::try_set_baud`] for an [`io::Result`] variant carrying the
    /// exact OS error.
    pub fn set_baud(&mut self, speed: libc::speed_t) -> bool {
        self.try_set_baud(speed).is_ok()
    }

    /// `cfsetispeed`/`cfsetospeed` for a `B*` constant, propagating OS errors
    /// (BUG-BINS-25).
    pub fn try_set_baud(&mut self, speed: libc::speed_t) -> io::Result<()> {
        // SAFETY: `&mut self.raw` is a valid termios to update.
        if unsafe { libc::cfsetispeed(&raw mut self.raw, speed) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `&mut self.raw` is a valid termios to update.
        if unsafe { libc::cfsetospeed(&raw mut self.raw, speed) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Parity: `none`/`odd`/`even`/`space`/`mark`.
    pub fn set_parity(&mut self, parity: &str) {
        self.raw.c_iflag &= !(libc::ISTRIP | libc::IGNPAR | libc::INPCK | libc::PARMRK);
        #[cfg(target_os = "linux")]
        {
            self.raw.c_cflag &= !libc::CMSPAR;
        }
        match parity {
            "odd" => self.raw.c_cflag |= libc::PARENB | libc::PARODD,
            "even" => self.raw.c_cflag = (self.raw.c_cflag | libc::PARENB) & !libc::PARODD,
            "space" => {
                #[cfg(target_os = "linux")]
                {
                    self.raw.c_cflag |= libc::PARENB | libc::CMSPAR;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    self.raw.c_cflag |= libc::PARENB;
                }
                self.raw.c_cflag &= !libc::PARODD;
            }
            "mark" => {
                #[cfg(target_os = "linux")]
                {
                    self.raw.c_cflag |= libc::PARENB | libc::CMSPAR | libc::PARODD;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    self.raw.c_cflag |= libc::PARENB | libc::PARODD;
                }
            }
            _ => self.raw.c_cflag &= !libc::PARENB,
        }
    }

    /// Character size 5–8 bits (`CS5`…`CS8`); other values default to 8 bits.
    pub fn set_bits(&mut self, bits: &str) {
        self.raw.c_cflag &= !libc::CSIZE;
        self.raw.c_cflag |= match bits {
            "5" => libc::CS5,
            "6" => libc::CS6,
            "7" => libc::CS7,
            _ => libc::CS8,
        };
    }

    /// Stop bits: `"2"` enables `CSTOPB` (2 stop bits); `"1"` (or other values)
    /// clears `CSTOPB` (1 stop bit) (BUG-BINS-25).
    pub fn set_stop_bits(&mut self, stop: &str) {
        if stop == "2" {
            self.raw.c_cflag |= libc::CSTOPB;
        } else {
            self.raw.c_cflag &= !libc::CSTOPB;
        }
    }

    /// Flow control: `none`/`soft`(xon/xoff)/`hard`(rtscts)/`dtrdsr`.
    /// Always clears `IXANY` so stray input bytes cannot prematurely restart
    /// XOFF-paused output (BUG-BINS-25).
    pub fn set_flow(&mut self, flow: &str) {
        self.dtrdsr = false;
        self.raw.c_iflag &= !libc::IXANY;
        match flow {
            "soft" | "xon" => {
                self.raw.c_iflag |= libc::IXON | libc::IXOFF;
                self.raw.c_cflag &= !libc::CRTSCTS;
            }
            "hard" | "rtscts" => {
                self.raw.c_iflag &= !(libc::IXON | libc::IXOFF);
                self.raw.c_cflag |= libc::CRTSCTS;
            }
            "dtrdsr" => {
                self.raw.c_iflag &= !(libc::IXON | libc::IXOFF);
                self.raw.c_cflag &= !libc::CRTSCTS;
                self.dtrdsr = true;
            }
            _ => {
                self.raw.c_iflag &= !(libc::IXON | libc::IXOFF);
                self.raw.c_cflag &= !libc::CRTSCTS;
            }
        }
    }

    /// Returns `true` if `dtrdsr` flow control was configured on this `Termios`.
    #[must_use]
    pub const fn is_dtrdsr(&self) -> bool {
        self.dtrdsr
    }

    /// Read current modem status bits (`TIOCMGET`).
    #[must_use]
    pub fn get_modem_bits(fd: RawFd) -> Option<u32> {
        let mut bits: libc::c_int = 0;
        // SAFETY: `TIOCMGET` writes an `int` modem status bitmask into `bits`.
        if unsafe { libc::ioctl(fd, libc::TIOCMGET, &raw mut bits) } == 0 {
            u32::try_from(bits).ok()
        } else {
            None
        }
    }

    /// Assert (`on == true`) or clear (`on == false`) the DTR modem control line
    /// (`TIOCMBIS` / `TIOCMBIC` with `TIOCM_DTR`).
    #[must_use]
    pub fn set_dtr(fd: RawFd, on: bool) -> bool {
        let bit: libc::c_int = libc::TIOCM_DTR;
        let req = if on { libc::TIOCMBIS } else { libc::TIOCMBIC };
        // SAFETY: `TIOCMBIS`/`TIOCMBIC` reads an `int` bitmask from `&bit`.
        unsafe { libc::ioctl(fd, req, &raw const bit) == 0 }
    }

    /// Returns `true` when the DSR modem line (`TIOCM_DSR`) is asserted on `fd`.
    /// Returns `None` if modem control ioctls are unsupported on `fd`.
    #[must_use]
    pub fn is_dsr_ready(fd: RawFd) -> Option<bool> {
        let bits = Self::get_modem_bits(fd)?;
        let dsr = u32::try_from(libc::TIOCM_DSR).ok()?;
        Some((bits & dsr) != 0)
    }

    /// `tcdrain(fd)` — wait for pending output to flush, retrying on `EINTR`
    /// (BUG-BINS-25).
    pub fn drain(fd: RawFd) {
        let _ = tcdrain_retry(fd);
    }

    /// `tcdrain(fd)` returning `io::Result<()>`, retrying on `EINTR` (BUG-BINS-25).
    pub fn try_drain(fd: RawFd) -> io::Result<()> {
        tcdrain_retry(fd)
    }

    #[cfg(test)]
    pub(crate) const fn raw_ref(&self) -> &libc::termios {
        &self.raw
    }

    #[cfg(test)]
    pub(crate) const fn zeroed_for_test() -> Self {
        Self {
            // SAFETY: `libc::termios` is a plain POD struct.
            raw: unsafe { std::mem::zeroed() },
            dtrdsr: false,
        }
    }

    #[cfg(test)]
    pub(crate) const fn raw_flags(
        &self,
    ) -> (
        libc::tcflag_t,
        libc::tcflag_t,
        libc::tcflag_t,
        libc::tcflag_t,
    ) {
        (
            self.raw.c_iflag,
            self.raw.c_oflag,
            self.raw.c_cflag,
            self.raw.c_lflag,
        )
    }

    #[cfg(test)]
    pub(crate) fn set_iflag_bits_for_test(&mut self, bits: libc::tcflag_t) {
        self.raw.c_iflag |= bits;
    }

    #[cfg(test)]
    pub(crate) fn set_oflag_lflag_bits_for_test(
        &mut self,
        oflag: libc::tcflag_t,
        lflag: libc::tcflag_t,
    ) {
        self.raw.c_oflag |= oflag;
        self.raw.c_lflag |= lflag;
    }
}

static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

/// Open a POSIX pseudo-terminal `(master, slave, slave_path)` pair with
/// `O_NOCTTY | O_CLOEXEC`.
///
/// Uses `posix_openpt`, `grantpt`, `unlockpt`, `ptsname` (serialized by an
/// internal mutex), and [`crate::fs::open_char_device_noctty`] so callers stay
/// `unsafe`-free across Linux and macOS/BSD.
pub fn open_pty_pair() -> io::Result<(File, File, PathBuf)> {
    let (master, slave_path) = {
        let _guard = PTSNAME_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: `posix_openpt` opens a new PTY master fd with plain integer flags.
        let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if master_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `master_raw` is a newly opened valid PTY master fd.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let fd = master.as_raw_fd();
        if !crate::systemd::set_cloexec(fd) {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid PTY master fd for `grantpt`/`unlockpt`.
        if unsafe { libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 } {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is an unlocked PTY master fd and `PTSNAME_LOCK`
        // serializes access to `ptsname`'s static buffer and devfs cloning.
        let ptr = unsafe { libc::ptsname(fd) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ptsname` returned a valid NUL-terminated slave device path.
        let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
        (master, PathBuf::from(OsStr::from_bytes(bytes)))
    };
    let slave = crate::fs::open_char_device_noctty(&slave_path, true)?;
    Ok((File::from(master), slave, slave_path))
}
