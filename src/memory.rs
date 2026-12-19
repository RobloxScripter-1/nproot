use std::ffi::CString;

pub fn read_string(pid: u32, addr: u64) -> Option<String> {
    if addr == 0 {
        return None;
    }
    let path = CString::new(format!("/proc/{}/mem", pid)).ok()?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
    if fd < 0 {
        return None;
    }

    let mut buf = [0u8; 4096];
    let n = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut _, buf.len(), addr as i64) };
    unsafe { libc::close(fd) };
    if n <= 0 {
        return None;
    }

    let end = buf[..n as usize].iter().position(|&b| b == 0)?;
    String::from_utf8(buf[..end].to_vec()).ok()
}

/// Write a string into tracee memory at addr. Fails if the string + NUL
/// doesn't fit within `max_len` bytes (to avoid corrupting adjacent data).
pub fn write_string(pid: u32, addr: u64, s: &str, max_len: usize) -> bool {
    if s.len() + 1 > max_len {
        return false;
    }
    let path = match CString::new(format!("/proc/{}/mem", pid)) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return false;
    }

    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    let n = unsafe { libc::pwrite(fd, bytes.as_ptr() as *const _, bytes.len(), addr as i64) };
    unsafe { libc::close(fd) };
    n == bytes.len() as isize
}

/// Read raw bytes from tracee memory (for out buffers).
#[allow(dead_code)]
pub fn read_bytes(pid: u32, addr: u64, len: usize) -> Option<Vec<u8>> {
    let path = CString::new(format!("/proc/{}/mem", pid)).ok()?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let n = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut _, len, addr as i64) };
    unsafe { libc::close(fd) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

/// Write raw bytes into tracee memory.
#[allow(dead_code)]
pub fn write_bytes(pid: u32, addr: u64, data: &[u8]) -> bool {
    let path = match CString::new(format!("/proc/{}/mem", pid)) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return false;
    }
    let n = unsafe { libc::pwrite(fd, data.as_ptr() as *const _, data.len(), addr as i64) };
    unsafe { libc::close(fd) };
    n == data.len() as isize
}