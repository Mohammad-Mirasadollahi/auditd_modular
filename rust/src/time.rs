//! Local time formatting and sleeping.


/// Local time as strftime(fmt), like Python's time.strftime.
pub fn strftime(fmt: &str, t: i64) -> String {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let tt: libc::time_t = t as libc::time_t;
    unsafe { libc::localtime_r(&tt, &mut tm) };
    let cfmt = std::ffi::CString::new(fmt).unwrap();
    let mut buf = [0u8; 128];
    let n = unsafe { libc::strftime(buf.as_mut_ptr() as *mut libc::c_char, buf.len(), cfmt.as_ptr(), &tm) };
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub fn now_s() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Sleep that returns early when a stop signal arrives.
pub fn sleep_s(s: f64) {
    let ts = libc::timespec { tv_sec: s as libc::time_t, tv_nsec: ((s.fract()) * 1e9) as libc::c_long };
    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
}
