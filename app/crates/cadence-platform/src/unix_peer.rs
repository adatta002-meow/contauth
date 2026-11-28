//! Peer credentials for Unix-domain-socket clients: UID and executable path.

use crate::{PlatformError, Result};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub uid: u32,
    pub pid: i32,
    pub exe: Option<String>,
}

#[cfg(target_os = "macos")]
pub fn peer_info(s: &UnixStream) -> Result<PeerInfo> {
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 2;
    let fd = s.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: valid socket fd and out-pointers.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: LOCAL_PEERPID writes a pid_t.
    let rc = unsafe { libc::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &mut pid as *mut _ as *mut libc::c_void, &mut len) };
    if rc != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: buffer of the documented maximum size.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    let exe = (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned());
    Ok(PeerInfo { uid, pid, exe })
}

#[cfg(not(target_os = "macos"))]
pub fn peer_info(s: &UnixStream) -> Result<PeerInfo> {
    let fd = s.as_raw_fd();
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED writes a ucred.
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len)
    };
    if rc != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let exe = std::fs::read_link(format!("/proc/{}/exe", cred.pid)).ok().map(|p| p.to_string_lossy().into_owned());
    Ok(PeerInfo { uid: cred.uid, pid: cred.pid, exe })
}
