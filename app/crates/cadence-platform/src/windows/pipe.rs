//! Named-pipe IPC endpoint for the SYSTEM service.
//!
//! * `PIPE_REJECT_REMOTE_CLIENTS` — local only.
//! * DACL: SYSTEM/Administrators full, interactive users read/write.
//! * `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance prevents another
//!   process from pre-creating ("squatting") the name. Clients additionally pin
//!   the service's Noise static key, so a squatter could not complete a handshake.

use crate::windows::keystore::SecurityDescriptor;
use crate::windows::{os_err, wide, OwnedHandle};
use crate::{PlatformError, Result};
use std::io::{Read, Write};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED};
use windows::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

pub struct PipeServer {
    name: Vec<u16>,
    sd: SecurityDescriptor,
    first: bool,
}

impl PipeServer {
    pub fn new(name: &str) -> Result<Self> {
        Ok(Self { name: wide(name), sd: SecurityDescriptor::from_sddl(PIPE_SDDL)?, first: true })
    }

    /// Create a pipe instance and block until a client connects.
    pub fn accept(&mut self) -> Result<PipeStream> {
        let sa = self.sd.attributes();
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if self.first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: valid name/attributes; handle owned by OwnedHandle.
        let h = unsafe {
            CreateNamedPipeW(
                PCWSTR(self.name.as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                Some(&sa),
            )
        };
        if h.is_invalid() {
            // SAFETY: reading thread-local last error.
            let e = unsafe { GetLastError() };
            return Err(PlatformError::Os(format!("CreateNamedPipeW failed: {e:?}")));
        }
        self.first = false;
        let handle = OwnedHandle(h);
        // SAFETY: synchronous connect on a fresh instance.
        if let Err(e) = unsafe { ConnectNamedPipe(handle.0, None) } {
            if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                return Err(os_err("ConnectNamedPipe", e));
            }
        }
        Ok(PipeStream { handle })
    }
}

pub struct PipeStream {
    handle: OwnedHandle,
}

impl PipeStream {
    pub fn client_pid(&self) -> Result<u32> {
        let mut pid = 0u32;
        // SAFETY: connected server-end handle.
        unsafe { GetNamedPipeClientProcessId(self.handle.0, &mut pid) }
            .map_err(|e| os_err("GetNamedPipeClientProcessId", e))?;
        Ok(pid)
    }

    /// Full image path of the connected client process.
    pub fn client_image(&self) -> Result<String> {
        let pid = self.client_pid()?;
        crate::windows::foreground::process_image_path(pid)
            .ok_or_else(|| PlatformError::Os(format!("cannot resolve image of pid {pid}")))
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut n = 0u32;
        // SAFETY: buffer valid for its length; synchronous handle.
        match unsafe { ReadFile(self.handle.0, Some(buf), Some(&mut n), None) } {
            Ok(()) => Ok(n as usize),
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => Ok(0),
            Err(e) => Err(std::io::Error::other(e)),
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut n = 0u32;
        // SAFETY: buffer valid for its length; synchronous handle.
        unsafe { WriteFile(self.handle.0, Some(buf), Some(&mut n), None) }.map_err(std::io::Error::other)?;
        Ok(n as usize)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        // SAFETY: server end of a connected pipe; handle closed by OwnedHandle afterwards.
        unsafe {
            let _ = FlushFileBuffers(self.handle.0);
            let _ = DisconnectNamedPipe(self.handle.0);
        }
    }
}
