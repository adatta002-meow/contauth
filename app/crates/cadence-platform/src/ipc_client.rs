//! Client side of the encrypted IPC channel, shared by the agent and the Tauri UI.

use crate::state_dir;
use cadence_core::ipc::protocol::{ClientMsg, Role, ServerMsg, PROTOCOL_VERSION};
use cadence_core::ipc::transport::SecureChannel;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
pub type ClientStream = std::fs::File;
#[cfg(unix)]
pub type ClientStream = std::os::unix::net::UnixStream;

pub type Client = SecureChannel<ClientStream>;

/// Where the service publishes its Noise static public key (admin-writable, world-readable).
pub fn public_key_path() -> PathBuf {
    state_dir().join("service.pub")
}

fn open_stream() -> Result<ClientStream, String> {
    #[cfg(windows)]
    {
        use cadence_core::ipc::protocol::PIPE_NAME;
        const ERROR_PIPE_BUSY: i32 = 231;
        for _ in 0..40 {
            match std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                Ok(f) => return Ok(f),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(format!("connecting to {PIPE_NAME}: {e}")),
            }
        }
        Err("service pipe busy".into())
    }
    #[cfg(unix)]
    {
        use cadence_core::ipc::protocol::SOCKET_PATH;
        let s = std::os::unix::net::UnixStream::connect(SOCKET_PATH).map_err(|e| format!("connecting to {SOCKET_PATH}: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        Ok(s)
    }
}

/// Connect, complete the Noise handshake against the pinned service key and say hello.
pub fn connect(role: Role) -> Result<Client, String> {
    let pk = std::fs::read(public_key_path()).map_err(|e| format!("reading service public key: {e}"))?;
    if pk.len() != 32 {
        return Err("service public key has wrong length".into());
    }
    let stream = open_stream()?;
    let mut ch = SecureChannel::connect(stream, &pk).map_err(|e| format!("handshake: {e}"))?;
    match ch.call::<_, ServerMsg>(&ClientMsg::Hello { role, protocol: PROTOCOL_VERSION }) {
        Ok(ServerMsg::Welcome { protocol }) if protocol == PROTOCOL_VERSION => Ok(ch),
        Ok(ServerMsg::Welcome { protocol }) => Err(format!("protocol mismatch: service {protocol}, client {PROTOCOL_VERSION}")),
        Ok(ServerMsg::Error { message }) => Err(message),
        Ok(other) => Err(format!("unexpected hello reply: {other:?}")),
        Err(e) => Err(format!("hello: {e}")),
    }
}
