//! Listening side of the IPC channel: Windows named pipe / Unix domain socket.

use std::io::{Read, Write};
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct PeerIdentity {
    pub exe: Option<String>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub uid: Option<u32>,
    pub pid: Option<u32>,
}

pub enum ServerStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Pipe(cadence_platform::windows::pipe::PipeStream),
}

impl Read for ServerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            ServerStream::Unix(s) => s.read(buf),
            #[cfg(windows)]
            ServerStream::Pipe(s) => s.read(buf),
        }
    }
}

impl Write for ServerStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            ServerStream::Unix(s) => s.write(buf),
            #[cfg(windows)]
            ServerStream::Pipe(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            ServerStream::Unix(s) => s.flush(),
            #[cfg(windows)]
            ServerStream::Pipe(s) => s.flush(),
        }
    }
}

pub type Handler = Arc<dyn Fn(ServerStream, PeerIdentity) + Send + Sync>;

/// Accept connections forever, one thread per client.
#[cfg(unix)]
pub fn serve(handler: Handler) -> std::io::Result<()> {
    use cadence_core::ipc::protocol::SOCKET_PATH;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let _ = std::fs::remove_file(SOCKET_PATH);
    let listener = UnixListener::bind(SOCKET_PATH)?;
    // Connectable by the console user's agent/UI; authorisation happens per peer.
    std::fs::set_permissions(SOCKET_PATH, std::fs::Permissions::from_mode(0o666))?;
    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                let peer = cadence_platform::unix_peer::peer_info(&s)
                    .map(|p| PeerIdentity { exe: p.exe, uid: Some(p.uid), pid: Some(p.pid as u32) })
                    .unwrap_or_default();
                let h = handler.clone();
                std::thread::Builder::new().name("cadence-ipc-conn".into()).spawn(move || h(ServerStream::Unix(s), peer))?;
            }
            Err(e) => tracing::warn!("accept: {e}"),
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn serve(handler: Handler) -> std::io::Result<()> {
    use cadence_core::ipc::protocol::PIPE_NAME;
    use cadence_platform::windows::pipe::PipeServer;
    let mut server = PipeServer::new(PIPE_NAME).map_err(std::io::Error::other)?;
    loop {
        match server.accept() {
            Ok(p) => {
                let peer = PeerIdentity { exe: p.client_image().ok(), uid: None, pid: p.client_pid().ok() };
                let h = handler.clone();
                std::thread::Builder::new().name("cadence-ipc-conn".into()).spawn(move || h(ServerStream::Pipe(p), peer))?;
            }
            Err(e) => {
                tracing::warn!("pipe accept: {e}");
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
}
