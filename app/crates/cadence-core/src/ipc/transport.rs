//! Encrypted local channel: Noise_NK_25519_ChaChaPoly_BLAKE2s over any
//! `Read + Write` byte stream (Unix domain socket / Windows named pipe).
//!
//! NK = the client knows (pins) the service's static public key, which the
//! service writes to an admin-only-writable location at install time. The
//! client side is authenticated separately by the OS (peer UID / process image
//! check in the daemon), since unprivileged clients have no secret to prove.

use serde::{de::DeserializeOwned, Serialize};
use snow::{Builder, HandshakeState, TransportState};
use std::io::{Read, Write};
use thiserror::Error;
use zeroize::Zeroizing;

pub const NOISE_PARAMS: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
const MAX_FRAME: usize = 65535;
const TAG: usize = 16;
const MAX_CHUNK: usize = MAX_FRAME - TAG;
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ChannelError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("serialisation: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("protocol: {0}")]
    Protocol(String),
}

pub struct StaticKeypair {
    pub private: Zeroizing<Vec<u8>>,
    pub public: Vec<u8>,
}

pub fn generate_static_keypair() -> Result<StaticKeypair, ChannelError> {
    let kp = Builder::new(NOISE_PARAMS.parse()?).generate_keypair()?;
    Ok(StaticKeypair { private: Zeroizing::new(kp.private.to_vec()), public: kp.public.to_vec() })
}

fn write_frame<S: Write>(s: &mut S, data: &[u8]) -> Result<(), ChannelError> {
    if data.len() > MAX_FRAME {
        return Err(ChannelError::Protocol("frame too large".into()));
    }
    let mut buf = Vec::with_capacity(2 + data.len());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    s.write_all(&buf)?;
    s.flush()?;
    Ok(())
}

fn read_frame<S: Read>(s: &mut S, buf: &mut Vec<u8>) -> Result<(), ChannelError> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let n = u16::from_be_bytes(len) as usize;
    buf.resize(n, 0);
    s.read_exact(buf)?;
    Ok(())
}

pub struct SecureChannel<S> {
    stream: S,
    noise: TransportState,
    rbuf: Vec<u8>,
    pbuf: Vec<u8>,
}

impl<S: Read + Write> SecureChannel<S> {
    /// Client side (initiator). `server_public` is the pinned service key.
    pub fn connect(mut stream: S, server_public: &[u8]) -> Result<Self, ChannelError> {
        let mut hs: HandshakeState =
            Builder::new(NOISE_PARAMS.parse()?).remote_public_key(server_public)?.build_initiator()?;
        let mut out = vec![0u8; MAX_FRAME];
        let n = hs.write_message(&[], &mut out)?;
        write_frame(&mut stream, &out[..n])?;
        let mut inb = Vec::new();
        read_frame(&mut stream, &mut inb)?;
        let mut payload = vec![0u8; MAX_FRAME];
        hs.read_message(&inb, &mut payload)?;
        let noise = hs.into_transport_mode()?;
        Ok(Self { stream, noise, rbuf: Vec::new(), pbuf: vec![0u8; MAX_FRAME] })
    }

    /// Server side (responder).
    pub fn accept(mut stream: S, server_private: &[u8]) -> Result<Self, ChannelError> {
        let mut hs: HandshakeState =
            Builder::new(NOISE_PARAMS.parse()?).local_private_key(server_private)?.build_responder()?;
        let mut inb = Vec::new();
        read_frame(&mut stream, &mut inb)?;
        let mut payload = vec![0u8; MAX_FRAME];
        hs.read_message(&inb, &mut payload)?;
        let mut out = vec![0u8; MAX_FRAME];
        let n = hs.write_message(&[], &mut out)?;
        write_frame(&mut stream, &out[..n])?;
        let noise = hs.into_transport_mode()?;
        Ok(Self { stream, noise, rbuf: Vec::new(), pbuf: vec![0u8; MAX_FRAME] })
    }

    fn send_bytes(&mut self, data: &[u8]) -> Result<(), ChannelError> {
        if data.len() > MAX_MESSAGE {
            return Err(ChannelError::Protocol("message too large".into()));
        }
        let mut out = vec![0u8; MAX_FRAME];
        let n = self.noise.write_message(&(data.len() as u32).to_be_bytes(), &mut out)?;
        write_frame(&mut self.stream, &out[..n])?;
        for chunk in data.chunks(MAX_CHUNK) {
            let n = self.noise.write_message(chunk, &mut out)?;
            write_frame(&mut self.stream, &out[..n])?;
        }
        Ok(())
    }

    fn recv_bytes(&mut self) -> Result<Vec<u8>, ChannelError> {
        read_frame(&mut self.stream, &mut self.rbuf)?;
        let n = self.noise.read_message(&self.rbuf, &mut self.pbuf)?;
        if n != 4 {
            return Err(ChannelError::Protocol("bad length header".into()));
        }
        let total = u32::from_be_bytes([self.pbuf[0], self.pbuf[1], self.pbuf[2], self.pbuf[3]]) as usize;
        if total > MAX_MESSAGE {
            return Err(ChannelError::Protocol("message too large".into()));
        }
        let mut msg = Vec::with_capacity(total);
        while msg.len() < total {
            read_frame(&mut self.stream, &mut self.rbuf)?;
            let n = self.noise.read_message(&self.rbuf, &mut self.pbuf)?;
            msg.extend_from_slice(&self.pbuf[..n]);
        }
        if msg.len() != total {
            return Err(ChannelError::Protocol("length mismatch".into()));
        }
        Ok(msg)
    }

    pub fn send<T: Serialize>(&mut self, msg: &T) -> Result<(), ChannelError> {
        let bytes = Zeroizing::new(serde_json::to_vec(msg)?);
        self.send_bytes(&bytes)
    }

    pub fn recv<T: DeserializeOwned>(&mut self) -> Result<T, ChannelError> {
        let bytes = Zeroizing::new(self.recv_bytes()?);
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Send a request and wait for its response.
    pub fn call<Req: Serialize, Resp: DeserializeOwned>(&mut self, req: &Req) -> Result<Resp, ChannelError> {
        self.send(req)?;
        self.recv()
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ipc::protocol::{ClientMsg, Role, ServerMsg};
    use std::os::unix::net::UnixStream;

    #[test]
    fn handshake_and_large_messages() {
        let kp = generate_static_keypair().unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        let private = kp.private.clone();
        let srv = std::thread::spawn(move || {
            let mut ch = SecureChannel::accept(b, &private).unwrap();
            let m: ClientMsg = ch.recv().unwrap();
            assert!(matches!(m, ClientMsg::Hello { role: Role::Ui, .. }));
            let big = "x".repeat(200_000);
            ch.send(&ServerMsg::Ok { message: big }).unwrap();
        });
        let mut cli = SecureChannel::connect(a, &kp.public).unwrap();
        let r: ServerMsg = cli.call(&ClientMsg::Hello { role: Role::Ui, protocol: 1 }).unwrap();
        match r {
            ServerMsg::Ok { message } => assert_eq!(message.len(), 200_000),
            other => panic!("{other:?}"),
        }
        srv.join().unwrap();
    }

    #[test]
    fn wrong_server_key_fails() {
        let kp = generate_static_keypair().unwrap();
        let other = generate_static_keypair().unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        let private = kp.private.clone();
        let srv = std::thread::spawn(move || SecureChannel::accept(b, &private).is_err());
        let res = SecureChannel::connect(a, &other.public);
        // Responder cannot decrypt msg1 (es with the wrong static) and aborts.
        assert!(srv.join().unwrap());
        assert!(res.is_err());
    }
}
