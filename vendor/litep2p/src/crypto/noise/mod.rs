// Copyright 2019 Parity Technologies (UK) Ltd.
// Copyright 2023 litep2p developers
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! Noise handshake and transport implementations.

use crate::{
    config::Role,
    // QUANTUM VAULT PATCH: the local identity is ML-DSA-87.
    crypto::{
        mldsa::{IdentityRole, Keypair},
        PublicKey,
    },
    error::{NegotiationError, ParseError},
    PeerId,
};

use bytes::{Buf, Bytes, BytesMut};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use prost::Message;
use snow::{Builder, HandshakeState, TransportState};

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
};

mod protocol;
mod x25519_spec;

mod handshake_schema {
    include!(concat!(env!("OUT_DIR"), "/noise.rs"));
}

/// Noise parameters.
///
/// QUANTUM VAULT PATCH: `Noise_XXhfs_25519+QvKem768h_ChaChaPoly_SHA256`: X25519 plus the
/// composite ML-KEM-768 + HQC-3 KEM of `qv-pq-p2p`. Peers speaking libp2p's
/// `Noise_XX_25519_ChaChaPoly_SHA256` fail at the first message.
const NOISE_PARAMETERS: &str = qv_pq_p2p::NOISE_PARAMS;

/// Maximum Noise message size.
const MAX_NOISE_MSG_LEN: usize = 65536;

/// Space given to the encryption buffer to hold key material.
const NOISE_EXTRA_ENCRYPT_SPACE: usize = 16;

/// Max read ahead factor for the noise socket.
///
/// Specifies how many multiples of `MAX_NOISE_MESSAGE_LEN` are read from the socket
/// using one call to `poll_read()`.
pub(crate) const MAX_READ_AHEAD_FACTOR: usize = 5;

/// Maximum write buffer size.
pub(crate) const MAX_WRITE_BUFFER_SIZE: usize = 2;

/// Max. length for Noise protocol message payloads.
pub const MAX_FRAME_LEN: usize = MAX_NOISE_MSG_LEN - NOISE_EXTRA_ENCRYPT_SPACE;

/// Logging target for the file.
const LOG_TARGET: &str = "litep2p::crypto::noise";

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum NoiseState {
    Handshake(HandshakeState),
    Transport(TransportState),
}

pub struct NoiseContext {
    keypair: snow::Keypair,
    noise: NoiseState,
    role: Role,
    pub payload: Vec<u8>,
}

impl fmt::Debug for NoiseContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseContext")
            .field("public", &self.noise)
            .field("payload", &self.payload)
            .field("role", &self.role)
            .finish()
    }
}

impl NoiseContext {
    /// Assemble Noise payload and return [`NoiseContext`].
    ///
    /// QUANTUM VAULT PATCH: the handshake payloads no longer carry the identity: signing the
    /// static X25519 key is not enough against a quantum attacker (who can recover its secret
    /// and replay an old payload). The identity is exchanged after the handshake, signed over
    /// the final handshake hash; see [`handshake`] and `docs/design/M2-pq-p2p.md` §4.2.
    fn assemble(
        noise: snow::HandshakeState,
        keypair: snow::Keypair,
        role: Role,
    ) -> Result<Self, NegotiationError> {
        let mut payload = Vec::new();
        handshake_schema::NoiseHandshakePayload::default()
            .encode(&mut payload)
            .map_err(ParseError::from)?;

        Ok(Self {
            noise: NoiseState::Handshake(noise),
            keypair,
            payload,
            role,
        })
    }

    pub fn new(role: Role) -> Result<Self, NegotiationError> {
        tracing::trace!(target: LOG_TARGET, ?role, "create new noise configuration");

        let builder: Builder<'_> = Builder::with_resolver(
            NOISE_PARAMETERS.parse().expect("qed; Valid noise pattern"),
            Box::new(protocol::Resolver),
        );

        let dh_keypair = builder.generate_keypair()?;
        let static_key = &dh_keypair.private;

        // QUANTUM VAULT PATCH: the wire version is bound into the handshake hash.
        let builder = builder.local_private_key(static_key).prologue(qv_pq_p2p::PROTOCOL_VERSION);
        let noise = match role {
            Role::Dialer => builder.build_initiator()?,
            Role::Listener => builder.build_responder()?,
        };

        Self::assemble(noise, dh_keypair, role)
    }

    /// Create new [`NoiseContext`] with prologue.
    ///
    /// QUANTUM VAULT PATCH: WebRTC is disabled (DTLS uses classical ECDHE); the WebRTC Noise
    /// handshake is refused instead of running with a classical identity signature.
    #[cfg(feature = "webrtc")]
    pub fn with_prologue(_id_keys: &Keypair, _prologue: Vec<u8>) -> Result<Self, NegotiationError> {
        tracing::warn!(target: LOG_TARGET, "WebRTC Noise handshake refused: not post-quantum");
        Err(NegotiationError::StateMismatch)
    }

    /// QUANTUM VAULT PATCH: WebRTC is disabled, see [`NoiseContext::with_prologue`].
    #[cfg(feature = "webrtc")]
    pub fn get_remote_peer_id(&mut self, _reply: &[u8]) -> Result<PeerId, NegotiationError> {
        Err(NegotiationError::StateMismatch)
    }

    /// Get first message.
    ///
    /// Listener only sends one message (the payload)
    pub fn first_message(&mut self, role: Role) -> Result<Vec<u8>, NegotiationError> {
        match role {
            Role::Dialer => {
                tracing::trace!(target: LOG_TARGET, "get noise dialer first message");

                let NoiseState::Handshake(ref mut noise) = self.noise else {
                    tracing::error!(target: LOG_TARGET, "invalid state to read the first handshake message");
                    debug_assert!(false);
                    return Err(NegotiationError::StateMismatch);
                };

                // QUANTUM VAULT PATCH: the first message carries the KEM public key (5.7 KB).
                let mut buffer = vec![0u8; MAX_NOISE_MSG_LEN];
                let nwritten = noise.write_message(&[], &mut buffer)?;
                buffer.truncate(nwritten);

                let size = nwritten as u16;
                let mut size = size.to_be_bytes().to_vec();
                size.append(&mut buffer);

                Ok(size)
            }
            Role::Listener => self.second_message(),
        }
    }

    /// Get second message.
    ///
    /// Only the dialer sends the second message.
    pub fn second_message(&mut self) -> Result<Vec<u8>, NegotiationError> {
        tracing::trace!(target: LOG_TARGET, "get noise paylod message");

        let NoiseState::Handshake(ref mut noise) = self.noise else {
            tracing::error!(target: LOG_TARGET, "invalid state to read the first handshake message");
            debug_assert!(false);
            return Err(NegotiationError::StateMismatch);
        };

        // QUANTUM VAULT PATCH: the responder's message carries the KEM ciphertext (10 KB).
        let mut buffer = vec![0u8; MAX_NOISE_MSG_LEN];
        let nwritten = noise.write_message(&self.payload, &mut buffer)?;
        buffer.truncate(nwritten);

        let size = nwritten as u16;
        let mut size = size.to_be_bytes().to_vec();
        size.append(&mut buffer);

        Ok(size)
    }

    /// Read handshake message.
    async fn read_handshake_message<T: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        io: &mut T,
    ) -> Result<Bytes, NegotiationError> {
        let mut size = BytesMut::zeroed(2);
        io.read_exact(&mut size).await?;
        let size = size.get_u16();

        let mut message = BytesMut::zeroed(size as usize);
        io.read_exact(&mut message).await?;

        // TODO: https://github.com/paritytech/litep2p/issues/332 use correct overhead.
        let mut out = BytesMut::new();
        out.resize(message.len() + 200, 0u8);

        let NoiseState::Handshake(ref mut noise) = self.noise else {
            tracing::error!(target: LOG_TARGET, "invalid state to read handshake message");
            debug_assert!(false);
            return Err(NegotiationError::StateMismatch);
        };

        let nread = noise.read_message(&message, &mut out)?;
        out.truncate(nread);

        Ok(out.freeze())
    }

    fn read_message(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, snow::Error> {
        match self.noise {
            NoiseState::Handshake(ref mut noise) => noise.read_message(message, out),
            NoiseState::Transport(ref mut noise) => noise.read_message(message, out),
        }
    }

    fn write_message(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, snow::Error> {
        match self.noise {
            NoiseState::Handshake(ref mut noise) => noise.write_message(message, out),
            NoiseState::Transport(ref mut noise) => noise.write_message(message, out),
        }
    }

    /// QUANTUM VAULT PATCH: the final handshake hash, which the identity frames sign.
    fn handshake_hash(&self) -> Result<Vec<u8>, NegotiationError> {
        let NoiseState::Handshake(ref noise) = self.noise else {
            return Err(NegotiationError::StateMismatch);
        };
        Ok(noise.get_handshake_hash().to_vec())
    }

    /// QUANTUM VAULT PATCH: send one transport frame (`u16` length ‖ ciphertext), the same
    /// framing as [`NoiseSocket`], before the socket takes over the transport state.
    async fn write_transport_frame<T: AsyncWrite + Unpin>(
        &mut self,
        io: &mut T,
        plaintext: &[u8],
    ) -> Result<(), NegotiationError> {
        let mut out = vec![0u8; plaintext.len() + NOISE_EXTRA_ENCRYPT_SPACE];
        let n = self.write_message(plaintext, &mut out)?;
        let len = u16::try_from(n).map_err(|_| NegotiationError::StateMismatch)?;
        io.write_all(&len.to_be_bytes()).await?;
        io.write_all(&out[..n]).await?;
        io.flush().await?;
        Ok(())
    }

    /// QUANTUM VAULT PATCH: read one transport frame, see [`Self::write_transport_frame`].
    async fn read_transport_frame<T: AsyncRead + Unpin>(
        &mut self,
        io: &mut T,
    ) -> Result<Vec<u8>, NegotiationError> {
        let mut len = [0u8; 2];
        io.read_exact(&mut len).await?;
        let mut message = vec![0u8; u16::from_be_bytes(len) as usize];
        io.read_exact(&mut message).await?;
        let mut out = vec![0u8; message.len()];
        let n = self.read_message(&message, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    #[allow(dead_code)]
    fn get_handshake_dh_remote_pubkey(&self) -> Result<&[u8], NegotiationError> {
        let NoiseState::Handshake(ref noise) = self.noise else {
            tracing::error!(target: LOG_TARGET, "invalid state to get remote public key");
            return Err(NegotiationError::StateMismatch);
        };

        let Some(dh_remote_pubkey) = noise.get_remote_static() else {
            tracing::error!(target: LOG_TARGET, "expected remote public key at the end of XX session");
            return Err(NegotiationError::IoError(std::io::ErrorKind::InvalidData));
        };

        Ok(dh_remote_pubkey)
    }

    /// Convert Noise into transport mode.
    fn into_transport(self) -> Result<NoiseContext, NegotiationError> {
        let transport = match self.noise {
            NoiseState::Handshake(noise) => noise.into_transport_mode()?,
            NoiseState::Transport(_) => return Err(NegotiationError::StateMismatch),
        };

        Ok(NoiseContext {
            keypair: self.keypair,
            payload: self.payload,
            role: self.role,
            noise: NoiseState::Transport(transport),
        })
    }
}

enum ReadState {
    ReadData {
        max_read: usize,
    },
    ReadFrameLen,
    ProcessNextFrame {
        pending: Option<Vec<u8>>,
        offset: usize,
        size: usize,
        frame_size: usize,
    },
}

enum WriteState {
    /// No pending encrypted data, ready to accept new writes
    Idle,
    /// Writing encrypted data to socket
    Writing {
        /// Offset into encrypt_buffer that's been written to socket
        offset: usize,
        /// Total length of encrypted data in encrypt_buffer
        encrypted_len: usize,
    },
}

pub struct NoiseSocket<S: AsyncRead + AsyncWrite + Unpin> {
    io: S,
    noise: NoiseContext,
    current_frame_size: Option<usize>,
    write_state: WriteState,
    encrypt_buffer: Vec<u8>,
    offset: usize,
    nread: usize,
    read_state: ReadState,
    read_buffer: Vec<u8>,
    canonical_max_read: usize,
    decrypt_buffer: Option<Vec<u8>>,
    peer: PeerId,
    ty: HandshakeTransport,
}

impl<S: AsyncRead + AsyncWrite + Unpin> NoiseSocket<S> {
    fn new(
        io: S,
        noise: NoiseContext,
        max_read_ahead_factor: usize,
        max_write_buffer_size: usize,
        peer: PeerId,
        ty: HandshakeTransport,
    ) -> Self {
        Self {
            io,
            noise,
            read_buffer: vec![
                0u8;
                max_read_ahead_factor * MAX_NOISE_MSG_LEN + (2 + MAX_NOISE_MSG_LEN)
            ],
            nread: 0usize,
            offset: 0usize,
            current_frame_size: None,
            write_state: WriteState::Idle,
            encrypt_buffer: vec![0u8; max_write_buffer_size * (MAX_NOISE_MSG_LEN + 2)],
            decrypt_buffer: Some(vec![0u8; MAX_FRAME_LEN]),
            read_state: ReadState::ReadData {
                max_read: max_read_ahead_factor * MAX_NOISE_MSG_LEN,
            },
            canonical_max_read: max_read_ahead_factor * MAX_NOISE_MSG_LEN,
            peer,
            ty,
        }
    }

    fn reset_read_state(&mut self, remaining: usize) {
        match remaining {
            0 => {
                self.nread = 0;
            }
            1 => {
                self.read_buffer[0] = self.read_buffer[self.nread - 1];
                self.nread = 1;
            }
            _ => panic!("invalid state"),
        }

        self.offset = 0;
        self.read_state = ReadState::ReadData {
            max_read: self.canonical_max_read,
        };
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for NoiseSocket<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = Pin::into_inner(self);

        loop {
            match this.read_state {
                ReadState::ReadData { max_read } => {
                    let nread = match Pin::new(&mut this.io)
                        .poll_read(cx, &mut this.read_buffer[this.nread..max_read])
                    {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(nread)) => match nread == 0 {
                            true => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                            false => nread,
                        },
                    };

                    tracing::trace!(
                        target: LOG_TARGET,
                        ?nread,
                        ty = ?this.ty,
                        peer = ?this.peer,
                        "read data from socket"
                    );

                    this.nread += nread;
                    this.read_state = ReadState::ReadFrameLen;
                }
                ReadState::ReadFrameLen => {
                    let mut remaining = match this.nread.checked_sub(this.offset) {
                        Some(remaining) => remaining,
                        None => {
                            tracing::error!(
                                target: LOG_TARGET,
                                ty = ?this.ty,
                                peer = ?this.peer,
                                nread = ?this.nread,
                                offset = ?this.offset,
                                "offset is larger than the number of bytes read"
                            );
                            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
                        }
                    };

                    if remaining < 2 {
                        tracing::trace!(
                            target: LOG_TARGET,
                            ty = ?this.ty,
                            peer = ?this.peer,
                            "reset read buffer"
                        );
                        this.reset_read_state(remaining);
                        continue;
                    }

                    // get frame size, either from current or previous iteration
                    let frame_size = match this.current_frame_size.take() {
                        Some(frame_size) => frame_size,
                        None => {
                            let frame_size = (this.read_buffer[this.offset] as u16) << 8
                                | this.read_buffer[this.offset + 1] as u16;
                            this.offset += 2;
                            remaining -= 2;
                            frame_size as usize
                        }
                    };

                    tracing::trace!(
                        target: LOG_TARGET,
                        ty = ?this.ty,
                        peer = ?this.peer,
                        "current frame size = {frame_size}"
                    );

                    if remaining < frame_size {
                        // `read_buffer` can fit the full frame size.
                        if this.nread + frame_size < this.canonical_max_read {
                            tracing::trace!(
                                target: LOG_TARGET,
                                ty = ?this.ty,
                                peer = ?this.peer,
                                max_size = ?this.canonical_max_read,
                                next_frame_size = ?(this.nread + frame_size),
                                "read buffer can fit the full frame",
                            );

                            this.current_frame_size = Some(frame_size);
                            this.read_state = ReadState::ReadData {
                                max_read: this.canonical_max_read,
                            };
                            continue;
                        }

                        tracing::trace!(
                            target: LOG_TARGET,
                            ty = ?this.ty,
                            peer = ?this.peer,
                            "use auxiliary buffer extension"
                        );

                        // use the auxiliary memory at the end of the read buffer for reading the
                        // frame
                        this.current_frame_size = Some(frame_size);
                        this.read_state = ReadState::ReadData {
                            max_read: this.nread + frame_size - remaining,
                        };
                        continue;
                    }

                    if frame_size <= NOISE_EXTRA_ENCRYPT_SPACE {
                        tracing::error!(
                            target: LOG_TARGET,
                            ty = ?this.ty,
                            peer = ?this.peer,
                            ?frame_size,
                            max_size = ?NOISE_EXTRA_ENCRYPT_SPACE,
                            "invalid frame size",
                        );
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }

                    this.current_frame_size = Some(frame_size);
                    this.read_state = ReadState::ProcessNextFrame {
                        pending: None,
                        offset: 0usize,
                        size: 0usize,
                        frame_size: 0usize,
                    };
                }
                ReadState::ProcessNextFrame {
                    ref mut pending,
                    offset,
                    size,
                    frame_size,
                } => match pending.take() {
                    Some(pending) => match buf.len() >= pending[offset..size].len() {
                        true => {
                            let copy_size = pending[offset..size].len();
                            buf[..copy_size].copy_from_slice(&pending[offset..copy_size + offset]);

                            this.read_state = ReadState::ReadFrameLen;
                            this.decrypt_buffer = Some(pending);
                            this.offset += frame_size;
                            return Poll::Ready(Ok(copy_size));
                        }
                        false => {
                            buf.copy_from_slice(&pending[offset..buf.len() + offset]);

                            this.read_state = ReadState::ProcessNextFrame {
                                pending: Some(pending),
                                offset: offset + buf.len(),
                                size,
                                frame_size,
                            };
                            return Poll::Ready(Ok(buf.len()));
                        }
                    },
                    None => {
                        let frame_size =
                            this.current_frame_size.take().expect("`frame_size` to exist");

                        match buf.len() >= frame_size - NOISE_EXTRA_ENCRYPT_SPACE {
                            true => match this.noise.read_message(
                                &this.read_buffer[this.offset..this.offset + frame_size],
                                buf,
                            ) {
                                Err(error) => {
                                    tracing::error!(
                                        target: LOG_TARGET,
                                        ty = ?this.ty,
                                        peer = ?this.peer,
                                        buf_len = ?buf.len(),
                                        frame_size = ?frame_size,
                                        ?error,
                                        "failed to decrypt message"
                                    );

                                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                                }
                                Ok(nread) => {
                                    this.offset += frame_size;
                                    this.read_state = ReadState::ReadFrameLen;
                                    return Poll::Ready(Ok(nread));
                                }
                            },
                            false => {
                                let mut buffer =
                                    this.decrypt_buffer.take().expect("buffer to exist");

                                match this.noise.read_message(
                                    &this.read_buffer[this.offset..this.offset + frame_size],
                                    &mut buffer,
                                ) {
                                    Err(error) => {
                                        tracing::error!(
                                            target: LOG_TARGET,
                                            ty = ?this.ty,
                                            peer = ?this.peer,
                                            buf_len = ?buf.len(),
                                            frame_size = ?frame_size,
                                            ?error,
                                            "failed to decrypt message for smaller buffer"
                                        );

                                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                                    }
                                    Ok(nread) => {
                                        buf.copy_from_slice(&buffer[..buf.len()]);
                                        this.read_state = ReadState::ProcessNextFrame {
                                            pending: Some(buffer),
                                            offset: buf.len(),
                                            size: nread,
                                            frame_size,
                                        };
                                        return Poll::Ready(Ok(buf.len()));
                                    }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for NoiseSocket<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = Pin::into_inner(self);

        // Step 1. Attempt to drain any pending data.
        if let WriteState::Writing {
            offset,
            encrypted_len,
        } = &mut this.write_state
        {
            loop {
                match Pin::new(&mut this.io)
                    .poll_write(cx, &this.encrypt_buffer[*offset..*encrypted_len])
                {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => {
                        *offset += n;
                        if offset == encrypted_len {
                            // Buffer fully drained!
                            this.write_state = WriteState::Idle;
                            break;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        // Socket is busy, move on to encryption.
                        break;
                    }
                }
            }
        }

        // Step 2. Encrypt and buffer the new data.
        let mut buffer_offset = match this.write_state {
            WriteState::Idle => 0,
            WriteState::Writing { encrypted_len, .. } => encrypted_len,
        };
        // Nothing to do if there is no data to write.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut total_plaintext = 0usize;
        // Encrypt as many chunks as fit in the remaining space
        for chunk in buf.chunks(MAX_FRAME_LEN) {
            // Check space for this specific chunk + overhead
            // Note: overhead is 2 bytes length + 16 bytes auth tag
            let overhead = 2 + NOISE_EXTRA_ENCRYPT_SPACE;
            if buffer_offset + chunk.len() + overhead > this.encrypt_buffer.len() {
                // Buffer is full, stop packing
                break;
            }

            match this.noise.write_message(chunk, &mut this.encrypt_buffer[buffer_offset + 2..]) {
                Ok(nwritten) => {
                    // Write frame length prefix
                    this.encrypt_buffer[buffer_offset] = (nwritten >> 8) as u8;
                    this.encrypt_buffer[buffer_offset + 1] = (nwritten & 0xff) as u8;

                    buffer_offset += nwritten + 2;
                    total_plaintext += chunk.len();
                }
                Err(error) => {
                    tracing::error!(target: LOG_TARGET, ?error, "failed to encrypt");
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
            }
        }
        if total_plaintext == 0 {
            // No data could be buffered because the buffer is full.
            //
            // This can only happen when we're in WriteState::Writing (buffer not empty).
            // In step 1, the inner poll_write must have returned Pending (otherwise the
            // buffer would have drained and we'd have space). That Pending registered
            // the waker, so we'll be woken when the socket becomes writable again.
            //
            // This condition will always be satisfied, since the encrypted buffer
            // is large enough (MAX_NOISE_MSG_LEN) to hold at least one chunk (MAX_FRAME_LEN) with
            // overhead.
            return Poll::Pending;
        }

        // Step 3. Adjust state to writing and return number of bytes accepted.
        // Without this step, we can cause higher-level panics in rust-yamux
        // leading to unnecessary connection closures:
        // - poll_write is called with buffer 512 bytes (we previously returned Pending but accepted
        //   and encrypted the buffer)
        // - a future poll_write is called with a PONG frame (or smaller buffer) of 12 bytes
        // - at this point we would have returned 512 from the previous call causing indexing out of
        //   bounds

        match this.write_state {
            WriteState::Idle => {
                this.write_state = WriteState::Writing {
                    offset: 0,
                    encrypted_len: buffer_offset,
                };
            }
            WriteState::Writing {
                ref mut encrypted_len,
                ..
            } => {
                *encrypted_len = buffer_offset;
            }
        }

        // We have successfully buffered the data:
        // - poll_flush or next poll_write will drain it.
        Poll::Ready(Ok(total_plaintext))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = Pin::into_inner(self);

        // Flush internal buffer of encrypted messages
        if let WriteState::Writing {
            offset,
            encrypted_len,
        } = &mut this.write_state
        {
            loop {
                match futures::ready!(Pin::new(&mut this.io)
                    .poll_write(cx, &this.encrypt_buffer[*offset..*encrypted_len]))
                {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        *offset += n;
                        if offset == encrypted_len {
                            this.write_state = WriteState::Idle;
                            break;
                        }
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }

        // Flush underlying socket
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Ensure buffer is flushed before closing
        futures::ready!(self.as_mut().poll_flush(cx))?;

        Pin::new(&mut self.io).poll_close(cx)
    }
}

/// QUANTUM VAULT PATCH: verify the remote identity frame and derive its `PeerId`.
///
/// Replaces upstream's `parse_and_verify_peer_id` (Ed25519 signature over the static X25519
/// key). Only ML-DSA-87 identities are accepted; Ed25519 peers are rejected.
fn verify_remote_identity(
    frame: &[u8],
    remote_role: IdentityRole,
    handshake_hash: &[u8],
) -> Result<PeerId, NegotiationError> {
    let identity = qv_pq_p2p::identity::verify_frame(frame, remote_role, handshake_hash)
        .map_err(|error| {
            tracing::debug!(target: LOG_TARGET, ?error, "remote identity frame rejected");
            match error {
                qv_pq_p2p::Error::BadSignature => NegotiationError::BadSignature,
                qv_pq_p2p::Error::UnsupportedKeyType(t) =>
                    NegotiationError::ParseError(ParseError::UnknownKeyType(t as i32)),
                _ => NegotiationError::ParseError(ParseError::InvalidData),
            }
        })?;
    let public = crate::crypto::mldsa::PublicKey::try_from_bytes(&identity.public_key)?;
    Ok(PeerId::from_public_key(&PublicKey::MlDsa87(public)))
}

/// The type of the transport used for the crypto/noise protocol.
///
/// This is used for logging purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeTransport {
    Tcp,
    #[cfg(feature = "websocket")]
    WebSocket,
}

/// Perform Noise handshake.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    keypair: &Keypair,
    role: Role,
    max_read_ahead_factor: usize,
    max_write_buffer_size: usize,
    timeout: std::time::Duration,
    ty: HandshakeTransport,
) -> Result<(NoiseSocket<S>, PeerId), NegotiationError> {
    let handle_handshake = async move {
        tracing::debug!(target: LOG_TARGET, ?role, ?ty, "start noise handshake");

        // QUANTUM VAULT PATCH: Noise XXhfs (X25519 + ML-KEM-768 + HQC-3), then one identity
        // frame per side, signed with ML-DSA-87 over the final handshake hash.
        let mut noise = NoiseContext::new(role)?;
        match role {
            Role::Dialer => {
                // -> e, e1
                let first_message = noise.first_message(Role::Dialer)?;
                io.write_all(&first_message).await?;
                io.flush().await?;

                // <- e, ee, ekem1, s, es
                let _ = noise.read_handshake_message(&mut io).await?;

                // -> s, se
                let second_message = noise.second_message()?;
                io.write_all(&second_message).await?;
                io.flush().await?;
            }
            Role::Listener => {
                let _ = noise.read_handshake_message(&mut io).await?;

                let second_message = noise.second_message()?;
                io.write_all(&second_message).await?;
                io.flush().await?;

                let _ = noise.read_handshake_message(&mut io).await?;
            }
        }

        let handshake_hash = noise.handshake_hash()?;
        let mut noise = noise.into_transport()?;

        let (local_role, remote_role) = match role {
            Role::Dialer => (IdentityRole::Initiator, IdentityRole::Responder),
            Role::Listener => (IdentityRole::Responder, IdentityRole::Initiator),
        };
        let frame = keypair
            .identity_frame(local_role, &handshake_hash)
            .map_err(|_| NegotiationError::StateMismatch)?;
        noise.write_transport_frame(&mut io, &frame).await?;
        let remote_frame = noise.read_transport_frame(&mut io).await?;
        let peer = verify_remote_identity(&remote_frame, remote_role, &handshake_hash)?;

        tracing::trace!(target: LOG_TARGET, ?role, ?ty, ?peer, "post-quantum handshake complete");

        Ok((
            NoiseSocket::new(
                io,
                noise,
                max_read_ahead_factor,
                max_write_buffer_size,
                peer,
                ty,
            ),
            peer,
        ))
    };

    match tokio::time::timeout(timeout, handle_handshake).await {
        Err(_) => Err(NegotiationError::Timeout),
        Ok(result) => result,
    }
}

// TODO: https://github.com/paritytech/litep2p/issues/125 add more tests
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

    #[tokio::test]
    async fn noise_handshake() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();

        let keypair1 = Keypair::generate();
        let keypair2 = Keypair::generate();

        let peer1_id = PeerId::from_public_key(&keypair1.public().into());
        let peer2_id = PeerId::from_public_key(&keypair2.public().into());

        let listener = TcpListener::bind("[::1]:0".parse::<SocketAddr>().unwrap()).await.unwrap();

        let (stream1, stream2) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (io1, io2) = {
            let io1 = TokioAsyncReadCompatExt::compat(stream1.unwrap()).into_inner();
            let io1 = Box::new(TokioAsyncWriteCompatExt::compat_write(io1));
            let io2 = TokioAsyncReadCompatExt::compat(stream2.unwrap().0).into_inner();
            let io2 = Box::new(TokioAsyncWriteCompatExt::compat_write(io2));

            (io1, io2)
        };

        let (res1, res2) = tokio::join!(
            handshake(
                io1,
                &keypair1,
                Role::Dialer,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(10),
                HandshakeTransport::Tcp,
            ),
            handshake(
                io2,
                &keypair2,
                Role::Listener,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(10),
                HandshakeTransport::Tcp,
            )
        );
        let (mut res1, mut res2) = (res1.unwrap(), res2.unwrap());

        assert_eq!(res1.1, peer2_id);
        assert_eq!(res2.1, peer1_id);

        // verify the connection works by reading a string
        let mut buf = vec![0u8; 512];

        // Calling AsyncWrite::write, followed by AsyncRead::read_exact can
        // cause deadlocks because the "AsyncWrite::write" does not guarantee
        // flushing. Therefore, this is a misuse of the API.
        let sent = res1.0.write(b"hello, world").await.unwrap();
        // Write ensures data reaches the buffers, flush ensures data is sent.
        res1.0.flush().await.unwrap();

        // At this point it is safe to read_exact. The test previously relied
        // on the fact that `Noise::poll_write` would flush the data internally,
        // causing head-of-line blocking and panics on different buffer sizes.
        res2.0.read_exact(&mut buf[..sent]).await.unwrap();

        assert_eq!(std::str::from_utf8(&buf[..sent]), Ok("hello, world"));
    }

    /// QUANTUM VAULT PATCH: connect two TCP sockets and box them as handshake transports.
    async fn tcp_pair() -> (
        impl AsyncRead + AsyncWrite + Unpin,
        impl AsyncRead + AsyncWrite + Unpin,
    ) {
        let listener = TcpListener::bind("[::1]:0".parse::<SocketAddr>().unwrap()).await.unwrap();
        let (stream1, stream2) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let io1 = TokioAsyncReadCompatExt::compat(stream1.unwrap()).into_inner();
        let io2 = TokioAsyncReadCompatExt::compat(stream2.unwrap().0).into_inner();
        (
            Box::new(TokioAsyncWriteCompatExt::compat_write(io1)),
            Box::new(TokioAsyncWriteCompatExt::compat_write(io2)),
        )
    }

    /// QUANTUM VAULT PATCH: PeerIds are SHA-256 multihashes of ML-DSA-87 keys.
    #[test]
    fn peer_ids_are_post_quantum() {
        let keypair = Keypair::generate();
        let peer = PeerId::from_public_key(&keypair.public().into());
        assert_eq!(peer, keypair.public().to_peer_id());
        assert!(peer.to_base58().starts_with("Qm"), "{peer}");
        let enc = PublicKey::from(keypair.public()).to_protobuf_encoding();
        let decoded = crate::crypto::RemotePublicKey::from_protobuf_encoding(&enc).unwrap();
        assert!(matches!(decoded, crate::crypto::RemotePublicKey::MlDsa87(_)));
        let sig = keypair.sign(b"record");
        assert!(decoded.verify(b"record", &sig));
        assert!(!decoded.verify(b"other", &sig));
    }

    /// QUANTUM VAULT PATCH: a libp2p peer speaking classical `Noise_XX_25519_ChaChaPoly_SHA256`
    /// cannot complete the handshake.
    #[tokio::test]
    async fn classical_noise_peer_is_rejected() {
        let (mut io1, io2) = tcp_pair().await;
        let listener = tokio::spawn(async move {
            handshake(
                io2,
                &Keypair::generate(),
                Role::Listener,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(5),
                HandshakeTransport::Tcp,
            )
            .await
            .map(|(_, peer)| peer)
        });

        // Upstream litep2p / rust-libp2p initiator: -> e (32 bytes).
        let mut classic = snow::Builder::with_resolver(
            "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap(),
            Box::new(protocol::Resolver),
        );
        let static_key = classic.generate_keypair().unwrap().private;
        classic = classic.local_private_key(&static_key);
        let mut initiator = classic.build_initiator().unwrap();
        let mut buf = vec![0u8; 1024];
        let n = initiator.write_message(&[], &mut buf).unwrap();
        io1.write_all(&(n as u16).to_be_bytes()).await.unwrap();
        io1.write_all(&buf[..n]).await.unwrap();
        io1.flush().await.unwrap();

        assert!(listener.await.unwrap().is_err());
    }

    /// QUANTUM VAULT PATCH: a man in the middle that flips one bit of the responder's
    /// KEM ciphertext breaks the handshake (both KEM halves feed the session key).
    #[tokio::test]
    async fn tampered_kem_ciphertext_breaks_the_handshake() {
        let (dialer_io, mut mitm_dialer_side) = tcp_pair().await;
        let (mut mitm_listener_side, listener_io) = tcp_pair().await;

        let listener = tokio::spawn(async move {
            handshake(
                listener_io,
                &Keypair::generate(),
                Role::Listener,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(5),
                HandshakeTransport::Tcp,
            )
            .await
            .map(|(_, peer)| peer)
        });
        let dialer = tokio::spawn(async move {
            handshake(
                dialer_io,
                &Keypair::generate(),
                Role::Dialer,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(5),
                HandshakeTransport::Tcp,
            )
            .await
            .map(|(_, peer)| peer)
        });

        async fn relay_frame(
            from: &mut (impl AsyncRead + Unpin),
            to: &mut (impl AsyncWrite + Unpin),
            flip: Option<usize>,
        ) -> std::io::Result<usize> {
            let mut len = [0u8; 2];
            from.read_exact(&mut len).await?;
            let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
            from.read_exact(&mut msg).await?;
            if let Some(pos) = flip {
                msg[pos] ^= 1;
            }
            to.write_all(&len).await?;
            to.write_all(&msg).await?;
            to.flush().await?;
            Ok(msg.len())
        }

        // msg 1 unchanged; msg 2: flip a bit inside the HQC part of `ekem1`
        // (e = 32 bytes, then ML-KEM ct 1088, then HQC ct).
        let n1 = relay_frame(&mut mitm_dialer_side, &mut mitm_listener_side, None).await.unwrap();
        assert_eq!(n1, 32 + qv_pq_p2p::kem::PUBLIC_KEY_LEN);
        let _ = relay_frame(&mut mitm_listener_side, &mut mitm_dialer_side, Some(32 + 1088 + 500))
            .await;
        drop(mitm_dialer_side);
        drop(mitm_listener_side);

        assert!(dialer.await.unwrap().is_err());
        assert!(listener.await.unwrap().is_err());
    }

    /// Mock IO that returns Pending on first write, then Ready on subsequent writes
    struct MockPendingIO {
        write_count: usize,
        buffer: Vec<u8>,
    }

    impl MockPendingIO {
        fn new() -> Self {
            Self {
                write_count: 0,
                buffer: Vec::new(),
            }
        }
    }

    impl AsyncRead for MockPendingIO {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }
    }

    impl AsyncWrite for MockPendingIO {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_count += 1;

            // Return Pending on first write, Ready on subsequent writes
            if self.write_count == 1 {
                Poll::Pending
            } else {
                // Accept the write
                self.buffer.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn test_poll_write_wrong_size_panic() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();

        let keypair1 = Keypair::generate();
        let keypair2 = Keypair::generate();

        let peer1_id = PeerId::from_public_key(&keypair1.public().into());
        let peer2_id = PeerId::from_public_key(&keypair2.public().into());

        let listener = TcpListener::bind("[::1]:0".parse::<SocketAddr>().unwrap()).await.unwrap();

        let (stream1, stream2) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (io1, io2) = {
            let io1 = TokioAsyncReadCompatExt::compat(stream1.unwrap()).into_inner();
            let io1 = Box::new(TokioAsyncWriteCompatExt::compat_write(io1));
            let io2 = TokioAsyncReadCompatExt::compat(stream2.unwrap().0).into_inner();
            let io2 = Box::new(TokioAsyncWriteCompatExt::compat_write(io2));

            (io1, io2)
        };

        // Perform handshake
        let (res1, res2) = tokio::join!(
            handshake(
                io1,
                &keypair1,
                Role::Dialer,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(10),
                HandshakeTransport::Tcp,
            ),
            handshake(
                io2,
                &keypair2,
                Role::Listener,
                MAX_READ_AHEAD_FACTOR,
                MAX_WRITE_BUFFER_SIZE,
                std::time::Duration::from_secs(10),
                HandshakeTransport::Tcp,
            )
        );
        let (socket1, peer1) = res1.unwrap();
        let (_socket2, peer2) = res2.unwrap();

        assert_eq!(peer1, peer2_id);
        assert_eq!(peer2, peer1_id);

        // Wrap socket with MockPendingIO
        let mock_io = MockPendingIO::new();
        let mut noise_socket = NoiseSocket::new(
            mock_io,
            socket1.noise,
            MAX_READ_AHEAD_FACTOR,
            MAX_WRITE_BUFFER_SIZE,
            peer1,
            HandshakeTransport::Tcp,
        );

        // First write with 512 bytes - this will encrypt data, buffer it and return Ok(512)
        // However, the data is not yet flushed to the underlying IO.
        let large_buffer = vec![0xAA; 512];
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        match Pin::new(&mut noise_socket).poll_write(&mut cx, &large_buffer) {
            Poll::Ready(Ok(512)) => {}
            state => panic!("Expected Ok(512), got {:?}", state),
        }

        // Second write with 12 bytes (PONG frame).
        // This previously flushes the first write and returned 512 instead of 12, causing a panic
        // to rust-yamux when indexing the buffer.
        // With the new implementation this will: flush any pending data (from first write), and
        // then encrypt the small buffer.
        let small_buffer = vec![0xBB; 12];
        match Pin::new(&mut noise_socket).poll_write(&mut cx, &small_buffer) {
            Poll::Ready(Ok(n)) => {
                println!(
                    "poll_write returned {} bytes, but buffer is only {} bytes",
                    n,
                    small_buffer.len()
                );

                // Safe to reference since the exact length is returned.
                let _ = &small_buffer[n..];
            }
            Poll::Pending => panic!("Expected Ready, got Pending"),
            Poll::Ready(Err(e)) => panic!("Expected Ready, got error: {}", e),
        }
    }
}
