use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes_gcm::Aes128Gcm;
use bytes::{Buf, BufMut, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use futures::ready;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake128Reader};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::utils::read_ahead;

use super::cipher::{AeadCipher, AeadCipherHelper, VmessSecurity};
use super::header::chacha_key;
use super::kdf::{KDF_SALT_CONST_AUTH_LEN, vmess_kdf_1_one_shot};
use super::{
    MAX_CHUNK_SIZE, MAX_PADDING_SIZE, OPTION_AUTHENTICATED_LENGTH, OPTION_CHUNK_MASKING,
    OPTION_CHUNK_STREAM, OPTION_GLOBAL_PADDING, SECURITY_AES_128_GCM, SECURITY_CHACHA20_POLY1305,
    SECURITY_NONE, WRITE_CHUNK_SIZE,
};

const LENGTH_TAG_LEN: usize = 16;

pub(crate) struct BodyConfig {
    pub security: u8,
    pub option: u8,
    pub read_key: [u8; 16],
    pub read_iv: [u8; 16],
    pub write_key: [u8; 16],
    pub write_iv: [u8; 16],
    /// Both directions derive the authenticated-length cipher from the request key and IV.
    pub auth_len_key: [u8; 16],
    pub auth_len_iv: [u8; 16],
}

struct DirectionState {
    data_cipher: Option<AeadCipher>,
    len_cipher: Option<AeadCipher>,
    shake: Option<Shake128Reader>,
    chunk_masking: bool,
    global_padding: bool,
}

impl DirectionState {
    fn new(
        security: u8,
        option: u8,
        key: &[u8; 16],
        iv: &[u8; 16],
        auth_len_key: &[u8; 16],
        auth_len_iv: &[u8; 16],
    ) -> anyhow::Result<Self> {
        let data_cipher = build_aead_cipher(security, key, iv)?;
        let use_auth_len = (option & OPTION_AUTHENTICATED_LENGTH) != 0;
        let global_padding = (option & OPTION_GLOBAL_PADDING) != 0;
        let chunk_masking = (option & OPTION_CHUNK_MASKING) != 0 && !use_auth_len;

        let len_cipher = if use_auth_len {
            let derived = vmess_kdf_1_one_shot(auth_len_key, KDF_SALT_CONST_AUTH_LEN);
            let len_key: [u8; 16] = derived[..16].try_into().unwrap();
            let len_security = if security == SECURITY_CHACHA20_POLY1305 {
                SECURITY_CHACHA20_POLY1305
            } else {
                // sing-vmess uses AES-128-GCM for auth_len when security is none.
                SECURITY_AES_128_GCM
            };
            build_aead_cipher(len_security, &len_key, auth_len_iv)?
        } else {
            None
        };

        let shake = if global_padding || chunk_masking {
            let mut hasher = Shake128::default();
            hasher.update(iv);
            Some(hasher.finalize_xof())
        } else {
            None
        };

        Ok(Self {
            data_cipher,
            len_cipher,
            shake,
            chunk_masking,
            global_padding,
        })
    }

    fn next_shake_u16(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.shake
            .as_mut()
            .expect("shake initialized")
            .read(&mut buf);
        u16::from_be_bytes(buf)
    }

    /// Global padding bytes must be drawn before chunk mask bytes on the shared SHAKE128 stream.
    fn next_padding_and_mask(&mut self) -> (usize, u16) {
        let padding = if self.global_padding {
            (self.next_shake_u16() as usize) % MAX_PADDING_SIZE
        } else {
            0
        };
        let mask = if self.chunk_masking {
            self.next_shake_u16()
        } else {
            0
        };
        (padding, mask)
    }

    fn overhead_len(&self) -> usize {
        self.data_cipher
            .as_ref()
            .map(|c| c.security.overhead_len())
            .unwrap_or(0)
    }

    fn length_wire_len(&self) -> usize {
        if self.len_cipher.is_some() {
            2 + LENGTH_TAG_LEN
        } else {
            2
        }
    }
}

fn build_aead_cipher(
    security: u8,
    key: &[u8; 16],
    iv: &[u8; 16],
) -> anyhow::Result<Option<AeadCipher>> {
    match security {
        SECURITY_NONE => Ok(None),
        SECURITY_AES_128_GCM => Ok(Some(AeadCipher::new(
            iv,
            VmessSecurity::Aes128Gcm(Aes128Gcm::new_with_slice(key)),
        ))),
        SECURITY_CHACHA20_POLY1305 => Ok(Some(AeadCipher::new(
            iv,
            VmessSecurity::ChaCha20Poly1305(ChaCha20Poly1305::new_with_slice(&chacha_key(key))),
        ))),
        other => anyhow::bail!("unsupported vmess security: {other}"),
    }
}

enum ReadState {
    WaitingLength,
    WaitingData { size: usize, padding: usize },
    FlushingData(usize),
    Closed,
}

enum WriteState {
    BuildingData,
    FlushingData(usize, (usize, usize)),
}

pub(crate) struct VmessBodyStream<S> {
    inner: S,
    raw: bool,
    read: DirectionState,
    write: DirectionState,
    read_state: ReadState,
    read_buf: BytesMut,
    chunk: BytesMut,
    write_state: WriteState,
    write_buf: BytesMut,
}

impl<S> VmessBodyStream<S> {
    pub(crate) fn new(inner: S, cfg: BodyConfig) -> anyhow::Result<Self> {
        let raw = cfg.security == SECURITY_NONE && (cfg.option & OPTION_CHUNK_STREAM) == 0;
        let read = DirectionState::new(
            cfg.security,
            cfg.option,
            &cfg.read_key,
            &cfg.read_iv,
            &cfg.auth_len_key,
            &cfg.auth_len_iv,
        )?;
        let write = DirectionState::new(
            cfg.security,
            cfg.option,
            &cfg.write_key,
            &cfg.write_iv,
            &cfg.auth_len_key,
            &cfg.auth_len_iv,
        )?;
        Ok(Self {
            inner,
            raw,
            read,
            write,
            read_state: ReadState::WaitingLength,
            read_buf: BytesMut::new(),
            chunk: BytesMut::new(),
            write_state: WriteState::BuildingData,
            write_buf: BytesMut::new(),
        })
    }

    pub(crate) fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub(crate) fn prepend_read_buf(&mut self, buf: &mut BytesMut) {
        if !buf.is_empty() {
            if self.read_buf.is_empty() {
                std::mem::swap(&mut self.read_buf, buf);
            } else {
                buf.extend_from_slice(&self.read_buf);
                std::mem::swap(&mut self.read_buf, buf);
                buf.clear();
            }
        }
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessBodyStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.raw {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            let this = &mut *self;
            match this.read_state {
                ReadState::WaitingLength => {
                    let wire_len = this.read.length_wire_len();
                    if !ready!(read_ahead::poll_fill(
                        &mut this.inner,
                        cx,
                        &mut this.read_buf,
                        wire_len,
                        true
                    ))? {
                        this.read_state = ReadState::Closed;
                        return Poll::Ready(Ok(()));
                    }
                    let mut len_bytes = this.read_buf.split_to(wire_len);
                    let (padding, mask) = if let Some(cipher) = this.read.len_cipher.as_mut() {
                        cipher.decrypt_inplace(&mut len_bytes).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                        })?;
                        let (padding, _) = this.read.next_padding_and_mask();
                        (padding, 0)
                    } else {
                        this.read.next_padding_and_mask()
                    };
                    let raw_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]);
                    let total = if this.read.len_cipher.is_some() {
                        // Matches sing-vmess uint16 wraparound when a non-AEAD chunk is shorter than 16 bytes.
                        raw_len.wrapping_add(LENGTH_TAG_LEN as u16) as usize
                    } else {
                        (raw_len ^ mask) as usize
                    };
                    let Some(size) = total.checked_sub(padding) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("vmess bad length chunk: total={total}, padding={padding}"),
                        )));
                    };
                    if size == 0 {
                        this.read_state = ReadState::Closed;
                        return Poll::Ready(Ok(()));
                    }
                    if size > MAX_CHUNK_SIZE {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vmess chunk too large",
                        )));
                    }
                    this.read_state = ReadState::WaitingData { size, padding };
                }
                ReadState::WaitingData { size, padding } => {
                    ready!(read_ahead::poll_fill(
                        &mut this.inner,
                        cx,
                        &mut this.read_buf,
                        size + padding,
                        false
                    ))?;
                    let mut chunk = this.read_buf.split_to(size);
                    if padding > 0 {
                        this.read_buf.advance(padding);
                    }
                    let overhead = this.read.overhead_len();
                    if overhead > 0 {
                        if size < overhead {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vmess chunk shorter than authentication tag",
                            )));
                        }
                        let cipher = this.read.data_cipher.as_mut().unwrap();
                        cipher.decrypt_inplace(&mut chunk).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                        })?;
                        let data_len = size - overhead;
                        if data_len == 0 {
                            this.read_state = ReadState::Closed;
                            return Poll::Ready(Ok(()));
                        }
                        chunk.truncate(data_len);
                        this.read_state = ReadState::FlushingData(data_len);
                    } else {
                        this.read_state = ReadState::FlushingData(size);
                    }
                    this.chunk = chunk;
                }
                ReadState::FlushingData(size) => {
                    let to_read = std::cmp::min(buf.remaining(), size);
                    buf.put_slice(&this.chunk[..to_read]);
                    this.chunk.advance(to_read);
                    if to_read < size {
                        this.read_state = ReadState::FlushingData(size - to_read);
                    } else {
                        this.read_state = ReadState::WaitingLength;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Closed => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessBodyStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if self.raw {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let this = &mut *self;
            match this.write_state {
                WriteState::BuildingData => {
                    let overhead = this.write.overhead_len();
                    let consume = std::cmp::min(buf.len(), WRITE_CHUNK_SIZE);
                    let payload_len = consume + overhead;
                    let (padding, mask) = this.write.next_padding_and_mask();
                    let len_wire_len = this.write.length_wire_len();

                    this.write_buf.clear();
                    this.write_buf.reserve(len_wire_len + payload_len + padding);

                    if let Some(len_cipher) = this.write.len_cipher.as_mut() {
                        let encoded_len =
                            ((payload_len + padding) as u16).wrapping_sub(LENGTH_TAG_LEN as u16);
                        let mut len_block = BytesMut::with_capacity(len_wire_len);
                        len_block.put_u16(encoded_len as u16);
                        len_block.put_bytes(0, LENGTH_TAG_LEN);
                        len_cipher
                            .encrypt_inplace(&mut len_block)
                            .map_err(io::Error::other)?;
                        this.write_buf.put_slice(&len_block);
                    } else {
                        let wire_len = ((payload_len + padding) as u16) ^ mask;
                        this.write_buf.put_u16(wire_len);
                    }

                    let mut piece = this.write_buf.split_off(len_wire_len);
                    piece.put_slice(&buf[..consume]);
                    if overhead > 0 {
                        piece.put_bytes(0, overhead);
                        this.write
                            .data_cipher
                            .as_mut()
                            .unwrap()
                            .encrypt_inplace(&mut piece)
                            .map_err(io::Error::other)?;
                    }
                    if padding > 0 {
                        let start = piece.len();
                        piece.resize(start + padding, 0);
                        crate::utils::rand_fill(&mut piece[start..]);
                    }
                    this.write_buf.unsplit(piece);
                    this.write_state = WriteState::FlushingData(consume, (0, this.write_buf.len()));
                }
                WriteState::FlushingData(consume, (written, total)) => {
                    let slice = &this.write_buf[written..total];
                    let n = ready!(Pin::new(&mut this.inner).poll_write(cx, slice))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero",
                        )));
                    }
                    let new_written = written + n;
                    if new_written < total {
                        this.write_state = WriteState::FlushingData(consume, (new_written, total));
                        continue;
                    }
                    this.write_buf.clear();
                    this.write_state = WriteState::BuildingData;
                    return Poll::Ready(Ok(consume));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn round_trip(security: u8, option: u8, payload: &[u8], pipe_size: usize) {
        let (client_io, server_io) = tokio::io::duplex(pipe_size);
        let req_key = [1u8; 16];
        let req_iv = [2u8; 16];
        let resp_key = [3u8; 16];
        let resp_iv = [4u8; 16];

        let mut client = VmessBodyStream::new(
            client_io,
            BodyConfig {
                security,
                option,
                read_key: resp_key,
                read_iv: resp_iv,
                write_key: req_key,
                write_iv: req_iv,
                auth_len_key: req_key,
                auth_len_iv: req_iv,
            },
        )
        .unwrap();

        let mut server = VmessBodyStream::new(
            server_io,
            BodyConfig {
                security,
                option,
                read_key: req_key,
                read_iv: req_iv,
                write_key: resp_key,
                write_iv: resp_iv,
                auth_len_key: req_key,
                auth_len_iv: req_iv,
            },
        )
        .unwrap();

        let expected = payload.to_vec();
        let client_task = tokio::spawn(async move {
            client.write_all(&expected).await.unwrap();
            client.flush().await.unwrap();
            let mut echoed = vec![0u8; expected.len()];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, expected);
            client.shutdown().await.unwrap();
        });

        let mut received = vec![0u8; payload.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        server.write_all(&received).await.unwrap();
        server.flush().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(server.read(&mut eof).await.unwrap(), 0);
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn body_stream_supports_all_options_and_ciphers() {
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i * 31 % 251) as u8).collect();
        let options = [
            OPTION_CHUNK_STREAM,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_AUTHENTICATED_LENGTH,
            OPTION_CHUNK_STREAM
                | OPTION_CHUNK_MASKING
                | OPTION_GLOBAL_PADDING
                | OPTION_AUTHENTICATED_LENGTH,
        ];
        for security in [
            SECURITY_AES_128_GCM,
            SECURITY_CHACHA20_POLY1305,
            SECURITY_NONE,
        ] {
            for option in options {
                round_trip(security, option, &payload, 1024).await;
                round_trip(security, option, b"hi", 1024).await;
            }
        }
        round_trip(SECURITY_NONE, 0, &payload, 1024).await;
    }
}
