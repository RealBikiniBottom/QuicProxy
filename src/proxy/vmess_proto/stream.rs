use std::fmt::Debug;
use std::io;
use std::pin::Pin;
use std::task::Poll;

use crate::utils::read_ahead;
use bytes::{BufMut, BytesMut};
use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::proxy::TargetAddr;
use crate::proxy::outbound::AnyStream;

use super::body::{BodyConfig, VmessBodyStream};
use super::header::{self, aes_gcm_decrypt};
use super::kdf::{
    self, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
};
use super::user::ID;
use super::{COMMAND_TCP, COMMAND_UDP, OPTION_CHUNK_STREAM, VERSION};

pub struct VmessStream {
    inner: VmessBodyStream<AnyStream>,
    dst: TargetAddr,
    resp_body_iv: [u8; 16],
    resp_body_key: [u8; 16],
    resp_v: u8,
    is_aead: bool,
    is_udp: bool,
    read_state: HeaderReadState,
    read_buf: BytesMut,
}

impl Debug for VmessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream")
            .field("dst", &self.dst)
            .field("is_aead", &self.is_aead)
            .field("is_udp", &self.is_udp)
            .finish()
    }
}

enum HeaderReadState {
    WaitingHeaderSize,
    WaitingHeader(usize),
    Ready,
}

fn hash_timestamp(now: u64) -> [u8; 16] {
    let mut hasher = md5::Context::new();
    hasher.consume(now.to_string().as_bytes());
    hasher.finalize().into()
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    const BLOCK_SIZE: usize = 64;

    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let h: [u8; 16] = md5::compute(key).into();
        key_block[..16].copy_from_slice(&h);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; BLOCK_SIZE];
    let mut opad = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5C;
    }

    let mut inner = md5::Context::new();
    inner.consume(&ipad);
    inner.consume(data);
    let inner_hash: [u8; 16] = inner.finalize().into();

    let mut outer = md5::Context::new();
    outer.consume(&opad);
    outer.consume(&inner_hash);
    outer.finalize().into()
}

impl VmessStream {
    pub(crate) async fn new(
        mut stream: AnyStream,
        id: &ID,
        dst: &TargetAddr,
        security: &u8,
        is_aead: bool,
        is_udp: bool,
    ) -> anyhow::Result<VmessStream> {
        let mut rand_bytes = [0u8; 33];
        crate::utils::rand_fill(&mut rand_bytes[..]);
        let req_body_iv: [u8; 16] = rand_bytes[0..16].try_into().unwrap();
        let req_body_key: [u8; 16] = rand_bytes[16..32].try_into().unwrap();
        let resp_v = rand_bytes[32];

        let (resp_body_key, resp_body_iv): ([u8; 16], [u8; 16]) = if is_aead {
            (
                crate::utils::sha256(&req_body_key)[..16]
                    .try_into()
                    .unwrap(),
                crate::utils::sha256(&req_body_iv)[..16].try_into().unwrap(),
            )
        } else {
            (
                crate::utils::md5(&req_body_key).try_into().unwrap(),
                crate::utils::md5(&req_body_iv).try_into().unwrap(),
            )
        };

        send_handshake_request(
            &mut stream,
            id,
            dst,
            &req_body_key,
            &req_body_iv,
            resp_v,
            *security,
            is_aead,
            is_udp,
        )
        .await?;

        let inner = VmessBodyStream::new(
            stream,
            BodyConfig {
                security: *security,
                option: OPTION_CHUNK_STREAM,
                read_key: resp_body_key,
                read_iv: resp_body_iv,
                write_key: req_body_key,
                write_iv: req_body_iv,
                auth_len_key: req_body_key,
                auth_len_iv: req_body_iv,
            },
        )?;

        Ok(Self {
            inner,
            dst: dst.to_owned(),
            resp_body_iv,
            resp_body_key,
            resp_v,
            is_aead,
            is_udp,
            read_state: HeaderReadState::WaitingHeaderSize,
            read_buf: BytesMut::new(),
        })
    }

    pub fn get_stream(self) -> AnyStream {
        self.inner.into_inner()
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_handshake_request(
    stream: &mut AnyStream,
    id: &ID,
    dst: &TargetAddr,
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    resp_v: u8,
    security: u8,
    is_aead: bool,
    is_udp: bool,
) -> anyhow::Result<()> {
    let now = crate::utils::now_timestamp();

    let mut mbuf = BytesMut::new();
    if !is_aead {
        let hmac_result = hmac_md5(id.uuid.as_bytes(), &now.to_be_bytes());
        mbuf.put_slice(&hmac_result);
    }

    let mut buf = BytesMut::new();
    buf.put_u8(VERSION);
    buf.put_slice(req_body_iv);
    buf.put_slice(req_body_key);
    buf.put_u8(resp_v);
    buf.put_u8(OPTION_CHUNK_STREAM);

    let p = crate::utils::rand_range(0..16);
    buf.put_u8(((p << 4) as u8) | security);
    buf.put_u8(0);
    buf.put_u8(if is_udp { COMMAND_UDP } else { COMMAND_TCP });

    dst.write_to_buf_vmess(&mut buf);

    if p > 0 {
        let mut padding = vec![0u8; p as usize];
        crate::utils::rand_fill(&mut padding[..]);
        buf.put_slice(&padding);
    }

    let sum = const_fnv1a_hash::fnv1a_hash_32(&buf, None);
    buf.put_slice(&sum.to_be_bytes());

    if !is_aead {
        let mut data = buf.to_vec();
        aes_cfb_encrypt(&id.cmd_key[..], &hash_timestamp(now)[..], &mut data)
            .map_err(io::Error::other)?;
        mbuf.put_slice(&data);
        stream.write_all(&mbuf.freeze()).await?;
    } else {
        let out = header::seal_vmess_aead_header(id.cmd_key, buf.freeze().to_vec(), now)?;
        stream.write_all(&out).await?;
    }

    stream.flush().await?;
    Ok(())
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.read_state {
                HeaderReadState::WaitingHeaderSize => {
                    let this = &mut *self;
                    if !this.is_aead {
                        ready!(read_ahead::poll_fill(
                            this.inner.inner_mut(),
                            cx,
                            &mut this.read_buf,
                            4,
                            false
                        ))?;
                        let mut hdr = this.read_buf.split_to(4).to_vec();
                        aes_cfb_decrypt(&this.resp_body_key, &this.resp_body_iv, &mut hdr)
                            .map_err(io::Error::other)?;
                        if hdr[0] != this.resp_v {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid response - non aead invalid resp_v",
                            )));
                        }
                        if hdr[2] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid response - dynamic port not supported",
                            )));
                        }
                        this.inner.prepend_read_buf(&mut this.read_buf);
                        this.read_state = HeaderReadState::Ready;
                    } else {
                        ready!(read_ahead::poll_fill(
                            this.inner.inner_mut(),
                            cx,
                            &mut this.read_buf,
                            18,
                            false
                        ))?;
                        let len_key = &kdf::vmess_kdf_1_one_shot(
                            &this.resp_body_key,
                            KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
                        )[..16];
                        let len_iv = &kdf::vmess_kdf_1_one_shot(
                            &this.resp_body_iv,
                            KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
                        )[..12];
                        let enc_len = this.read_buf.split_to(18);
                        let decrypted =
                            aes_gcm_decrypt(len_key, len_iv, &enc_len, None).map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                        if decrypted.len() < 2 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid response header length",
                            )));
                        }
                        this.read_state = HeaderReadState::WaitingHeader(u16::from_be_bytes([
                            decrypted[0],
                            decrypted[1],
                        ])
                            as usize);
                    }
                }
                HeaderReadState::WaitingHeader(header_size) => {
                    let this = &mut *self;
                    ready!(read_ahead::poll_fill(
                        this.inner.inner_mut(),
                        cx,
                        &mut this.read_buf,
                        header_size + 16,
                        false
                    ))?;
                    let key = &kdf::vmess_kdf_1_one_shot(
                        &this.resp_body_key,
                        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
                    )[..16];
                    let iv = &kdf::vmess_kdf_1_one_shot(
                        &this.resp_body_iv,
                        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
                    )[..12];
                    let enc_hdr = this.read_buf.split_to(header_size + 16);
                    let hdr = aes_gcm_decrypt(key, iv, &enc_hdr, None)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if hdr.len() < 4 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - header too short",
                        )));
                    }
                    if hdr[0] != this.resp_v {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - version mismatch",
                        )));
                    }
                    if hdr[2] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid response - dynamic port not supported",
                        )));
                    }
                    this.inner.prepend_read_buf(&mut this.read_buf);
                    this.read_state = HeaderReadState::Ready;
                }
                HeaderReadState::Ready => {
                    return Pin::new(&mut self.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn aes_cfb_encrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), anyhow::Error> {
    use aes::cipher::{AsyncStreamCipher, KeyIvInit};
    match key.len() {
        16 => {
            let cipher = cfb_mode::Encryptor::<aes::Aes128>::new(key.into(), iv.into());
            cipher.encrypt(data);
            Ok(())
        }
        _ => anyhow::bail!("invalid key length for aes-cfb"),
    }
}

fn aes_cfb_decrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), anyhow::Error> {
    use aes::cipher::{AsyncStreamCipher, KeyIvInit};
    match key.len() {
        16 => {
            let cipher = cfb_mode::Decryptor::<aes::Aes128>::new(key.into(), iv.into());
            cipher.decrypt(data);
            Ok(())
        }
        _ => anyhow::bail!("invalid key length for aes-cfb"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::TargetAddr;
    use crate::proxy::vmess_proto::client::{Builder, VmessOption};

    #[test]
    fn test_vmess_builder_new_valid() {
        let opt = VmessOption {
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            alter_id: 0,
            security: "auto".to_string(),
            udp: false,
            dst: TargetAddr::from_str2("example.com", 443).unwrap(),
        };
        let b = Builder::new(&opt).unwrap();
        assert!(b.is_aead);
        assert!(!b.is_udp);
    }

    #[test]
    fn test_vmess_builder_with_alter_id() {
        let opt = VmessOption {
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            alter_id: 1,
            security: "auto".to_string(),
            udp: false,
            dst: TargetAddr::from_str2("example.com", 443).unwrap(),
        };
        let b = Builder::new(&opt).unwrap();
        assert!(!b.is_aead);
        assert_eq!(b.user.len(), 2);
    }

    #[test]
    fn test_vmess_builder_non_uuid() {
        let opt = VmessOption {
            uuid: "not-a-valid-uuid".to_string(),
            alter_id: 0,
            security: "auto".to_string(),
            udp: false,
            dst: TargetAddr::from_str2("example.com", 443).unwrap(),
        };
        let builder = Builder::new(&opt).unwrap();
        assert_eq!(
            builder.user[0].uuid.to_string(),
            "58070d6e-216d-511b-86cf-43a1d0f54a0a"
        );
    }

    #[test]
    fn test_vmess_builder_security_options() {
        for sec in &["chacha20-poly1305", "aes-128-gcm", "none", "auto"] {
            let opt = VmessOption {
                uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
                alter_id: 0,
                security: sec.to_string(),
                udp: false,
                dst: TargetAddr::from_str2("example.com", 443).unwrap(),
            };
            assert!(
                Builder::new(&opt).is_ok(),
                "security '{sec}' should be valid"
            );
        }
    }

    #[test]
    fn test_hash_timestamp() {
        let result = hash_timestamp(1234567890);
        assert_eq!(result.len(), 16);
        assert_eq!(hash_timestamp(1234567890), result);
        assert_ne!(hash_timestamp(1234567891), result);
    }

    #[test]
    fn test_hmac_md5() {
        let key = b"test-key-123456";
        let data = b"test-data-789";
        let result = hmac_md5(key, data);
        assert_eq!(result.len(), 16);
        assert_eq!(hmac_md5(key, data), result);
        assert_ne!(hmac_md5(key, b"different"), result);
    }
}
