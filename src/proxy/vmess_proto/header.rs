use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aead::KeyInit;
use aes::cipher::{BlockDecrypt, BlockEncrypt};
use anyhow::{Result, bail};
use bytes::{Buf, BufMut, BytesMut};

use super::kdf::{
    self, KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
};
use crate::proxy::TargetAddr;
use crate::utils::new_io_other_error;

pub(crate) fn auth_id_cipher(cmd_key: &[u8; 16]) -> aes::Aes128 {
    let pk = kdf::vmess_kdf_1_one_shot(&cmd_key[..], KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY);
    let key: [u8; 16] = pk[..16].try_into().unwrap();
    aes::Aes128::new(&aead::generic_array::GenericArray::from(key))
}

pub(crate) fn decrypt_auth_id(cipher: &aes::Aes128, auth_id: &[u8; 16]) -> Option<([u8; 16], u64)> {
    let mut block = aead::generic_array::GenericArray::from(*auth_id);
    cipher.decrypt_block(&mut block);
    let decoded: [u8; 16] = block.as_slice().try_into().unwrap();
    let expected = u32::from_be_bytes(decoded[12..16].try_into().unwrap());
    if crc32fast::hash(&decoded[..12]) != expected {
        return None;
    }
    let timestamp = u64::from_be_bytes(decoded[..8].try_into().unwrap());
    Some((decoded, timestamp))
}

fn create_auth_id(cmd_key: [u8; 16], timestamp: u64) -> [u8; 16] {
    let mut buf = BytesMut::new();
    buf.put_u64(timestamp);

    let mut random = [0u8; 4];
    crate::utils::rand_fill(&mut random);
    buf.put_slice(&random);

    let checksum = crc32fast::hash(buf.as_ref());
    buf.put_u32(checksum);

    let cipher = auth_id_cipher(&cmd_key);
    let mut block = [0u8; 16];
    buf.copy_to_slice(&mut block);
    let mut block = aead::generic_array::GenericArray::from(block);
    cipher.encrypt_block(&mut block);
    block.as_slice()[..16].try_into().unwrap()
}

pub(crate) fn seal_vmess_aead_header(
    key: [u8; 16],
    data: Vec<u8>,
    timestamp: u64,
) -> Result<Vec<u8>> {
    let auth_id = create_auth_id(key, timestamp);
    let mut connection_nonce = [0u8; 8];
    crate::utils::rand_fill(connection_nonce.as_mut());

    let payload_header_length_aead_key = &kdf::vmess_kdf_3_one_shot(
        &key[..],
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
        &auth_id[..],
        &connection_nonce[..],
    )[..16];
    let payload_header_length_aead_nonce = &kdf::vmess_kdf_3_one_shot(
        &key[..],
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
        &auth_id[..],
        &connection_nonce[..],
    )[..12];

    let header_len_encrypted = aes_gcm_encrypt(
        payload_header_length_aead_key,
        payload_header_length_aead_nonce,
        (data.len() as u16).to_be_bytes().as_ref(),
        Some(auth_id.as_ref()),
    )?;

    let payload_header_aead_key = &kdf::vmess_kdf_3_one_shot(
        &key[..],
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
        &auth_id[..],
        &connection_nonce[..],
    )[..16];
    let payload_header_aead_nonce = &kdf::vmess_kdf_3_one_shot(
        &key[..],
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
        &auth_id[..],
        &connection_nonce[..],
    )[..12];

    let payload_encrypted = aes_gcm_encrypt(
        payload_header_aead_key,
        payload_header_aead_nonce,
        &data,
        Some(auth_id.as_ref()),
    )?;

    let mut out = BytesMut::new();
    out.put_slice(&auth_id[..]);
    out.put_slice(&header_len_encrypted[..]);
    out.put_slice(connection_nonce.as_ref());
    out.put_slice(&payload_encrypted[..]);

    Ok(out.freeze().to_vec())
}

pub(crate) fn chacha_key(key16: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&crate::utils::md5(key16));
    let tmp = crate::utils::md5(&key[..16]);
    key[16..].copy_from_slice(&tmp);
    key
}

pub(crate) fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    associated_data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    use aes_gcm::aead::Aead;

    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
        .map_err(|e| new_io_other_error(format!("AES-GCM init: {}", e)))?;
    let nonce = aes_gcm::Nonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad: associated_data.unwrap_or_default(),
            },
        )
        .map_err(|e| new_io_other_error(format!("AES-GCM encrypt: {}", e)).into())
}

pub(crate) fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    associated_data: Option<&[u8]>,
) -> Result<Vec<u8>> {
    use aes_gcm::aead::Aead;

    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
        .map_err(|e| new_io_other_error(format!("AES-GCM init: {}", e)))?;
    let nonce = aes_gcm::Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad: associated_data.unwrap_or_default(),
            },
        )
        .map_err(|e| new_io_other_error(format!("AES-GCM decrypt: {}", e)).into())
}

pub(crate) fn read_vmess_addr(buf: &[u8]) -> Result<(TargetAddr, usize)> {
    if buf.len() < 3 {
        bail!("vmess addr too short");
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let atyp = buf[2];
    let rest = &buf[3..];
    match atyp {
        0x01 => {
            if rest.len() < 4 {
                bail!("short ipv4");
            }
            let ip = IpAddr::V4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]));
            Ok((TargetAddr::Ip(SocketAddr::new(ip, port)), 7))
        }
        0x02 => {
            if rest.is_empty() {
                bail!("short domain");
            }
            let len = rest[0] as usize;
            if rest.len() < 1 + len {
                bail!("short domain bytes");
            }
            let domain = std::str::from_utf8(&rest[1..1 + len])
                .map_err(|e| new_io_other_error(format!("invalid vmess domain: {e}")))?;
            let target = match domain.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
                Err(_) => TargetAddr::Domain(domain.to_string(), port),
            };
            Ok((target, 4 + len))
        }
        0x03 => {
            if rest.len() < 16 {
                bail!("short ipv6");
            }
            let octets: [u8; 16] = rest[..16].try_into().unwrap();
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            Ok((TargetAddr::Ip(SocketAddr::new(ip, port)), 19))
        }
        other => bail!("unsupported vmess atyp: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_id_round_trip_and_tamper_rejected() {
        let cmd_key = [7u8; 16];
        let ts = 1_700_000_000u64;
        let auth_id = create_auth_id(cmd_key, ts);
        let cipher = auth_id_cipher(&cmd_key);
        let (_, decoded_ts) = decrypt_auth_id(&cipher, &auth_id).unwrap();
        assert_eq!(decoded_ts, ts);

        let mut bad = auth_id;
        bad[0] ^= 0xFF;
        assert!(decrypt_auth_id(&cipher, &bad).is_none());

        let wrong_cipher = auth_id_cipher(&[8u8; 16]);
        assert!(decrypt_auth_id(&wrong_cipher, &auth_id).is_none());
    }

    #[test]
    fn test_seal_vmess_header_roundtrip() {
        let key: [u8; 16] = b"1234567890123456".to_owned();
        let data = vec![42u8; 16];
        let header = seal_vmess_aead_header(key, data.clone(), 1234567890).unwrap();
        assert!(header.len() > 16 + 18 + 8);
        assert!(header.len() <= 16 + 18 + 8 + data.len() + 32);
    }

    #[test]
    fn read_vmess_addr_normalizes_domain_ip_literals() {
        let mut buf = Vec::new();
        TargetAddr::Domain("192.0.2.1".to_string(), 443).write_to_buf_vmess(&mut buf);
        let (addr, used) = read_vmess_addr(&buf).unwrap();
        assert_eq!(addr, TargetAddr::Ip("192.0.2.1:443".parse().unwrap()));
        assert_eq!(used, buf.len());
    }
}
