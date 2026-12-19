use anyhow::{Result, bail};
use base64::Engine;
use base64::alphabet::STANDARD as STANDARD_ALPHABET;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use bytes::Bytes;
use shadowsocks::ServerConfig;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::Address;
use std::net::{IpAddr, SocketAddr};

use crate::proxy::TargetAddr;
use crate::proxy::inbound::SubUri;

const BASE64_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &STANDARD_ALPHABET,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

const AEAD2022_KEY_DERIVE_CONTEXT: &str = "quicproxy shadowsocks 2022 key";

pub fn parse_cipher(cipher: &str) -> Result<CipherKind> {
    match cipher.trim().to_ascii_lowercase().as_str() {
        "aes-128-gcm" => Ok(CipherKind::AES_128_GCM),
        "aes-256-gcm" => Ok(CipherKind::AES_256_GCM),
        "chacha20-ietf-poly1305" => Ok(CipherKind::CHACHA20_POLY1305),
        "2022-blake3-aes-128-gcm" => Ok(CipherKind::AEAD2022_BLAKE3_AES_128_GCM),
        "2022-blake3-aes-256-gcm" => Ok(CipherKind::AEAD2022_BLAKE3_AES_256_GCM),
        "2022-blake3-chacha20-poly1305" | "2022-blake3-chacha20-ietf-poly1305" => {
            Ok(CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305)
        }
        "rc4-md5" => Ok(CipherKind::SS_RC4_MD5),
        "none" | "plain" => Ok(CipherKind::NONE),
        other => bail!("unsupported shadowsocks cipher: {other}"),
    }
}

pub fn address_to_target(addr: Address) -> TargetAddr {
    match addr {
        Address::SocketAddress(sa) => TargetAddr::Ip(sa),
        Address::DomainNameAddress(domain, port) => match domain.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(domain, port),
        },
    }
}

pub fn target_to_address(target: &TargetAddr) -> Address {
    match target {
        TargetAddr::Ip(sa) => Address::SocketAddress(*sa),
        TargetAddr::Domain(domain, port) => Address::DomainNameAddress(domain.clone(), *port),
    }
}

/// Decodes a base64 PSK matching `method.key_len()`, or deterministically derives one
/// with BLAKE3 so global plaintext user passwords work seamlessly with AEAD-2022.
pub fn derive_aead2022_key(method: CipherKind, password: &str) -> Bytes {
    if let Ok(decoded) = BASE64_INDIFFERENT.decode(password.trim())
        && decoded.len() == method.key_len()
    {
        return Bytes::from(decoded);
    }
    let derived = blake3::derive_key(AEAD2022_KEY_DERIVE_CONTEXT, password.as_bytes());
    Bytes::copy_from_slice(&derived[..method.key_len()])
}

pub fn derive_key(method: CipherKind, password: &str) -> Result<Bytes> {
    if method == CipherKind::NONE {
        return Ok(Bytes::new());
    }
    if method.is_aead_2022() {
        return Ok(derive_aead2022_key(method, password));
    }
    let cfg = ServerConfig::new(("127.0.0.1", 0), password, method)
        .map_err(|e| anyhow::anyhow!("shadowsocks key derivation failed: {e}"))?;
    Ok(Bytes::copy_from_slice(cfg.key()))
}

pub fn build_ss_uri(
    method: CipherKind,
    server_password: &str,
    server_key: &[u8],
    user_key_b64: Option<&str>,
    host: &str,
    port: u16,
    name: &str,
) -> Option<String> {
    let mut uri = SubUri::new("ss", host, port)?;
    if method.is_aead_2022() {
        let server_b64 = BASE64_STANDARD.encode(server_key);
        let full_pwd = match user_key_b64 {
            Some(uk) => format!("{server_b64}:{uk}"),
            None => server_b64,
        };
        uri.credentials(&method.to_string(), &full_pwd);
    } else {
        let raw = format!("{method}:{server_password}");
        uri.userinfo(&URL_SAFE_NO_PAD.encode(raw));
    }
    uri.fragment(name);
    Some(uri.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead2022_key_keeps_valid_base64_and_derives_plaintext() {
        let raw = [0x11u8; 16];
        let b64 = BASE64_STANDARD.encode(raw);
        let key = derive_aead2022_key(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &b64);
        assert_eq!(&key[..], &raw);

        let derived_a = derive_aead2022_key(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, "alice-pw");
        let derived_b = derive_aead2022_key(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, "alice-pw");
        assert_eq!(derived_a.len(), 16);
        assert_eq!(derived_a, derived_b);
        assert_ne!(
            derived_a,
            derive_aead2022_key(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, "bob-pw")
        );
    }

    #[test]
    fn build_ss_uri_formats_classic_and_2022() {
        let classic = build_ss_uri(
            CipherKind::AES_256_GCM,
            "secret",
            &[0u8; 32],
            None,
            "2001:db8::1",
            8388,
            "My Node",
        )
        .unwrap();
        let expected_userinfo = URL_SAFE_NO_PAD.encode("aes-256-gcm:secret");
        assert_eq!(
            classic,
            format!("ss://{expected_userinfo}@[2001:db8::1]:8388#My%20Node")
        );
        let parsed_classic = ServerConfig::from_url(&classic).unwrap();
        assert_eq!(parsed_classic.method(), CipherKind::AES_256_GCM);
        assert_eq!(parsed_classic.password(), "secret");

        let sk = [1u8; 16];
        let uk = BASE64_STANDARD.encode([2u8; 16]);
        let ss2022 = build_ss_uri(
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "",
            &sk,
            Some(&uk),
            "1.2.3.4",
            8389,
            "EIH",
        )
        .unwrap();
        let expected_pwd = crate::proxy::inbound::encode_uri_component(&format!(
            "{}:{uk}",
            BASE64_STANDARD.encode(sk)
        ));
        assert_eq!(
            ss2022,
            format!("ss://2022-blake3-aes-128-gcm:{expected_pwd}@1.2.3.4:8389#EIH")
        );
        assert!(url::Url::parse(&ss2022).is_ok());
    }
}
