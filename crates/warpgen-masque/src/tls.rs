//! MASQUE TLS 材料：注册私钥 → 每连接自签证书 + 对端公钥 pin。
//!
//! 官方客户端行为（usque 逆向）：客户端用 enroll 换出的 ECDSA P-256 私钥，
//! 每次连接动态生成一张 24h 有效的自签证书做客户端认证；服务端证书不做
//! CA 校验（SNI 与证书域名无关），改为把响应证书的 SPKI 与注册返回的
//! peer 公钥逐字节比对。

use anyhow::{Context, Result};
use base64::{Engine, prelude::BASE64_STANDARD};
use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use std::io::Write;
use std::time::Duration;
use tempfile::NamedTempFile;

/// quiche TLS 配置所需的临时 PEM 文件与 pin 校验材料。
pub struct TlsMaterial {
    pub cert_pem_file: NamedTempFile,
    pub key_pem_file: NamedTempFile,
    /// 注册返回的对端公钥（SPKI DER，base64 存储）。
    pub endpoint_pub_key_spki_der: Vec<u8>,
}

/// 用 base64（PKCS8 DER）私钥生成 24h 自签证书，写临时 PEM 文件供 quiche 加载。
pub fn prepare_tls_material(private_key_b64: &str, peer_public_key_b64: &str) -> Result<TlsMaterial> {
    let priv_key_der = BASE64_STANDARD
        .decode(private_key_b64.trim())
        .context("masque: private key base64 decode failed")?;
    let signing_key = SigningKey::from_pkcs8_der(&priv_key_der)
        .context("masque: parse ECDSA private key")?;

    let key_pair_pem = p256::pkcs8::EncodePrivateKey::to_pkcs8_pem(
        &signing_key,
        p256::pkcs8::LineEnding::LF,
    )
    .context("masque: encode private key to PEM")?;

    let key_pair = rcgen::KeyPair::from_pem(key_pair_pem.as_ref())
        .context("masque: load key pair into rcgen")?;

    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .context("masque: create certificate params")?;
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = time::OffsetDateTime::now_utc() + Duration::from_secs(24 * 60 * 60);

    let cert = params
        .self_signed(&key_pair)
        .context("masque: generate self-signed certificate")?;

    let mut cert_file = NamedTempFile::new().context("masque: create temp cert file")?;
    cert_file.write_all(cert.pem().as_bytes())?;
    cert_file.flush()?;

    let mut key_file = NamedTempFile::new().context("masque: create temp key file")?;
    key_file.write_all(key_pair_pem.as_bytes())?;
    key_file.flush()?;

    let endpoint_pub_key_spki_der = BASE64_STANDARD
        .decode(peer_public_key_b64.trim())
        .context("masque: peer public key base64 decode failed")?;

    Ok(TlsMaterial {
        cert_pem_file: cert_file,
        key_pem_file: key_file,
        endpoint_pub_key_spki_der,
    })
}

/// 校验对端 DER 证书的 SPKI 是否与 pin 的公钥一致。
pub fn verify_endpoint_key(peer_cert_der: &[u8], expected_spki_der: &[u8]) -> bool {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(peer_cert_der) else {
        tracing::warn!("masque: failed to parse peer certificate for key pinning");
        return false;
    };
    cert.tbs_certificate.subject_pki.raw == expected_spki_der
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey as _};
    use rand::RngCore;

    fn random_key_b64() -> (String, Vec<u8>) {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let key = SigningKey::from_slice(&seed).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        (BASE64_STANDARD.encode(der.as_bytes()), der.as_bytes().to_vec())
    }

    #[test]
    fn tls_material_roundtrip() {
        let (priv_b64, _) = random_key_b64();
        // 对端公钥用合法 SPKI DER：从同一把钥匙导出（内容无需真实匹配，只测编码链路）。
        let (_, pub_der) = random_key_b64();
        let pub_b64 = BASE64_STANDARD.encode(&pub_der);
        let material = prepare_tls_material(&priv_b64, &pub_b64).unwrap();
        assert_eq!(material.endpoint_pub_key_spki_der, pub_der);
        assert!(material.cert_pem_file.path().exists());
        assert!(material.key_pem_file.path().exists());
    }

    #[test]
    fn bad_private_key_fails_fast() {
        let (_, pub_der) = random_key_b64();
        let pub_b64 = BASE64_STANDARD.encode(&pub_der);
        assert!(prepare_tls_material("!!!", &pub_b64).is_err());
    }

    #[test]
    fn verify_key_compares_spki() {
        let (_, pub_der) = random_key_b64();
        // 用一把真实签发的自签证书测试：证书的 SPKI 就是签名钥匙的公钥。
        let (priv_b64, _) = random_key_b64();
        let material = prepare_tls_material(&priv_b64, &BASE64_STANDARD.encode(&pub_der)).unwrap();
        let cert_pem = std::fs::read_to_string(material.cert_pem_file.path()).unwrap();
        let cert_der = pem::parse(cert_pem).unwrap().into_contents();
        // pin 到同钥匙的 SPKI（即证书实际携带的）→ 匹配；pin 到随机另一把 → 不匹配。
        let (_, same_key_spki) = {
            let der = material.key_pem_file.path().to_path_buf();
            let pem_text = std::fs::read_to_string(der).unwrap();
            let key = SigningKey::from_pkcs8_pem(&pem_text).unwrap();
            let spki = key.verifying_key().to_public_key_der().unwrap();
            ((), spki.as_bytes().to_vec())
        };
        assert!(verify_endpoint_key(&cert_der, &same_key_spki));
        assert!(!verify_endpoint_key(&cert_der, &pub_der));
    }
}
