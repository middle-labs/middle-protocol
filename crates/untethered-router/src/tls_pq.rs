use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use untethered_nitro::{
    pq_compat_crypto_provider, pq_only_crypto_provider, pq_preferred_crypto_provider,
    require_pq_from_env,
};

/// Builds a `rustls::ClientConfig` backed by `aws-lc-rs` with post-quantum ML-KEM
/// key exchange preferred (or strictly required when `require_pq` is true).
///
/// When `strict_tls13` is true (used for inference payloads such as Lyber), only TLS 1.3
/// and 256-bit CNSA 2.0 AEAD suites (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`)
/// are enabled.
pub fn build_pq_client_tls_config(
    strict_tls13: bool,
    require_pq: bool,
) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(if require_pq {
        pq_only_crypto_provider()
    } else if strict_tls13 {
        pq_preferred_crypto_provider()
    } else {
        pq_compat_crypto_provider()
    });

    let builder = ClientConfig::builder_with_provider(provider);
    let config = if strict_tls13 || require_pq {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(config)
}

/// Builds a post-quantum TLS `ClientConfig` for inference upstreams, honoring
/// `ROUTER_TLS_REQUIRE_PQ` when strict ML-KEM enforcement is requested.
pub fn build_inference_client_tls_config() -> Result<ClientConfig, String> {
    build_pq_client_tls_config(true, require_pq_from_env())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use untethered_nitro::is_post_quantum_kx_group;

    #[test]
    fn pq_providers_prioritize_mlkem_and_256bit_aead() {
        let strict = pq_only_crypto_provider();
        assert!(strict
            .kx_groups
            .iter()
            .all(|g| is_post_quantum_kx_group(g.name())));
        assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(strict.kx_groups[1].name(), NamedGroup::MLKEM1024);
        assert_eq!(strict.cipher_suites.len(), 2);
        assert_eq!(
            strict.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );

        let preferred = pq_preferred_crypto_provider();
        assert_eq!(preferred.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(preferred.kx_groups[1].name(), NamedGroup::MLKEM1024);
        assert_eq!(preferred.kx_groups[3].name(), NamedGroup::secp384r1);
        assert_eq!(preferred.kx_groups.len(), 4);
        assert!(
            !preferred
                .kx_groups
                .iter()
                .any(|g| matches!(g.name(), NamedGroup::X25519 | NamedGroup::secp256r1)),
            "bare 256-bit ECC key exchange groups must be excluded"
        );
        assert_eq!(preferred.cipher_suites.len(), 2);

        assert!(build_pq_client_tls_config(true, true).is_ok());
        assert!(build_pq_client_tls_config(true, false).is_ok());
        assert!(build_pq_client_tls_config(false, false).is_ok());
    }

    #[tokio::test]
    async fn ml_dsa_87_cert_and_ml_kem_handshake_end_to_end() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose, SanType,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::ServerConfig;
        use tokio_rustls::{TlsAcceptor, TlsConnector};
        use x509_parser::prelude::FromDer;

        // 1. Generate ML-DSA-87 Root CA (FIPS 204 Category 5).
        let ca_kp = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Middle Private ML-DSA-87 Root CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);
        let ca_der = CertificateDer::from(ca_cert.der().as_ref().to_vec());

        // 2. Sign ML-DSA-87 end-entity server certificate with the ML-DSA-87 Root CA.
        let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "untethered-router-devnet.fly.dev");
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.subject_alt_names = vec![SanType::DnsName(
            "untethered-router-devnet.fly.dev".try_into().unwrap(),
        )];
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();
        let leaf_der = CertificateDer::from(leaf_cert.der().as_ref().to_vec());
        let leaf_key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_kp.serialized_der().to_vec()));

        // Verify x509-parser parses ML-DSA-87 leaf certificate and extracts SPKI DER cleanly.
        let (_, parsed) =
            x509_parser::certificate::X509Certificate::from_der(leaf_der.as_ref()).unwrap();
        assert!(parsed.public_key().raw.len() > 2500);

        let provider = Arc::new(pq_only_crypto_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key_der)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let accept_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let server_name = ServerName::try_from("untethered-router-devnet.fly.dev").unwrap();
        let client_tls = connector.connect(server_name, client_io).await.unwrap();
        let server_tls = accept_task.await.unwrap().unwrap();

        assert_eq!(
            client_tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server_tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            client_tls
                .get_ref()
                .1
                .negotiated_cipher_suite()
                .map(|s| s.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
    }

    #[tokio::test]
    async fn rust_server_ml_dsa_87_interops_with_openssl_pem_and_node_client() {
        use std::process::Command;

        // Skip gracefully if system openssl does not support ML-DSA-87 yet.
        let list_ok = Command::new("openssl")
            .args(["list", "-public-key-algorithms"])
            .output()
            .ok()
            .map(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .to_ascii_uppercase()
                        .contains("ML-DSA-87")
            })
            .unwrap_or(false);
        if !list_ok {
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "untethered-mldsa87-interop-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_crt = dir.join("ca.crt");
        let leaf_key = dir.join("tls.key");
        let leaf_csr = dir.join("tls.csr");
        let leaf_crt = dir.join("tls.crt");
        let ext_cnf = dir.join("leaf.ext");
        std::fs::write(
            &ext_cnf,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:untethered-router-devnet.fly.dev\n",
        )
        .unwrap();

        let run = |args: &[&str]| {
            let out = Command::new("openssl").args(args).output().unwrap();
            assert!(
                out.status.success(),
                "openssl {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run(&[
            "req",
            "-x509",
            "-newkey",
            "ML-DSA-87",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=Middle Devnet ML-DSA-87 CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run(&[
            "req",
            "-new",
            "-newkey",
            "ML-DSA-87",
            "-keyout",
            leaf_key.to_str().unwrap(),
            "-out",
            leaf_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=untethered-router-devnet.fly.dev",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            leaf_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            leaf_crt.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_cnf.to_str().unwrap(),
        ]);

        // Load OpenSSL-generated ML-DSA-87 leaf cert & key into rustls (aws-lc-rs).
        let cert_pem = std::fs::read(&leaf_crt).unwrap();
        let key_pem = std::fs::read(&leaf_key).unwrap();
        let mut cert_cur = std::io::Cursor::new(&cert_pem);
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut cert_cur)
                .collect::<Result<_, _>>()
                .unwrap();
        let mut key_cur = std::io::Cursor::new(&key_pem);
        let key = rustls_pemfile::private_key(&mut key_cur).unwrap().unwrap();

        let provider = Arc::new(pq_only_crypto_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 512];
            let _ = tls.read(&mut buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await;
            let _ = tls.shutdown().await;
        });

        // Connect from Node 24 (OpenSSL 3.5.9) verifying ML-DSA-87 cert + ML-KEM + AES-256-GCM.
        let ca_crt_str = ca_crt.to_str().unwrap().to_string();
        let node_out = tokio::task::spawn_blocking(move || {
            Command::new("node")
                .args([
                    "-e",
                    &format!(
                        r#"
                        const https = require('https');
                        const fs = require('fs');
                        const crypto = require('crypto');
                        const ca = fs.readFileSync({ca_crt_str:?});
                        const req = https.request({{
                          hostname: '127.0.0.1', port: {port}, path: '/',
                          servername: 'untethered-router-devnet.fly.dev',
                          ca, rejectUnauthorized: true,
                          minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
                          ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024',
                          ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
                        }}, (res) => {{
                          const info = {{
                            status: res.statusCode,
                            proto: res.socket.getProtocol(),
                            cipher: res.socket.getCipher().name,
                            kx: res.socket.getEphemeralKeyInfo().name,
                            keyType: new crypto.X509Certificate(res.socket.getPeerCertificate(false).raw).publicKey.asymmetricKeyType,
                          }};
                          res.resume();
                          res.on('end', () => console.log(JSON.stringify(info)));
                        }});
                        req.on('error', (e) => {{ console.error(e); process.exit(1); }});
                        req.end();
                        "#
                    ),
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();

        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            node_out.status.success(),
            "Node <-> Rust ML-DSA-87 handshake failed: {}",
            String::from_utf8_lossy(&node_out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&node_out.stdout).unwrap();
        assert_eq!(parsed["status"], 200);
        assert_eq!(parsed["proto"], "TLSv1.3");
        assert_eq!(parsed["cipher"], "TLS_AES_256_GCM_SHA384");
        assert_eq!(parsed["kx"], "X25519MLKEM768");
        assert_eq!(parsed["keyType"], "ml-dsa-87");
    }
}
