use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::attestation::{
    decode_pcr, deployment_binding, official_root_der, verify_bound_evidence, AttestationEvidence,
    DeploymentContext, NitroError, PcrExpectations,
};
use crate::framing::{
    check_request_target, normalize_headers, parse_endpoint_host_port, read_exact_bounded,
    read_frame, read_line_limited, send_frame, HANDSHAKE_TIMEOUT, HOP_HEADERS, HTTP_TIMEOUT,
    MAX_BODY, MAX_HEADERS, MAX_RESPONSE,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestedEndpointConfig {
    pub endpoint: String,
    pub pcr0: String,
    pub pcr3: String,
    pub network: String,
    pub program: String,
    pub provider: String,
    pub manifest_hash: String,
}

#[derive(Debug, Clone)]
pub struct AttestedHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AttestedHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AttestedHttpExchange {
    pub response: AttestedHttpResponse,
    pub evidence: AttestationEvidence,
}

/// Captures the peer leaf certificate during TLS 1.3 handshake and verifies the handshake signature.
/// Endpoint identity is cryptographically established immediately afterward by verifying the signed
/// AWS Nitro attestation quote bound to this exact certificate's SubjectPublicKeyInfo (SPKI) key.
#[derive(Debug)]
struct CapturePeerCertVerifier {
    provider: Arc<CryptoProvider>,
    peer_leaf_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturePeerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut guard = self
            .peer_leaf_der
            .lock()
            .map_err(|_| RustlsError::General("peer cert lock poisoned".into()))?;
        *guard = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General("TLS 1.3 is required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if !crate::pq::is_strong_tls13_sig_scheme(dss.scheme) {
            return Err(RustlsError::General(
                "256-bit ECC TLS signature scheme is forbidden on attested enclave channels".into(),
            ));
        }
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
            .into_iter()
            .filter(|s| crate::pq::is_strong_tls13_sig_scheme(*s))
            .collect()
    }
}

fn build_attested_tls_client(
    peer_leaf_der: Arc<Mutex<Option<Vec<u8>>>>,
) -> Result<ClientConfig, NitroError> {
    let provider = Arc::new(crate::pq::pq_only_crypto_provider());
    let verifier = Arc::new(CapturePeerCertVerifier {
        provider: provider.clone(),
        peer_leaf_der,
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NitroError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.enable_sni = false;
    Ok(cfg)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn extract_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, NitroError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| NitroError::Rejected("invalid peer TLS certificate".into()))?;
    Ok(cert.public_key().raw.to_vec())
}

async fn open_verified_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &AttestedEndpointConfig,
    root_der: &[u8],
) -> Result<
    (
        tokio_rustls::client::TlsStream<S>,
        AttestationEvidence,
        String,
        u16,
    ),
    NitroError,
> {
    let (host, port, _origin) = parse_endpoint_host_port(&config.endpoint)?;
    let pcrs = PcrExpectations {
        pcr0: decode_pcr(&config.pcr0)?,
        pcr3: decode_pcr(&config.pcr3)?,
    };
    let ctx = DeploymentContext {
        network: config.network.clone(),
        program: config.program.clone(),
        provider: config.provider.clone(),
        manifest_hash: config.manifest_hash.clone(),
    };
    let expected_context = deployment_binding(&ctx)?;

    let peer_leaf_der = Arc::new(Mutex::new(None));
    let tls_cfg = build_attested_tls_client(peer_leaf_der.clone())?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let server_name = ServerName::try_from("untethered-nitro-worker")
        .map_err(|_| NitroError::Tls("invalid server name".into()))?;
    let mut tls_stream = timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| NitroError::Rejected("TLS handshake timed out".into()))??;

    let negotiated_kx = tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name());
    if !negotiated_kx.is_some_and(crate::pq::is_post_quantum_kx_group) {
        return Err(NitroError::Rejected(
            "post-quantum TLS 1.3 key exchange is required".into(),
        ));
    }

    let leaf_der = peer_leaf_der
        .lock()
        .map_err(|_| NitroError::Tls("peer cert lock poisoned".into()))?
        .clone()
        .ok_or_else(|| NitroError::Rejected("missing peer TLS certificate".into()))?;
    let tls_key = extract_spki_der(&leaf_der)?;

    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let challenge = serde_json::json!({
        "network": ctx.network,
        "program": ctx.program,
        "provider": ctx.provider,
        "manifestHash": ctx.manifest_hash,
        "nonce": BASE64.encode(nonce),
    });
    send_frame(&mut tls_stream, &challenge).await?;

    let quote = read_frame(&mut tls_stream).await?;
    let quote_obj = quote
        .as_object()
        .filter(|m| m.len() == 1 && m.contains_key("document"))
        .ok_or_else(|| NitroError::Rejected("invalid quote frame".into()))?;
    let doc_b64 = quote_obj["document"]
        .as_str()
        .ok_or_else(|| NitroError::Rejected("invalid quote frame".into()))?;
    if doc_b64.len() > 4 * 9216usize.div_ceil(3) {
        return Err(NitroError::Rejected("invalid quote length".into()));
    }
    let document = BASE64
        .decode(doc_b64)
        .map_err(|_| NitroError::Rejected("invalid quote base64".into()))?;
    if document.len() > 9216 || BASE64.encode(&document) != doc_b64 {
        return Err(NitroError::Rejected("invalid quote base64".into()));
    }

    let evidence = verify_bound_evidence(
        &document,
        &nonce,
        &expected_context,
        &pcrs,
        &tls_key,
        root_der,
        now_ms(),
    )?;

    Ok((tls_stream, evidence, host, port))
}

async fn connect_tcp_verified(
    config: &AttestedEndpointConfig,
    root_der: &[u8],
) -> Result<
    (
        tokio_rustls::client::TlsStream<TcpStream>,
        AttestationEvidence,
        String,
        u16,
    ),
    NitroError,
> {
    let (host, port, _) = parse_endpoint_host_port(&config.endpoint)?;
    let tcp = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| NitroError::Rejected("TCP connect timed out".into()))??;
    let _ = tcp.set_nodelay(true);
    open_verified_stream(tcp, config, root_der).await
}

pub async fn probe_attested_endpoint(
    config: &AttestedEndpointConfig,
) -> Result<AttestationEvidence, NitroError> {
    probe_attested_endpoint_with_root(config, official_root_der()?).await
}

pub async fn probe_attested_endpoint_with_root(
    config: &AttestedEndpointConfig,
    root_der: &[u8],
) -> Result<AttestationEvidence, NitroError> {
    let (_stream, evidence, _, _) = connect_tcp_verified(config, root_der).await?;
    Ok(evidence)
}

pub async fn probe_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &AttestedEndpointConfig,
    root_der: &[u8],
) -> Result<AttestationEvidence, NitroError> {
    let (_stream, evidence, _, _) = open_verified_stream(stream, config, root_der).await?;
    Ok(evidence)
}

pub async fn attested_http_request(
    config: &AttestedEndpointConfig,
    req: &AttestedHttpRequest,
) -> Result<AttestedHttpResponse, NitroError> {
    attested_http_request_with_evidence(config, req)
        .await
        .map(|ex| ex.response)
}

pub async fn attested_http_request_with_evidence(
    config: &AttestedEndpointConfig,
    req: &AttestedHttpRequest,
) -> Result<AttestedHttpExchange, NitroError> {
    attested_http_request_with_root_and_evidence(config, req, official_root_der()?).await
}

pub async fn attested_http_request_with_root(
    config: &AttestedEndpointConfig,
    req: &AttestedHttpRequest,
    root_der: &[u8],
) -> Result<AttestedHttpResponse, NitroError> {
    attested_http_request_with_root_and_evidence(config, req, root_der)
        .await
        .map(|ex| ex.response)
}

pub async fn attested_http_request_with_root_and_evidence(
    config: &AttestedEndpointConfig,
    req: &AttestedHttpRequest,
    root_der: &[u8],
) -> Result<AttestedHttpExchange, NitroError> {
    let (host, port, _) = parse_endpoint_host_port(&config.endpoint)?;
    let tcp = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| NitroError::Rejected("TCP connect timed out".into()))??;
    let _ = tcp.set_nodelay(true);
    attested_http_over_stream_with_evidence(tcp, config, req, root_der).await
}

pub async fn attested_http_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    raw_stream: S,
    config: &AttestedEndpointConfig,
    req: &AttestedHttpRequest,
    root_der: &[u8],
) -> Result<AttestedHttpResponse, NitroError> {
    attested_http_over_stream_with_evidence(raw_stream, config, req, root_der)
        .await
        .map(|ex| ex.response)
}

pub async fn attested_http_over_stream_with_evidence<S: AsyncRead + AsyncWrite + Unpin>(
    raw_stream: S,
    config: &AttestedEndpointConfig,
    req: &AttestedHttpRequest,
    root_der: &[u8],
) -> Result<AttestedHttpExchange, NitroError> {
    check_request_target(&req.method, &req.path)?;
    if req.body.len() > MAX_BODY {
        return Err(NitroError::Rejected(
            "request body exceeds maximum size".into(),
        ));
    }
    if matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS") && !req.body.is_empty() {
        return Err(NitroError::Rejected("unexpected HTTP body".into()));
    }
    let headers = normalize_headers(&req.headers)?;
    for key in headers.keys() {
        if HOP_HEADERS.contains(&key.as_str())
            || matches!(key.as_str(), "host" | "content-length" | "expect")
        {
            return Err(NitroError::Rejected("unexpected HTTP header".into()));
        }
    }
    let header_sum: usize = headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    if header_sum > MAX_HEADERS {
        return Err(NitroError::Rejected("HTTP headers are too large".into()));
    }

    let (mut stream, evidence, host, port) =
        open_verified_stream(raw_stream, config, root_der).await?;
    let host_header = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };

    let response = timeout(
        HTTP_TIMEOUT,
        execute_http11(
            &mut stream,
            &host_header,
            &req.method,
            &req.path,
            &headers,
            &req.body,
        ),
    )
    .await
    .map_err(|_| NitroError::Rejected("HTTP request timed out".into()))??;

    Ok(AttestedHttpExchange { response, evidence })
}

async fn execute_http11<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host_header: &str,
    method: &str,
    path: &str,
    headers: &std::collections::HashMap<String, String>,
    body: &[u8],
) -> Result<AttestedHttpResponse, NitroError> {
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nhost: {host_header}\r\nconnection: close\r\n");
    if !body.is_empty() || method == "POST" {
        head.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let status_line = read_line_limited(&mut reader, MAX_HEADERS)
        .await?
        .ok_or_else(|| NitroError::Rejected("invalid HTTP status line".into()))?;
    if !status_line.ends_with("\r\n") {
        return Err(NitroError::Rejected("invalid HTTP status line".into()));
    }
    let mut parts = status_line.trim_end_matches("\r\n").splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| NitroError::Rejected("invalid HTTP status line".into()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(NitroError::Rejected(
            "unsupported HTTP response version".into(),
        ));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NitroError::Rejected("invalid HTTP status code".into()))?;
    if !(200..=599).contains(&status) || (300..400).contains(&status) {
        return Err(NitroError::Rejected(
            "unexpected HTTP response status".into(),
        ));
    }

    let mut resp_headers: Vec<(String, String)> = Vec::new();
    let mut total_hdr_bytes = status_line.len();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    loop {
        let Some(line) = read_line_limited(&mut reader, MAX_HEADERS).await? else {
            return Err(NitroError::Rejected(
                "unexpected EOF in HTTP headers".into(),
            ));
        };
        total_hdr_bytes = total_hdr_bytes.saturating_add(line.len());
        if total_hdr_bytes > MAX_HEADERS * 4 {
            return Err(NitroError::Rejected(
                "HTTP response headers too large".into(),
            ));
        }
        if line == "\r\n" {
            break;
        }
        let trimmed = line
            .strip_suffix("\r\n")
            .ok_or_else(|| NitroError::Rejected("invalid HTTP header line".into()))?;
        let (name, value) = trimmed
            .split_once(':')
            .ok_or_else(|| NitroError::Rejected("invalid HTTP header line".into()))?;
        let lower = name.trim().to_ascii_lowercase();
        let val = value.trim().to_string();
        if lower == "content-length" {
            if content_length.is_some()
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(NitroError::Rejected("invalid Content-Length".into()));
            }
            content_length = Some(
                val.parse::<usize>()
                    .map_err(|_| NitroError::Rejected("invalid Content-Length".into()))?,
            );
        }
        if lower == "transfer-encoding" {
            if val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else {
                return Err(NitroError::Rejected("unsupported Transfer-Encoding".into()));
            }
        }
        if !HOP_HEADERS.contains(&lower.as_str())
            && lower != "content-length"
            && lower != "set-cookie"
        {
            resp_headers.push((lower, val));
        }
    }
    if chunked && content_length.is_some() {
        return Err(NitroError::Rejected(
            "conflicting Content-Length and Transfer-Encoding".into(),
        ));
    }

    let resp_body = if method == "HEAD" || status == 204 || status == 205 {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut reader).await?
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE {
            return Err(NitroError::Rejected("HTTP response is too large".into()));
        }
        read_exact_bounded(&mut reader, len).await?
    } else {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if buf.len().checked_add(n).is_none_or(|t| t > MAX_RESPONSE) {
                return Err(NitroError::Rejected("HTTP response is too large".into()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf
    };

    Ok(AttestedHttpResponse {
        status,
        headers: resp_headers,
        body: resp_body,
    })
}

async fn read_chunked_body<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, NitroError> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 64 * 1024];
    loop {
        let Some(line) = read_line_limited(reader, 256).await? else {
            return Err(NitroError::Rejected("invalid HTTP chunk size".into()));
        };
        if !line.ends_with("\r\n") {
            return Err(NitroError::Rejected("invalid HTTP chunk size".into()));
        }
        let size_hex = line
            .trim_end_matches("\r\n")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NitroError::Rejected("invalid HTTP chunk size".into()));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| NitroError::Rejected("invalid HTTP chunk size".into()))?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let Some(trailer) = read_line_limited(reader, MAX_HEADERS).await? else {
                    break;
                };
                if trailer == "\r\n" {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                if trailer_bytes > MAX_HEADERS {
                    return Err(NitroError::Rejected("HTTP chunk trailers too large".into()));
                }
            }
            break;
        }
        if out
            .len()
            .checked_add(chunk_len)
            .is_none_or(|t| t > MAX_RESPONSE)
        {
            return Err(NitroError::Rejected("HTTP response is too large".into()));
        }
        let mut remaining = chunk_len;
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            let n = reader.read(&mut scratch[..want]).await?;
            if n == 0 {
                return Err(NitroError::Rejected("unexpected EOF in HTTP chunk".into()));
            }
            out.extend_from_slice(&scratch[..n]);
            remaining -= n;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(NitroError::Rejected("invalid HTTP chunk terminator".into()));
        }
    }
    Ok(out)
}
