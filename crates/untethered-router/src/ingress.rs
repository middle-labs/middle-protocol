use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, HOST, LOCATION, STRICT_TRANSPORT_SECURITY};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::CertificateDer;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use untethered_nitro::{
    pq_only_crypto_provider, pq_preferred_crypto_provider, require_pq_from_env,
};

const MAX_CONCURRENT_CONNECTIONS: usize = 512;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_CONNECTION_LIFETIME: Duration = Duration::from_secs(300);
const CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(30);
const HSTS_HEADER_VALUE: &str = "max-age=63072000; includeSubDomains; preload";

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone)]
pub struct IngressConfig {
    pub bind_addr: SocketAddr,
    pub upstream_addr: SocketAddr,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub require_pq: bool,
    pub http_redirect_addr: Option<SocketAddr>,
    pub acme_webroot: Option<PathBuf>,
}

/// Validates that the reverse-proxy upstream target is strictly loopback (`127.0.0.1` or `::1`)
/// so the ingress terminator can never be turned into an open proxy.
pub fn parse_loopback_upstream(raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| format!("Invalid ROUTER_UPSTREAM_ADDR: {raw}"))?;
    if !addr.ip().is_loopback() {
        return Err("ROUTER_UPSTREAM_ADDR must be a loopback address (127.0.0.1 or ::1)".into());
    }
    if addr.port() == 0 {
        return Err("ROUTER_UPSTREAM_ADDR port must be non-zero".into());
    }
    Ok(addr)
}

/// Builds a TLS 1.3 `TlsAcceptor` backed by `aws-lc-rs` with post-quantum ML-KEM key exchange
/// (`X25519MLKEM768`, `MLKEM1024`, `SECP256R1MLKEM768`, plus `SECP384R1` stopgap when
/// `require_pq` is false; zero bare 256-bit ECC) and 256-bit CNSA 2.0 AEAD suites only.
pub fn build_ingress_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    require_pq: bool,
) -> Result<TlsAcceptor, String> {
    let cert_file =
        File::open(cert_path).map_err(|_| "Failed to open ingress TLS certificate".to_string())?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|_| "Invalid ingress TLS certificate PEM".to_string())?;
    if certs.is_empty() {
        return Err("Ingress TLS certificate PEM is empty".into());
    }

    let key_file =
        File::open(key_path).map_err(|_| "Failed to open ingress TLS private key".to_string())?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| "Invalid ingress TLS private key PEM".to_string())?
        .ok_or_else(|| "Missing ingress TLS private key".to_string())?;

    let provider = Arc::new(if require_pq {
        pq_only_crypto_provider()
    } else {
        pq_preferred_crypto_provider()
    });
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn cert_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

fn spawn_cert_reloader(
    acceptor: Arc<RwLock<TlsAcceptor>>,
    cert_path: PathBuf,
    key_path: PathBuf,
    require_pq: bool,
) {
    tokio::spawn(async move {
        let mut last_cert_mtime = cert_mtime(&cert_path);
        let mut last_key_mtime = cert_mtime(&key_path);
        loop {
            sleep(CERT_RELOAD_INTERVAL).await;
            let cur_cert = cert_mtime(&cert_path);
            let cur_key = cert_mtime(&key_path);
            if cur_cert != last_cert_mtime || cur_key != last_key_mtime {
                match build_ingress_tls_acceptor(&cert_path, &key_path, require_pq) {
                    Ok(next) => {
                        if let Ok(mut guard) = acceptor.write() {
                            *guard = next;
                            last_cert_mtime = cur_cert;
                            last_key_mtime = cur_key;
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "Ingress TLS certificate reload failed (keeping active cert): {err}"
                        );
                    }
                }
            }
        }
    });
}

fn strip_hop_by_hop(headers: &mut http::HeaderMap) {
    let mut extra_remove: Vec<HeaderName> = Vec::new();
    if let Some(conn_val) = headers.get("connection").and_then(|v| v.to_str().ok()) {
        for token in conn_val.split(',') {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    extra_remove.push(name);
                }
            }
        }
    }
    for name in HOP_BY_HOP_HEADERS {
        headers.remove(*name);
    }
    for name in extra_remove {
        headers.remove(&name);
    }
}

fn error_response(status: StatusCode, msg: &'static str) -> Response<axum::body::Body> {
    let mut resp = Response::new(axum::body::Body::from(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static(HSTS_HEADER_VALUE),
    );
    resp
}

async fn forward_request(
    mut req: Request<Incoming>,
    upstream_addr: SocketAddr,
    peer_ip: IpAddr,
) -> Result<Response<axum::body::Body>, std::convert::Infallible> {
    strip_hop_by_hop(req.headers_mut());
    // Overwrite client-supplied forwarding headers so the app sees authenticated ingress state.
    req.headers_mut().insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Ok(val) = HeaderValue::from_str(&peer_ip.to_string()) {
        req.headers_mut()
            .insert(HeaderName::from_static("x-forwarded-for"), val);
    }
    if let Some(host_val) = req.headers().get(HOST).cloned() {
        req.headers_mut()
            .insert(HeaderName::from_static("x-forwarded-host"), host_val);
    }

    let stream = match timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(upstream_addr)).await {
        Ok(Ok(s)) => s,
        _ => {
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                "Upstream unavailable",
            ))
        }
    };
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(_) => {
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                "Upstream handshake failed",
            ))
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    match sender.send_request(req).await {
        Ok(upstream_resp) => {
            let (mut parts, body) = upstream_resp.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.headers.insert(
                STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static(HSTS_HEADER_VALUE),
            );
            Ok(Response::from_parts(parts, axum::body::Body::new(body)))
        }
        Err(_) => Ok(error_response(
            StatusCode::BAD_GATEWAY,
            "Upstream request failed",
        )),
    }
}

fn is_valid_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sanitize_redirect_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    let host_only = trimmed.split(':').next()?;
    if host_only.is_empty()
        || !host_only
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(host_only.to_string())
}

async fn handle_http_redirect_or_acme(
    req: Request<Incoming>,
    acme_webroot: Option<Arc<PathBuf>>,
) -> Result<Response<axum::body::Body>, std::convert::Infallible> {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    if let (Some(webroot), Some(token)) = (
        acme_webroot.as_ref(),
        req.uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/"),
    ) {
        if is_valid_acme_token(token) {
            let file_path = webroot.join(token);
            if let Ok(Ok(bytes)) =
                tokio::task::spawn_blocking(move || std::fs::read(&file_path)).await
            {
                let mut resp = Response::new(axum::body::Body::from(bytes));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                return Ok(resp);
            }
        }
        let mut resp = Response::new(axum::body::Body::from("Not found"));
        *resp.status_mut() = StatusCode::NOT_FOUND;
        return Ok(resp);
    }

    let Some(host) = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_redirect_host)
    else {
        let mut resp = Response::new(axum::body::Body::from("Bad Request"));
        *resp.status_mut() = StatusCode::BAD_REQUEST;
        return Ok(resp);
    };

    let target = format!("https://{host}{path_and_query}");
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::PERMANENT_REDIRECT;
    if let Ok(loc) = HeaderValue::from_str(&target) {
        resp.headers_mut().insert(LOCATION, loc);
    }
    Ok(resp)
}

async fn serve_http_redirect_listener(
    listener: TcpListener,
    acme_webroot: Option<PathBuf>,
) -> Result<(), String> {
    let webroot = acme_webroot.map(Arc::new);
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let webroot = webroot.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_http_redirect_or_acme(req, webroot.clone()));
            let _ = timeout(
                Duration::from_secs(15),
                hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HTTP_HEADER_TIMEOUT)
                    .keep_alive(false)
                    .serve_connection(io, svc),
            )
            .await;
        });
    }
}

/// Runs the post-quantum TLS 1.3 reverse-proxy ingress terminating HTTPS on `config.bind_addr`
/// and streaming requests/SSE responses to loopback `config.upstream_addr`.
pub async fn run_ingress(config: IngressConfig) -> Result<(), String> {
    if !config.upstream_addr.ip().is_loopback() {
        return Err("Ingress upstream must be a loopback address".into());
    }
    let initial_acceptor =
        build_ingress_tls_acceptor(&config.cert_path, &config.key_path, config.require_pq)?;
    let acceptor = Arc::new(RwLock::new(initial_acceptor));
    spawn_cert_reloader(
        acceptor.clone(),
        config.cert_path.clone(),
        config.key_path.clone(),
        config.require_pq,
    );

    if let Some(http_addr) = config.http_redirect_addr {
        let http_listener = TcpListener::bind(http_addr)
            .await
            .map_err(|e| format!("Failed to bind HTTP redirect listener on {http_addr}: {e}"))?;
        let webroot = config.acme_webroot.clone();
        println!("Ingress HTTP redirect/ACME ready on http://{http_addr}");
        tokio::spawn(async move {
            let _ = serve_http_redirect_listener(http_listener, webroot).await;
        });
    }

    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|e| format!("Failed to bind TLS ingress on {}: {e}", config.bind_addr))?;
    println!(
        "Post-quantum TLS 1.3 ingress ready on https://{} -> http://{} (require_pq={})",
        config.bind_addr, config.upstream_addr, config.require_pq
    );

    serve_tls_ingress_listener(listener, acceptor, config.upstream_addr).await
}

pub async fn serve_tls_ingress_listener(
    listener: TcpListener,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    upstream_addr: SocketAddr,
) -> Result<(), String> {
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let tls_acceptor = match acceptor.read() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                drop(stream);
                continue;
            }
        };
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = timeout(TLS_HANDSHAKE_TIMEOUT, tls_acceptor.accept(stream)).await
            else {
                return;
            };
            let io = TokioIo::new(tls);
            let peer_ip = peer_addr.ip();
            let svc = service_fn(move |req| forward_request(req, upstream_addr, peer_ip));
            let _ = timeout(
                HTTP_CONNECTION_LIFETIME,
                hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HTTP_HEADER_TIMEOUT)
                    .serve_connection(io, svc),
            )
            .await;
        });
    }
}

pub fn ingress_require_pq() -> bool {
    require_pq_from_env()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::{ClientConfig, NamedGroup, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    #[test]
    fn loopback_upstream_validation_rejects_remote_hosts() {
        assert!(parse_loopback_upstream("127.0.0.1:3000").is_ok());
        assert!(parse_loopback_upstream("[::1]:3000").is_ok());
        assert!(parse_loopback_upstream("0.0.0.0:3000").is_err());
        assert!(parse_loopback_upstream("10.0.0.5:3000").is_err());
        assert!(parse_loopback_upstream("127.0.0.1:0").is_err());
    }

    #[test]
    fn acme_token_validation_blocks_path_traversal() {
        assert!(is_valid_acme_token("AbC123_-xyz"));
        assert!(!is_valid_acme_token(""));
        assert!(!is_valid_acme_token("../etc/passwd"));
        assert!(!is_valid_acme_token("foo/bar"));
        assert!(!is_valid_acme_token("token.txt"));
    }

    #[tokio::test]
    async fn pq_ingress_proxies_https_with_mlkem_hsts_and_rejects_bare_256bit_ecc() {
        // 1. Start a local loopback HTTP backend mimicking Next.js on 127.0.0.1.
        let app = Router::new().route(
            "/health",
            get(|headers: http::HeaderMap| async move {
                let proto = headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("missing");
                format!("ok:{proto}")
            }),
        );
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let _ = axum::serve(backend_listener, app).await;
        });

        // 2. Generate a P-384 CA + P-384 leaf certificate (matching ACME P-384 for browsers).
        let dir = std::env::temp_dir().join(format!("untethered-ingress-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test P-384 Root");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_kp);

        let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut leaf_params = CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "app.middlelabs.ai");
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.subject_alt_names =
            vec![SanType::DnsName("app.middlelabs.ai".try_into().unwrap())];
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();

        let cert_path = dir.join("tls.crt");
        let key_path = dir.join("tls.key");
        std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
        std::fs::write(&key_path, leaf_kp.serialize_pem()).unwrap();

        let acceptor = Arc::new(RwLock::new(
            build_ingress_tls_acceptor(&cert_path, &key_path, false).unwrap(),
        ));
        let ingress_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress_listener.local_addr().unwrap();
        let ingress_task = tokio::spawn(serve_tls_ingress_listener(
            ingress_listener,
            acceptor,
            backend_addr,
        ));

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_cert.der().as_ref().to_vec()))
            .unwrap();

        // 3. Connect with PQ client -> must negotiate X25519MLKEM768 + AES-256-GCM + HSTS.
        let pq_client_cfg =
            ClientConfig::builder_with_provider(Arc::new(pq_only_crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(pq_client_cfg));
        let tcp = TcpStream::connect(ingress_addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("app.middlelabs.ai").unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            tls.get_ref().1.negotiated_cipher_suite().map(|s| s.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        tls.write_all(
            b"GET /health HTTP/1.1\r\nHost: app.middlelabs.ai\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut response = String::new();
        tls.read_to_string(&mut response).await.unwrap();
        assert!(
            response.contains("200 OK"),
            "unexpected response: {response}"
        );
        assert!(response
            .to_ascii_lowercase()
            .contains("strict-transport-security: max-age=63072000"));
        assert!(
            response.ends_with("ok:https"),
            "spoofed x-forwarded-proto must be overwritten: {response}"
        );

        // 4. Bare 256-bit ECC client (X25519/P-256 only) MUST be rejected at TLS handshake.
        let mut ecc256_provider = rustls::crypto::aws_lc_rs::default_provider();
        ecc256_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        ];
        let ecc256_cfg = ClientConfig::builder_with_provider(Arc::new(ecc256_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let ecc256_connector = TlsConnector::from(Arc::new(ecc256_cfg));
        let tcp2 = TcpStream::connect(ingress_addr).await.unwrap();
        assert!(
            ecc256_connector.connect(server_name, tcp2).await.is_err(),
            "ingress must reject bare 256-bit ECC clients"
        );

        ingress_task.abort();
        backend_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
