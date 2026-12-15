use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::attestation::{deployment_binding, DeploymentContext, NitroError};
use crate::client::{AttestedHttpRequest, AttestedHttpResponse};
use crate::framing::{
    check_request_target, normalize_headers, read_exact_bounded, read_frame, read_line_limited,
    send_frame, HANDSHAKE_TIMEOUT, HOP_HEADERS, HTTP_TIMEOUT, MAX_BODY, MAX_HEADERS, MAX_RESPONSE,
};

pub trait AttestationProvider: Send + Sync {
    fn attest(
        &self,
        user_data: &[u8],
        nonce: &[u8],
        public_key: &[u8],
    ) -> Result<Vec<u8>, NitroError>;
}

pub type InProcessHttpHandler = Arc<
    dyn Fn(AttestedHttpRequest) -> Pin<Box<dyn Future<Output = AttestedHttpResponse> + Send>>
        + Send
        + Sync,
>;

pub struct EphemeralTlsSession {
    pub acceptor: TlsAcceptor,
    pub spki_der: Vec<u8>,
}

/// Generates an ephemeral P-384 self-signed TLS 1.3 session key and certificate purely in memory,
/// enforcing post-quantum ML-KEM key exchange and 256-bit CNSA 2.0 AEAD cipher suites.
///
/// P-384 (120-byte SPKI DER) stays well within AWS Nitro NSM's 1024-byte `public_key` bound
/// while matching AWS Nitro's P-384 attestation root chain.
pub fn generate_ephemeral_session_tls() -> Result<EphemeralTlsSession, NitroError> {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
        .map_err(|e| NitroError::Tls(e.to_string()))?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "untethered-nitro-worker");
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| NitroError::Tls(e.to_string()))?;

    let cert_der = cert.der().as_ref().to_vec();
    let (_, parsed) = X509Certificate::from_der(&cert_der)
        .map_err(|_| NitroError::Tls("failed to parse generated session cert".into()))?;
    let spki_der = parsed.public_key().raw.to_vec();

    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialized_der().to_vec()));
    let provider = Arc::new(crate::pq::pq_only_crypto_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NitroError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
        .map_err(|e| NitroError::Tls(e.to_string()))?;
    server_cfg.send_tls13_tickets = 0;

    Ok(EphemeralTlsSession {
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        spki_der,
    })
}

async fn perform_server_attestation<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    spki_der: &[u8],
    deployment_binding_bytes: &[u8; 32],
    attester: Arc<dyn AttestationProvider>,
) -> Result<(), NitroError> {
    let challenge = read_frame(stream).await?;
    let obj = challenge
        .as_object()
        .filter(|m| m.len() == 5)
        .ok_or_else(|| NitroError::Rejected("invalid challenge".into()))?;
    let get_str = |key: &str| {
        obj.get(key)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| NitroError::Rejected("invalid challenge".into()))
    };
    let nonce_b64 = get_str("nonce")?;
    let nonce = BASE64
        .decode(&nonce_b64)
        .map_err(|_| NitroError::Rejected("invalid challenge nonce".into()))?;
    if nonce.len() != 32 || BASE64.encode(&nonce) != nonce_b64 {
        return Err(NitroError::Rejected("invalid challenge nonce".into()));
    }
    let req_ctx = DeploymentContext {
        network: get_str("network")?,
        program: get_str("program")?,
        provider: get_str("provider")?,
        manifest_hash: get_str("manifestHash")?,
    };
    let req_binding = deployment_binding(&req_ctx)?;
    if &req_binding != deployment_binding_bytes {
        return Err(NitroError::Rejected(
            "challenge differs from the enclave deployment".into(),
        ));
    }
    let binding_copy = *deployment_binding_bytes;
    let spki_copy = spki_der.to_vec();
    let document =
        tokio::task::spawn_blocking(move || attester.attest(&binding_copy, &nonce, &spki_copy))
            .await
            .map_err(|_| NitroError::Rejected("Nitro attestation task failed".into()))??;
    send_frame(
        stream,
        &serde_json::json!({ "document": BASE64.encode(document) }),
    )
    .await?;
    Ok(())
}

async fn read_canonical_http_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<AttestedHttpRequest, NitroError> {
    let mut reader = BufReader::new(stream);
    let Some(start_line) = read_line_limited(&mut reader, MAX_HEADERS).await? else {
        return Err(NitroError::Rejected("invalid HTTP request line".into()));
    };
    if !start_line.ends_with("\r\n") {
        return Err(NitroError::Rejected("invalid HTTP request line".into()));
    }
    let parts: Vec<&str> = start_line.trim_end_matches("\r\n").split(' ').collect();
    if parts.len() != 3 {
        return Err(NitroError::Rejected("invalid HTTP request line".into()));
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    check_request_target(method, target)?;
    if version != "HTTP/1.1" {
        return Err(NitroError::Rejected("unsupported HTTP version".into()));
    }

    let mut header_bytes = start_line.len();
    let mut fields = Vec::new();
    loop {
        let Some(line) = read_line_limited(&mut reader, MAX_HEADERS).await? else {
            return Err(NitroError::Rejected("invalid HTTP headers".into()));
        };
        if !line.ends_with("\r\n") {
            return Err(NitroError::Rejected("invalid HTTP headers".into()));
        }
        if line == "\r\n" {
            break;
        }
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADERS {
            return Err(NitroError::Rejected("invalid HTTP headers".into()));
        }
        let trimmed = line.trim_end_matches("\r\n");
        let (name, value) = trimmed
            .split_once(':')
            .ok_or_else(|| NitroError::Rejected("invalid HTTP headers".into()))?;
        fields.push((name.to_string(), value.trim_matches(' ').to_string()));
    }

    let headers = normalize_headers(&fields)?;
    if !headers.contains_key("host")
        || headers
            .get("connection")
            .map(|v| v.to_ascii_lowercase())
            .as_deref()
            != Some("close")
    {
        return Err(NitroError::Rejected(
            "invalid HTTP connection headers".into(),
        ));
    }
    for key in headers.keys() {
        if (HOP_HEADERS.contains(&key.as_str()) && key != "connection") || key == "expect" {
            return Err(NitroError::Rejected(
                "unsupported HTTP connection headers".into(),
            ));
        }
    }

    let content_length: usize = match headers.get("content-length") {
        None => 0,
        Some(raw) => {
            if raw.is_empty()
                || raw.len() > 9
                || (raw.starts_with('0') && raw.len() > 1)
                || !raw.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(NitroError::Rejected("invalid HTTP body length".into()));
            }
            raw.parse::<usize>()
                .map_err(|_| NitroError::Rejected("invalid HTTP body length".into()))?
        }
    };
    if content_length > MAX_BODY
        || (matches!(method, "GET" | "HEAD" | "OPTIONS") && content_length > 0)
    {
        return Err(NitroError::Rejected("invalid HTTP body length".into()));
    }

    let body = if content_length > 0 {
        read_exact_bounded(&mut reader, content_length).await?
    } else {
        Vec::new()
    };

    let mut clean_headers = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        clean_headers.push((k, v));
    }

    Ok(AttestedHttpRequest {
        method: method.to_string(),
        path: target.to_string(),
        headers: clean_headers,
        body,
    })
}

async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &AttestedHttpResponse,
) -> Result<(), NitroError> {
    if resp.body.len() > MAX_RESPONSE {
        return Err(NitroError::Rejected("HTTP response is too large".into()));
    }
    let mut head = format!(
        "HTTP/1.1 {} OK\r\nconnection: close\r\ncontent-length: {}\r\n",
        resp.status,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        let lower = k.to_ascii_lowercase();
        if lower.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        {
            return Err(NitroError::Rejected("invalid HTTP response header".into()));
        }
        if lower != "connection" && lower != "content-length" && lower != "transfer-encoding" {
            head.push_str(&format!("{lower}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !resp.body.is_empty() {
        stream.write_all(&resp.body).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn relay_to_unix_socket<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    socket_path: &str,
) -> Result<(), NitroError> {
    let req = read_canonical_http_request(stream).await?;
    let mut backend = UnixStream::connect(socket_path).await?;
    let mut head = format!("{} {} HTTP/1.1\r\n", req.method, req.path);
    for (k, v) in &req.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    backend.write_all(head.as_bytes()).await?;
    if !req.body.is_empty() {
        backend.write_all(&req.body).await?;
    }
    backend.flush().await?;

    let mut total = 0usize;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = backend.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total += n;
        if total > MAX_RESPONSE {
            return Err(NitroError::Rejected("HTTP response is too large".into()));
        }
        stream.write_all(&buf[..n]).await?;
    }
    stream.flush().await?;
    Ok(())
}

pub enum EnclaveBackend {
    UnixSocket(String),
    InProcess(InProcessHttpHandler),
}

pub async fn serve_verified_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
    raw_stream: S,
    deployment_binding_bytes: [u8; 32],
    attester: Arc<dyn AttestationProvider>,
    backend: Arc<EnclaveBackend>,
) -> Result<(), NitroError> {
    let session = generate_ephemeral_session_tls()?;
    let mut tls = timeout(HANDSHAKE_TIMEOUT, session.acceptor.accept(raw_stream))
        .await
        .map_err(|_| NitroError::Rejected("TLS accept timed out".into()))??;

    let negotiated_kx = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name());
    if !negotiated_kx.is_some_and(crate::pq::is_post_quantum_kx_group) {
        return Err(NitroError::Rejected(
            "post-quantum TLS 1.3 key exchange is required".into(),
        ));
    }

    timeout(HTTP_TIMEOUT, async {
        perform_server_attestation(
            &mut tls,
            &session.spki_der,
            &deployment_binding_bytes,
            attester,
        )
        .await?;
        match backend.as_ref() {
            EnclaveBackend::UnixSocket(path) => relay_to_unix_socket(&mut tls, path).await,
            EnclaveBackend::InProcess(handler) => {
                let req = read_canonical_http_request(&mut tls).await?;
                let resp = handler(req).await;
                write_http_response(&mut tls, &resp).await
            }
        }
    })
    .await
    .map_err(|_| NitroError::Rejected("enclave session timed out".into()))?
}

/// Serves attested Nitro TLS 1.3 over TCP (for tests, local dev, or parent TCP relays).
pub async fn serve_tcp_enclave(
    listener: TcpListener,
    context: &DeploymentContext,
    attester: Arc<dyn AttestationProvider>,
    backend: Arc<EnclaveBackend>,
    max_concurrency: usize,
) -> Result<(), NitroError> {
    let binding = deployment_binding(context)?;
    let limiter = Arc::new(Semaphore::new(max_concurrency.max(1)));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let permit = match limiter.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                drop(stream);
                continue;
            }
        };
        let attester = attester.clone();
        let backend = backend.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = serve_verified_http_stream(stream, binding, attester, backend).await;
        });
    }
}

#[cfg(target_os = "linux")]
pub struct LibNsmProvider {
    handle: *mut libc::c_void,
    init_fn: unsafe extern "C" fn() -> i32,
    exit_fn: unsafe extern "C" fn(i32),
    attest_fn: unsafe extern "C" fn(
        i32,
        *const u8,
        u32,
        *const u8,
        u32,
        *const u8,
        u32,
        *mut u8,
        *mut u32,
    ) -> i32,
}

#[cfg(target_os = "linux")]
unsafe impl Send for LibNsmProvider {}
#[cfg(target_os = "linux")]
unsafe impl Sync for LibNsmProvider {}

#[cfg(target_os = "linux")]
impl LibNsmProvider {
    pub fn load() -> Result<Self, NitroError> {
        use std::ffi::CString;
        let path = CString::new("/usr/local/lib/libnsm.so").unwrap();
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) };
        if handle.is_null() {
            return Err(NitroError::Rejected(
                "Nitro Secure Module library unavailable".into(),
            ));
        }
        unsafe {
            let init_sym = libc::dlsym(handle, c"nsm_lib_init".as_ptr());
            let exit_sym = libc::dlsym(handle, c"nsm_lib_exit".as_ptr());
            let attest_sym = libc::dlsym(handle, c"nsm_get_attestation_doc".as_ptr());
            if init_sym.is_null() || exit_sym.is_null() || attest_sym.is_null() {
                libc::dlclose(handle);
                return Err(NitroError::Rejected(
                    "Nitro Secure Module symbols missing".into(),
                ));
            }
            type NsmInitFn = unsafe extern "C" fn() -> i32;
            type NsmExitFn = unsafe extern "C" fn(i32);
            type NsmAttestFn = unsafe extern "C" fn(
                i32,
                *const u8,
                u32,
                *const u8,
                u32,
                *const u8,
                u32,
                *mut u8,
                *mut u32,
            ) -> i32;
            let provider = Self {
                handle,
                init_fn: std::mem::transmute::<*mut libc::c_void, NsmInitFn>(init_sym),
                exit_fn: std::mem::transmute::<*mut libc::c_void, NsmExitFn>(exit_sym),
                attest_fn: std::mem::transmute::<*mut libc::c_void, NsmAttestFn>(attest_sym),
            };
            // Verify NSM device availability at startup.
            let fd = (provider.init_fn)();
            if fd < 0 {
                return Err(NitroError::Rejected(
                    "Nitro Secure Module unavailable".into(),
                ));
            }
            (provider.exit_fn)(fd);
            Ok(provider)
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LibNsmProvider {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl AttestationProvider for LibNsmProvider {
    fn attest(
        &self,
        user_data: &[u8],
        nonce: &[u8],
        public_key: &[u8],
    ) -> Result<Vec<u8>, NitroError> {
        let user_data_len = u32::try_from(user_data.len())
            .ok()
            .filter(|&n| n <= 1024)
            .ok_or_else(|| NitroError::Rejected("NSM user_data too large".into()))?;
        let nonce_len = u32::try_from(nonce.len())
            .ok()
            .filter(|&n| n <= 1024)
            .ok_or_else(|| NitroError::Rejected("NSM nonce too large".into()))?;
        let pubkey_len = u32::try_from(public_key.len())
            .ok()
            .filter(|&n| n <= 1024)
            .ok_or_else(|| NitroError::Rejected("NSM public_key too large".into()))?;
        let user_data_ptr = if user_data.is_empty() {
            std::ptr::null()
        } else {
            user_data.as_ptr()
        };
        let nonce_ptr = if nonce.is_empty() {
            std::ptr::null()
        } else {
            nonce.as_ptr()
        };
        let pubkey_ptr = if public_key.is_empty() {
            std::ptr::null()
        } else {
            public_key.as_ptr()
        };
        unsafe {
            let fd = (self.init_fn)();
            if fd < 0 {
                return Err(NitroError::Rejected(
                    "Nitro Secure Module unavailable".into(),
                ));
            }
            let mut buf = vec![0u8; 9216];
            let mut size = buf.len() as u32;
            let code = (self.attest_fn)(
                fd,
                user_data_ptr,
                user_data_len,
                nonce_ptr,
                nonce_len,
                pubkey_ptr,
                pubkey_len,
                buf.as_mut_ptr(),
                &mut size,
            );
            (self.exit_fn)(fd);
            if code != 0 || size == 0 || (size as usize) > buf.len() {
                return Err(NitroError::Rejected("Nitro attestation unavailable".into()));
            }
            buf.truncate(size as usize);
            Ok(buf)
        }
    }
}

/// Serves attested Nitro TLS 1.3 directly over Linux `AF_VSOCK` without Python or process forking.
#[cfg(target_os = "linux")]
pub async fn serve_vsock_enclave(
    port: u32,
    context: &DeploymentContext,
    attester: Arc<dyn AttestationProvider>,
    backend: Arc<EnclaveBackend>,
    max_concurrency: usize,
) -> Result<(), NitroError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const AF_VSOCK: libc::c_int = 40;
    const VMADDR_CID_ANY: u32 = u32::MAX;

    let binding = deployment_binding(context)?;
    let raw_listen_fd =
        unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_listen_fd < 0 {
        return Err(NitroError::Io(std::io::Error::last_os_error()));
    }
    let listen_fd = unsafe { OwnedFd::from_raw_fd(raw_listen_fd) };
    let addr = libc::sockaddr_vm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_ANY,
        svm_zero: [0; 4],
    };
    let bound = unsafe {
        libc::bind(
            listen_fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(NitroError::Io(std::io::Error::last_os_error()));
    }
    if unsafe { libc::listen(listen_fd.as_raw_fd(), 32) } < 0 {
        return Err(NitroError::Io(std::io::Error::last_os_error()));
    }

    let limiter = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || -> Result<(), NitroError> {
        loop {
            let client_fd = unsafe {
                libc::accept4(
                    listen_fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if client_fd < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR | libc::ECONNABORTED) => continue,
                    Some(libc::EBADF | libc::EINVAL) => return Err(NitroError::Io(err)),
                    _ => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        continue;
                    }
                }
            }
            let permit = match limiter.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    unsafe { libc::close(client_fd) };
                    continue;
                }
            };
            let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(client_fd) };
            let attester = attester.clone();
            let backend = backend.clone();
            handle.spawn(async move {
                let _permit = permit;
                if let Ok(stream) = UnixStream::from_std(std_stream) {
                    let _ = serve_verified_http_stream(stream, binding, attester, backend).await;
                }
            });
        }
    })
    .await
    .map_err(|e| NitroError::Rejected(e.to_string()))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::test_helpers::SyntheticNitroCa;
    use crate::attestation::PcrExpectations;
    use crate::client::{attested_http_over_stream, probe_over_stream, AttestedEndpointConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct MockAttester {
        ca: SyntheticNitroCa,
        pcrs: PcrExpectations,
        tamper_key: bool,
    }

    impl AttestationProvider for MockAttester {
        fn attest(
            &self,
            user_data: &[u8],
            nonce: &[u8],
            public_key: &[u8],
        ) -> Result<Vec<u8>, NitroError> {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            let key = if self.tamper_key {
                b"tampered".as_slice()
            } else {
                public_key
            };
            Ok(self
                .ca
                .sign_document(now_ms, &self.pcrs, user_data, nonce, key))
        }
    }

    #[tokio::test]
    async fn full_attested_tls13_round_trip_and_tamper_rejection() {
        let ca = SyntheticNitroCa::generate();
        let root_der = ca.root_der.clone();
        let pcrs = PcrExpectations {
            pcr0: [b'I'; 48],
            pcr3: [b'P'; 48],
        };
        let ctx = DeploymentContext {
            network: "11111111111111111111111111111111".into(),
            program: "11111111111111111111111111111111".into(),
            provider: "11111111111111111111111111111111".into(),
            manifest_hash: "ab".repeat(32),
        };
        let binding = deployment_binding(&ctx).unwrap();
        let backend_hits = Arc::new(AtomicUsize::new(0));
        let hits = backend_hits.clone();
        let handler: InProcessHttpHandler = Arc::new(move |req: AttestedHttpRequest| {
            let hits = hits.clone();
            Box::pin(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                assert_eq!(req.method, "POST");
                assert_eq!(req.path, "/v1/responses");
                assert_eq!(req.body, b"{\"prompt\":\"private canary\"}");
                AttestedHttpResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "text/event-stream".into())],
                    body: b"data: encrypted\n\n".to_vec(),
                }
            })
        });

        let attester = Arc::new(MockAttester {
            ca,
            pcrs: pcrs.clone(),
            tamper_key: false,
        });
        let backend = Arc::new(EnclaveBackend::InProcess(handler.clone()));
        let cfg = AttestedEndpointConfig {
            endpoint: "https://provider.example:8443".into(),
            pcr0: hex::encode(pcrs.pcr0),
            pcr3: hex::encode(pcrs.pcr3),
            network: ctx.network.clone(),
            program: ctx.program.clone(),
            provider: ctx.provider.clone(),
            manifest_hash: ctx.manifest_hash.clone(),
        };

        // 1. Probe over in-memory duplex TLS 1.3 stream
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(serve_verified_http_stream(
            server_io,
            binding,
            attester.clone(),
            backend.clone(),
        ));
        let ev = probe_over_stream(client_io, &cfg, &root_der).await.unwrap();
        assert_eq!(ev.evidence_hash.len(), 64);
        assert_eq!(ev.quote_sha256, ev.evidence_hash);
        assert_eq!(ev.tls_peer_key_sha256.len(), 64);
        assert_eq!(ev.pcr0, hex::encode(pcrs.pcr0));
        assert_eq!(ev.pcr3, hex::encode(pcrs.pcr3));
        assert!(ev.quote_base64.as_deref().is_some_and(|b| !b.is_empty()));
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);
        let _ = server_task.await;

        // 2. Full HTTP POST round-trip over attested TLS 1.3
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(serve_verified_http_stream(
            server_io, binding, attester, backend,
        ));
        let exchange = crate::client::attested_http_over_stream_with_evidence(
            client_io,
            &cfg,
            &AttestedHttpRequest {
                method: "POST".into(),
                path: "/v1/responses".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"prompt\":\"private canary\"}".to_vec(),
            },
            &root_der,
        )
        .await
        .unwrap();
        server_task.await.unwrap().unwrap();
        assert_eq!(exchange.response.status, 200);
        assert_eq!(exchange.response.body, b"data: encrypted\n\n");
        assert_eq!(exchange.evidence.quote_sha256.len(), 64);
        assert_eq!(exchange.evidence.tls_peer_key_sha256.len(), 64);
        assert_ne!(exchange.evidence.tls_peer_key_sha256, "0".repeat(64));
        assert_eq!(exchange.evidence.pcr0, hex::encode(pcrs.pcr0));
        assert_eq!(exchange.evidence.pcr3, hex::encode(pcrs.pcr3));
        assert!(exchange
            .evidence
            .quote_base64
            .as_deref()
            .is_some_and(|b| !b.is_empty()));
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

        // 3. Tampered TLS key binding must reject before backend receives a byte.
        let ca2 = SyntheticNitroCa::generate();
        let root_der2 = ca2.root_der.clone();
        let attester2 = Arc::new(MockAttester {
            ca: ca2,
            pcrs: pcrs.clone(),
            tamper_key: true,
        });
        let backend2 = Arc::new(EnclaveBackend::InProcess(handler));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(serve_verified_http_stream(
            server_io, binding, attester2, backend2,
        ));
        let err = attested_http_over_stream(
            client_io,
            &cfg,
            &AttestedHttpRequest {
                method: "POST".into(),
                path: "/v1/responses".into(),
                headers: vec![],
                body: b"secret".to_vec(),
            },
            &root_der2,
        )
        .await;
        assert!(err.is_err());
        let _ = server_task.await;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn enclave_enforces_post_quantum_mlkem_and_rejects_classical_only_clients() {
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::crypto::aws_lc_rs::kx_group;
        use rustls::pki_types::{ServerName, UnixTime};
        use rustls::{ClientConfig, DigitallySignedStruct, NamedGroup, SignatureScheme};
        use tokio_rustls::TlsConnector;

        #[derive(Debug)]
        struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);
        impl ServerCertVerifier for AcceptAnyCert {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Err(rustls::Error::General("TLS 1.3 required".into()))
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &self.0.signature_verification_algorithms,
                )
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.0.signature_verification_algorithms.supported_schemes()
            }
        }

        // 1. Ephemeral P-384 SPKI fits well inside Nitro NSM's 1024-byte public_key bound.
        let session = generate_ephemeral_session_tls().unwrap();
        assert!(session.spki_der.len() <= 1024);
        assert_eq!(session.spki_der.len(), 120);

        // 2. Post-quantum client negotiates X25519MLKEM768 + TLS13_AES_256_GCM_SHA384.
        let pq_provider = Arc::new(crate::pq::pq_only_crypto_provider());
        let pq_client_cfg = ClientConfig::builder_with_provider(pq_provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(pq_provider)))
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accept_task = tokio::spawn(async move { session.acceptor.accept(server_io).await });
        let connector = TlsConnector::from(Arc::new(pq_client_cfg));
        let server_name = ServerName::try_from("untethered-nitro-worker").unwrap();
        let client_tls = connector
            .connect(server_name.clone(), client_io)
            .await
            .unwrap();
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

        // 3. Classical-only TLS 1.3 client (X25519/P-384/P-256) MUST be rejected by the enclave.
        let session2 = generate_ephemeral_session_tls().unwrap();
        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups =
            vec![kx_group::X25519, kx_group::SECP384R1, kx_group::SECP256R1];
        let classical_provider = Arc::new(classical_provider);
        let classical_cfg = ClientConfig::builder_with_provider(classical_provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(classical_provider)))
            .with_no_client_auth();
        let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
        let accept_task2 = tokio::spawn(async move { session2.acceptor.accept(server_io2).await });
        let connector2 = TlsConnector::from(Arc::new(classical_cfg));
        let client_res = connector2.connect(server_name, client_io2).await;
        let server_res = accept_task2.await.unwrap();
        assert!(
            client_res.is_err(),
            "classical-only client must fail PQ handshake"
        );
        assert!(
            server_res.is_err(),
            "enclave must reject classical-only peer"
        );
    }

    #[tokio::test]
    async fn attested_http_accepts_5mib_body_and_rejects_above_max_body() {
        let ca = SyntheticNitroCa::generate();
        let root_der = ca.root_der.clone();
        let pcrs = PcrExpectations {
            pcr0: [b'I'; 48],
            pcr3: [b'P'; 48],
        };
        let ctx = DeploymentContext {
            network: "11111111111111111111111111111111".into(),
            program: "11111111111111111111111111111111".into(),
            provider: "11111111111111111111111111111111".into(),
            manifest_hash: "ab".repeat(32),
        };
        let binding = deployment_binding(&ctx).unwrap();
        let five_mib = 5 * 1024 * 1024;
        let received_len = Arc::new(AtomicUsize::new(0));
        let recorded = received_len.clone();
        let handler: InProcessHttpHandler = Arc::new(move |req: AttestedHttpRequest| {
            let recorded = recorded.clone();
            Box::pin(async move {
                recorded.store(req.body.len(), Ordering::SeqCst);
                AttestedHttpResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: b"{\"ok\":true}".to_vec(),
                }
            })
        });
        let attester = Arc::new(MockAttester {
            ca,
            pcrs: pcrs.clone(),
            tamper_key: false,
        });
        let backend = Arc::new(EnclaveBackend::InProcess(handler));
        let cfg = AttestedEndpointConfig {
            endpoint: "https://provider.example:8443".into(),
            pcr0: hex::encode(pcrs.pcr0),
            pcr3: hex::encode(pcrs.pcr3),
            network: ctx.network,
            program: ctx.program,
            provider: ctx.provider,
            manifest_hash: ctx.manifest_hash,
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(serve_verified_http_stream(
            server_io, binding, attester, backend,
        ));
        let resp = attested_http_over_stream(
            client_io,
            &cfg,
            &AttestedHttpRequest {
                method: "POST".into(),
                path: "/v1/router/start".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: vec![b'a'; five_mib],
            },
            &root_der,
        )
        .await
        .unwrap();
        server_task.await.unwrap().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(received_len.load(Ordering::SeqCst), five_mib);

        let (client_io, _server_io) = tokio::io::duplex(1024);
        let err = attested_http_over_stream(
            client_io,
            &cfg,
            &AttestedHttpRequest {
                method: "POST".into(),
                path: "/v1/router/start".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: vec![b'a'; MAX_BODY + 1],
            },
            &root_der,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, NitroError::Rejected(msg) if msg.contains("exceeds maximum size")));

        let raw_oversized = format!(
            "POST /v1/router/start HTTP/1.1\r\nhost: provider.example\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let mut cursor = std::io::Cursor::new(raw_oversized.into_bytes());
        let server_err = read_canonical_http_request(&mut cursor).await.unwrap_err();
        assert!(
            matches!(server_err, NitroError::Rejected(msg) if msg == "invalid HTTP body length")
        );
    }
}
