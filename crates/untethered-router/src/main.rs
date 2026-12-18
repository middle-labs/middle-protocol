use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::CertificateDer;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use untethered_protocol::{
    decode_manifest, hash_manifest, parse_solana_address, parse_u64_decimal, PrivacyPolicy,
    RouteManifest,
};
use untethered_router::buyer::{
    bridge_router, load_buyer_session, parse_receipt_payment_mode, validate_receipt_network,
    validate_zdr_canary_digest, BuyerBootstrapOptions, ReceiptLogWriter,
};
use untethered_router::chain::SolanaPaymentAuthorizer;
use untethered_router::lyber::LyberModel;
use untethered_router::model::{LocalModel, ProcessModel};
use untethered_router::payment_http::{payment_router, HttpPaymentClient, PaymentAuthorizer};
use untethered_router::proximus::ProximusModel;
use untethered_router::service::{ProviderService, TinfoilScope};

#[derive(Debug, Parser)]
#[command(
    name = "untethered-router",
    about = "Untethered Router native Rust provider API, payment authorizer, and buyer bridge"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the metered inference provider API server.
    Serve {
        /// Serve Nitro attested TLS 1.3 directly in-process over Linux AF_VSOCK on this port.
        #[arg(long)]
        attested_vsock_port: Option<u32>,
        /// Run the payment authorizer in-process instead of calling ROUTER_PAYMENT_URL.
        #[arg(long)]
        embedded_payments: bool,
        /// Use the built-in native Rust Lyber AI model adapter (reads LYBER_* env vars).
        #[arg(long)]
        lyber: bool,
        /// Use the built-in native Rust Proximus model adapter (reads PROXIMUS_* env vars).
        #[arg(long)]
        proximus: bool,
    },
    /// Run the isolated payment authorizer and SQLite voucher journal.
    Payments,
    /// Run the standalone local buyer REST bridge (for Claude Code / OpenAI CLI tools).
    Bridge,
    /// Run the post-quantum TLS 1.3 reverse-proxy ingress in front of a loopback web app.
    Ingress,
}

fn env_req(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("Set {name}"))
}

fn env_port(name: &str, fallback: u16) -> Result<u16, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.is_empty() => raw
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| format!("Invalid {name}")),
        _ => Ok(fallback),
    }
}

fn read_manifest() -> Result<RouteManifest, String> {
    let inline = std::env::var("ROUTER_MANIFEST_JSON").ok();
    let path = std::env::var("ROUTER_MANIFEST").ok();
    if inline.is_some() && path.is_some() {
        return Err("Set one manifest source".into());
    }
    let text = match inline {
        Some(t) => t,
        None => {
            let p = path.ok_or_else(|| "Set ROUTER_MANIFEST".to_string())?;
            std::fs::read_to_string(&p).map_err(|_| format!("Failed to read {p}"))?
        }
    };
    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| "Invalid manifest JSON".to_string())?;
    decode_manifest(&val).map_err(|e| e.to_string())
}

fn harden_process() {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_CONNECTION_LIFETIME: Duration = Duration::from_secs(180);
const MAX_CHAIN_CACHE_MS: u64 = 10_000;

fn chain_cache_ttl() -> Duration {
    let ms = std::env::var("ROUTER_CHAIN_CACHE_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(5_000)
        .min(MAX_CHAIN_CACHE_MS);
    Duration::from_millis(ms)
}

fn build_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, String> {
    let cert_file =
        File::open(cert_path).map_err(|_| "Failed to open ROUTER_TLS_CERT".to_string())?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|_| "Invalid TLS certificate PEM".to_string())?;

    let key_file = File::open(key_path).map_err(|_| "Failed to open ROUTER_TLS_KEY".to_string())?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| "Invalid TLS private key PEM".to_string())?
        .ok_or_else(|| "Missing TLS private key".to_string())?;

    let provider = Arc::new(if untethered_nitro::require_pq_from_env() {
        untethered_nitro::pq_only_crypto_provider()
    } else {
        untethered_nitro::pq_preferred_crypto_provider()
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

async fn serve_axum_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: axum::Router,
) -> Result<(), String> {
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
        let acceptor = acceptor.clone();
        let app = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
                return;
            };
            let io = TokioIo::new(tls);
            let svc = TowerToHyperService::new(app);
            let _ = timeout(
                HTTP_CONNECTION_LIFETIME,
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

async fn serve_axum_tcp_hardened(
    listener: TcpListener,
    router: axum::Router,
) -> Result<(), String> {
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
        let app = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let svc = TowerToHyperService::new(app);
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

#[cfg(unix)]
async fn serve_axum_unix(socket_path: &str, router: axum::Router) -> Result<(), String> {
    if !Path::new(socket_path).is_absolute() {
        return Err("Enclave service requires an absolute Unix socket path".into());
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = tokio::net::UnixListener::bind(socket_path).map_err(|e| e.to_string())?;
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let app = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let svc = TowerToHyperService::new(app);
            let _ = timeout(
                HTTP_CONNECTION_LIFETIME,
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

fn voucher_journal_target() -> Result<String, String> {
    if let Ok(url) = std::env::var("ROUTER_VOUCHER_DATABASE_URL") {
        if !url.is_empty() {
            return Ok(url);
        }
    }
    env_req("ROUTER_VOUCHER_DB")
}

async fn run_payments() -> Result<(), String> {
    let manifest = read_manifest()?;
    let token = env_req("ROUTER_PAYMENT_TOKEN")?;
    let journal_target = voucher_journal_target()?;
    let auth = SolanaPaymentAuthorizer::connect(
        &env_req("ANCHOR_PROVIDER_URL")?,
        &env_req("MARKETPLACE_IDL")?,
        manifest,
        &journal_target,
        chain_cache_ttl(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let router = payment_router(Arc::new(auth), &token)?;
    let port = env_port("ROUTER_PAYMENT_PORT", 5001)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
    println!("Payment service ready on {addr}");
    serve_axum_tcp_hardened(listener, router).await
}

async fn run_serve(
    attested_vsock_port: Option<u32>,
    embedded_payments: bool,
    lyber: bool,
    proximus: bool,
) -> Result<(), String> {
    let manifest = read_manifest()?;
    let env_backend = std::env::var("ROUTER_MODEL_BACKEND").ok();
    let use_lyber = lyber || env_backend.as_deref() == Some("lyber");
    let use_proximus = proximus || env_backend.as_deref() == Some("proximus");
    if use_lyber && use_proximus {
        return Err("Select only one model backend (--lyber or --proximus)".into());
    }
    let model: Arc<dyn LocalModel> = if use_lyber {
        Arc::new(LyberModel::from_env()?)
    } else if use_proximus {
        Arc::new(ProximusModel::from_env()?)
    } else {
        Arc::new(ProcessModel::new(env_req("ROUTER_MODEL_EXECUTABLE")?)?)
    };
    let payments: Arc<dyn PaymentAuthorizer> = if embedded_payments {
        let journal_target = voucher_journal_target()?;
        Arc::new(
            SolanaPaymentAuthorizer::connect(
                &env_req("ANCHOR_PROVIDER_URL")?,
                &env_req("MARKETPLACE_IDL")?,
                manifest.clone(),
                &journal_target,
                chain_cache_ttl(),
            )
            .await
            .map_err(|e| e.to_string())?,
        )
    } else {
        let token = env_req("ROUTER_PAYMENT_TOKEN")?;
        Arc::new(HttpPaymentClient::connect(
            &env_req("ROUTER_PAYMENT_URL")?,
            &token,
        )?)
    };

    match &manifest.privacy {
        PrivacyPolicy::AttestedTinfoil(_) => {
            let network = env_req("ROUTER_CHAIN_GENESIS")?;
            let program = env_req("ROUTER_PROGRAM_ID")?;
            parse_solana_address(&network)
                .map_err(|_| "Invalid ROUTER_CHAIN_GENESIS".to_string())?;
            parse_solana_address(&program).map_err(|_| "Invalid ROUTER_PROGRAM_ID".to_string())?;
            let scope = TinfoilScope {
                network,
                program,
                manifest_hash: hex::encode(hash_manifest(&manifest).map_err(|e| e.to_string())?),
            };
            let svc = ProviderService::new(manifest, model, payments, Some(scope))?;
            let port = env_port("ROUTER_PORT", 8080)?;
            let addr = SocketAddr::from(([0, 0, 0, 0], port));
            let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
            println!("Tinfoil inference service ready on {addr}");
            serve_axum_tcp_hardened(listener, svc.into_axum_router()).await
        }
        PrivacyPolicy::AttestedNitro(_) => {
            let manifest_hash = hex::encode(hash_manifest(&manifest).map_err(|e| e.to_string())?);
            let provider = manifest.provider.clone();
            let svc = ProviderService::new(manifest, model, payments, None)?;
            if let Some(vsock_port) = attested_vsock_port {
                #[cfg(target_os = "linux")]
                {
                    use untethered_nitro::enclave::{
                        serve_vsock_enclave, EnclaveBackend, LibNsmProvider,
                    };
                    use untethered_nitro::DeploymentContext;

                    let ctx = DeploymentContext {
                        network: env_req("ROUTER_CHAIN_GENESIS")?,
                        program: env_req("ROUTER_PROGRAM_ID")?,
                        provider,
                        manifest_hash,
                    };
                    let attester = Arc::new(LibNsmProvider::load().map_err(|e| e.to_string())?);
                    let backend = Arc::new(EnclaveBackend::InProcess(
                        svc.into_in_process_nitro_handler(),
                    ));
                    println!("Attested Nitro enclave service ready on vsock:{vsock_port}");
                    return serve_vsock_enclave(vsock_port, &ctx, attester, backend, 32)
                        .await
                        .map_err(|e| e.to_string());
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (vsock_port, provider, manifest_hash);
                    return Err("AF_VSOCK attested serving is only supported on Linux".into());
                }
            }
            #[cfg(unix)]
            {
                let socket = env_req("ROUTER_SOCKET")?;
                println!("Enclave inference service ready on {socket}");
                serve_axum_unix(&socket, svc.into_axum_router()).await
            }
            #[cfg(not(unix))]
            {
                Err("Unix domain sockets are required for enclave mode".into())
            }
        }
        PrivacyPolicy::Zde(_) | PrivacyPolicy::AttestedProximus(_) => {
            let label = match &manifest.privacy {
                PrivacyPolicy::AttestedProximus(_) => "Attested Proximus TEE",
                _ => "Declared ZDE",
            };
            let svc = ProviderService::new(manifest, model, payments, None)?;
            let acceptor =
                build_tls_acceptor(&env_req("ROUTER_TLS_CERT")?, &env_req("ROUTER_TLS_KEY")?)?;
            let port = env_port("ROUTER_PORT", 8443)?;
            let bind_host =
                std::env::var("ROUTER_BIND_ADDRESS").unwrap_or_else(|_| "127.0.0.1".into());
            let addr: SocketAddr = format!("{bind_host}:{port}")
                .parse()
                .map_err(|_| "Invalid ROUTER_BIND_ADDRESS".to_string())?;
            let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
            println!("{label} inference service ready on https://{addr}");
            serve_axum_tls(listener, acceptor, svc.into_axum_router()).await
        }
    }
}

async fn run_bridge() -> Result<(), String> {
    let manifest = read_manifest()?;
    let token = env_req("ROUTER_BRIDGE_TOKEN")?;
    let required_tier = env_req("ROUTER_REQUIRED_TIER")?;
    if required_tier != "attested-e2ee" && required_tier != "zde" {
        return Err("Select a privacy tier explicitly".into());
    }
    let cumulative_units = match std::env::var("ROUTER_CUMULATIVE") {
        Ok(raw) if !raw.is_empty() => Some(parse_u64_decimal(&raw).map_err(|e| e.to_string())?),
        _ => None,
    };
    let explicit_extra_ca = std::env::var("ROUTER_EXTRA_CA_CERT")
        .ok()
        .filter(|v| !v.is_empty());
    let (extra_ca_cert, allow_pinned_self_signed) = match explicit_extra_ca {
        Some(path) => (Some(path), true),
        None => (
            std::env::var("NODE_EXTRA_CA_CERTS")
                .ok()
                .filter(|v| !v.is_empty()),
            false,
        ),
    };
    let receipt_network_raw = std::env::var("ROUTER_NETWORK").ok();
    let _ = validate_receipt_network(receipt_network_raw.as_deref())?;
    let payment_mode_raw = std::env::var("ROUTER_PAYMENT_MODE").ok();
    let payment_mode = parse_receipt_payment_mode(payment_mode_raw.as_deref())?;
    let zdr_digest_raw = std::env::var("ROUTER_ZDR_CANARY_DIGEST").ok();
    let zdr_canary_image_digest = validate_zdr_canary_digest(zdr_digest_raw.as_deref())?;
    let receipt_log = match std::env::var("ROUTER_RECEIPT_LOG") {
        Ok(path) if !path.is_empty() => Some(Arc::new(ReceiptLogWriter::open(&path)?)),
        _ => None,
    };

    let session = load_buyer_session(BuyerBootstrapOptions {
        manifest,
        required_tier,
        rpc_url: env_req("ANCHOR_PROVIDER_URL")?,
        idl_path: env_req("MARKETPLACE_IDL")?,
        channel: env_req("ROUTER_CHANNEL")?,
        keypair_path: env_req("ANCHOR_WALLET")?,
        max_charge_units: parse_u64_decimal(&env_req("ROUTER_MAX_CHARGE")?)
            .map_err(|e| e.to_string())?,
        cumulative_units,
        required_labels: std::env::var("ROUTER_REQUIRED_LABELS").ok(),
        extra_ca_cert,
        allow_pinned_self_signed,
        receipt_network: receipt_network_raw,
        payment_mode,
        zdr_canary_image_digest,
        receipt_log,
    })
    .await?;

    let router = bridge_router(session, &token)?;
    let port = env_port("ROUTER_BRIDGE_PORT", 8787)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
    println!("Buyer REST bridge ready on http://{addr}");
    serve_axum_tcp_hardened(listener, router).await
}

async fn run_ingress_cmd() -> Result<(), String> {
    let bind_ip: std::net::IpAddr = std::env::var("ROUTER_BIND_ADDRESS")
        .unwrap_or_else(|_| "0.0.0.0".into())
        .parse()
        .map_err(|_| "Invalid ROUTER_BIND_ADDRESS".to_string())?;
    let port = env_port("ROUTER_INGRESS_PORT", 8443)?;
    let upstream_raw =
        std::env::var("ROUTER_UPSTREAM_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let upstream_addr = untethered_router::ingress::parse_loopback_upstream(&upstream_raw)?;
    let cert_path = std::path::PathBuf::from(env_req("ROUTER_TLS_CERT")?);
    let key_path = std::path::PathBuf::from(env_req("ROUTER_TLS_KEY")?);
    let http_redirect_addr = match std::env::var("ROUTER_INGRESS_HTTP_PORT") {
        Ok(raw) if !raw.trim().is_empty() => {
            let p = raw
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p >= 1)
                .ok_or_else(|| "Invalid ROUTER_INGRESS_HTTP_PORT".to_string())?;
            Some(SocketAddr::new(bind_ip, p))
        }
        _ => None,
    };
    let acme_webroot = std::env::var("ROUTER_ACME_WEBROOT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from);
    untethered_router::ingress::run_ingress(untethered_router::ingress::IngressConfig {
        bind_addr: SocketAddr::new(bind_ip, port),
        upstream_addr,
        cert_path,
        key_path,
        require_pq: untethered_router::ingress::ingress_require_pq(),
        http_redirect_addr,
        acme_webroot,
    })
    .await
}

// Keep hyper::body::Incoming referenced cleanly across platforms.
const _: fn(Incoming) = |_| {};

#[tokio::main]
async fn main() -> ExitCode {
    let _ = untethered_nitro::pq_preferred_crypto_provider().install_default();
    harden_process();
    let cli = Cli::parse();
    for name in ["ROUTER_TLS_REQUIRE_PQ", "ROUTER_REQUIRE_PQ_VOUCHERS"] {
        if let Err(err) = untethered_nitro::pq::required_from_env(name) {
            eprintln!("Router startup failed: {err}");
            return ExitCode::FAILURE;
        }
    }
    let res = match cli.command {
        Command::Serve {
            attested_vsock_port,
            embedded_payments,
            lyber,
            proximus,
        } => run_serve(attested_vsock_port, embedded_payments, lyber, proximus).await,
        Command::Payments => run_payments().await,
        Command::Bridge => run_bridge().await,
        Command::Ingress => run_ingress_cmd().await,
    };
    if let Err(err) = res {
        eprintln!("Router startup failed: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
