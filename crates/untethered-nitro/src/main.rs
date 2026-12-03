use std::io::{self, Read, Write};
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use clap::Parser;
use serde::Deserialize;
use untethered_nitro::client::{
    attested_http_request_with_evidence, probe_attested_endpoint, AttestedEndpointConfig,
    AttestedHttpRequest,
};
use untethered_nitro::framing::{MAX_BODY, MAX_HEADERS};

#[derive(Debug, Parser)]
#[command(
    name = "untethered-nitro",
    about = "Attested TLS 1.3 transport for AWS Nitro Enclaves"
)]
struct Args {
    #[arg(long)]
    serve: Option<String>,
    #[arg(long, default_value_t = 5000)]
    port: u32,
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    network: String,
    #[arg(long)]
    program: String,
    #[arg(long)]
    provider: String,
    #[arg(long = "manifest-hash")]
    manifest_hash: String,
    #[arg(long)]
    pcr0: Option<String>,
    #[arg(long)]
    pcr3: Option<String>,
    #[arg(long)]
    probe: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StdinRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn disable_core_dumps() {
    #[cfg(unix)]
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    disable_core_dumps();
    let args = Args::parse();
    if let Err(()) = run(args).await {
        let _ = writeln!(io::stderr(), "Attested HTTP transport failed.");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(args: Args) -> Result<(), ()> {
    if let Some(socket_path) = args.serve {
        #[cfg(target_os = "linux")]
        {
            use std::sync::Arc;
            use untethered_nitro::enclave::{serve_vsock_enclave, EnclaveBackend, LibNsmProvider};
            use untethered_nitro::DeploymentContext;

            if !std::path::Path::new(&socket_path).is_absolute() {
                return Err(());
            }
            let ctx = DeploymentContext {
                network: args.network,
                program: args.program,
                provider: args.provider,
                manifest_hash: args.manifest_hash,
            };
            let attester = Arc::new(LibNsmProvider::load().map_err(|_| ())?);
            let backend = Arc::new(EnclaveBackend::UnixSocket(socket_path));
            serve_vsock_enclave(args.port, &ctx, attester, backend, 32)
                .await
                .map_err(|_| ())?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket_path;
            return Err(());
        }
    }

    let endpoint = args.endpoint.ok_or(())?;
    let pcr0 = args.pcr0.ok_or(())?;
    let pcr3 = args.pcr3.ok_or(())?;
    let cfg = AttestedEndpointConfig {
        endpoint,
        pcr0,
        pcr3,
        network: args.network,
        program: args.program,
        provider: args.provider,
        manifest_hash: args.manifest_hash,
    };

    if args.probe {
        let evidence = probe_attested_endpoint(&cfg).await.map_err(|_| ())?;
        let line = serde_json::to_string(&evidence).map_err(|_| ())?;
        let mut out = io::stdout().lock();
        writeln!(out, "{line}").map_err(|_| ())?;
        return Ok(());
    }

    let stdin_limit = 4 * MAX_BODY.div_ceil(3) + 6 * MAX_HEADERS;
    let mut raw = Vec::new();
    io::stdin()
        .take((stdin_limit + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > stdin_limit {
        return Err(());
    }
    let parsed: StdinRequest = serde_json::from_slice(&raw).map_err(|_| ())?;
    let body = BASE64.decode(&parsed.body).map_err(|_| ())?;
    if body.len() > MAX_BODY || BASE64.encode(&body) != parsed.body {
        return Err(());
    }
    let exchange = attested_http_request_with_evidence(
        &cfg,
        &AttestedHttpRequest {
            method: parsed.method,
            path: parsed.path,
            headers: parsed.headers,
            body,
        },
    )
    .await
    .map_err(|_| ())?;

    let meta = serde_json::json!({
        "status": exchange.response.status,
        "headers": exchange.response.headers,
        "evidence": exchange.evidence,
    });
    let mut out = io::stdout().lock();
    writeln!(out, "{}", serde_json::to_string(&meta).map_err(|_| ())?).map_err(|_| ())?;
    out.write_all(&exchange.response.body).map_err(|_| ())?;
    out.flush().map_err(|_| ())?;
    Ok(())
}
