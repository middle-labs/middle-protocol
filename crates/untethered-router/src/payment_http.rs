use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use untethered_protocol::{parse_u64_decimal, SignedIntent, Voucher};
use url::Url;
use zeroize::Zeroizing;

// Two ML-DSA-87 signatures and the public key alone occupy 15,800 base64 bytes.
const MAX_PAYMENT_BODY: usize = 32 * 1024;
const MAX_CONFLICT_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PaymentError {
    #[error("Payment refused")]
    Refused(Option<u64>),
    #[error("Payment status is unavailable")]
    Unavailable,
}

pub trait PaymentAuthorizer: Send + Sync {
    fn commit<'a>(
        &'a self,
        intent: &'a SignedIntent,
        amount: u64,
        voucher: &'a Voucher,
    ) -> Pin<Box<dyn Future<Output = Result<(), PaymentError>> + Send + 'a>>;
}

/// Constant-time token comparison (hashes both inputs with SHA-256 to eliminate length timing).
pub fn matches_token(received: Option<&str>, wanted: &str) -> bool {
    let Some(actual) = received else {
        let _ = Sha256::digest(wanted.as_bytes());
        return false;
    };
    let actual_hash = Sha256::digest(actual.as_bytes());
    let expected_hash = Sha256::digest(wanted.as_bytes());
    bool::from(actual_hash.as_slice().ct_eq(expected_hash.as_slice()))
}

pub fn validate_secret_token(token: &str, label: &str) -> Result<(), String> {
    if token.len() < 24 || !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "Use a random printable ASCII {label} (at least 24 characters)"
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct CommitBody {
    intent: SignedIntent,
    amount: Option<String>,
    voucher: Option<Voucher>,
}

#[derive(Clone)]
struct PaymentState {
    authorizer: Arc<dyn PaymentAuthorizer>,
    bearer: Arc<Zeroizing<String>>,
}

fn single_auth_header(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all("authorization").iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

async fn require_payment_auth(
    State(state): State<PaymentState>,
    req: Request,
    next: Next,
) -> Response {
    let auth = single_auth_header(req.headers());
    if !matches_token(auth, &state.bearer) {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            )],
        )
            .into_response();
    }
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

pub fn payment_router(
    authorizer: Arc<dyn PaymentAuthorizer>,
    token: &str,
) -> Result<Router, String> {
    validate_secret_token(token, "payment service token")?;
    let state = PaymentState {
        authorizer,
        bearer: Arc::new(Zeroizing::new(format!("Bearer {token}"))),
    };
    Ok(Router::new()
        .route("/commit", post(handle_commit))
        .fallback(handle_not_found)
        .layer(DefaultBodyLimit::max(MAX_PAYMENT_BODY))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_payment_auth,
        ))
        .with_state(state))
}

async fn handle_not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn handle_commit(State(state): State<PaymentState>, body: axum::body::Bytes) -> Response {
    let parsed: CommitBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::PAYMENT_REQUIRED.into_response(),
    };
    let Some(voucher) = parsed.voucher else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(amount_str) = parsed.amount else {
        return StatusCode::PAYMENT_REQUIRED.into_response();
    };
    let Ok(amount) = parse_u64_decimal(&amount_str) else {
        return StatusCode::PAYMENT_REQUIRED.into_response();
    };

    match state
        .authorizer
        .commit(&parsed.intent, amount, &voucher)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(PaymentError::Refused(Some(recorded))) => (
            StatusCode::CONFLICT,
            Json(json!({ "recorded": recorded.to_string() })),
        )
            .into_response(),
        Err(PaymentError::Unavailable) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(PaymentError::Refused(None)) => StatusCode::PAYMENT_REQUIRED.into_response(),
    }
}

#[derive(Serialize)]
struct CommitPayload<'a> {
    intent: &'a SignedIntent,
    amount: String,
    voucher: &'a Voucher,
}

#[derive(Deserialize)]
struct ConflictBody {
    recorded: String,
}

pub struct HttpPaymentClient {
    http: reqwest::Client,
    commit_url: Url,
    bearer: Zeroizing<String>,
}

impl HttpPaymentClient {
    pub fn connect(endpoint: &str, token: &str) -> Result<Self, String> {
        validate_secret_token(token, "payment service token")?;
        let base = Url::parse(endpoint).map_err(|_| "Invalid payment service URL".to_string())?;
        let local = base.scheme() == "http"
            && matches!(
                base.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
            );
        if !base.username().is_empty()
            || base.password().is_some()
            || (base.scheme() != "https" && !local)
        {
            return Err("Payment service requires HTTPS or a loopback relay".into());
        }
        let commit_url = base
            .join("/commit")
            .map_err(|_| "Invalid payment commit URL".to_string())?;
        let tls_config = crate::tls_pq::build_pq_client_tls_config(
            false,
            untethered_nitro::require_pq_from_env(),
        )?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            http,
            commit_url,
            bearer: Zeroizing::new(format!("Bearer {token}")),
        })
    }
}

impl PaymentAuthorizer for HttpPaymentClient {
    fn commit<'a>(
        &'a self,
        intent: &'a SignedIntent,
        amount: u64,
        voucher: &'a Voucher,
    ) -> Pin<Box<dyn Future<Output = Result<(), PaymentError>> + Send + 'a>> {
        Box::pin(async move {
            let payload = CommitPayload {
                intent,
                amount: amount.to_string(),
                voucher,
            };
            let mut resp = self
                .http
                .post(self.commit_url.clone())
                .header("authorization", self.bearer.as_str())
                .json(&payload)
                .send()
                .await
                .map_err(|_| PaymentError::Unavailable)?;

            let status = resp.status();
            if status == StatusCode::CONFLICT {
                let mut raw = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|_| PaymentError::Unavailable)? {
                    if raw.len().saturating_add(chunk.len()) > MAX_CONFLICT_RESPONSE_BYTES {
                        return Err(PaymentError::Unavailable);
                    }
                    raw.extend_from_slice(&chunk);
                }
                let body: ConflictBody =
                    serde_json::from_slice(&raw).map_err(|_| PaymentError::Unavailable)?;
                let recorded =
                    parse_u64_decimal(&body.recorded).map_err(|_| PaymentError::Unavailable)?;
                return Err(PaymentError::Refused(Some(recorded)));
            }
            if status == StatusCode::UNAUTHORIZED || status.is_server_error() {
                return Err(PaymentError::Unavailable);
            }
            if !status.is_success() {
                return Err(PaymentError::Refused(None));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    struct StaticAuthorizer(Result<(), PaymentError>);
    impl PaymentAuthorizer for StaticAuthorizer {
        fn commit<'a>(
            &'a self,
            _intent: &'a SignedIntent,
            _amount: u64,
            _voucher: &'a Voucher,
        ) -> Pin<Box<dyn Future<Output = Result<(), PaymentError>> + Send + 'a>> {
            let out = self.0.clone();
            Box::pin(async move { out })
        }
    }

    fn sample_body() -> String {
        let sig = "A".repeat(86) + "==";
        json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": "ab".repeat(32),
                "nonce": "00000000-0000-4000-8000-000000000001",
                "path": "/v1/messages",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": 9_999_999_999_999u64,
                "signature": sig,
            },
            "amount": "5",
            "voucher": { "cumulativeUnits": "5", "signature": sig }
        })
        .to_string()
    }

    #[tokio::test]
    async fn rejects_oversized_and_null_proofs() {
        let token = "t".repeat(32);
        let app = payment_router(Arc::new(StaticAuthorizer(Ok(()))), &token).unwrap();
        for (payload, expected) in [
            (
                "x".repeat(MAX_PAYMENT_BODY + 1),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                sample_body().replace("\"intent\":{", "\"intent\":{\"pqSignature\":null,"),
                StatusCode::PAYMENT_REQUIRED,
            ),
        ] {
            let result = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/commit")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(result.status(), expected);
        }
    }

    #[tokio::test]
    async fn payment_router_status_codes_match_spec() {
        let token = "t".repeat(32);
        let app = payment_router(Arc::new(StaticAuthorizer(Ok(()))), &token).unwrap();

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/commit")
                    .header("authorization", "Bearer wrong")
                    .body(Body::from(sample_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/commit")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(sample_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::NO_CONTENT);

        let conflict_app = payment_router(
            Arc::new(StaticAuthorizer(Err(PaymentError::Refused(Some(7))))),
            &token,
        )
        .unwrap();
        let conflict = conflict_app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/commit")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(sample_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
    }
}
