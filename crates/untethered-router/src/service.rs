use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use axum::Router;
use bytes::Bytes;
use hyper::body::{Body as HyperBody, Frame};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;
use untethered_nitro::client::{AttestedHttpRequest, AttestedHttpResponse};
use untethered_nitro::enclave::InProcessHttpHandler;
use untethered_protocol::payment::decode_signature_base64;
use untethered_protocol::{
    charge_for, decode_manifest, encode_quote, format_error, hash_manifest, parse_request,
    parse_solana_address, parse_token_count_request, parse_u64_decimal, price_usage, render_models,
    render_result, render_token_count, Dialect, Quote, RenderedBody, RenderedResponse,
    RouteManifest, SignedIntent, StopReason, TokenUsage, Voucher, CUMULATIVE_HEADER, PAID_PATHS,
    ROUTER_RELEASE_PATH, ROUTER_START_PATH, ROUTER_STREAM_PATH,
};
use uuid::Uuid;

use crate::chain::{unix_now_ms, unix_now_secs};
use crate::lyber::estimate_tokens;
use crate::model::{LocalModel, ModelStreamEvent};
use crate::payment_http::{PaymentAuthorizer, PaymentError};

/// Zero-dependency streaming HTTP body backed by a bounded Tokio channel.
pub(crate) struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl ChannelBody {
    pub(crate) fn new(rx: mpsc::Receiver<Result<Bytes, std::io::Error>>) -> Self {
        Self { rx }
    }
}

impl HyperBody for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

const PAUSE_BASE_MS: u64 = 30_000;
const PAUSE_MAX_MS: u64 = 3_600_000;
const PAUSE_KEEP_MS: u64 = 604_800_000;
const PAUSE_LIMIT: usize = 65_536;
const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 16;
const MAX_ROUTER_ENVELOPE_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY: usize = 8 * 1024 * 1024 + MAX_ROUTER_ENVELOPE_BYTES;
const MAX_RELEASE_BODY: usize = 32 * 1024;
const MAX_UNKNOWN_POST_BODY: usize = 4 * 1024;

pub const TINFOIL_DEPLOYMENT_PATH: &str = "/v1/router/deployment";

#[derive(Debug, Clone)]
pub struct TinfoilScope {
    pub network: String,
    pub program: String,
    pub manifest_hash: String,
}

struct PauseEntry {
    count: u32,
    until_ms: u64,
}

struct QuotedEntry {
    intent: SignedIntent,
    dialect: Dialect,
    response: RenderedResponse,
    charge: u64,
    timer: JoinHandle<()>,
}

impl Drop for QuotedEntry {
    fn drop(&mut self) {
        self.timer.abort();
    }
}

struct ServiceState {
    quoted: HashMap<String, QuotedEntry>,
    inflight_nonces: HashSet<String>,
    active: HashSet<String>,
    unpaid: HashMap<String, PauseEntry>,
    counting: usize,
}

impl ServiceState {
    fn new() -> Self {
        Self {
            quoted: HashMap::new(),
            inflight_nonces: HashSet::new(),
            active: HashSet::new(),
            unpaid: HashMap::new(),
            counting: 0,
        }
    }

    fn pause_channel(&mut self, channel: &str, now_ms: u64) {
        let count = self.unpaid.get(channel).map(|e| e.count).unwrap_or(0) + 1;
        self.unpaid.remove(channel);
        if self.unpaid.len() >= PAUSE_LIMIT {
            self.unpaid
                .retain(|_, v| v.until_ms.saturating_add(PAUSE_KEEP_MS) > now_ms);
            if self.unpaid.len() >= PAUSE_LIMIT {
                if let Some(soonest) = self
                    .unpaid
                    .iter()
                    .min_by_key(|(_, v)| v.until_ms)
                    .map(|(k, _)| k.clone())
                {
                    self.unpaid.remove(&soonest);
                }
            }
        }
        let exp = (count - 1).min(7);
        let duration = PAUSE_BASE_MS.saturating_mul(1u64 << exp).min(PAUSE_MAX_MS);
        self.unpaid.insert(
            channel.to_string(),
            PauseEntry {
                count,
                until_ms: now_ms.saturating_add(duration),
            },
        );
    }
}

pub struct ProviderService {
    manifest: RouteManifest,
    manifest_hash: String,
    upfront: u64,
    max_concurrent: usize,
    body_read_permits: Arc<Semaphore>,
    model: Arc<dyn LocalModel>,
    payments: Arc<dyn PaymentAuthorizer>,
    state: Arc<Mutex<ServiceState>>,
    tinfoil_scope: Option<TinfoilScope>,
}

#[derive(Debug)]
struct RequestError {
    status: u16,
    message: String,
    dialect: Dialect,
    recorded: Option<u64>,
}

impl RequestError {
    fn new(status: u16, message: impl Into<String>, dialect: Dialect) -> Self {
        Self {
            status,
            message: message.into(),
            dialect,
            recorded: None,
        }
    }

    fn with_recorded(
        status: u16,
        message: impl Into<String>,
        dialect: Dialect,
        recorded: u64,
    ) -> Self {
        Self {
            status,
            message: message.into(),
            dialect,
            recorded: Some(recorded),
        }
    }
}

fn dialect_for_paid(path: &str) -> Option<Dialect> {
    match path {
        "/v1/messages" => Some(Dialect::Anthropic),
        "/v1/chat/completions" => Some(Dialect::Chat),
        "/v1/responses" => Some(Dialect::Responses),
        _ => None,
    }
}

fn dialect_for_count(path: &str) -> Option<Dialect> {
    match path {
        "/v1/messages/count_tokens" => Some(Dialect::Anthropic),
        "/v1/responses/input_tokens" => Some(Dialect::Responses),
        _ => None,
    }
}

fn body_limit_for_route(method: &str, path: &str) -> usize {
    if method != "POST" {
        return 0;
    }
    if path == ROUTER_START_PATH || path == ROUTER_STREAM_PATH || dialect_for_count(path).is_some()
    {
        MAX_HTTP_BODY
    } else if path == ROUTER_RELEASE_PATH {
        MAX_RELEASE_BODY
    } else {
        MAX_UNKNOWN_POST_BODY
    }
}

fn is_lowercase_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !(ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch)) {
            return false;
        }
    }
    true
}

#[derive(Deserialize)]
struct StartBody {
    intent: Value,
    voucher: Value,
    payload: Value,
}

struct ActiveSlotGuard {
    state: Arc<Mutex<ServiceState>>,
    channel: String,
    nonce: Option<String>,
    armed: bool,
}

impl ActiveSlotGuard {
    fn new(state: Arc<Mutex<ServiceState>>, channel: String, nonce: Option<String>) -> Self {
        Self {
            state,
            channel,
            nonce,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active.remove(&self.channel);
        if let Some(nonce) = &self.nonce {
            st.inflight_nonces.remove(nonce);
        }
    }
}

struct CountingGuard {
    state: Arc<Mutex<ServiceState>>,
}

impl Drop for CountingGuard {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.counting = st.counting.saturating_sub(1);
    }
}

impl ProviderService {
    pub fn new(
        manifest: RouteManifest,
        model: Arc<dyn LocalModel>,
        payments: Arc<dyn PaymentAuthorizer>,
        tinfoil_scope: Option<TinfoilScope>,
    ) -> Result<Arc<Self>, String> {
        let normalized =
            decode_manifest(&serde_json::to_value(&manifest).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let manifest_hash = hex::encode(hash_manifest(&normalized).map_err(|e| e.to_string())?);
        let upfront = parse_u64_decimal(&normalized.minimum_charge).map_err(|e| e.to_string())?;
        let max_concurrent = std::env::var("ROUTER_MAX_CONCURRENT")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS);
        Ok(Arc::new(Self {
            manifest: normalized,
            manifest_hash,
            upfront,
            max_concurrent,
            body_read_permits: Arc::new(Semaphore::new(max_concurrent)),
            model,
            payments,
            state: Arc::new(Mutex::new(ServiceState::new())),
            tinfoil_scope,
        }))
    }

    fn read_intent(&self, raw: &Value, now_ms: u64) -> Result<SignedIntent, RequestError> {
        let intent: SignedIntent = serde_json::from_value(raw.clone()).map_err(|_| {
            RequestError::new(400, "Invalid channel spend intent", Dialect::Responses)
        })?;
        if parse_solana_address(&intent.network).is_err()
            || parse_solana_address(&intent.program).is_err()
            || parse_solana_address(&intent.channel).is_err()
            || intent.manifest_hash != self.manifest_hash
            || !is_lowercase_uuid(&intent.nonce)
            || !PAID_PATHS.contains(&intent.path.as_str())
            || intent.expires_at <= now_ms
            || intent.expires_at > now_ms.saturating_add(120_500)
            || decode_signature_base64(&intent.signature).is_err()
        {
            return Err(RequestError::new(
                400,
                "Invalid channel spend intent",
                Dialect::Responses,
            ));
        }
        parse_u64_decimal(&intent.baseline).map_err(|_| {
            RequestError::new(400, "Invalid channel spend intent", Dialect::Responses)
        })?;
        let max_charge = parse_u64_decimal(&intent.max_charge)
            .map_err(|_| RequestError::new(400, "Invalid spend cap", Dialect::Responses))?;
        if max_charge < self.upfront {
            return Err(RequestError::new(
                400,
                "Invalid spend cap",
                Dialect::Responses,
            ));
        }
        Ok(intent)
    }

    fn read_voucher(&self, raw: &Value) -> Result<Voucher, RequestError> {
        let voucher: Voucher = serde_json::from_value(raw.clone())
            .map_err(|_| RequestError::new(400, "Invalid voucher signature", Dialect::Responses))?;
        parse_u64_decimal(&voucher.cumulative_units)
            .map_err(|_| RequestError::new(400, "Invalid voucher signature", Dialect::Responses))?;
        decode_signature_base64(&voucher.signature)
            .map_err(|_| RequestError::new(400, "Invalid voucher signature", Dialect::Responses))?;
        Ok(voucher)
    }

    async fn handle_start(&self, body: &[u8]) -> Result<RenderedResponse, RequestError> {
        let parsed: StartBody = serde_json::from_slice(body)
            .map_err(|_| RequestError::new(400, "Expected a JSON object", Dialect::Responses))?;
        let now_ms = unix_now_ms();
        let intent = self.read_intent(&parsed.intent, now_ms)?;
        let voucher = self.read_voucher(&parsed.voucher)?;
        let dialect = dialect_for_paid(&intent.path).unwrap_or(Dialect::Responses);

        let baseline = parse_u64_decimal(&intent.baseline)
            .map_err(|_| RequestError::new(400, "Invalid baseline", dialect))?;
        let max_charge = parse_u64_decimal(&intent.max_charge)
            .map_err(|_| RequestError::new(400, "Invalid spend cap", dialect))?;
        let voucher_cum = parse_u64_decimal(&voucher.cumulative_units).map_err(|_| {
            RequestError::new(402, "Voucher does not match the minimum charge", dialect)
        })?;
        let expected_first = baseline.checked_add(self.upfront).ok_or_else(|| {
            RequestError::new(402, "Voucher does not match the minimum charge", dialect)
        })?;
        if voucher_cum != expected_first {
            return Err(RequestError::new(
                402,
                "Voucher does not match the minimum charge",
                dialect,
            ));
        }

        let mut input = parse_request(dialect, &parsed.payload)
            .map_err(|e| RequestError::new(400, e.to_string(), dialect))?;
        drop(parsed);
        if input.model != self.manifest.model {
            return Err(RequestError::new(404, "Model is unavailable", dialect));
        }

        // Guard against asymmetric upstream cost amplification before committing upfront or calling the model.
        let est_input = estimate_tokens(&input);
        let conservative_input = est_input / 2;
        if let Ok(min_input_cost) = price_usage(
            &self.manifest.prices,
            TokenUsage {
                input: conservative_input,
                output: 0,
                cache_read: 0,
                cache_write: 0,
            },
        ) {
            if min_input_cost > max_charge {
                return Err(RequestError::new(
                    402,
                    "Estimated input usage exceeds the spend cap",
                    dialect,
                ));
            }
            if let Ok(out_rate) = parse_u64_decimal(&self.manifest.prices.output) {
                if out_rate > 0 {
                    let rem_budget = max_charge.saturating_sub(min_input_cost);
                    let max_affordable_out = u64::try_from(
                        u128::from(rem_budget)
                            .saturating_mul(1_000_000)
                            .div_ceil(u128::from(out_rate)),
                    )
                    .unwrap_or(u64::MAX)
                    .max(1);
                    if input.max_output_tokens > max_affordable_out {
                        input.max_output_tokens = max_affordable_out;
                    }
                }
            }
        }

        let mut slot_guard = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.active.contains(&intent.channel) {
                return Err(RequestError::new(
                    409,
                    "This channel already has an active request",
                    dialect,
                ));
            }
            if st.quoted.contains_key(&intent.nonce) || st.inflight_nonces.contains(&intent.nonce) {
                return Err(RequestError::new(
                    409,
                    "This spend intent nonce is already in use",
                    dialect,
                ));
            }
            if st
                .unpaid
                .get(&intent.channel)
                .is_some_and(|e| e.until_ms > now_ms)
            {
                return Err(RequestError::new(
                    429,
                    "Channel is paused after an unpaid quote",
                    dialect,
                ));
            }
            if st.active.len() + st.counting >= self.max_concurrent {
                return Err(RequestError::new(429, "Provider is busy", dialect));
            }
            st.active.insert(intent.channel.clone());
            st.inflight_nonces.insert(intent.nonce.clone());
            ActiveSlotGuard::new(
                self.state.clone(),
                intent.channel.clone(),
                Some(intent.nonce.clone()),
            )
        };

        if let Err(err) = self.payments.commit(&intent, self.upfront, &voucher).await {
            return Err(match err {
                PaymentError::Refused(None) => RequestError::new(
                    402,
                    "Channel authorization or balance is unavailable",
                    dialect,
                ),
                PaymentError::Refused(Some(recorded)) => RequestError::with_recorded(
                    409,
                    "Channel journal differs from the spend intent",
                    dialect,
                    recorded,
                ),
                PaymentError::Unavailable => {
                    RequestError::new(502, "Payment status is unavailable", dialect)
                }
            });
        }

        let recorded = expected_first;
        let remaining_ms = intent.expires_at.saturating_sub(unix_now_ms()).min(90_000);
        if remaining_ms == 0 {
            return Err(RequestError::with_recorded(
                408,
                "Spend intent expired",
                dialect,
                recorded,
            ));
        }
        let result = self
            .model
            .infer(&input, Duration::from_millis(remaining_ms))
            .await
            .map_err(|_| {
                RequestError::with_recorded(502, "Inference request failed", dialect, recorded)
            })?;

        if result.usage.output > input.max_output_tokens {
            return Err(RequestError::with_recorded(
                502,
                "Model exceeded the output limit",
                dialect,
                recorded,
            ));
        }
        let charge = charge_for(
            &self.manifest.prices,
            &self.manifest.minimum_charge,
            result.usage,
        )
        .map_err(|_| {
            RequestError::with_recorded(502, "Inference request failed", dialect, recorded)
        })?;
        if charge > max_charge {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pause_channel(&intent.channel, unix_now_ms());
            return Err(RequestError::with_recorded(
                402,
                "Measured usage exceeds the spend cap",
                dialect,
                recorded,
            ));
        }

        let mut response = render_result(dialect, &input, &result);
        if charge == self.upfront {
            response.set_header(CUMULATIVE_HEADER, recorded.to_string());
            return Ok(response);
        }

        let quote_ttl_ms = intent.expires_at.saturating_sub(unix_now_ms()).min(30_000);
        if quote_ttl_ms == 0 {
            return Err(RequestError::with_recorded(
                408,
                "Spend intent expired",
                dialect,
                recorded,
            ));
        }

        {
            // Insert under lock before spawning the expiration timer so the timer can never
            // wake up and miss the quote entry.
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.inflight_nonces.remove(&intent.nonce);
            let state_ref = self.state.clone();
            let nonce_key = intent.nonce.clone();
            let timer = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(quote_ttl_ms)).await;
                let mut st = state_ref.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(expired) = st.quoted.remove(&nonce_key) {
                    st.active.remove(&expired.intent.channel);
                    st.pause_channel(&expired.intent.channel, unix_now_ms());
                }
            });
            st.quoted.insert(
                intent.nonce.clone(),
                QuotedEntry {
                    intent: intent.clone(),
                    dialect,
                    response,
                    charge,
                    timer,
                },
            );
            slot_guard.disarm();
        }

        let quote_body = serde_json::to_vec(&encode_quote(&Quote {
            usage: result.usage,
            charge,
        }))
        .unwrap_or_default();
        Ok(RenderedResponse {
            status: 202,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                (CUMULATIVE_HEADER.into(), recorded.to_string()),
            ],
            body: RenderedBody::Json(quote_body),
        })
    }

    async fn handle_stream(&self, body: &[u8]) -> Result<Response, RequestError> {
        let parsed: StartBody = serde_json::from_slice(body)
            .map_err(|_| RequestError::new(400, "Expected a JSON object", Dialect::Responses))?;
        let now_ms = unix_now_ms();
        let intent = self.read_intent(&parsed.intent, now_ms)?;
        let voucher = self.read_voucher(&parsed.voucher)?;
        let dialect = dialect_for_paid(&intent.path).unwrap_or(Dialect::Responses);
        if dialect != Dialect::Chat {
            return Err(RequestError::new(
                400,
                "Live streaming is only supported on /v1/chat/completions",
                dialect,
            ));
        }

        let baseline = parse_u64_decimal(&intent.baseline)
            .map_err(|_| RequestError::new(400, "Invalid baseline", dialect))?;
        let max_charge = parse_u64_decimal(&intent.max_charge)
            .map_err(|_| RequestError::new(400, "Invalid spend cap", dialect))?;
        let voucher_cum = parse_u64_decimal(&voucher.cumulative_units).map_err(|_| {
            RequestError::new(402, "Voucher does not match the minimum charge", dialect)
        })?;
        let expected_first = baseline.checked_add(self.upfront).ok_or_else(|| {
            RequestError::new(402, "Voucher does not match the minimum charge", dialect)
        })?;
        if voucher_cum != expected_first {
            return Err(RequestError::new(
                402,
                "Voucher does not match the minimum charge",
                dialect,
            ));
        }

        let mut input = parse_request(dialect, &parsed.payload)
            .map_err(|e| RequestError::new(400, e.to_string(), dialect))?;
        drop(parsed);
        if input.model != self.manifest.model {
            return Err(RequestError::new(404, "Model is unavailable", dialect));
        }
        if !input.stream || !input.tools.is_empty() {
            return Err(RequestError::new(
                400,
                "Use /v1/router/start for non-streaming or tool requests",
                dialect,
            ));
        }

        // Guard against asymmetric upstream cost amplification before committing upfront or calling the model.
        let est_input = estimate_tokens(&input);
        let conservative_input = est_input / 2;
        if let Ok(min_input_cost) = price_usage(
            &self.manifest.prices,
            TokenUsage {
                input: conservative_input,
                output: 0,
                cache_read: 0,
                cache_write: 0,
            },
        ) {
            if min_input_cost > max_charge {
                return Err(RequestError::new(
                    402,
                    "Estimated input usage exceeds the spend cap",
                    dialect,
                ));
            }
            if let Ok(out_rate) = parse_u64_decimal(&self.manifest.prices.output) {
                if out_rate > 0 {
                    let rem_budget = max_charge.saturating_sub(min_input_cost);
                    let max_affordable_out = u64::try_from(
                        u128::from(rem_budget)
                            .saturating_mul(1_000_000)
                            .div_ceil(u128::from(out_rate)),
                    )
                    .unwrap_or(u64::MAX)
                    .max(1);
                    if input.max_output_tokens > max_affordable_out {
                        input.max_output_tokens = max_affordable_out;
                    }
                }
            }
        }

        let slot_guard = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.active.contains(&intent.channel) {
                return Err(RequestError::new(
                    409,
                    "This channel already has an active request",
                    dialect,
                ));
            }
            if st.quoted.contains_key(&intent.nonce) || st.inflight_nonces.contains(&intent.nonce) {
                return Err(RequestError::new(
                    409,
                    "This spend intent nonce is already in use",
                    dialect,
                ));
            }
            if st
                .unpaid
                .get(&intent.channel)
                .is_some_and(|e| e.until_ms > now_ms)
            {
                return Err(RequestError::new(
                    429,
                    "Channel is paused after an unpaid quote",
                    dialect,
                ));
            }
            if st.active.len() + st.counting >= self.max_concurrent {
                return Err(RequestError::new(429, "Provider is busy", dialect));
            }
            st.active.insert(intent.channel.clone());
            st.inflight_nonces.insert(intent.nonce.clone());
            ActiveSlotGuard::new(
                self.state.clone(),
                intent.channel.clone(),
                Some(intent.nonce.clone()),
            )
        };

        if let Err(err) = self.payments.commit(&intent, self.upfront, &voucher).await {
            return Err(match err {
                PaymentError::Refused(None) => RequestError::new(
                    402,
                    "Channel authorization or balance is unavailable",
                    dialect,
                ),
                PaymentError::Refused(Some(recorded)) => RequestError::with_recorded(
                    409,
                    "Channel journal differs from the spend intent",
                    dialect,
                    recorded,
                ),
                PaymentError::Unavailable => {
                    RequestError::new(502, "Payment status is unavailable", dialect)
                }
            });
        }

        let recorded = expected_first;
        let remaining_ms = intent.expires_at.saturating_sub(unix_now_ms()).min(120_000);
        if remaining_ms == 0 {
            return Err(RequestError::with_recorded(
                408,
                "Spend intent expired",
                dialect,
                recorded,
            ));
        }
        let mut model_rx = self
            .model
            .infer_stream(&input, Duration::from_millis(remaining_ms))
            .await
            .map_err(|_| {
                RequestError::with_recorded(502, "Inference request failed", dialect, recorded)
            })?;

        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(64);
        let state_ref = self.state.clone();
        let manifest_prices = self.manifest.prices.clone();
        let manifest_min_charge = self.manifest.minimum_charge.clone();
        let manifest_model = self.manifest.model.clone();
        let upfront = self.upfront;
        let include_usage = input.include_usage.unwrap_or(false);
        let max_output_tokens = input.max_output_tokens;

        tokio::spawn(async move {
            let mut slot_guard = slot_guard;
            let comp_id = format!("chatcmpl-{}", Uuid::new_v4().simple());
            let created = unix_now_secs();

            let make_chunk = |delta: Value, reason: Option<&str>| -> Bytes {
                let mut obj = Map::new();
                obj.insert("id".into(), json!(comp_id));
                obj.insert("created".into(), json!(created));
                obj.insert("model".into(), json!(manifest_model));
                obj.insert("object".into(), json!("chat.completion.chunk"));
                obj.insert(
                    "choices".into(),
                    json!([{
                        "index": 0,
                        "delta": delta,
                        "finish_reason": reason,
                        "logprobs": null,
                    }]),
                );
                if include_usage {
                    obj.insert("usage".into(), Value::Null);
                }
                Bytes::from(format!("data: {}\n\n", Value::Object(obj)))
            };

            if tx
                .send(Ok(make_chunk(
                    json!({ "role": "assistant", "content": "" }),
                    None,
                )))
                .await
                .is_err()
            {
                return;
            }

            let mut final_stop = StopReason::EndTurn;
            let mut final_usage: Option<TokenUsage> = None;

            while let Some(evt) = model_rx.recv().await {
                match evt {
                    ModelStreamEvent::TextDelta(delta) => {
                        if tx
                            .send(Ok(make_chunk(json!({ "content": delta }), None)))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    ModelStreamEvent::Done { stop_reason, usage } => {
                        final_stop = stop_reason;
                        final_usage = Some(usage);
                        break;
                    }
                    ModelStreamEvent::Error(msg) => {
                        let err_frame = format!(
                            "event: error\ndata: {}\n\n",
                            json!({ "error": { "type": "api_error", "message": msg } })
                        );
                        let _ = tx.send(Ok(Bytes::from(err_frame))).await;
                        return;
                    }
                }
            }

            let Some(mut usage) = final_usage else {
                let err_frame = format!(
                    "event: error\ndata: {}\n\n",
                    json!({ "error": { "type": "api_error", "message": "Inference stream ended unexpectedly" } })
                );
                let _ = tx.send(Ok(Bytes::from(err_frame))).await;
                return;
            };
            if usage.output > max_output_tokens {
                usage.output = max_output_tokens;
            }

            let finish = match final_stop {
                StopReason::MaxTokens => "length",
                StopReason::ToolUse => "tool_calls",
                StopReason::Refusal => "content_filter",
                StopReason::EndTurn | StopReason::StopSequence => "stop",
            };
            if tx
                .send(Ok(make_chunk(json!({}), Some(finish))))
                .await
                .is_err()
            {
                return;
            }

            if include_usage {
                let prompt_tokens = usage
                    .input
                    .saturating_add(usage.cache_read)
                    .saturating_add(usage.cache_write);
                let usage_chunk = json!({
                    "id": comp_id,
                    "created": created,
                    "model": manifest_model,
                    "object": "chat.completion.chunk",
                    "choices": [],
                    "usage": {
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": usage.output,
                        "total_tokens": prompt_tokens.saturating_add(usage.output),
                        "prompt_tokens_details": {
                            "cached_tokens": usage.cache_read,
                        },
                    },
                });
                if tx
                    .send(Ok(Bytes::from(format!("data: {usage_chunk}\n\n"))))
                    .await
                    .is_err()
                {
                    return;
                }
            }

            if tx
                .send(Ok(Bytes::from_static(b"data: [DONE]\n\n")))
                .await
                .is_err()
            {
                return;
            }

            // Compute exact post-stream charge and emit internal quote frame for remainder settlement.
            let Ok(charge) = charge_for(&manifest_prices, &manifest_min_charge, usage) else {
                return;
            };
            if charge > max_charge {
                let mut st = state_ref.lock().unwrap_or_else(|e| e.into_inner());
                st.pause_channel(&intent.channel, unix_now_ms());
                return;
            }
            if charge > upfront {
                let quote_ttl_ms = intent.expires_at.saturating_sub(unix_now_ms()).min(30_000);
                if quote_ttl_ms == 0 {
                    return;
                }
                let ack_response = RenderedResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: RenderedBody::Json(b"{\"ok\":true}".to_vec()),
                };
                {
                    let mut st = state_ref.lock().unwrap_or_else(|e| e.into_inner());
                    st.inflight_nonces.remove(&intent.nonce);
                    let timer_state = state_ref.clone();
                    let nonce_key = intent.nonce.clone();
                    let timer = tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(quote_ttl_ms)).await;
                        let mut st = timer_state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(expired) = st.quoted.remove(&nonce_key) {
                            st.active.remove(&expired.intent.channel);
                            st.pause_channel(&expired.intent.channel, unix_now_ms());
                        }
                    });
                    st.quoted.insert(
                        intent.nonce.clone(),
                        QuotedEntry {
                            intent: intent.clone(),
                            dialect,
                            response: ack_response,
                            charge,
                            timer,
                        },
                    );
                    slot_guard.disarm();
                }

                let mut quote_val = serde_json::to_value(encode_quote(&Quote { usage, charge }))
                    .unwrap_or_else(|_| json!({}));
                if let Some(obj) = quote_val.as_object_mut() {
                    obj.insert("nonce".into(), json!(intent.nonce));
                }
                let quote_frame = format!("event: router.quote\ndata: {quote_val}\n\n");
                let _ = tx.send(Ok(Bytes::from(quote_frame))).await;
            }
        });

        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-accel-buffering", "no")
            .header("x-should-retry", "false")
            .header(CUMULATIVE_HEADER, recorded.to_string())
            .body(Body::new(ChannelBody::new(rx)))
            .unwrap())
    }

    async fn handle_release(&self, body: &[u8]) -> Result<RenderedResponse, RequestError> {
        let val: Value = serde_json::from_slice(body)
            .map_err(|_| RequestError::new(400, "Invalid release request", Dialect::Responses))?;
        let obj = val
            .as_object()
            .filter(|m| m.len() == 2)
            .ok_or_else(|| RequestError::new(400, "Invalid release request", Dialect::Responses))?;
        let nonce = obj
            .get("nonce")
            .and_then(Value::as_str)
            .filter(|s| is_lowercase_uuid(s))
            .ok_or_else(|| RequestError::new(400, "Invalid release request", Dialect::Responses))?;
        let voucher = self.read_voucher(obj.get("voucher").ok_or_else(|| {
            RequestError::new(400, "Invalid release request", Dialect::Responses)
        })?)?;
        let voucher_cum = parse_u64_decimal(&voucher.cumulative_units)
            .map_err(|_| RequestError::new(400, "Invalid voucher signature", Dialect::Responses))?;

        let (entry, _slot_guard) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(existing) = st.quoted.get(nonce) else {
                return Err(RequestError::new(
                    409,
                    "Quote is unavailable",
                    Dialect::Responses,
                ));
            };
            let baseline = parse_u64_decimal(&existing.intent.baseline).unwrap_or(0);
            let final_amount = baseline.saturating_add(existing.charge);
            if voucher_cum != final_amount {
                return Err(RequestError::new(
                    402,
                    "Voucher does not match the quote",
                    existing.dialect,
                ));
            }
            // Drop quote before awaiting payment so two concurrent releases cannot double-commit.
            let removed = st.quoted.remove(nonce).unwrap();
            let guard =
                ActiveSlotGuard::new(self.state.clone(), removed.intent.channel.clone(), None);
            (removed, guard)
        };

        entry.timer.abort();
        let baseline = parse_u64_decimal(&entry.intent.baseline).unwrap_or(0);
        let final_amount = baseline.saturating_add(entry.charge);
        let remainder = entry.charge.saturating_sub(self.upfront);

        let commit_res = self
            .payments
            .commit(&entry.intent, remainder, &voucher)
            .await;
        match commit_res {
            Ok(()) => {
                let mut resp = entry.response.clone();
                resp.set_header(CUMULATIVE_HEADER, final_amount.to_string());
                Ok(resp)
            }
            Err(PaymentError::Unavailable) => Err(RequestError::new(
                502,
                "Payment status is unavailable",
                entry.dialect,
            )),
            Err(PaymentError::Refused(_)) => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.pause_channel(&entry.intent.channel, unix_now_ms());
                Err(RequestError::new(
                    402,
                    "Voucher was not accepted",
                    entry.dialect,
                ))
            }
        }
    }

    pub async fn handle_raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> RenderedResponse {
        let path_only = path.split('?').next().unwrap_or(path);
        let outcome: Result<RenderedResponse, RequestError> = async {
            if body.len() > body_limit_for_route(method, path_only) {
                return Err(RequestError::new(
                    413,
                    "Request body exceeds maximum size",
                    Dialect::Responses,
                ));
            }
            if method == "GET" && path_only == TINFOIL_DEPLOYMENT_PATH {
                if let Some(scope) = &self.tinfoil_scope {
                    let payload = json!({
                        "network": scope.network,
                        "program": scope.program,
                        "manifestHash": scope.manifest_hash,
                    });
                    return Ok(RenderedResponse {
                        status: 200,
                        headers: vec![("content-type".into(), "application/json".into())],
                        body: untethered_protocol::RenderedBody::Json(
                            serde_json::to_vec(&payload).unwrap_or_default(),
                        ),
                    });
                }
            }
            if method == "GET" && path_only == "/v1/models" {
                let has_anthropic = headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("anthropic-version"));
                let dialect = if has_anthropic {
                    Dialect::Anthropic
                } else {
                    Dialect::Responses
                };
                return Ok(render_models(
                    dialect,
                    std::slice::from_ref(&self.manifest.model),
                ));
            }
            if method != "POST" {
                return Err(RequestError::new(
                    404,
                    "Unknown endpoint",
                    Dialect::Responses,
                ));
            }
            if path_only == ROUTER_START_PATH {
                return self.handle_start(body).await;
            }
            if path_only == ROUTER_RELEASE_PATH {
                return self.handle_release(body).await;
            }
            if let Some(dialect) = dialect_for_count(path_only) {
                let payload: Value = serde_json::from_slice(body)
                    .map_err(|_| RequestError::new(400, "Invalid token count request", dialect))?;
                let input = parse_token_count_request(dialect, &payload)
                    .map_err(|_| RequestError::new(400, "Invalid token count request", dialect))?;
                if input.model != self.manifest.model {
                    return Err(RequestError::new(404, "Model is unavailable", dialect));
                }
                let _count_guard = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.active.len() + st.counting >= self.max_concurrent {
                        return Err(RequestError::new(429, "Provider is busy", dialect));
                    }
                    st.counting += 1;
                    CountingGuard {
                        state: self.state.clone(),
                    }
                };
                let count_res = self.model.count(&input, Duration::from_secs(5)).await;
                let count = count_res
                    .map_err(|_| RequestError::new(502, "Inference request failed", dialect))?;
                return Ok(render_token_count(dialect, count));
            }
            if let Some(dialect) = dialect_for_paid(path_only) {
                return Err(RequestError::new(
                    402,
                    "Paid inference requires a Router buyer session",
                    dialect,
                ));
            }
            Err(RequestError::new(
                404,
                "Unknown endpoint",
                Dialect::Responses,
            ))
        }
        .await;

        let mut resp = match outcome {
            Ok(r) => r,
            Err(err) => {
                let mut failed = format_error(err.dialect, err.status, &err.message);
                if let Some(rec) = err.recorded {
                    failed.set_header(CUMULATIVE_HEADER, rec.to_string());
                }
                failed
            }
        };
        resp.set_header("cache-control", "no-store".into());
        resp.set_header("x-should-retry", "false".into());
        resp
    }

    pub fn into_in_process_nitro_handler(self: Arc<Self>) -> InProcessHttpHandler {
        Arc::new(move |req: AttestedHttpRequest| {
            let svc = self.clone();
            Box::pin(async move {
                let rendered = svc
                    .handle_raw(&req.method, &req.path, &req.headers, &req.body)
                    .await;
                let body = rendered.bytes().to_vec();
                AttestedHttpResponse {
                    status: rendered.status,
                    headers: rendered.headers,
                    body,
                }
            })
        })
    }

    pub fn into_axum_router(self: Arc<Self>) -> Router {
        Router::new().fallback(axum_dispatch).with_state(self)
    }
}

enum ReadBodyError {
    TooLarge,
    Io,
}

async fn read_body_bounded(mut body: Body, limit: usize) -> Result<Bytes, ReadBodyError> {
    if body.size_hint().lower() > limit as u64 {
        return Err(ReadBodyError::TooLarge);
    }
    let mut out = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| ReadBodyError::Io)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > limit {
                return Err(ReadBodyError::TooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

fn rendered_to_axum(rendered: RenderedResponse) -> Response {
    let mut builder = Response::builder().status(rendered.status);
    for (k, v) in &rendered.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder.body(Body::from(rendered.bytes().to_vec())).unwrap()
}

fn error_to_axum(err: RequestError) -> Response {
    let mut failed = format_error(err.dialect, err.status, &err.message);
    if let Some(rec) = err.recorded {
        failed.set_header(CUMULATIVE_HEADER, rec.to_string());
    }
    failed.set_header("cache-control", "no-store".into());
    failed.set_header("x-should-retry", "false".into());
    rendered_to_axum(failed)
}

fn payload_too_large_response() -> Response {
    Response::builder()
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .header("cache-control", "no-store")
        .header("connection", "close")
        .body(Body::empty())
        .unwrap()
}

async fn axum_dispatch(
    State(service): State<Arc<ProviderService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let path = uri.path();
    let limit = body_limit_for_route(method.as_str(), path);
    if body.size_hint().lower() > limit as u64 {
        return payload_too_large_response();
    }

    let _body_permit = if limit == MAX_HTTP_BODY {
        let busy = {
            let st = service.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active.len() + st.counting >= service.max_concurrent
        };
        let permit = if busy {
            None
        } else {
            service.body_read_permits.clone().try_acquire_owned().ok()
        };
        match permit {
            Some(permit) => Some(permit),
            None => {
                let dialect = dialect_for_count(path).unwrap_or(Dialect::Responses);
                return error_to_axum(RequestError::new(429, "Provider is busy", dialect));
            }
        }
    } else {
        None
    };

    let body = match read_body_bounded(body, limit).await {
        Ok(bytes) => bytes,
        Err(ReadBodyError::TooLarge) => return payload_too_large_response(),
        Err(ReadBodyError::Io) => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header("cache-control", "no-store")
                .header("connection", "close")
                .body(Body::empty())
                .unwrap();
        }
    };

    if method == Method::POST && path == ROUTER_STREAM_PATH {
        return match service.handle_stream(&body).await {
            Ok(resp) => resp,
            Err(err) => error_to_axum(err),
        };
    }

    let hdr_pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    let rendered = service
        .handle_raw(method.as_str(), path, &hdr_pairs, &body)
        .await;
    rendered_to_axum(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use untethered_protocol::wire::AssistantBlock;
    use untethered_protocol::{
        judge_increment, IncrementClaim, IncrementVerdict, StopReason, TextBlock, TokenUsage,
    };

    struct FakePayments {
        paid: Mutex<u64>,
        amounts: Mutex<Vec<u64>>,
    }

    impl FakePayments {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                paid: Mutex::new(0),
                amounts: Mutex::new(Vec::new()),
            })
        }
    }

    impl PaymentAuthorizer for FakePayments {
        fn commit<'a>(
            &'a self,
            intent: &'a SignedIntent,
            amount: u64,
            voucher: &'a Voucher,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), PaymentError>> + Send + 'a>>
        {
            Box::pin(async move {
                let mut paid = self.paid.lock().unwrap();
                let cumulative = parse_u64_decimal(&voucher.cumulative_units).unwrap();
                let verdict = judge_increment(IncrementClaim {
                    baseline: parse_u64_decimal(&intent.baseline).unwrap(),
                    max_charge: parse_u64_decimal(&intent.max_charge).unwrap(),
                    amount,
                    cumulative,
                    paid: *paid,
                    deposit: 1_000_000,
                });
                if let IncrementVerdict::Refused { recorded } = verdict {
                    return Err(PaymentError::Refused(recorded));
                }
                *paid = cumulative;
                self.amounts.lock().unwrap().push(amount);
                Ok(())
            })
        }
    }

    struct FakeModel {
        usage: TokenUsage,
        calls: AtomicUsize,
    }

    impl LocalModel for FakeModel {
        fn infer<'a>(
            &'a self,
            _request: &'a untethered_protocol::InferenceRequest,
            _limit: Duration,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<untethered_protocol::InferenceResult, String>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(untethered_protocol::InferenceResult {
                    content: vec![AssistantBlock::Text(TextBlock {
                        block_type: "text".into(),
                        text: "Answered".into(),
                    })],
                    usage: self.usage,
                    stop_reason: StopReason::EndTurn,
                    stop_sequence: None,
                })
            })
        }

        fn count<'a>(
            &'a self,
            _request: &'a untethered_protocol::InferenceRequest,
            _limit: Duration,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<u64, String>> + Send + 'a>> {
            Box::pin(async move { Ok(6) })
        }
    }

    fn fixture_manifest() -> RouteManifest {
        decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": "11111111111111111111111111111111",
            "model": "local-chat",
            "prices": {
                "input": "1000000",
                "output": "2000000",
                "cacheRead": "400000",
                "cacheWrite": "500000"
            },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn two_phase_metered_flow_and_parallel_release_protection() {
        let manifest = fixture_manifest();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = FakePayments::new();
        let model = Arc::new(FakeModel {
            // 3*1 + 2*2 + 2*0.4 = 7.8 -> ceil = 8 (> min 5)
            usage: TokenUsage {
                input: 3,
                output: 2,
                cache_read: 2,
                cache_write: 0,
            },
            calls: AtomicUsize::new(0),
        });
        let svc = ProviderService::new(manifest, model, payments.clone(), None).unwrap();
        let sig = "A".repeat(86) + "==";
        let nonce = "00000000-0000-4000-8000-000000000001";
        let start_body = serde_json::to_vec(&json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": nonce,
                "path": "/v1/messages",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": unix_now_ms() + 60_000,
                "signature": sig,
            },
            "voucher": { "cumulativeUnits": "5", "signature": sig },
            "payload": {
                "model": "local-chat",
                "messages": [{ "role": "user", "content": "hello" }],
                "max_tokens": 9
            }
        }))
        .unwrap();

        let quoted = svc
            .handle_raw("POST", ROUTER_START_PATH, &[], &start_body)
            .await;
        assert_eq!(quoted.status, 202);
        let qval: Value = serde_json::from_slice(quoted.bytes()).unwrap();
        assert_eq!(qval["charge"], "8");

        // Parallel releases must only commit once (200 and 409)
        let rel_body = serde_json::to_vec(&json!({
            "nonce": nonce,
            "voucher": { "cumulativeUnits": "8", "signature": sig }
        }))
        .unwrap();
        let (r1, r2) = tokio::join!(
            svc.handle_raw("POST", ROUTER_RELEASE_PATH, &[], &rel_body),
            svc.handle_raw("POST", ROUTER_RELEASE_PATH, &[], &rel_body)
        );
        let mut statuses = [r1.status, r2.status];
        statuses.sort();
        assert_eq!(statuses, [200, 409]);
        assert_eq!(*payments.amounts.lock().unwrap(), vec![5, 3]);
    }

    #[tokio::test]
    async fn cancelled_start_request_releases_active_slot_via_drop_guard() {
        struct SlowPayments;
        impl PaymentAuthorizer for SlowPayments {
            fn commit<'a>(
                &'a self,
                _intent: &'a SignedIntent,
                _amount: u64,
                _voucher: &'a Voucher,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<(), PaymentError>> + Send + 'a>>
            {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(())
                })
            }
        }
        let manifest = fixture_manifest();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let model = Arc::new(FakeModel {
            usage: TokenUsage {
                input: 1,
                output: 1,
                cache_read: 0,
                cache_write: 0,
            },
            calls: AtomicUsize::new(0),
        });
        let svc = ProviderService::new(manifest, model, Arc::new(SlowPayments), None).unwrap();
        let sig = "A".repeat(86) + "==";
        let nonce = "00000000-0000-4000-8000-000000000099";
        let start_body = serde_json::to_vec(&json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": nonce,
                "path": "/v1/messages",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": unix_now_ms() + 60_000,
                "signature": sig,
            },
            "voucher": { "cumulativeUnits": "5", "signature": sig },
            "payload": {
                "model": "local-chat",
                "messages": [{ "role": "user", "content": "hello" }],
                "max_tokens": 9
            }
        }))
        .unwrap();

        // Cancel the request mid-payments.commit(); RAII guard must release active slot + nonce.
        let timed = tokio::time::timeout(
            Duration::from_millis(25),
            svc.handle_raw("POST", ROUTER_START_PATH, &[], &start_body),
        )
        .await;
        assert!(timed.is_err());

        let st = svc.state.lock().unwrap();
        assert!(st.active.is_empty());
        assert!(st.inflight_nonces.is_empty());
    }

    #[tokio::test]
    async fn live_stream_endpoint_streams_deltas_and_settles_remainder_via_release() {
        use tokio::sync::Notify;

        struct StreamingModel {
            gate: Arc<Notify>,
            usage: TokenUsage,
        }
        impl LocalModel for StreamingModel {
            fn infer<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<untethered_protocol::InferenceResult, String>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async { Err("should use infer_stream".into()) })
            }
            fn infer_stream<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<mpsc::Receiver<ModelStreamEvent>, String>,
                        > + Send
                        + 'a,
                >,
            > {
                let gate = self.gate.clone();
                let usage = self.usage;
                Box::pin(async move {
                    let (tx, rx) = mpsc::channel(16);
                    tokio::spawn(async move {
                        let _ = tx.send(ModelStreamEvent::TextDelta("Token1".into())).await;
                        gate.notified().await;
                        let _ = tx.send(ModelStreamEvent::TextDelta(" Token2".into())).await;
                        let _ = tx
                            .send(ModelStreamEvent::Done {
                                stop_reason: StopReason::EndTurn,
                                usage,
                            })
                            .await;
                    });
                    Ok(rx)
                })
            }
            fn count<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<u64, String>> + Send + 'a>>
            {
                Box::pin(async { Ok(1) })
            }
        }

        let manifest = decode_manifest(&json!({
            "version": 3,
            "provider": "11111111111111111111111111111111",
            "endpoint": "https://provider.example",
            "model": "local-chat",
            "prices": { "input": "2", "output": "6", "cacheRead": "1", "cacheWrite": "3" },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "a".repeat(64) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = FakePayments::new();
        let gate = Arc::new(Notify::new());
        let model = Arc::new(StreamingModel {
            gate: gate.clone(),
            usage: TokenUsage {
                input: 1_000_000,
                output: 1_000_000,
                cache_read: 0,
                cache_write: 0,
            },
        });
        let svc = ProviderService::new(manifest, model, payments.clone(), None).unwrap();
        let router = svc.clone().into_axum_router();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let sig = "A".repeat(86) + "==";
        let nonce = "00000000-0000-4000-8000-000000000077";
        let stream_body = json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": nonce,
                "path": "/v1/chat/completions",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": unix_now_ms() + 60_000,
                "signature": sig,
            },
            "voucher": { "cumulativeUnits": "5", "signature": sig },
            "payload": {
                "model": "local-chat",
                "stream": true,
                "stream_options": { "include_usage": true },
                "messages": [{ "role": "user", "content": "hi" }],
                "max_tokens": 1_000_000
            }
        });

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = reqwest::Client::new();
        let mut resp = client
            .post(format!("http://{addr}{ROUTER_STREAM_PATH}"))
            .json(&stream_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CUMULATIVE_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );

        let mut acc = String::new();
        let mut released_gate = false;
        while let Some(chunk) = resp.chunk().await.unwrap() {
            acc.push_str(&String::from_utf8_lossy(&chunk));
            if !released_gate && acc.contains("Token1") {
                // Token1 arrived BEFORE Token2 was even produced!
                assert!(!acc.contains("Token2"));
                released_gate = true;
                gate.notify_one();
            }
        }
        assert!(released_gate);
        assert!(acc.contains("Token2"));
        assert!(acc.contains("data: [DONE]"));
        assert!(acc.contains("event: router.quote"));

        // Settle remainder (charge = 8, upfront = 5, remainder = 3) via existing /v1/router/release
        let rel = client
            .post(format!("http://{addr}{ROUTER_RELEASE_PATH}"))
            .json(&json!({
                "nonce": nonce,
                "voucher": { "cumulativeUnits": "8", "signature": sig }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rel.status(), reqwest::StatusCode::OK);
        assert_eq!(*payments.amounts.lock().unwrap(), vec![5, 3]);
        assert!(svc.state.lock().unwrap().active.is_empty());

        server_task.abort();
    }

    #[tokio::test]
    async fn start_accepts_8mib_client_payload_with_envelope_and_rejects_oversized_body() {
        use axum::http::Request;
        use tower::ServiceExt;

        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": "11111111111111111111111111111111",
            "model": "local-chat",
            "prices": {
                "input": "2",
                "output": "6",
                "cacheRead": "1",
                "cacheWrite": "3"
            },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = FakePayments::new();
        let model = Arc::new(FakeModel {
            usage: TokenUsage {
                input: 1_000_000,
                output: 10,
                cache_read: 0,
                cache_write: 0,
            },
            calls: AtomicUsize::new(0),
        });
        let svc = ProviderService::new(manifest, model.clone(), payments, None).unwrap();
        let app = svc.clone().into_axum_router();

        let template = json!({
            "model": "local-chat",
            "messages": [{ "role": "user", "content": "" }],
            "max_tokens": 16
        });
        let base_len = serde_json::to_vec(&template).unwrap().len();
        let client_payload = json!({
            "model": "local-chat",
            "messages": [{ "role": "user", "content": "x".repeat(8 * 1024 * 1024 - base_len) }],
            "max_tokens": 16
        });
        assert_eq!(
            serde_json::to_vec(&client_payload).unwrap().len(),
            8 * 1024 * 1024
        );

        let sig = "A".repeat(86) + "==";
        let pq_public_key = base64::engine::general_purpose::STANDARD.encode([0x42u8; 2592]);
        let pq_salt = "cd".repeat(32);
        let pq_signature = base64::engine::general_purpose::STANDARD.encode([0x55u8; 4627]);
        let start_body = serde_json::to_vec(&json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": "00000000-0000-4000-8000-000000000801",
                "path": "/v1/chat/completions",
                "baseline": "0",
                "maxCharge": "100",
                "expiresAt": unix_now_ms() + 110_000,
                "signature": sig,
                "pqPublicKey": pq_public_key,
                "pqSalt": pq_salt,
                "pqSignature": pq_signature,
            },
            "voucher": {
                "cumulativeUnits": "5",
                "signature": sig,
                "pqSignature": pq_signature,
            },
            "payload": client_payload,
        }))
        .unwrap();
        assert!(start_body.len() > 8 * 1024 * 1024 + 15_000);
        assert!(start_body.len() <= MAX_HTTP_BODY);

        let accepted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTER_START_PATH)
                    .header("content-type", "application/json")
                    .body(Body::from(start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(model.calls.load(Ordering::SeqCst), 1);

        let oversized = vec![b' '; 8 * 1024 * 1024 + 64 * 1024 + 1];
        let rejected = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTER_START_PATH)
                    .header("content-type", "application/json")
                    .body(Body::from(oversized.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let raw_rejected = svc
            .handle_raw("POST", ROUTER_START_PATH, &[], &oversized)
            .await;
        assert_eq!(raw_rejected.status, 413);
    }

    #[tokio::test]
    async fn start_grants_90s_inference_timeout_for_120s_intent() {
        struct RecordingLimitModel {
            observed_limit: Mutex<Option<Duration>>,
        }

        impl LocalModel for RecordingLimitModel {
            fn infer<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                limit: Duration,
            ) -> Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<untethered_protocol::InferenceResult, String>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    *self.observed_limit.lock().unwrap() = Some(limit);
                    Ok(untethered_protocol::InferenceResult {
                        content: vec![AssistantBlock::Text(TextBlock {
                            block_type: "text".into(),
                            text: "Answered".into(),
                        })],
                        usage: TokenUsage {
                            input: 1,
                            output: 1,
                            cache_read: 0,
                            cache_write: 0,
                        },
                        stop_reason: StopReason::EndTurn,
                        stop_sequence: None,
                    })
                })
            }

            fn count<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<u64, String>> + Send + 'a>>
            {
                Box::pin(async move { Ok(1) })
            }
        }

        let manifest = fixture_manifest();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = FakePayments::new();
        let model = Arc::new(RecordingLimitModel {
            observed_limit: Mutex::new(None),
        });
        let svc = ProviderService::new(manifest, model.clone(), payments, None).unwrap();
        let sig = "A".repeat(86) + "==";
        let start_body = serde_json::to_vec(&json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": "00000000-0000-4000-8000-000000000802",
                "path": "/v1/chat/completions",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": unix_now_ms() + 110_000,
                "signature": sig,
            },
            "voucher": { "cumulativeUnits": "5", "signature": sig },
            "payload": {
                "model": "local-chat",
                "messages": [{ "role": "user", "content": "hello" }],
                "max_tokens": 9
            }
        }))
        .unwrap();

        let resp = svc
            .handle_raw("POST", ROUTER_START_PATH, &[], &start_body)
            .await;
        assert_eq!(resp.status, 200);
        assert_eq!(
            *model.observed_limit.lock().unwrap(),
            Some(Duration::from_secs(90))
        );
    }

    #[tokio::test]
    async fn per_route_body_limits_and_body_read_semaphore_do_not_block_release() {
        use axum::http::Request;
        use tower::ServiceExt;

        let manifest = fixture_manifest();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = FakePayments::new();
        let model = Arc::new(FakeModel {
            usage: TokenUsage {
                input: 3,
                output: 2,
                cache_read: 2,
                cache_write: 0,
            },
            calls: AtomicUsize::new(0),
        });
        let svc = ProviderService::new(manifest, model, payments.clone(), None).unwrap();
        let app = svc.clone().into_axum_router();

        // /v1/router/release rejects > 32 KiB with 413 on both Axum and handle_raw.
        let oversized_release = vec![b' '; MAX_RELEASE_BODY + 1];
        let rel_413 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTER_RELEASE_PATH)
                    .body(Body::from(oversized_release.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rel_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let raw_rel_413 = svc
            .handle_raw("POST", ROUTER_RELEASE_PATH, &[], &oversized_release)
            .await;
        assert_eq!(raw_rel_413.status, 413);

        // GET /v1/models rejects any non-empty body with 413, accepts empty body with 200.
        let get_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/models")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_ok.status(), StatusCode::OK);
        let get_413 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/models")
                    .body(Body::from(vec![b'x']))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Unknown POSTs cap body at 4 KiB.
        let unknown_413 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/unknown")
                    .body(Body::from(vec![b'x'; MAX_UNKNOWN_POST_BODY + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Stage a quoted request so /v1/router/release has real work to settle.
        let sig = "A".repeat(86) + "==";
        let nonce = "00000000-0000-4000-8000-000000000803";
        let start_body = serde_json::to_vec(&json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": nonce,
                "path": "/v1/messages",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": unix_now_ms() + 60_000,
                "signature": sig,
            },
            "voucher": { "cumulativeUnits": "5", "signature": sig },
            "payload": {
                "model": "local-chat",
                "messages": [{ "role": "user", "content": "hello" }],
                "max_tokens": 9
            }
        }))
        .unwrap();
        let quoted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTER_START_PATH)
                    .body(Body::from(start_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(quoted.status(), StatusCode::ACCEPTED);

        // Exhaust all body-read concurrency permits: new /v1/router/start gets 429,
        // while /v1/router/release remains exempt and settles cleanly.
        let held_permits = svc
            .body_read_permits
            .clone()
            .try_acquire_many_owned(svc.max_concurrent as u32)
            .unwrap();
        let busy_start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTER_START_PATH)
                    .body(Body::from(start_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(busy_start.status(), StatusCode::TOO_MANY_REQUESTS);

        let rel_body = serde_json::to_vec(&json!({
            "nonce": nonce,
            "voucher": { "cumulativeUnits": "8", "signature": sig }
        }))
        .unwrap();
        let rel_ok = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTER_RELEASE_PATH)
                    .body(Body::from(rel_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rel_ok.status(), StatusCode::OK);
        drop(held_permits);
    }

    #[tokio::test]
    async fn start_rereads_clock_after_payment_commit() {
        struct DelayedPayments(Duration);
        impl PaymentAuthorizer for DelayedPayments {
            fn commit<'a>(
                &'a self,
                _intent: &'a SignedIntent,
                _amount: u64,
                _voucher: &'a Voucher,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<(), PaymentError>> + Send + 'a>>
            {
                let delay = self.0;
                Box::pin(async move {
                    tokio::time::sleep(delay).await;
                    Ok(())
                })
            }
        }

        let manifest = fixture_manifest();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let model = Arc::new(FakeModel {
            usage: TokenUsage {
                input: 1,
                output: 1,
                cache_read: 0,
                cache_write: 0,
            },
            calls: AtomicUsize::new(0),
        });
        let svc = ProviderService::new(
            manifest,
            model.clone(),
            Arc::new(DelayedPayments(Duration::from_millis(250))),
            None,
        )
        .unwrap();
        let sig = "A".repeat(86) + "==";
        let start_body = serde_json::to_vec(&json!({
            "intent": {
                "network": "11111111111111111111111111111111",
                "program": "11111111111111111111111111111111",
                "channel": "11111111111111111111111111111111",
                "manifestHash": mhash,
                "nonce": "00000000-0000-4000-8000-000000000804",
                "path": "/v1/chat/completions",
                "baseline": "0",
                "maxCharge": "10",
                "expiresAt": unix_now_ms() + 150,
                "signature": sig,
            },
            "voucher": { "cumulativeUnits": "5", "signature": sig },
            "payload": {
                "model": "local-chat",
                "messages": [{ "role": "user", "content": "hello" }],
                "max_tokens": 9
            }
        }))
        .unwrap();

        let expired = svc
            .handle_raw("POST", ROUTER_START_PATH, &[], &start_body)
            .await;
        assert_eq!(expired.status, 408);
        assert!(expired
            .headers
            .iter()
            .any(|(k, v)| k == CUMULATIVE_HEADER && v == "5"));
        assert_eq!(model.calls.load(Ordering::SeqCst), 0);
    }
}
