use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use untethered_protocol::wire::AssistantBlock;
use untethered_protocol::{
    ContentBlock, InferenceRequest, InferenceResult, Message, StopReason, TextBlock, TokenUsage,
    ToolCallBlock, ToolChoice,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::lyber::estimate_tokens;
use crate::model::{LocalModel, ModelStreamEvent};

const FAILURE: &str = "Upstream model request failed";
const MAX_TOOLS: usize = 32;
const MAX_STOP_SEQUENCES: usize = 4;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct ProximusConfig {
    pub api_key: Option<Zeroizing<String>>,
    pub model: String,
    pub completions_url: Url,
    pub max_output_tokens: u64,
    pub require_zdr_header: bool,
    pub require_tee: bool,
}

impl fmt::Debug for ProximusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProximusConfig")
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("model", &self.model)
            .field("completions_url", &self.completions_url)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("require_zdr_header", &self.require_zdr_header)
            .field("require_tee", &self.require_tee)
            .finish()
    }
}

fn parse_positive_u64(name: &str, value: Option<String>) -> Result<Option<u64>, String> {
    let Some(raw) = value else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} must be a positive integer"));
    }
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| format!("{name} must be a positive integer"))?;
    if parsed == 0 {
        return Err(format!("{name} must be a positive integer"));
    }
    Ok(Some(parsed))
}

fn parse_bool_env(name: &str, default: bool) -> Result<bool, String> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(format!("{name} must be true or false")),
        },
        _ => Ok(default),
    }
}

fn is_lower_hex_128(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !value.bytes().all(|b| b == b'0')
}

impl ProximusConfig {
    pub fn from_env() -> Result<Self, String> {
        let base_raw = std::env::var("PROXIMUS_BASE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "https://api.proximus.sh/v1".into());
        let mut base =
            Url::parse(&base_raw).map_err(|_| "PROXIMUS_BASE_URL must be a URL".to_string())?;
        let is_loopback = base.scheme() == "http"
            && matches!(
                base.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
            );
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || (base.scheme() != "https" && !is_loopback)
        {
            return Err(
                "PROXIMUS_BASE_URL requires https, or http on a loopback host, with no credentials, query or fragment"
                    .into(),
            );
        }
        let trimmed = base.path().trim_end_matches('/');
        base.set_path(&format!("{trimmed}/chat/completions"));

        let api_key = match std::env::var("PROXIMUS_API_KEY") {
            Ok(v) if !v.is_empty() => {
                if !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                    return Err("PROXIMUS_API_KEY must be printable ASCII without spaces".into());
                }
                Some(Zeroizing::new(v))
            }
            _ => {
                if !is_loopback {
                    return Err("Set PROXIMUS_API_KEY".into());
                }
                None
            }
        };

        let model = std::env::var("PROXIMUS_MODEL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "proxy-v4.1-flash".into());

        let max_output_tokens = parse_positive_u64(
            "PROXIMUS_MAX_OUTPUT_TOKENS",
            std::env::var("PROXIMUS_MAX_OUTPUT_TOKENS").ok(),
        )?
        .unwrap_or(4096);

        let require_tee = parse_bool_env("PROXIMUS_REQUIRE_TEE", false)?;
        let require_zdr_header =
            parse_bool_env("PROXIMUS_REQUIRE_ZDR_HEADER", !is_loopback || require_tee)?;
        if require_tee && !require_zdr_header {
            return Err(
                "PROXIMUS_REQUIRE_TEE=true requires PROXIMUS_REQUIRE_ZDR_HEADER=true".into(),
            );
        }

        Ok(Self {
            api_key,
            model,
            completions_url: base,
            max_output_tokens,
            require_zdr_header,
            require_tee,
        })
    }
}

/// Native Rust provider adapter for Proximus's OpenAI-compatible Chat Completions API
/// (`https://api.proximus.sh/v1/chat/completions`) and loopback vLLM runtimes inside
/// enrolled Proximus confidential GPU VMs.
pub struct ProximusModel {
    config: ProximusConfig,
    http: reqwest::Client,
}

impl ProximusModel {
    pub fn new(config: ProximusConfig) -> Result<Self, String> {
        let tls_config = crate::tls_pq::build_inference_client_tls_config()?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { config, http })
    }

    pub fn from_env() -> Result<Self, String> {
        Self::new(ProximusConfig::from_env()?)
    }

    fn build_body(&self, request: &InferenceRequest) -> Result<(Value, u64), String> {
        if request.max_output_tokens < 1 {
            return Err(FAILURE.into());
        }
        if request.tools.len() > MAX_TOOLS {
            return Err(FAILURE.into());
        }
        if request
            .stop_sequences
            .as_ref()
            .is_some_and(|s| s.len() > MAX_STOP_SEQUENCES)
        {
            return Err(FAILURE.into());
        }

        let max_tokens = request.max_output_tokens.min(self.config.max_output_tokens);
        let messages = to_messages(&request.messages)?;
        let mut body = Map::new();
        body.insert("model".into(), json!(self.config.model));
        body.insert("messages".into(), Value::Array(messages));
        body.insert("max_completion_tokens".into(), json!(max_tokens));
        // Always enforce zero data retention; callers can never opt into cloud storage.
        body.insert("store".into(), json!(false));
        if self.config.require_tee {
            body.insert("require_tee".into(), json!(true));
        }
        if let Some(effort) = request.reasoning_effort {
            body.insert("reasoning_effort".into(), json!(effort));
        }
        if let Some(temp) = request.temperature {
            body.insert("temperature".into(), json!(temp));
        }
        if let Some(top_p) = request.top_p {
            body.insert("top_p".into(), json!(top_p));
        }
        if let Some(stop) = &request.stop_sequences {
            if !stop.is_empty() {
                body.insert("stop".into(), json!(stop));
            }
        }
        if !request.tools.is_empty() {
            let tools: Vec<Value> = request
                .tools
                .iter()
                .map(|t| {
                    let mut func = Map::new();
                    func.insert("name".into(), json!(t.name));
                    if let Some(desc) = &t.description {
                        func.insert("description".into(), json!(desc));
                    }
                    func.insert("parameters".into(), Value::Object(t.input_schema.clone()));
                    json!({ "type": "function", "function": Value::Object(func) })
                })
                .collect();
            body.insert("tools".into(), Value::Array(tools));
            if let Some(choice) = &request.tool_choice {
                body.insert("tool_choice".into(), to_tool_choice(choice));
            }
        }
        Ok((Value::Object(body), max_tokens))
    }

    fn single_header<'a>(
        headers: &'a reqwest::header::HeaderMap,
        name: &str,
    ) -> Result<&'a str, String> {
        let mut values = headers.get_all(name).iter();
        let first = values.next().ok_or_else(|| FAILURE.to_string())?;
        if values.next().is_some() {
            return Err(FAILURE.into());
        }
        first
            .to_str()
            .map(str::trim)
            .map_err(|_| FAILURE.to_string())
    }

    fn verify_response_headers(
        &self,
        headers: &reqwest::header::HeaderMap,
    ) -> Result<Option<String>, String> {
        if self.config.require_zdr_header {
            let retention = Self::single_header(headers, "x-proximus-retention")?;
            if retention != "none" {
                return Err(FAILURE.into());
            }
        }
        if self.config.require_tee {
            let execution = Self::single_header(headers, "x-proximus-execution")?;
            if execution != "tee" {
                return Err(FAILURE.into());
            }
            let report_data = Self::single_header(headers, "x-proximus-tee-report-data")?;
            if !is_lower_hex_128(report_data) {
                return Err(FAILURE.into());
            }
            return Ok(Some(report_data.to_string()));
        }
        Ok(None)
    }

    fn build_request(
        &self,
        limit: Duration,
        accept: &str,
        body: &Value,
    ) -> reqwest::RequestBuilder {
        let mut req = self
            .http
            .post(self.config.completions_url.clone())
            .timeout(limit)
            .header("content-type", "application/json")
            .header("accept", accept)
            .header("idempotency-key", Uuid::new_v4().to_string())
            .json(body);
        if let Some(key) = &self.config.api_key {
            req = req.header("authorization", format!("Bearer {}", key.as_str()));
        }
        req
    }
}

fn to_messages(messages: &[Message]) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for msg in messages {
        if msg.role == "assistant" {
            let mut texts = Vec::new();
            let mut calls = Vec::new();
            for block in &msg.content {
                match block {
                    ContentBlock::Text(t) => texts.push(t.text.as_str()),
                    ContentBlock::ToolCall(c) => {
                        let args = serde_json::to_string(&c.input).map_err(|_| FAILURE)?;
                        calls.push(json!({
                            "id": c.id,
                            "type": "function",
                            "function": { "name": c.name, "arguments": args }
                        }));
                    }
                    ContentBlock::Image(_) | ContentBlock::ToolResult(_) => {
                        return Err(FAILURE.into())
                    }
                }
            }
            let joined = texts.join("\n");
            if calls.is_empty() {
                out.push(json!({ "role": "assistant", "content": joined }));
            } else {
                let content_val = if joined.is_empty() {
                    Value::Null
                } else {
                    Value::String(joined)
                };
                out.push(json!({
                    "role": "assistant",
                    "content": content_val,
                    "tool_calls": calls
                }));
            }
            continue;
        }
        if !matches!(msg.role.as_str(), "system" | "user" | "tool") {
            return Err(FAILURE.into());
        }
        let mut pending: Vec<&ContentBlock> = Vec::new();
        let flush_pending = |pending: &mut Vec<&ContentBlock>, out: &mut Vec<Value>| {
            if pending.is_empty() {
                return;
            }
            let has_image = pending.iter().any(|b| matches!(b, ContentBlock::Image(_)));
            if !has_image {
                let texts: Vec<&str> = pending
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text(t) => Some(t.text.as_str()),
                        _ => None,
                    })
                    .collect();
                out.push(json!({ "role": msg.role, "content": texts.join("\n") }));
            } else {
                let parts: Vec<Value> = pending
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text(t) => Some(json!({ "type": "text", "text": t.text })),
                        ContentBlock::Image(img) => {
                            let mut image_url = Map::new();
                            image_url.insert("url".into(), json!(img.url));
                            if let Some(detail) = img.detail {
                                image_url.insert("detail".into(), json!(detail));
                            }
                            Some(json!({
                                "type": "image_url",
                                "image_url": Value::Object(image_url)
                            }))
                        }
                        _ => None,
                    })
                    .collect();
                out.push(json!({ "role": msg.role, "content": parts }));
            }
            pending.clear();
        };
        for block in &msg.content {
            match block {
                ContentBlock::Text(_) if msg.role != "tool" => pending.push(block),
                ContentBlock::Image(_) if msg.role == "user" => pending.push(block),
                ContentBlock::ToolResult(r) if msg.role != "system" => {
                    flush_pending(&mut pending, &mut out);
                    let content = if r.is_error == Some(true) {
                        format!("Error: {}", r.output)
                    } else {
                        r.output.clone()
                    };
                    out.push(json!({
                        "role": "tool",
                        "tool_call_id": r.id,
                        "content": content
                    }));
                }
                _ => return Err(FAILURE.into()),
            }
        }
        flush_pending(&mut pending, &mut out);
    }
    Ok(out)
}

fn to_tool_choice(choice: &ToolChoice) -> Value {
    match choice {
        ToolChoice::Mode(mode) => json!(mode),
        ToolChoice::Named { name } => json!({ "type": "function", "function": { "name": name } }),
    }
}

fn parse_usage_obj(usage_obj: &Map<String, Value>, limit: u64) -> Result<TokenUsage, String> {
    let prompt = usage_obj
        .get("prompt_tokens")
        .and_then(Value::as_u64)
        .ok_or(FAILURE)?;
    let output = usage_obj
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .ok_or(FAILURE)?;
    if output > limit {
        return Err(FAILURE.into());
    }
    let details = match usage_obj.get("prompt_tokens_details") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_object().ok_or(FAILURE)?),
    };
    let read_opt_bucket = |key: &str| -> Result<u64, String> {
        match details.and_then(|d| d.get(key)) {
            None | Some(Value::Null) => Ok(0),
            Some(v) => v.as_u64().ok_or_else(|| FAILURE.to_string()),
        }
    };
    let cached = read_opt_bucket("cached_tokens")?;
    let cache_write = read_opt_bucket("cache_write_tokens")?;
    let input = prompt
        .checked_sub(cached)
        .and_then(|v| v.checked_sub(cache_write))
        .ok_or_else(|| FAILURE.to_string())?;
    Ok(TokenUsage {
        input,
        output,
        cache_read: cached,
        cache_write,
    })
}

fn parse_stop_reason(raw: &str) -> Option<StopReason> {
    match raw {
        "stop" => Some(StopReason::EndTurn),
        "length" => Some(StopReason::MaxTokens),
        "content_filter" => Some(StopReason::Refusal),
        "tool_calls" => Some(StopReason::ToolUse),
        _ => None,
    }
}

fn parse_proximus_result(
    bytes: &[u8],
    limit: u64,
    require_zdr_body: bool,
    expected_tee_report_data: Option<&str>,
) -> Result<InferenceResult, String> {
    let body: Value = serde_json::from_slice(bytes).map_err(|_| FAILURE)?;
    if require_zdr_body && body.get("retention").and_then(Value::as_str) != Some("none") {
        return Err(FAILURE.into());
    }
    if let Some(expected_rd) = expected_tee_report_data {
        if body.get("execution").and_then(Value::as_str) != Some("tee") {
            return Err(FAILURE.into());
        }
        if body.get("tee_report_data").and_then(Value::as_str) != Some(expected_rd) {
            return Err(FAILURE.into());
        }
    }

    let choice = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_object)
        .ok_or(FAILURE)?;
    let finish = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .ok_or(FAILURE)?;
    let stop_reason = parse_stop_reason(finish).ok_or(FAILURE)?;
    let message = choice
        .get("message")
        .and_then(Value::as_object)
        .ok_or(FAILURE)?;

    let mut content: Vec<AssistantBlock> = Vec::new();
    match message.get("content") {
        Some(Value::String(s)) => {
            if !s.is_empty() {
                content.push(AssistantBlock::Text(TextBlock {
                    block_type: "text".into(),
                    text: s.clone(),
                }));
            }
        }
        None | Some(Value::Null) => {}
        _ => return Err(FAILURE.into()),
    }
    if let Some(calls_val) = message.get("tool_calls") {
        if !calls_val.is_null() {
            let calls = calls_val.as_array().ok_or(FAILURE)?;
            for call_val in calls {
                let call = call_val.as_object().ok_or(FAILURE)?;
                if let Some(ct) = call.get("type") {
                    if ct.as_str() != Some("function") {
                        return Err(FAILURE.into());
                    }
                }
                let id = call
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(FAILURE)?;
                let func = call
                    .get("function")
                    .and_then(Value::as_object)
                    .ok_or(FAILURE)?;
                let name = func
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(FAILURE)?;
                let raw_args = func
                    .get("arguments")
                    .and_then(Value::as_str)
                    .ok_or(FAILURE)?;
                let parsed_args: Value = serde_json::from_str(raw_args).map_err(|_| FAILURE)?;
                let input = parsed_args.as_object().ok_or(FAILURE)?.clone();
                content.push(AssistantBlock::ToolCall(ToolCallBlock {
                    block_type: "tool_call".into(),
                    id: id.to_string(),
                    name: name.to_string(),
                    input,
                }));
            }
        }
    }

    let usage_obj = body
        .get("usage")
        .and_then(Value::as_object)
        .ok_or(FAILURE)?;
    let usage = parse_usage_obj(usage_obj, limit)?;

    Ok(InferenceResult {
        content,
        stop_reason,
        stop_sequence: None,
        usage,
    })
}

impl LocalModel for ProximusModel {
    fn infer<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResult, String>> + Send + 'a>> {
        Box::pin(async move {
            let (body, max_tokens) = self.build_body(request)?;
            let mut resp = self
                .build_request(limit, "application/json", &body)
                .send()
                .await
                .map_err(|_| FAILURE.to_string())?;
            if resp.status() != reqwest::StatusCode::OK {
                return Err(FAILURE.into());
            }
            let tee_rd = self.verify_response_headers(resp.headers())?;
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|_| FAILURE.to_string())? {
                if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    return Err(FAILURE.into());
                }
                buf.extend_from_slice(&chunk);
            }
            parse_proximus_result(
                &buf,
                max_tokens,
                self.config.require_zdr_header,
                tee_rd.as_deref(),
            )
        })
    }

    fn infer_stream<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<mpsc::Receiver<ModelStreamEvent>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            if !request.tools.is_empty() {
                let result = self.infer(request, limit).await?;
                let (tx, rx) = mpsc::channel(16);
                for block in result.content {
                    if let AssistantBlock::Text(t) = block {
                        if !t.text.is_empty() {
                            let _ = tx.send(ModelStreamEvent::TextDelta(t.text)).await;
                        }
                    }
                }
                let _ = tx
                    .send(ModelStreamEvent::Done {
                        stop_reason: result.stop_reason,
                        usage: result.usage,
                    })
                    .await;
                return Ok(rx);
            }

            let (mut body, max_tokens) = self.build_body(request)?;
            if let Some(map) = body.as_object_mut() {
                map.insert("stream".into(), json!(true));
                map.insert("stream_options".into(), json!({ "include_usage": true }));
            }

            let estimated_input = estimate_tokens(request);
            let mut resp = self
                .build_request(limit, "text/event-stream, application/json", &body)
                .send()
                .await
                .map_err(|_| FAILURE.to_string())?;
            if resp.status() != reqwest::StatusCode::OK {
                return Err(FAILURE.into());
            }
            let tee_rd = self.verify_response_headers(resp.headers())?;

            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();

            if !content_type.contains("text/event-stream") {
                let mut buf = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|_| FAILURE.to_string())? {
                    if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        return Err(FAILURE.into());
                    }
                    buf.extend_from_slice(&chunk);
                }
                let result = parse_proximus_result(
                    &buf,
                    max_tokens,
                    self.config.require_zdr_header,
                    tee_rd.as_deref(),
                )?;
                let (tx, rx) = mpsc::channel(16);
                for block in result.content {
                    if let AssistantBlock::Text(t) = block {
                        if !t.text.is_empty() {
                            let _ = tx.send(ModelStreamEvent::TextDelta(t.text)).await;
                        }
                    }
                }
                let _ = tx
                    .send(ModelStreamEvent::Done {
                        stop_reason: result.stop_reason,
                        usage: result.usage,
                    })
                    .await;
                return Ok(rx);
            }

            let (tx, rx) = mpsc::channel(64);
            let deadline = tokio::time::Instant::now() + limit;
            tokio::spawn(async move {
                let mut carry: Vec<u8> = Vec::new();
                let mut total_bytes: usize = 0;
                let mut emitted_chars: usize = 0;
                let mut stop_reason = StopReason::EndTurn;
                let mut measured_usage: Option<TokenUsage> = None;
                let mut saw_done = false;
                let mut current_event: Option<String> = None;

                let process_line = |line: &str,
                                    current_event: &mut Option<String>,
                                    stop_reason: &mut StopReason,
                                    measured_usage: &mut Option<TokenUsage>|
                 -> Result<(Option<String>, bool), String> {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        *current_event = None;
                        return Ok((None, false));
                    }
                    if let Some(ev) = trimmed.strip_prefix("event:") {
                        let ev_name = ev.trim().to_ascii_lowercase();
                        if ev_name == "error" {
                            return Err(FAILURE.into());
                        }
                        *current_event = Some(ev_name);
                        return Ok((None, false));
                    }
                    if !trimmed.starts_with("data:") {
                        return Ok((None, false));
                    }
                    if current_event.as_deref() == Some("error") {
                        return Err(FAILURE.into());
                    }
                    let data = trimmed[5..].trim();
                    if data.is_empty() {
                        return Ok((None, false));
                    }
                    if data == "[DONE]" {
                        return Ok((None, true));
                    }
                    let val: Value = serde_json::from_str(data).map_err(|_| FAILURE.to_string())?;
                    let Some(obj) = val.as_object() else {
                        return Err(FAILURE.into());
                    };
                    if obj.contains_key("error") {
                        return Err(FAILURE.into());
                    }
                    if let Some(usage_obj) = obj.get("usage").and_then(Value::as_object) {
                        let parsed = parse_usage_obj(usage_obj, max_tokens)?;
                        *measured_usage = Some(parsed);
                    }
                    let mut delta_text = None;
                    if let Some(choice) = obj
                        .get("choices")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_object)
                    {
                        if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                            if let Some(mapped) = parse_stop_reason(fr) {
                                *stop_reason = mapped;
                            }
                        }
                        if let Some(text) = choice
                            .get("delta")
                            .and_then(Value::as_object)
                            .and_then(|d| d.get("content"))
                            .and_then(Value::as_str)
                        {
                            if !text.is_empty() {
                                delta_text = Some(text.to_string());
                            }
                        }
                    }
                    Ok((delta_text, false))
                };

                while !saw_done {
                    let next = tokio::time::timeout_at(deadline, resp.chunk()).await;
                    let chunk = match next {
                        Ok(Ok(Some(c))) => c,
                        Ok(Ok(None)) => break,
                        Ok(Err(_)) | Err(_) => {
                            let _ = tx.send(ModelStreamEvent::Error(FAILURE.into())).await;
                            return;
                        }
                    };
                    total_bytes = total_bytes.saturating_add(chunk.len());
                    if total_bytes > MAX_RESPONSE_BYTES {
                        let _ = tx.send(ModelStreamEvent::Error(FAILURE.into())).await;
                        return;
                    }
                    carry.extend_from_slice(&chunk);
                    while let Some(pos) = carry.iter().position(|&b| b == b'\n') {
                        let line_bytes: Vec<u8> = carry.drain(..=pos).collect();
                        let line = String::from_utf8_lossy(&line_bytes);
                        match process_line(
                            &line,
                            &mut current_event,
                            &mut stop_reason,
                            &mut measured_usage,
                        ) {
                            Ok((Some(delta), done)) => {
                                emitted_chars = emitted_chars.saturating_add(delta.len());
                                if tx.send(ModelStreamEvent::TextDelta(delta)).await.is_err() {
                                    return;
                                }
                                if done {
                                    saw_done = true;
                                    break;
                                }
                            }
                            Ok((None, true)) => {
                                carry.clear();
                                saw_done = true;
                                break;
                            }
                            Ok((None, false)) => {}
                            Err(err) => {
                                let _ = tx.send(ModelStreamEvent::Error(err)).await;
                                return;
                            }
                        }
                    }
                }

                if !saw_done && !carry.is_empty() {
                    let tail = String::from_utf8_lossy(&carry);
                    match process_line(
                        &tail,
                        &mut current_event,
                        &mut stop_reason,
                        &mut measured_usage,
                    ) {
                        Ok((Some(delta), done)) => {
                            emitted_chars = emitted_chars.saturating_add(delta.len());
                            let _ = tx.send(ModelStreamEvent::TextDelta(delta)).await;
                            if done {
                                saw_done = true;
                            }
                        }
                        Ok((None, true)) => {
                            saw_done = true;
                        }
                        Ok((None, false)) => {}
                        Err(err) => {
                            let _ = tx.send(ModelStreamEvent::Error(err)).await;
                            return;
                        }
                    }
                }

                // Reject any SSE stream (hosted or loopback) that closes before [DONE].
                if !saw_done {
                    let _ = tx.send(ModelStreamEvent::Error(FAILURE.into())).await;
                    return;
                }

                let usage = measured_usage.unwrap_or(TokenUsage {
                    input: estimated_input,
                    output: (emitted_chars.div_ceil(4) as u64).min(max_tokens),
                    cache_read: 0,
                    cache_write: 0,
                });
                let _ = tx.send(ModelStreamEvent::Done { stop_reason, usage }).await;
            });

            Ok(rx)
        })
    }

    fn count<'a>(
        &'a self,
        request: &'a InferenceRequest,
        _limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        let estimate = estimate_tokens(request);
        Box::pin(async move { Ok(estimate) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::Router;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use untethered_protocol::{ImageBlock, ImageDetail};

    type SeenRequests = Arc<Mutex<Vec<(Option<String>, Value)>>>;

    #[derive(Clone)]
    struct MockState {
        mode: String,
        seen: SeenRequests,
    }

    async fn mock_completions(
        State(state): State<MockState>,
        headers: HeaderMap,
        body: axum::Json<Value>,
    ) -> impl IntoResponse {
        let idem = headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        state.seen.lock().unwrap().push((idem, body.0.clone()));
        let rd = "ab".repeat(64);

        match state.mode.as_str() {
            "tee_ok" => {
                let mut h = HeaderMap::new();
                h.insert("content-type", "application/json".parse().unwrap());
                h.insert("x-proximus-retention", "none".parse().unwrap());
                h.insert("x-proximus-execution", "tee".parse().unwrap());
                h.insert("x-proximus-tee-report-data", rd.parse().unwrap());
                (
                    StatusCode::OK,
                    h,
                    json!({
                        "execution": "tee",
                        "retention": "none",
                        "tee_report_data": rd,
                        "choices": [{
                            "index": 0,
                            "finish_reason": "stop",
                            "message": { "role": "assistant", "content": "attested pong" }
                        }],
                        "usage": { "prompt_tokens": 12, "completion_tokens": 2 }
                    })
                    .to_string(),
                )
            }
            "missing_zdr_header" => (
                StatusCode::OK,
                HeaderMap::new(),
                json!({
                    "choices": [{
                        "index": 0,
                        "finish_reason": "stop",
                        "message": { "role": "assistant", "content": "leaked" }
                    }],
                    "usage": { "prompt_tokens": 5, "completion_tokens": 1 }
                })
                .to_string(),
            ),
            "sse_ok" => {
                let mut h = HeaderMap::new();
                h.insert("content-type", "text/event-stream".parse().unwrap());
                h.insert("x-proximus-retention", "none".parse().unwrap());
                h.insert("x-proximus-execution", "tee".parse().unwrap());
                h.insert("x-proximus-tee-report-data", rd.parse().unwrap());
                let sse = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"hi \"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"tee\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\n",
                    "data: [DONE]\n\n"
                );
                (StatusCode::OK, h, sse.to_string())
            }
            "sse_truncated" => {
                let mut h = HeaderMap::new();
                h.insert("content-type", "text/event-stream".parse().unwrap());
                h.insert("x-proximus-retention", "none".parse().unwrap());
                h.insert("x-proximus-execution", "tee".parse().unwrap());
                h.insert("x-proximus-tee-report-data", rd.parse().unwrap());
                let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
                (StatusCode::OK, h, sse.to_string())
            }
            "sse_malformed" => {
                let mut h = HeaderMap::new();
                h.insert("content-type", "text/event-stream".parse().unwrap());
                let sse = "data: {not-valid-json}\n\ndata: [DONE]\n\n";
                (StatusCode::OK, h, sse.to_string())
            }
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                "boom".into(),
            ),
        }
    }

    async fn spawn_mock(mode: &str) -> (Url, SeenRequests) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route("/v1/chat/completions", post(mock_completions))
            .with_state(MockState {
                mode: mode.into(),
                seen: seen.clone(),
            });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            Url::parse(&format!("http://{addr}/v1/chat/completions")).unwrap(),
            seen,
        )
    }

    fn sample_req() -> InferenceRequest {
        InferenceRequest {
            model: "proxy-v4.1-flash".into(),
            messages: vec![Message {
                role: "user".into(),
                content: vec![
                    ContentBlock::Image(ImageBlock {
                        block_type: "image".into(),
                        url: "https://cdn.example.com/a.png".into(),
                        detail: Some(ImageDetail::Low),
                    }),
                    ContentBlock::Text(TextBlock {
                        block_type: "text".into(),
                        text: "ping".into(),
                    }),
                ],
            }],
            max_output_tokens: 64,
            stream: false,
            include_usage: None,
            temperature: None,
            top_p: None,
            stop_sequences: None,
            reasoning_effort: None,
            tools: vec![],
            tool_choice: None,
            parallel_tool_calls: None,
        }
    }

    #[tokio::test]
    async fn enforces_store_false_idempotency_key_and_tee_zdr_headers() {
        let (url, seen) = spawn_mock("tee_ok").await;
        let model = ProximusModel::new(ProximusConfig {
            api_key: Some(Zeroizing::new("prox_test_secret_never_leak".into())),
            model: "proxy-v4.1-flash".into(),
            completions_url: url,
            max_output_tokens: 1024,
            require_zdr_header: true,
            require_tee: true,
        })
        .unwrap();

        let res = model
            .infer(&sample_req(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(res.usage.input, 12);
        assert_eq!(res.usage.output, 2);
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0]
            .0
            .as_deref()
            .is_some_and(|k| Uuid::parse_str(k).is_ok()));
        assert_eq!(captured[0].1["store"], json!(false));
        assert_eq!(captured[0].1["require_tee"], json!(true));
        assert_eq!(captured[0].1["max_completion_tokens"], json!(64));
        assert_eq!(
            captured[0].1["messages"][0]["content"][0]["type"],
            json!("image_url")
        );
    }

    #[tokio::test]
    async fn fails_closed_when_zdr_header_missing_or_sse_truncated_before_done() {
        let (url_missing, _) = spawn_mock("missing_zdr_header").await;
        let model = ProximusModel::new(ProximusConfig {
            api_key: Some(Zeroizing::new("prox_test_secret".into())),
            model: "proxy-v4.1-flash".into(),
            completions_url: url_missing,
            max_output_tokens: 1024,
            require_zdr_header: true,
            require_tee: false,
        })
        .unwrap();
        let err = model
            .infer(&sample_req(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err, FAILURE);

        let (url_sse_ok, _) = spawn_mock("sse_ok").await;
        let stream_ok = ProximusModel::new(ProximusConfig {
            api_key: Some(Zeroizing::new("prox_test_secret".into())),
            model: "proxy-v4.1-flash".into(),
            completions_url: url_sse_ok,
            max_output_tokens: 1024,
            require_zdr_header: true,
            require_tee: true,
        })
        .unwrap();
        let mut rx = stream_ok
            .infer_stream(&sample_req(), Duration::from_secs(5))
            .await
            .unwrap();
        let mut text = String::new();
        let mut got_done = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                ModelStreamEvent::TextDelta(t) => text.push_str(&t),
                ModelStreamEvent::Done { usage, .. } => {
                    assert_eq!(usage.input, 10);
                    got_done = true;
                }
                ModelStreamEvent::Error(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(text, "hi tee");
        assert!(got_done);

        let (url_trunc, _) = spawn_mock("sse_truncated").await;
        let stream_trunc = ProximusModel::new(ProximusConfig {
            api_key: Some(Zeroizing::new("prox_test_secret".into())),
            model: "proxy-v4.1-flash".into(),
            completions_url: url_trunc.clone(),
            max_output_tokens: 1024,
            require_zdr_header: true,
            require_tee: true,
        })
        .unwrap();
        let mut rx2 = stream_trunc
            .infer_stream(&sample_req(), Duration::from_secs(5))
            .await
            .unwrap();
        let mut saw_err = false;
        while let Some(ev) = rx2.recv().await {
            if let ModelStreamEvent::Error(_) = ev {
                saw_err = true;
            }
        }
        assert!(
            saw_err,
            "truncated SSE stream without [DONE] must fail closed"
        );

        // Loopback mode (require_tee=false, require_zdr_header=false) must also reject
        // truncated streams without [DONE] and malformed SSE JSON chunks.
        let stream_loopback_trunc = ProximusModel::new(ProximusConfig {
            api_key: None,
            model: "proxy-v4.1-flash".into(),
            completions_url: url_trunc,
            max_output_tokens: 1024,
            require_zdr_header: false,
            require_tee: false,
        })
        .unwrap();
        let mut rx3 = stream_loopback_trunc
            .infer_stream(&sample_req(), Duration::from_secs(5))
            .await
            .unwrap();
        let mut saw_loopback_err = false;
        while let Some(ev) = rx3.recv().await {
            if let ModelStreamEvent::Error(_) = ev {
                saw_loopback_err = true;
            }
        }
        assert!(
            saw_loopback_err,
            "loopback truncated SSE without [DONE] must fail closed"
        );

        let (url_malformed, _) = spawn_mock("sse_malformed").await;
        let stream_malformed = ProximusModel::new(ProximusConfig {
            api_key: None,
            model: "proxy-v4.1-flash".into(),
            completions_url: url_malformed,
            max_output_tokens: 1024,
            require_zdr_header: false,
            require_tee: false,
        })
        .unwrap();
        let mut rx4 = stream_malformed
            .infer_stream(&sample_req(), Duration::from_secs(5))
            .await
            .unwrap();
        let mut saw_malformed_err = false;
        while let Some(ev) = rx4.recv().await {
            if let ModelStreamEvent::Error(_) = ev {
                saw_malformed_err = true;
            }
        }
        assert!(saw_malformed_err, "malformed SSE JSON must fail closed");
    }
}
