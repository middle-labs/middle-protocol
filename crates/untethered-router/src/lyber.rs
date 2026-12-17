use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use untethered_protocol::wire::AssistantBlock;
use untethered_protocol::{
    ContentBlock, ImageDetail, InferenceRequest, InferenceResult, Message, StopReason, TextBlock,
    TokenUsage, ToolCallBlock, ToolChoice,
};
use url::Url;
use zeroize::Zeroizing;

use crate::model::{LocalModel, ModelStreamEvent};

const FAILURE: &str = "Upstream model request failed";
const MAX_TOOLS: usize = 32;
const MAX_STOP_SEQUENCES: usize = 4;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct LyberConfig {
    pub api_key: Zeroizing<String>,
    pub model: String,
    pub completions_url: Url,
    pub max_output_tokens: u64,
    pub max_cost_micro_usdc: Option<u64>,
}

impl fmt::Debug for LyberConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LyberConfig")
            .field("api_key", &"[redacted]")
            .field("model", &self.model)
            .field("completions_url", &self.completions_url)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("max_cost_micro_usdc", &self.max_cost_micro_usdc)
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

impl LyberConfig {
    pub fn from_env() -> Result<Self, String> {
        let api_key = std::env::var("LYBER_API_KEY")
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "Set LYBER_API_KEY".to_string())?;
        if !api_key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("LYBER_API_KEY must be printable ASCII without spaces".into());
        }
        let model = std::env::var("LYBER_MODEL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "deepseek-v4.1-flash-1214-abliterated".into());
        let base_raw = std::env::var("LYBER_BASE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "https://api.lyber.ai/v1".into());
        let mut base =
            Url::parse(&base_raw).map_err(|_| "LYBER_BASE_URL must be a URL".to_string())?;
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
                "LYBER_BASE_URL requires https, or http on a loopback host, with no credentials, query or fragment"
                    .into(),
            );
        }
        let trimmed = base.path().trim_end_matches('/');
        base.set_path(&format!("{trimmed}/chat/completions"));
        let max_output_tokens = parse_positive_u64(
            "LYBER_MAX_OUTPUT_TOKENS",
            std::env::var("LYBER_MAX_OUTPUT_TOKENS").ok(),
        )?
        .unwrap_or(4096);
        let max_cost_micro_usdc = parse_positive_u64(
            "LYBER_MAX_COST_MICRO_USDC",
            std::env::var("LYBER_MAX_COST_MICRO_USDC").ok(),
        )?;
        Ok(Self {
            api_key: Zeroizing::new(api_key),
            model,
            completions_url: base,
            max_output_tokens,
            max_cost_micro_usdc,
        })
    }
}

/// Native Rust provider adapter for Lyber's OpenAI-compatible Chat Completions API.
/// Matches `deploy/lyber/model.mjs` field allowlist, usage normalization, and zero-leakage errors.
pub struct LyberModel {
    config: LyberConfig,
    http: reqwest::Client,
}

impl LyberModel {
    pub fn new(config: LyberConfig) -> Result<Self, String> {
        let tls_config = crate::tls_pq::build_inference_client_tls_config()?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { config, http })
    }

    pub fn from_env() -> Result<Self, String> {
        Self::new(LyberConfig::from_env()?)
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
        body.insert("max_tokens".into(), json!(max_tokens));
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
        if let Some(cap) = self.config.max_cost_micro_usdc {
            body.insert("max_cost_micro_usdc".into(), json!(cap));
        }
        Ok((Value::Object(body), max_tokens))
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

fn parse_lyber_result(bytes: &[u8], limit: u64) -> Result<InferenceResult, String> {
    let body: Value = serde_json::from_slice(bytes).map_err(|_| FAILURE)?;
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
    let stop_reason = match finish {
        "stop" => StopReason::EndTurn,
        "length" => StopReason::MaxTokens,
        "tool_calls" => StopReason::ToolUse,
        _ => return Err(FAILURE.into()),
    };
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

    Ok(InferenceResult {
        content,
        stop_reason,
        stop_sequence: None,
        usage: TokenUsage {
            input,
            output,
            cache_read: cached,
            cache_write,
        },
    })
}

fn parse_lyber_usage_obj(usage_obj: &Map<String, Value>, limit: u64) -> Result<TokenUsage, String> {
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

fn parse_lyber_stop_reason(raw: &str) -> Option<StopReason> {
    match raw {
        "stop" => Some(StopReason::EndTurn),
        "length" => Some(StopReason::MaxTokens),
        "content_filter" => Some(StopReason::Refusal),
        "tool_calls" => Some(StopReason::ToolUse),
        _ => None,
    }
}

fn image_token_estimate(detail: Option<ImageDetail>) -> usize {
    match detail {
        Some(ImageDetail::Low) => 85,
        None | Some(ImageDetail::Auto | ImageDetail::High | ImageDetail::Original) => 1024,
    }
}

pub fn estimate_tokens(request: &InferenceRequest) -> u64 {
    let mut total_text_bytes: usize = 0;
    let mut image_tokens: usize = 0;
    for msg in &request.messages {
        for block in &msg.content {
            match block {
                ContentBlock::Text(t) => {
                    total_text_bytes = total_text_bytes.saturating_add(t.text.len())
                }
                ContentBlock::Image(img) => {
                    image_tokens = image_tokens.saturating_add(image_token_estimate(img.detail));
                }
                ContentBlock::ToolCall(c) => {
                    total_text_bytes = total_text_bytes
                        .saturating_add(c.name.len())
                        .saturating_add(
                            serde_json::to_string(&c.input)
                                .map(|s| s.len())
                                .unwrap_or(0),
                        );
                }
                ContentBlock::ToolResult(r) => {
                    total_text_bytes = total_text_bytes.saturating_add(r.output.len());
                }
            }
        }
    }
    for tool in &request.tools {
        total_text_bytes = total_text_bytes
            .saturating_add(tool.name.len())
            .saturating_add(tool.description.as_ref().map(|d| d.len()).unwrap_or(0))
            .saturating_add(
                serde_json::to_string(&tool.input_schema)
                    .map(|s| s.len())
                    .unwrap_or(0),
            );
    }
    (total_text_bytes
        .div_ceil(4)
        .saturating_add(image_tokens)
        .saturating_add(4usize.saturating_mul(request.messages.len()))) as u64
}

impl LocalModel for LyberModel {
    fn infer<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResult, String>> + Send + 'a>> {
        Box::pin(async move {
            let (body, max_tokens) = self.build_body(request)?;
            let mut resp = self
                .http
                .post(self.config.completions_url.clone())
                .timeout(limit)
                .header(
                    "authorization",
                    format!("Bearer {}", self.config.api_key.as_str()),
                )
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .json(&body)
                .send()
                .await
                .map_err(|_| FAILURE.to_string())?;
            if resp.status() != reqwest::StatusCode::OK {
                return Err(FAILURE.into());
            }
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|_| FAILURE.to_string())? {
                if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                    return Err(FAILURE.into());
                }
                buf.extend_from_slice(&chunk);
            }
            parse_lyber_result(&buf, max_tokens)
        })
    }

    fn infer_stream<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<mpsc::Receiver<ModelStreamEvent>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            // Tool calls stay on the structured non-streaming path; pure text chat streams live.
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
                .http
                .post(self.config.completions_url.clone())
                .timeout(limit)
                .header(
                    "authorization",
                    format!("Bearer {}", self.config.api_key.as_str()),
                )
                .header("content-type", "application/json")
                .header("accept", "text/event-stream, application/json")
                .json(&body)
                .send()
                .await
                .map_err(|_| FAILURE.to_string())?;
            if resp.status() != reqwest::StatusCode::OK {
                return Err(FAILURE.into());
            }

            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();

            // Graceful fallback if upstream ignores `stream: true` and returns JSON.
            if !content_type.contains("text/event-stream") {
                let mut buf = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|_| FAILURE.to_string())? {
                    if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                        return Err(FAILURE.into());
                    }
                    buf.extend_from_slice(&chunk);
                }
                let result = parse_lyber_result(&buf, max_tokens)?;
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

                let process_line = |line: &str,
                                    stop_reason: &mut StopReason,
                                    measured_usage: &mut Option<TokenUsage>|
                 -> Result<(Option<String>, bool), String> {
                    let trimmed = line.trim();
                    if !trimmed.starts_with("data:") {
                        return Ok((None, false));
                    }
                    let data = trimmed[5..].trim();
                    if data.is_empty() {
                        return Ok((None, false));
                    }
                    if data == "[DONE]" {
                        return Ok((None, true));
                    }
                    let val: Value = match serde_json::from_str(data) {
                        Ok(v) => v,
                        Err(_) => return Ok((None, false)),
                    };
                    let Some(obj) = val.as_object() else {
                        return Ok((None, false));
                    };
                    if let Some(usage_obj) = obj.get("usage").and_then(Value::as_object) {
                        let parsed = parse_lyber_usage_obj(usage_obj, max_tokens)?;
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
                            if let Some(mapped) = parse_lyber_stop_reason(fr) {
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
                        match process_line(&line, &mut stop_reason, &mut measured_usage) {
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
                    if !tail.trim().is_empty() {
                        if let Ok((Some(delta), _)) =
                            process_line(&tail, &mut stop_reason, &mut measured_usage)
                        {
                            emitted_chars = emitted_chars.saturating_add(delta.len());
                            if tx.send(ModelStreamEvent::TextDelta(delta)).await.is_err() {
                                return;
                            }
                        }
                    }
                }

                let final_usage = measured_usage.unwrap_or(TokenUsage {
                    input: estimated_input,
                    output: ((emitted_chars.div_ceil(4)) as u64).min(max_tokens).max(1),
                    cache_read: 0,
                    cache_write: 0,
                });
                let _ = tx
                    .send(ModelStreamEvent::Done {
                        stop_reason,
                        usage: final_usage,
                    })
                    .await;
            });

            Ok(rx)
        })
    }

    fn count<'a>(
        &'a self,
        request: &'a InferenceRequest,
        _limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        let count = estimate_tokens(request);
        Box::pin(async move { Ok(count) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use untethered_protocol::{parse_request, Dialect};

    #[test]
    fn lyber_body_shaping_and_response_parsing_match_js_module() {
        let cfg = LyberConfig {
            api_key: Zeroizing::new("test-key".into()),
            model: "deepseek-v4.1-flash-1214-abliterated".into(),
            completions_url: Url::parse("https://api.lyber.ai/v1/chat/completions").unwrap(),
            max_output_tokens: 64,
            max_cost_micro_usdc: Some(400_000),
        };
        let model = LyberModel::new(cfg).unwrap();
        let req = parse_request(
            Dialect::Chat,
            &json!({
                "model": "deepseek-v4.1-flash",
                "max_tokens": 128,
                "messages": [{ "role": "user", "content": "Reply with the single word: pong" }]
            }),
        )
        .unwrap();
        let (body, limit) = model.build_body(&req).unwrap();
        assert_eq!(limit, 64);
        assert_eq!(body["model"], "deepseek-v4.1-flash-1214-abliterated");
        assert_eq!(body["max_tokens"], 64);
        assert!(body.get("reasoning_effort").is_none());
        assert_eq!(body["max_cost_micro_usdc"], 400_000);
        assert!(estimate_tokens(&req) > 4);

        let raw = serde_json::to_vec(&json!({
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "pong",
                    "reasoning_content": "hidden chain of thought"
                }
            }],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 20,
                "prompt_tokens_details": { "cached_tokens": 200 }
            }
        }))
        .unwrap();
        let parsed = parse_lyber_result(&raw, 64).unwrap();
        assert_eq!(parsed.stop_reason, StopReason::EndTurn);
        assert_eq!(
            parsed.usage,
            TokenUsage {
                input: 800,
                output: 20,
                cache_read: 200,
                cache_write: 0
            }
        );
        assert_eq!(parsed.content.len(), 1);
    }

    #[tokio::test]
    async fn lyber_infer_stream_emits_deltas_incrementally_and_parses_usage() {
        use axum::body::Body;
        use axum::http::StatusCode;
        use axum::response::Response;
        use axum::routing::post;
        use axum::Router;
        use bytes::Bytes;
        use std::sync::Arc;
        use tokio::sync::Notify;

        let gate = Arc::new(Notify::new());
        let gate_srv = gate.clone();

        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |axum::Json(body): axum::Json<Value>| {
                let gate = gate_srv.clone();
                async move {
                    assert_eq!(body["reasoning_effort"], "none");
                    assert_eq!(body["stream_options"]["include_usage"], true);
                    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Bytes::from_static(
                                b"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello\"}}]}\n\n",
                            )))
                            .await;
                        // Wait until the client proves it already received chunk 1!
                        gate.notified().await;
                        let _ = tx
                            .send(Ok(Bytes::from_static(
                                b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" live!\"}}]}\n\n",
                            )))
                            .await;
                        let _ = tx
                            .send(Ok(Bytes::from_static(
                                b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":12,\"prompt_tokens_details\":{\"cached_tokens\":200}}}\n\ndata: [DONE]\n\n",
                            )))
                            .await;
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream; charset=utf-8")
                        .body(Body::new(crate::service::ChannelBody::new(rx)))
                        .unwrap()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = LyberConfig {
            api_key: Zeroizing::new("test-key".into()),
            model: "deepseek-v4.1-flash".into(),
            completions_url: Url::parse(&format!("http://{addr}/v1/chat/completions")).unwrap(),
            max_output_tokens: 64,
            max_cost_micro_usdc: None,
        };
        let model = LyberModel::new(cfg).unwrap();
        let req = parse_request(
            Dialect::Chat,
            &json!({
                "model": "deepseek-v4.1-flash",
                "stream": true,
                "reasoning_effort": "none",
                "max_tokens": 64,
                "messages": [{ "role": "user", "content": "Say hello live" }]
            }),
        )
        .unwrap();

        let mut rx = model
            .infer_stream(&req, Duration::from_secs(5))
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        match first {
            ModelStreamEvent::TextDelta(t) => assert_eq!(t, "Hello"),
            other => panic!("expected first TextDelta, got {other:?}"),
        }
        // Release chunk 2 ONLY after proving chunk 1 arrived incrementally.
        gate.notify_one();

        let second = rx.recv().await.unwrap();
        match second {
            ModelStreamEvent::TextDelta(t) => assert_eq!(t, " live!"),
            other => panic!("expected second TextDelta, got {other:?}"),
        }

        let done = rx.recv().await.unwrap();
        match done {
            ModelStreamEvent::Done { stop_reason, usage } => {
                assert_eq!(stop_reason, StopReason::EndTurn);
                assert_eq!(
                    usage,
                    TokenUsage {
                        input: 800,
                        output: 12,
                        cache_read: 200,
                        cache_write: 0,
                    }
                );
            }
            other => panic!("expected Done, got {other:?}"),
        }
        server_task.abort();
    }

    #[test]
    fn lyber_forwards_user_image_parts_and_estimates_bounded_image_tokens() {
        let cfg = LyberConfig {
            api_key: Zeroizing::new("test-key".into()),
            model: "deepseek-v4.1-flash-1214-abliterated".into(),
            completions_url: Url::parse("https://api.lyber.ai/v1/chat/completions").unwrap(),
            max_output_tokens: 1024,
            max_cost_micro_usdc: None,
        };
        let model = LyberModel::new(cfg).unwrap();
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        let data_uri = format!("data:image/png;base64,{png_b64}");

        // Anthropic base64 image + text + tool_result in one user turn preserves order and converts to OpenAI image_url
        let req = parse_request(
            Dialect::Anthropic,
            &json!({
                "model": "deepseek-v4.1-flash",
                "max_tokens": 512,
                "messages": [{
                    "role": "user",
                    "content": [
                        { "type": "tool_result", "tool_use_id": "call_1", "content": "ok" },
                        { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": png_b64 } },
                        { "type": "text", "text": "What is in this screenshot?" }
                    ]
                }]
            }),
        )
        .unwrap();
        let (body, _) = model.build_body(&req).unwrap();
        assert_eq!(
            body["messages"],
            json!([
                { "role": "tool", "tool_call_id": "call_1", "content": "ok" },
                {
                    "role": "user",
                    "content": [
                        { "type": "image_url", "image_url": { "url": data_uri } },
                        { "type": "text", "text": "What is in this screenshot?" }
                    ]
                }
            ])
        );

        // Chat Completions with explicit detail preserves detail and estimates 85 tokens for low detail
        let low_req = parse_request(
            Dialect::Chat,
            &json!({
                "model": "deepseek-v4.1-flash",
                "messages": [{
                    "role": "user",
                    "content": [
                        { "type": "image_url", "image_url": { "url": data_uri, "detail": "low" } },
                        { "type": "text", "text": "hi" }
                    ]
                }]
            }),
        )
        .unwrap();
        let (low_body, _) = model.build_body(&low_req).unwrap();
        assert_eq!(
            low_body["messages"][0]["content"][0],
            json!({ "type": "image_url", "image_url": { "url": data_uri, "detail": "low" } })
        );
        // 2 bytes text -> ceil(2/4)=1, low image=85, 1 message=+4 => 90 tokens (not base64 byte length!)
        assert_eq!(estimate_tokens(&low_req), 90);
        // High/default image adds 1024 tokens regardless of base64 payload size
        assert_eq!(
            estimate_tokens(&req),
            ("ok".len() + "What is in this screenshot?".len()).div_ceil(4) as u64 + 1024 + 4
        );

        // Non-user roles containing ContentBlock::Image must fail closed inside to_messages
        for bad_role in ["system", "assistant", "tool"] {
            let err = to_messages(&[Message {
                role: bad_role.into(),
                content: vec![ContentBlock::Image(untethered_protocol::ImageBlock {
                    block_type: "image".into(),
                    url: data_uri.clone(),
                    detail: None,
                })],
            }])
            .unwrap_err();
            assert_eq!(err, FAILURE);
        }
    }

    #[tokio::test]
    async fn lyber_infer_stream_forwards_user_image_parts() {
        use axum::body::Body;
        use axum::http::StatusCode;
        use axum::response::Response;
        use axum::routing::post;
        use axum::Router;
        use bytes::Bytes;

        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        let expected_uri = format!("data:image/png;base64,{png_b64}");
        let expected_srv = expected_uri.clone();

        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |axum::Json(body): axum::Json<Value>| {
                let expected = expected_srv.clone();
                async move {
                    assert_eq!(body["stream"], true);
                    assert_eq!(body["messages"][0]["role"], "user");
                    assert_eq!(body["messages"][0]["content"][0]["type"], "image_url");
                    assert_eq!(body["messages"][0]["content"][0]["image_url"]["url"], expected);
                    assert_eq!(body["messages"][0]["content"][1]["type"], "text");
                    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"A 1x1 pixel.\"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1030,\"completion_tokens\":4}}\n\ndata: [DONE]\n\n",
                        )))
                        .await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream; charset=utf-8")
                        .body(Body::new(crate::service::ChannelBody::new(rx)))
                        .unwrap()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = LyberConfig {
            api_key: Zeroizing::new("test-key".into()),
            model: "deepseek-v4.1-flash-1214-abliterated".into(),
            completions_url: Url::parse(&format!("http://{addr}/v1/chat/completions")).unwrap(),
            max_output_tokens: 64,
            max_cost_micro_usdc: None,
        };
        let model = LyberModel::new(cfg).unwrap();
        let req = parse_request(
            Dialect::Chat,
            &json!({
                "model": "deepseek-v4.1-flash",
                "stream": true,
                "max_tokens": 64,
                "messages": [{
                    "role": "user",
                    "content": [
                        { "type": "image_url", "image_url": { "url": expected_uri } },
                        { "type": "text", "text": "What is this?" }
                    ]
                }]
            }),
        )
        .unwrap();

        let mut rx = model
            .infer_stream(&req, Duration::from_secs(5))
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        match first {
            ModelStreamEvent::TextDelta(t) => assert_eq!(t, "A 1x1 pixel."),
            other => panic!("expected TextDelta, got {other:?}"),
        }
        let done = rx.recv().await.unwrap();
        match done {
            ModelStreamEvent::Done { stop_reason, usage } => {
                assert_eq!(stop_reason, StopReason::EndTurn);
                assert_eq!(usage.input, 1030);
                assert_eq!(usage.output, 4);
            }
            other => panic!("expected Done, got {other:?}"),
        }
        server_task.abort();
    }
}
