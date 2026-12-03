use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::{json, Map, Value};
use untethered_protocol::wire::AssistantBlock;
use untethered_protocol::{
    ContentBlock, InferenceRequest, InferenceResult, Message, StopReason, TextBlock, TokenUsage,
    ToolCallBlock, ToolChoice,
};
use url::Url;
use zeroize::Zeroizing;

use crate::model::LocalModel;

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
            .unwrap_or_else(|| "deepseek-v4.1-flash-1017-abliterated".into());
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
                    ContentBlock::ToolResult(_) => return Err(FAILURE.into()),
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
        let mut texts = Vec::new();
        for block in &msg.content {
            match block {
                ContentBlock::Text(t) if msg.role != "tool" => texts.push(t.text.as_str()),
                ContentBlock::ToolResult(r) if msg.role != "system" => {
                    if !texts.is_empty() {
                        out.push(json!({ "role": msg.role, "content": texts.join("\n") }));
                        texts.clear();
                    }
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
        if !texts.is_empty() {
            out.push(json!({ "role": msg.role, "content": texts.join("\n") }));
        }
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

pub fn estimate_tokens(request: &InferenceRequest) -> u64 {
    let mut total: usize = 0;
    for msg in &request.messages {
        for block in &msg.content {
            match block {
                ContentBlock::Text(t) => total += t.text.len(),
                ContentBlock::ToolCall(c) => {
                    total += c.name.len()
                        + serde_json::to_string(&c.input)
                            .map(|s| s.len())
                            .unwrap_or(0);
                }
                ContentBlock::ToolResult(r) => total += r.output.len(),
            }
        }
    }
    for tool in &request.tools {
        total += tool.name.len()
            + tool.description.as_ref().map(|d| d.len()).unwrap_or(0)
            + serde_json::to_string(&tool.input_schema)
                .map(|s| s.len())
                .unwrap_or(0);
    }
    (total.div_ceil(4) + 4 * request.messages.len()) as u64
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
            model: "deepseek-v4.1-flash-1017-abliterated".into(),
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
        assert_eq!(body["model"], "deepseek-v4.1-flash-1017-abliterated");
        assert_eq!(body["max_tokens"], 64);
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
}
