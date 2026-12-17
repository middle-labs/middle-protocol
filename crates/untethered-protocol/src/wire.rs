use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::{Host, Url};
use uuid::Uuid;

use crate::manifest::{ProtocolError, TokenUsage};

const MAX_MESSAGES: usize = 4096;
const MAX_TOOLS: usize = 128;
const MAX_IMAGES: usize = 16;
const MAX_IMAGE_URL_LEN: usize = 2048;
const MAX_IMAGE_DATA_URI_LEN: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Anthropic,
    Chat,
    Responses,
}

/// Optional Chat Completions hint. Model support varies by provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextBlock {
    #[serde(rename = "type")]
    pub block_type: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallBlock {
    #[serde(rename = "type")]
    pub block_type: String,
    pub id: String,
    pub name: String,
    pub input: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolResultBlock {
    #[serde(rename = "type")]
    pub block_type: String,
    pub id: String,
    pub output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageDetail {
    Auto,
    Low,
    High,
    Original,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBlock {
    #[serde(rename = "type")]
    pub block_type: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<ImageDetail>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContentBlock {
    Text(TextBlock),
    Image(ImageBlock),
    ToolCall(ToolCallBlock),
    ToolResult(ToolResultBlock),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AssistantBlock {
    Text(TextBlock),
    ToolCall(ToolCallBlock),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: Vec<ContentBlock>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ToolChoice {
    Mode(String),
    Named { name: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InferenceRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub tools: Vec<Tool>,
    pub max_output_tokens: u64,
    pub stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_usage: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_sequences: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parallel_tool_calls: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    MaxTokens,
    ToolUse,
    StopSequence,
    Refusal,
}

impl StopReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            StopReason::EndTurn => "end_turn",
            StopReason::MaxTokens => "max_tokens",
            StopReason::ToolUse => "tool_use",
            StopReason::StopSequence => "stop_sequence",
            StopReason::Refusal => "refusal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InferenceResult {
    pub content: Vec<AssistantBlock>,
    pub usage: TokenUsage,
    pub stop_reason: StopReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_sequence: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedBody {
    Json(Vec<u8>),
    Sse(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: RenderedBody,
}

impl RenderedResponse {
    pub fn bytes(&self) -> &[u8] {
        match &self.body {
            RenderedBody::Json(b) | RenderedBody::Sse(b) => b,
        }
    }

    pub fn set_header(&mut self, name: &str, value: String) {
        let lower = name.to_ascii_lowercase();
        if let Some((_, v)) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
        {
            *v = value;
        } else {
            self.headers.push((lower, value));
        }
    }
}

fn bad(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::Invalid(msg.into())
}

fn expect_object<'a>(
    value: &'a Value,
    name: &str,
) -> Result<&'a Map<String, Value>, ProtocolError> {
    value
        .as_object()
        .ok_or_else(|| bad(format!("{name} must be an object")))
}

fn expect_array<'a>(value: &'a Value, name: &str) -> Result<&'a Vec<Value>, ProtocolError> {
    value
        .as_array()
        .ok_or_else(|| bad(format!("{name} must be an array")))
}

fn expect_string<'a>(value: &'a Value, name: &str) -> Result<&'a str, ProtocolError> {
    value
        .as_str()
        .ok_or_else(|| bad(format!("{name} must be a string")))
}

fn expect_identifier(value: Option<&Value>, name: &str) -> Result<String, ProtocolError> {
    let s = expect_string(value.unwrap_or(&Value::Null), name)?;
    if s.trim().is_empty() || s.len() > 1024 || s.bytes().any(|b| b.is_ascii_control()) {
        return Err(bad(format!("{name} is invalid")));
    }
    Ok(s.to_string())
}

fn optional_bool(value: Option<&Value>, name: &str) -> Result<Option<bool>, ProtocolError> {
    match value {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| bad(format!("{name} must be a boolean"))),
    }
}

fn optional_number(
    value: Option<&Value>,
    name: &str,
    maximum: f64,
) -> Result<Option<f64>, ProtocolError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_f64()
                .ok_or_else(|| bad(format!("{name} is outside the supported range")))?;
            if !n.is_finite() || n < 0.0 || n > maximum {
                return Err(bad(format!("{name} is outside the supported range")));
            }
            Ok(Some(n))
        }
    }
}

fn token_limit(value: Option<&Value>) -> Result<u64, ProtocolError> {
    let v =
        value.ok_or_else(|| bad("Maximum output tokens must be an integer from 1 to 1000000"))?;
    if v.is_f64() {
        return Err(bad(
            "Maximum output tokens must be an integer from 1 to 1000000",
        ));
    }
    let n = v
        .as_u64()
        .ok_or_else(|| bad("Maximum output tokens must be an integer from 1 to 1000000"))?;
    if n == 0 || n > 1_000_000 {
        return Err(bad(
            "Maximum output tokens must be an integer from 1 to 1000000",
        ));
    }
    Ok(n)
}

fn make_text(value: Option<&Value>, name: &str) -> Result<TextBlock, ProtocolError> {
    Ok(TextBlock {
        block_type: "text".into(),
        text: expect_string(value.unwrap_or(&Value::Null), name)?.to_string(),
    })
}

fn is_allowed_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/jpeg" | "image/png" | "image/webp" | "image/gif"
    )
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b & 0xfe) == 18)
        || a >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let segs = ip.segments();
    // Require IANA global unicast (2000::/3), excluding special-purpose, tunneling, and documentation prefixes.
    let is_global_unicast = (segs[0] & 0xe000) == 0x2000;
    let is_6to4 = segs[0] == 0x2002;
    let is_ietf_special = segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0;
    let is_doc_2001 = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_doc_3fff = segs[0] == 0x3fff && (segs[1] & 0xf000) == 0;
    is_global_unicast && !is_6to4 && !is_ietf_special && !is_doc_2001 && !is_doc_3fff
}

fn is_allowed_public_domain(domain: &str) -> bool {
    let lower = domain.to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return false;
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    // Reject all-numeric or 0x-prefixed hex TLDs (prevents IPv4-in-domain bypasses).
    let tld = labels[labels.len() - 1];
    if tld.bytes().all(|b| b.is_ascii_digit())
        || (tld.starts_with("0x") && tld[2..].bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    true
}

fn validate_https_image_url(raw: &str) -> Result<String, ProtocolError> {
    if raw.len() > MAX_IMAGE_URL_LEN
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err(bad("Image URL is invalid"));
    }
    if !raw
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        return Err(bad(
            "Image URL must use https:// on the default port without credentials",
        ));
    }
    let after_scheme = &raw[8..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let raw_authority = &after_scheme[..authority_end];
    if raw_authority.is_empty() || raw_authority.contains('@') {
        return Err(bad(
            "Image URL must use https:// on the default port without credentials",
        ));
    }
    let parsed = Url::parse(raw).map_err(|_| bad("Image URL is invalid"))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return Err(bad(
            "Image URL must use https:// on the default port without credentials",
        ));
    }
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            if !is_allowed_public_domain(domain) {
                return Err(bad("Image URL host is not allowed"));
            }
        }
        Some(Host::Ipv4(ip)) => {
            if !is_public_ipv4(ip) {
                return Err(bad("Image URL host is not allowed"));
            }
        }
        Some(Host::Ipv6(ip)) => {
            if !is_public_ipv6(ip) {
                return Err(bad("Image URL host is not allowed"));
            }
        }
        None => return Err(bad("Image URL host is missing")),
    }
    let canonical = parsed.as_str().to_string();
    if canonical.len() > MAX_IMAGE_URL_LEN {
        return Err(bad("Image URL is invalid"));
    }
    Ok(canonical)
}

fn validate_base64_image(mime: &str, data: &str) -> Result<String, ProtocolError> {
    let mime_lower = mime.to_ascii_lowercase();
    if !is_allowed_image_mime(&mime_lower) {
        return Err(bad(
            "Unsupported image media type; expected image/jpeg, image/png, image/webp, or image/gif",
        ));
    }
    let prefix_len = "data:".len() + mime_lower.len() + ";base64,".len();
    let max_data_len = MAX_IMAGE_DATA_URI_LEN.saturating_sub(prefix_len);
    if data.is_empty()
        || data.len() > max_data_len
        || data
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(bad("Image base64 data is invalid"));
    }
    let decoded = BASE64_STANDARD
        .decode(data)
        .map_err(|_| bad("Image base64 data is invalid"))?;
    if decoded.is_empty() {
        return Err(bad("Image base64 data is invalid"));
    }
    Ok(format!("data:{mime_lower};base64,{data}"))
}

fn validate_image_url(raw: &str) -> Result<String, ProtocolError> {
    if raw.len() > MAX_IMAGE_DATA_URI_LEN
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(bad("Image URL is invalid"));
    }
    if let Some(rest) = raw.strip_prefix("data:") {
        let Some((meta, data)) = rest.split_once(',') else {
            return Err(bad("Image data URI must be base64-encoded"));
        };
        let Some(mime) = meta.strip_suffix(";base64") else {
            return Err(bad("Image data URI must be base64-encoded"));
        };
        return validate_base64_image(mime, data);
    }
    validate_https_image_url(raw)
}

fn parse_image_detail(value: Option<&Value>) -> Result<Option<ImageDetail>, ProtocolError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|_| bad("Unsupported image detail")),
    }
}

fn make_image(url: String, detail: Option<ImageDetail>) -> ImageBlock {
    ImageBlock {
        block_type: "image".into(),
        url,
        detail,
    }
}

fn make_tool_call(
    id: Option<&Value>,
    name: Option<&Value>,
    input: Option<&Value>,
) -> Result<ToolCallBlock, ProtocolError> {
    Ok(ToolCallBlock {
        block_type: "tool_call".into(),
        id: expect_identifier(id, "Tool call ID")?,
        name: expect_identifier(name, "Tool name")?,
        input: expect_object(input.unwrap_or(&Value::Null), "Tool input")?.clone(),
    })
}

fn make_tool_result(
    id: Option<&Value>,
    output: String,
    is_error: Option<bool>,
) -> Result<ToolResultBlock, ProtocolError> {
    Ok(ToolResultBlock {
        block_type: "tool_result".into(),
        id: expect_identifier(id, "Tool result ID")?,
        output,
        is_error,
    })
}

fn parse_arguments(value: Option<&Value>) -> Result<Value, ProtocolError> {
    let encoded = expect_string(value.unwrap_or(&Value::Null), "Tool arguments")?;
    serde_json::from_str(encoded).map_err(|_| bad("Tool arguments must be a JSON object"))
}

fn text_content(value: Option<&Value>, allowed: &[&str]) -> Result<Vec<TextBlock>, ProtocolError> {
    let v = value.unwrap_or(&Value::Null);
    if let Some(s) = v.as_str() {
        return Ok(vec![TextBlock {
            block_type: "text".into(),
            text: s.to_string(),
        }]);
    }
    let items = expect_array(v, "Message content")?;
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let part = expect_object(entry, "Content part")?;
        let part_type = part.get("type").and_then(Value::as_str);
        if !part_type.is_some_and(|t| allowed.contains(&t)) {
            return Err(bad("This content type is unsupported"));
        }
        out.push(make_text(part.get("text"), "Text")?);
    }
    Ok(out)
}

fn reserve_image_slot(image_count: &mut usize) -> Result<(), ProtocolError> {
    *image_count = image_count.saturating_add(1);
    if *image_count > MAX_IMAGES {
        return Err(bad("Too many images in request"));
    }
    Ok(())
}

fn anthropic_content(
    value: Option<&Value>,
    role: &str,
    image_count: &mut usize,
) -> Result<Vec<ContentBlock>, ProtocolError> {
    let v = value.unwrap_or(&Value::Null);
    if let Some(s) = v.as_str() {
        return Ok(vec![ContentBlock::Text(TextBlock {
            block_type: "text".into(),
            text: s.to_string(),
        })]);
    }
    let items = expect_array(v, "Message content")?;
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let part = expect_object(entry, "Content part")?;
        match part.get("type").and_then(Value::as_str) {
            Some("text") => out.push(ContentBlock::Text(make_text(part.get("text"), "Text")?)),
            Some("image") => {
                if role != "user" {
                    return Err(bad("Images are only supported in user messages"));
                }
                reserve_image_slot(image_count)?;
                let source =
                    expect_object(part.get("source").unwrap_or(&Value::Null), "Image source")?;
                let url = match source.get("type").and_then(Value::as_str) {
                    Some("base64") => {
                        let media_type = expect_string(
                            source.get("media_type").unwrap_or(&Value::Null),
                            "Image media_type",
                        )?;
                        let data = expect_string(
                            source.get("data").unwrap_or(&Value::Null),
                            "Image data",
                        )?;
                        validate_base64_image(media_type, data)?
                    }
                    Some("url") => {
                        let raw_url =
                            expect_string(source.get("url").unwrap_or(&Value::Null), "Image URL")?;
                        validate_https_image_url(raw_url)?
                    }
                    _ => return Err(bad("This Anthropic image source is unsupported")),
                };
                out.push(ContentBlock::Image(make_image(url, None)));
            }
            Some("tool_use") if role == "assistant" => {
                out.push(ContentBlock::ToolCall(make_tool_call(
                    part.get("id"),
                    part.get("name"),
                    part.get("input"),
                )?));
            }
            Some("tool_result") if role == "user" => {
                let default_empty = Value::String(String::new());
                let raw_content = part.get("content").unwrap_or(&default_empty);
                let output: String = text_content(Some(raw_content), &["text"])?
                    .into_iter()
                    .map(|t| t.text)
                    .collect();
                let is_error = optional_bool(part.get("is_error"), "is_error")?;
                out.push(ContentBlock::ToolResult(make_tool_result(
                    part.get("tool_use_id"),
                    output,
                    is_error,
                )?));
            }
            _ => return Err(bad("This Anthropic content type is unsupported")),
        }
    }
    Ok(out)
}

fn anthropic_messages(body: &Map<String, Value>) -> Result<Vec<Message>, ProtocolError> {
    let mut messages = Vec::new();
    let mut image_count = 0usize;
    if let Some(system) = body.get("system") {
        messages.push(Message {
            role: "system".into(),
            content: text_content(Some(system), &["text"])?
                .into_iter()
                .map(ContentBlock::Text)
                .collect(),
        });
    }
    let raw_msgs = expect_array(body.get("messages").unwrap_or(&Value::Null), "Messages")?;
    if raw_msgs.len().saturating_add(messages.len()) > MAX_MESSAGES {
        return Err(bad("Too many messages in request"));
    }
    messages.reserve(raw_msgs.len());
    for value in raw_msgs {
        let item = expect_object(value, "Message")?;
        let role = item.get("role").and_then(Value::as_str);
        if !matches!(role, Some("user") | Some("assistant")) {
            return Err(bad("Anthropic message roles must be user or assistant"));
        }
        let role = role.unwrap();
        messages.push(Message {
            role: role.to_string(),
            content: anthropic_content(item.get("content"), role, &mut image_count)?,
        });
    }
    Ok(messages)
}

fn chat_content(
    value: Option<&Value>,
    role: &str,
    image_count: &mut usize,
) -> Result<Vec<ContentBlock>, ProtocolError> {
    let v = value.unwrap_or(&Value::Null);
    if let Some(s) = v.as_str() {
        return Ok(vec![ContentBlock::Text(TextBlock {
            block_type: "text".into(),
            text: s.to_string(),
        })]);
    }
    let items = expect_array(v, "Message content")?;
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let part = expect_object(entry, "Content part")?;
        match part.get("type").and_then(Value::as_str) {
            Some("text") => out.push(ContentBlock::Text(make_text(part.get("text"), "Text")?)),
            Some("image_url") => {
                if role != "user" {
                    return Err(bad("Images are only supported in user messages"));
                }
                reserve_image_slot(image_count)?;
                let img = expect_object(
                    part.get("image_url").unwrap_or(&Value::Null),
                    "Image URL object",
                )?;
                let raw_url = expect_string(img.get("url").unwrap_or(&Value::Null), "Image URL")?;
                let url = validate_image_url(raw_url)?;
                let detail = parse_image_detail(img.get("detail"))?;
                out.push(ContentBlock::Image(make_image(url, detail)));
            }
            _ => return Err(bad("This content type is unsupported")),
        }
    }
    Ok(out)
}

fn responses_content(
    value: Option<&Value>,
    role: &str,
    image_count: &mut usize,
) -> Result<Vec<ContentBlock>, ProtocolError> {
    let v = value.unwrap_or(&Value::Null);
    if let Some(s) = v.as_str() {
        return Ok(vec![ContentBlock::Text(TextBlock {
            block_type: "text".into(),
            text: s.to_string(),
        })]);
    }
    let items = expect_array(v, "Message content")?;
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let part = expect_object(entry, "Content part")?;
        match part.get("type").and_then(Value::as_str) {
            Some("input_text" | "output_text") => {
                out.push(ContentBlock::Text(make_text(part.get("text"), "Text")?))
            }
            Some("input_image") => {
                if role != "user" {
                    return Err(bad("Images are only supported in user messages"));
                }
                reserve_image_slot(image_count)?;
                if matches!(part.get("file_id"), Some(f) if !f.is_null()) {
                    return Err(bad(
                        "Image file_id references are unsupported; provide image_url",
                    ));
                }
                let raw_url =
                    expect_string(part.get("image_url").unwrap_or(&Value::Null), "Image URL")?;
                let url = validate_image_url(raw_url)?;
                let detail = parse_image_detail(part.get("detail"))?;
                out.push(ContentBlock::Image(make_image(url, detail)));
            }
            _ => return Err(bad("This content type is unsupported")),
        }
    }
    Ok(out)
}

fn chat_messages(body: &Map<String, Value>) -> Result<Vec<Message>, ProtocolError> {
    let raw_msgs = expect_array(body.get("messages").unwrap_or(&Value::Null), "Messages")?;
    if raw_msgs.len() > MAX_MESSAGES {
        return Err(bad("Too many messages in request"));
    }
    let mut messages = Vec::with_capacity(raw_msgs.len());
    let mut image_count = 0usize;
    for entry in raw_msgs {
        let item = expect_object(entry, "Message")?;
        let raw_role = item.get("role").and_then(Value::as_str);
        if raw_role == Some("tool") {
            let output: String = text_content(item.get("content"), &["text"])?
                .into_iter()
                .map(|p| p.text)
                .collect();
            messages.push(Message {
                role: "tool".into(),
                content: vec![ContentBlock::ToolResult(make_tool_result(
                    item.get("tool_call_id"),
                    output,
                    None,
                )?)],
            });
            continue;
        }
        let role = match raw_role {
            Some("developer") => "system",
            Some("system") => "system",
            Some("user") => "user",
            Some("assistant") => "assistant",
            _ => return Err(bad("This message role is unsupported")),
        };
        if matches!(item.get("function_call"), Some(v) if !v.is_null()) {
            return Err(bad("Use tool_calls for Chat Completions function calls"));
        }
        let mut content: Vec<ContentBlock> =
            if role == "assistant" && matches!(item.get("content"), None | Some(Value::Null)) {
                Vec::new()
            } else {
                chat_content(item.get("content"), role, &mut image_count)?
            };
        if let Some(tool_calls) = item.get("tool_calls") {
            if role != "assistant" {
                return Err(bad("Only assistant messages may include tool calls"));
            }
            for call_val in expect_array(tool_calls, "Tool calls")? {
                let call = expect_object(call_val, "Tool call")?;
                if call.get("type").and_then(Value::as_str) != Some("function") {
                    return Err(bad("Only function tools are supported"));
                }
                let func = expect_object(call.get("function").unwrap_or(&Value::Null), "Function")?;
                let parsed_args = parse_arguments(func.get("arguments"))?;
                content.push(ContentBlock::ToolCall(make_tool_call(
                    call.get("id"),
                    func.get("name"),
                    Some(&parsed_args),
                )?));
            }
        }
        if content.is_empty() {
            return Err(bad("Message content or tool calls are required"));
        }
        messages.push(Message {
            role: role.to_string(),
            content,
        });
    }
    Ok(messages)
}

fn responses_messages(body: &Map<String, Value>) -> Result<Vec<Message>, ProtocolError> {
    let mut messages = Vec::new();
    if let Some(instructions) = body.get("instructions") {
        if !instructions.is_null() {
            messages.push(Message {
                role: "system".into(),
                content: vec![ContentBlock::Text(make_text(Some(instructions), "Text")?)],
            });
        }
    }
    if let Some(Value::String(s)) = body.get("input") {
        messages.push(Message {
            role: "user".into(),
            content: vec![ContentBlock::Text(TextBlock {
                block_type: "text".into(),
                text: s.clone(),
            })],
        });
        return Ok(messages);
    }
    let inputs = expect_array(body.get("input").unwrap_or(&Value::Null), "Input")?;
    if inputs.len().saturating_add(messages.len()) > MAX_MESSAGES {
        return Err(bad("Too many messages in request"));
    }
    messages.reserve(inputs.len());
    let mut image_count = 0usize;
    for value in inputs {
        let item = expect_object(value, "Input item")?;
        match item.get("type").and_then(Value::as_str) {
            Some("function_call") => {
                let args = parse_arguments(item.get("arguments"))?;
                let call = make_tool_call(item.get("call_id"), item.get("name"), Some(&args))?;
                messages.push(Message {
                    role: "assistant".into(),
                    content: vec![ContentBlock::ToolCall(call)],
                });
                continue;
            }
            Some("function_call_output") => {
                let output: String =
                    text_content(item.get("output"), &["input_text", "output_text"])?
                        .into_iter()
                        .map(|p| p.text)
                        .collect();
                messages.push(Message {
                    role: "tool".into(),
                    content: vec![ContentBlock::ToolResult(make_tool_result(
                        item.get("call_id"),
                        output,
                        None,
                    )?)],
                });
                continue;
            }
            None | Some("message") => {}
            _ => return Err(bad("This Responses input item type is unsupported")),
        }
        let role = match item.get("role").and_then(Value::as_str) {
            Some("developer") | Some("system") => "system",
            Some("user") => "user",
            Some("assistant") => "assistant",
            _ => return Err(bad("This message role is unsupported")),
        };
        messages.push(Message {
            role: role.to_string(),
            content: responses_content(item.get("content"), role, &mut image_count)?,
        });
    }
    Ok(messages)
}

fn parse_tools(dialect: Dialect, value: Option<&Value>) -> Result<Vec<Tool>, ProtocolError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    let entries = expect_array(val, "Tools")?;
    if entries.len() > MAX_TOOLS {
        return Err(bad("Too many tools in request"));
    }
    let mut tools = Vec::with_capacity(entries.len());
    for entry in entries {
        let tool = expect_object(entry, "Tool")?;
        let valid_type = match dialect {
            Dialect::Anthropic => {
                tool.get("type").is_none()
                    || tool.get("type").and_then(Value::as_str) == Some("custom")
            }
            Dialect::Chat | Dialect::Responses => {
                tool.get("type").and_then(Value::as_str) == Some("function")
            }
        };
        if !valid_type {
            return Err(bad("Only caller-executed function tools are supported"));
        }
        let definition = if dialect == Dialect::Chat {
            expect_object(tool.get("function").unwrap_or(&Value::Null), "Function")?
        } else {
            tool
        };
        let description = match definition.get("description") {
            None | Some(Value::Null) => None,
            Some(v) => Some(expect_string(v, "Tool description")?.to_string()),
        };
        let strict = match definition.get("strict") {
            None | Some(Value::Null) => None,
            Some(v) => optional_bool(Some(v), "strict")?,
        };
        let default_schema = json!({ "type": "object" });
        let raw_schema = if dialect == Dialect::Anthropic {
            definition.get("input_schema")
        } else {
            definition.get("parameters")
        }
        .unwrap_or(&default_schema);
        let input_schema = expect_object(raw_schema, "Tool input schema")?.clone();
        tools.push(Tool {
            name: expect_identifier(definition.get("name"), "Tool name")?,
            description,
            input_schema,
            strict,
        });
    }
    Ok(tools)
}

fn parse_tool_choice(
    dialect: Dialect,
    value: Option<&Value>,
) -> Result<Option<ToolChoice>, ProtocolError> {
    let Some(val) = value else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(s) = val.as_str() {
        if matches!(s, "auto" | "none" | "required") {
            return Ok(Some(ToolChoice::Mode(s.to_string())));
        }
    }
    let choice = expect_object(val, "Tool choice")?;
    if dialect == Dialect::Anthropic {
        match choice.get("type").and_then(Value::as_str) {
            Some("auto") => return Ok(Some(ToolChoice::Mode("auto".into()))),
            Some("none") => return Ok(Some(ToolChoice::Mode("none".into()))),
            Some("any") => return Ok(Some(ToolChoice::Mode("required".into()))),
            Some("tool") => {
                return Ok(Some(ToolChoice::Named {
                    name: expect_identifier(choice.get("name"), "Tool name")?,
                }));
            }
            _ => {}
        }
    } else if choice.get("type").and_then(Value::as_str) == Some("function") {
        let selection = if dialect == Dialect::Chat {
            expect_object(
                choice.get("function").unwrap_or(&Value::Null),
                "Function selection",
            )?
        } else {
            choice
        };
        return Ok(Some(ToolChoice::Named {
            name: expect_identifier(selection.get("name"), "Tool name")?,
        }));
    }
    Err(bad("This tool choice is unsupported"))
}

fn verify_stateless(body: &Map<String, Value>) -> Result<(), ProtocolError> {
    let not_null = |key: &str| matches!(body.get(key), Some(v) if !v.is_null());
    if optional_bool(body.get("store"), "store")? == Some(true)
        || optional_bool(body.get("background"), "background")? == Some(true)
        || not_null("previous_response_id")
        || not_null("conversation")
        || not_null("container")
        || not_null("context_management")
    {
        return Err(bad(
            "This API requires stateless requests. Resend the complete conversation with store disabled.",
        ));
    }
    if let Some(n) = body.get("n") {
        if n.as_u64() != Some(1) {
            return Err(bad("One completion per request is supported"));
        }
    }
    let bad_text_format = if let Some(text_val) = body.get("text") {
        if !text_val.is_null() {
            let text_obj = expect_object(text_val, "Response text")?;
            if let Some(fmt_val) = text_obj.get("format") {
                if !fmt_val.is_null() {
                    let fmt_obj = expect_object(fmt_val, "Response text format")?;
                    fmt_obj.get("type").and_then(Value::as_str) != Some("text")
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    if not_null("audio")
        || not_null("modalities")
        || not_null("prediction")
        || not_null("web_search_options")
        || not_null("response_format")
        || bad_text_format
    {
        return Err(bad(
            "Only text responses and caller-executed function tools are supported",
        ));
    }
    Ok(())
}

fn parse_internal(
    dialect: Dialect,
    raw: &Value,
    count_only: bool,
) -> Result<InferenceRequest, ProtocolError> {
    let body = expect_object(raw, "Request")?;
    verify_stateless(body)?;
    let messages = match dialect {
        Dialect::Anthropic => anthropic_messages(body)?,
        Dialect::Chat => chat_messages(body)?,
        Dialect::Responses => responses_messages(body)?,
    };
    if messages.is_empty() || !messages.iter().any(|m| m.role != "system") {
        return Err(bad("At least one message is required"));
    }
    if messages.len() > MAX_MESSAGES {
        return Err(bad("Too many messages in request"));
    }
    let tools = parse_tools(dialect, body.get("tools"))?;
    if tools.len() > MAX_TOOLS {
        return Err(bad("Too many tools in request"));
    }
    let tool_choice = parse_tool_choice(dialect, body.get("tool_choice"))?;
    if let Some(ToolChoice::Named { name }) = &tool_choice {
        if !tools.iter().any(|t| &t.name == name) {
            return Err(bad("The selected tool is undefined"));
        }
    }
    let include_usage = match body.get("stream_options") {
        None | Some(Value::Null) => None,
        Some(v) => optional_bool(
            expect_object(v, "Stream options")?.get("include_usage"),
            "include_usage",
        )?,
    };
    let temperature = optional_number(
        body.get("temperature"),
        "temperature",
        if dialect == Dialect::Anthropic {
            1.0
        } else {
            2.0
        },
    )?;
    let reasoning_effort = match (dialect, body.get("reasoning_effort")) {
        (Dialect::Chat, Some(value)) if !value.is_null() => Some(
            serde_json::from_value(value.clone())
                .map_err(|_| bad("Unsupported reasoning_effort"))?,
        ),
        _ => None,
    };
    let top_p = optional_number(body.get("top_p"), "top_p", 1.0)?;
    let disable_parallel = if dialect == Dialect::Anthropic {
        match body.get("tool_choice") {
            Some(v) if v.is_object() => optional_bool(
                expect_object(v, "Tool choice")?.get("disable_parallel_tool_use"),
                "disable_parallel_tool_use",
            )?,
            _ => None,
        }
    } else {
        None
    };
    let parallel_tool_calls = match disable_parallel {
        Some(disabled) => Some(!disabled),
        None => optional_bool(body.get("parallel_tool_calls"), "parallel_tool_calls")?,
    };
    let stop = body.get("stop").or_else(|| body.get("stop_sequences"));
    let stop_sequences = match stop {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.len() > 256 {
                return Err(bad("Stop sequence is too long"));
            }
            Some(vec![s.clone()])
        }
        Some(v) => {
            let arr = expect_array(v, "Stop sequences")?;
            if arr.len() > 16 {
                return Err(bad("Too many stop sequences"));
            }
            let mut out = Vec::with_capacity(arr.len());
            for part in arr {
                let s = expect_string(part, "Stop sequence")?;
                if s.len() > 256 {
                    return Err(bad("Stop sequence is too long"));
                }
                out.push(s.to_string());
            }
            Some(out)
        }
    };
    let default_limit = Value::Number(1024.into());
    let max_output_tokens = if count_only {
        1
    } else {
        let raw_limit = match dialect {
            Dialect::Anthropic => body.get("max_tokens"),
            Dialect::Chat => body
                .get("max_completion_tokens")
                .or_else(|| body.get("max_tokens"))
                .or(Some(&default_limit)),
            Dialect::Responses => body.get("max_output_tokens").or(Some(&default_limit)),
        };
        token_limit(raw_limit)?
    };
    let stream = !count_only && optional_bool(body.get("stream"), "stream")?.unwrap_or(false);
    Ok(InferenceRequest {
        model: expect_identifier(body.get("model"), "Model")?,
        messages,
        tools,
        max_output_tokens,
        stream,
        include_usage,
        temperature,
        reasoning_effort,
        top_p,
        stop_sequences,
        tool_choice,
        parallel_tool_calls,
    })
}

pub fn parse_request(dialect: Dialect, payload: &Value) -> Result<InferenceRequest, ProtocolError> {
    parse_internal(dialect, payload, false)
}

pub fn parse_token_count_request(
    dialect: Dialect,
    payload: &Value,
) -> Result<InferenceRequest, ProtocolError> {
    parse_internal(dialect, payload, true)
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn gen_id(prefix: &str) -> String {
    format!("{prefix}{}", Uuid::new_v4().simple())
}

fn json_response(value: &Value, status: u16, extra_headers: &[(&str, &str)]) -> RenderedResponse {
    let mut headers = vec![
        ("content-type".into(), "application/json".into()),
        ("cache-control".into(), "no-store".into()),
    ];
    for (k, v) in extra_headers {
        headers.push((k.to_ascii_lowercase(), (*v).to_string()));
    }
    RenderedResponse {
        status,
        headers,
        body: RenderedBody::Json(serde_json::to_vec(value).unwrap_or_default()),
    }
}

struct SseEvent {
    name: Option<String>,
    data: SseData,
}

enum SseData {
    Json(Value),
    Done,
}

fn named_event(event_type: &str, mut data: Map<String, Value>) -> SseEvent {
    data.insert("type".into(), Value::String(event_type.into()));
    SseEvent {
        name: Some(event_type.into()),
        data: SseData::Json(Value::Object(data)),
    }
}

fn sse_response(items: Vec<SseEvent>) -> RenderedResponse {
    let mut buf = Vec::new();
    for item in items {
        if let Some(name) = item.name {
            buf.extend_from_slice(b"event: ");
            buf.extend_from_slice(name.as_bytes());
            buf.push(b'\n');
        }
        buf.extend_from_slice(b"data: ");
        match item.data {
            SseData::Done => buf.extend_from_slice(b"[DONE]"),
            SseData::Json(v) => {
                buf.extend_from_slice(&serde_json::to_vec(&v).unwrap_or_default());
            }
        }
        buf.extend_from_slice(b"\n\n");
    }
    RenderedResponse {
        status: 200,
        headers: vec![
            ("cache-control".into(), "no-store".into()),
            (
                "content-type".into(),
                "text/event-stream; charset=utf-8".into(),
            ),
            ("x-accel-buffering".into(), "no".into()),
        ],
        body: RenderedBody::Sse(buf),
    }
}

fn anthropic_usage(usage: TokenUsage) -> Value {
    json!({
        "input_tokens": usage.input,
        "output_tokens": usage.output,
        "cache_creation_input_tokens": usage.cache_write,
        "cache_read_input_tokens": usage.cache_read,
    })
}

fn openai_usage(usage: TokenUsage) -> Value {
    let input = usage
        .input
        .saturating_add(usage.cache_read)
        .saturating_add(usage.cache_write);
    json!({
        "input_tokens": input,
        "output_tokens": usage.output,
        "total_tokens": input.saturating_add(usage.output),
        "input_tokens_details": {
            "cached_tokens": usage.cache_read,
            "cache_write_tokens": usage.cache_write,
        },
        "output_tokens_details": {
            "reasoning_tokens": 0,
        },
    })
}

fn anthropic_answer(request: &InferenceRequest, result: &InferenceResult) -> RenderedResponse {
    let content: Vec<Value> = result
        .content
        .iter()
        .map(|item| match item {
            AssistantBlock::Text(t) => json!({ "type": "text", "text": t.text }),
            AssistantBlock::ToolCall(c) => {
                json!({ "type": "tool_use", "id": c.id, "name": c.name, "input": c.input })
            }
        })
        .collect();
    let msg_id = gen_id("msg_");
    let usage = anthropic_usage(result.usage);
    let stop_seq = result
        .stop_sequence
        .as_ref()
        .map(|s| Value::String(s.clone()))
        .unwrap_or(Value::Null);
    let message = json!({
        "id": msg_id,
        "type": "message",
        "role": "assistant",
        "model": request.model,
        "content": content,
        "stop_reason": result.stop_reason.as_str(),
        "stop_sequence": stop_seq,
        "usage": usage,
    });
    if !request.stream {
        return json_response(&message, 200, &[]);
    }
    let mut start_msg = message.clone();
    if let Some(obj) = start_msg.as_object_mut() {
        obj.insert("content".into(), json!([]));
        obj.insert("stop_reason".into(), Value::Null);
        obj.insert("stop_sequence".into(), Value::Null);
        if let Some(u) = obj.get_mut("usage").and_then(Value::as_object_mut) {
            u.insert("output_tokens".into(), json!(0));
        }
    }
    let mut out = vec![named_event(
        "message_start",
        serde_json::from_value(json!({ "message": start_msg })).unwrap(),
    )];
    for (index, part) in content.iter().enumerate() {
        let is_text = part.get("type").and_then(Value::as_str) == Some("text");
        let start_block = if is_text {
            json!({ "type": "text", "text": "" })
        } else {
            json!({
                "type": "tool_use",
                "id": part["id"],
                "name": part["name"],
                "input": {}
            })
        };
        let delta = if is_text {
            json!({ "type": "text_delta", "text": part["text"] })
        } else {
            json!({
                "type": "input_json_delta",
                "partial_json": serde_json::to_string(&part["input"]).unwrap_or_else(|_| "{}".into())
            })
        };
        out.push(named_event(
            "content_block_start",
            serde_json::from_value(json!({ "index": index, "content_block": start_block }))
                .unwrap(),
        ));
        out.push(named_event(
            "content_block_delta",
            serde_json::from_value(json!({ "index": index, "delta": delta })).unwrap(),
        ));
        out.push(named_event(
            "content_block_stop",
            serde_json::from_value(json!({ "index": index })).unwrap(),
        ));
    }
    out.push(named_event(
        "message_delta",
        serde_json::from_value(json!({
            "delta": {
                "stop_reason": result.stop_reason.as_str(),
                "stop_sequence": stop_seq
            },
            "usage": { "output_tokens": result.usage.output }
        }))
        .unwrap(),
    ));
    out.push(named_event("message_stop", Map::new()));
    sse_response(out)
}

fn chat_answer(request: &InferenceRequest, result: &InferenceResult) -> RenderedResponse {
    let blocks: Vec<&TextBlock> = result
        .content
        .iter()
        .filter_map(|b| match b {
            AssistantBlock::Text(t) => Some(t),
            AssistantBlock::ToolCall(_) => None,
        })
        .collect();
    let tool_calls: Vec<Value> = result
        .content
        .iter()
        .filter_map(|b| match b {
            AssistantBlock::ToolCall(c) => Some(json!({
                "id": c.id,
                "type": "function",
                "function": {
                    "name": c.name,
                    "arguments": serde_json::to_string(&c.input).unwrap_or_else(|_| "{}".into()),
                }
            })),
            AssistantBlock::Text(_) => None,
        })
        .collect();
    let comp_id = gen_id("chatcmpl-");
    let created = unix_time();
    let finish = match result.stop_reason {
        StopReason::MaxTokens => "length",
        StopReason::ToolUse => "tool_calls",
        StopReason::Refusal => "content_filter",
        StopReason::EndTurn | StopReason::StopSequence => "stop",
    };
    let norm = openai_usage(result.usage);
    let usage = json!({
        "prompt_tokens": norm["input_tokens"],
        "completion_tokens": norm["output_tokens"],
        "total_tokens": norm["total_tokens"],
        "prompt_tokens_details": norm["input_tokens_details"],
        "completion_tokens_details": norm["output_tokens_details"],
    });
    if !request.stream {
        let text_content = if blocks.is_empty() {
            Value::Null
        } else {
            Value::String(blocks.iter().map(|b| b.text.as_str()).collect())
        };
        let mut msg = Map::new();
        msg.insert("role".into(), json!("assistant"));
        msg.insert("content".into(), text_content);
        if !tool_calls.is_empty() {
            msg.insert("tool_calls".into(), Value::Array(tool_calls));
        }
        msg.insert("refusal".into(), Value::Null);
        return json_response(
            &json!({
                "id": comp_id,
                "created": created,
                "model": request.model,
                "object": "chat.completion",
                "usage": usage,
                "choices": [{
                    "index": 0,
                    "finish_reason": finish,
                    "logprobs": null,
                    "message": Value::Object(msg),
                }],
            }),
            200,
            &[],
        );
    }
    let include_usage = request.include_usage.unwrap_or(false);
    let make_chunk = |delta: Value, reason: Option<&str>| -> SseEvent {
        let mut obj = Map::new();
        obj.insert("id".into(), json!(comp_id));
        obj.insert("created".into(), json!(created));
        obj.insert("model".into(), json!(request.model));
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
        SseEvent {
            name: None,
            data: SseData::Json(Value::Object(obj)),
        }
    };
    let mut out = vec![make_chunk(
        json!({ "role": "assistant", "content": "" }),
        None,
    )];
    for block in blocks {
        out.push(make_chunk(json!({ "content": block.text }), None));
    }
    for (index, mut call) in tool_calls.into_iter().enumerate() {
        if let Some(obj) = call.as_object_mut() {
            obj.insert("index".into(), json!(index));
        }
        out.push(make_chunk(json!({ "tool_calls": [call] }), None));
    }
    out.push(make_chunk(json!({}), Some(finish)));
    if include_usage {
        out.push(SseEvent {
            name: None,
            data: SseData::Json(json!({
                "id": comp_id,
                "created": created,
                "model": request.model,
                "object": "chat.completion.chunk",
                "choices": [],
                "usage": usage,
            })),
        });
    }
    out.push(SseEvent {
        name: None,
        data: SseData::Done,
    });
    sse_response(out)
}

fn responses_answer(request: &InferenceRequest, result: &InferenceResult) -> RenderedResponse {
    let limited = result.stop_reason == StopReason::MaxTokens;
    let output: Vec<Value> = result
        .content
        .iter()
        .map(|part| match part {
            AssistantBlock::Text(t) => json!({
                "id": gen_id("msg_"),
                "type": "message",
                "role": "assistant",
                "status": if limited { "incomplete" } else { "completed" },
                "content": [{
                    "type": "output_text",
                    "text": t.text,
                    "annotations": [],
                    "logprobs": [],
                }],
            }),
            AssistantBlock::ToolCall(c) => json!({
                "id": gen_id("fc_"),
                "type": "function_call",
                "call_id": c.id,
                "name": c.name,
                "arguments": serde_json::to_string(&c.input).unwrap_or_else(|_| "{}".into()),
                "status": "completed",
            }),
        })
        .collect();
    let tool_choice_json = match &request.tool_choice {
        Some(ToolChoice::Named { name }) => json!({ "type": "function", "name": name }),
        Some(ToolChoice::Mode(mode)) => json!(mode),
        None => json!("auto"),
    };
    let tools_json: Vec<Value> = request
        .tools
        .iter()
        .map(|tool| {
            json!({
                "type": "function",
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.input_schema,
                "strict": tool.strict.unwrap_or(false),
            })
        })
        .collect();
    let response = json!({
        "id": gen_id("resp_"),
        "object": "response",
        "created_at": unix_time(),
        "model": request.model,
        "output": output,
        "status": if limited { "incomplete" } else { "completed" },
        "incomplete_details": if limited { json!({ "reason": "max_output_tokens" }) } else { Value::Null },
        "error": null,
        "instructions": null,
        "metadata": {},
        "store": false,
        "background": false,
        "previous_response_id": null,
        "max_output_tokens": request.max_output_tokens,
        "parallel_tool_calls": request.parallel_tool_calls.unwrap_or(true),
        "temperature": request.temperature.unwrap_or(1.0),
        "top_p": request.top_p.unwrap_or(1.0),
        "tool_choice": tool_choice_json,
        "tools": tools_json,
        "text": { "format": { "type": "text" } },
        "truncation": "disabled",
        "usage": openai_usage(result.usage),
    });
    if !request.stream {
        return json_response(&response, 200, &[]);
    }
    let mut pending = response.clone();
    if let Some(obj) = pending.as_object_mut() {
        obj.insert("status".into(), json!("in_progress"));
        obj.insert("output".into(), json!([]));
        obj.insert("usage".into(), Value::Null);
        obj.insert("incomplete_details".into(), Value::Null);
    }
    let mut out_events: Vec<SseEvent> = Vec::new();
    let mut push = |event_type: &str, mut data: Map<String, Value>| {
        data.insert("sequence_number".into(), json!(out_events.len()));
        out_events.push(named_event(event_type, data));
    };
    push(
        "response.created",
        serde_json::from_value(json!({ "response": pending })).unwrap(),
    );
    push(
        "response.in_progress",
        serde_json::from_value(json!({ "response": pending })).unwrap(),
    );
    for (output_index, item) in output.iter().enumerate() {
        let item_id = item["id"].clone();
        if item["type"].as_str() == Some("message") {
            let mut in_prog = item.clone();
            if let Some(obj) = in_prog.as_object_mut() {
                obj.insert("status".into(), json!("in_progress"));
                obj.insert("content".into(), json!([]));
            }
            push(
                "response.output_item.added",
                serde_json::from_value(json!({ "output_index": output_index, "item": in_prog }))
                    .unwrap(),
            );
            let part = item["content"][0].clone();
            let mut empty_part = part.clone();
            if let Some(obj) = empty_part.as_object_mut() {
                obj.insert("text".into(), json!(""));
            }
            push(
                "response.content_part.added",
                serde_json::from_value(json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "part": empty_part,
                }))
                .unwrap(),
            );
            push(
                "response.output_text.delta",
                serde_json::from_value(json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "delta": part["text"],
                    "logprobs": [],
                }))
                .unwrap(),
            );
            push(
                "response.output_text.done",
                serde_json::from_value(json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "text": part["text"],
                    "logprobs": [],
                }))
                .unwrap(),
            );
            push(
                "response.content_part.done",
                serde_json::from_value(json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "part": part,
                }))
                .unwrap(),
            );
        } else {
            let mut in_prog = item.clone();
            if let Some(obj) = in_prog.as_object_mut() {
                obj.insert("status".into(), json!("in_progress"));
                obj.insert("arguments".into(), json!(""));
            }
            push(
                "response.output_item.added",
                serde_json::from_value(json!({ "output_index": output_index, "item": in_prog }))
                    .unwrap(),
            );
            push(
                "response.function_call_arguments.delta",
                serde_json::from_value(json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "delta": item["arguments"],
                }))
                .unwrap(),
            );
            push(
                "response.function_call_arguments.done",
                serde_json::from_value(json!({
                    "item_id": item_id,
                    "output_index": output_index,
                    "arguments": item["arguments"],
                    "name": item["name"],
                }))
                .unwrap(),
            );
        }
        push(
            "response.output_item.done",
            serde_json::from_value(json!({ "output_index": output_index, "item": item })).unwrap(),
        );
    }
    push(
        if limited {
            "response.incomplete"
        } else {
            "response.completed"
        },
        serde_json::from_value(json!({ "response": response })).unwrap(),
    );
    sse_response(out_events)
}

pub fn render_result(
    dialect: Dialect,
    request: &InferenceRequest,
    result: &InferenceResult,
) -> RenderedResponse {
    match dialect {
        Dialect::Anthropic => anthropic_answer(request, result),
        Dialect::Chat => chat_answer(request, result),
        Dialect::Responses => responses_answer(request, result),
    }
}

pub fn render_token_count(dialect: Dialect, input_tokens: u64) -> RenderedResponse {
    let body = if dialect == Dialect::Responses {
        json!({ "object": "response.input_tokens", "input_tokens": input_tokens })
    } else {
        json!({ "input_tokens": input_tokens })
    };
    json_response(&body, 200, &[])
}

pub fn render_models(dialect: Dialect, models: &[String]) -> RenderedResponse {
    if dialect == Dialect::Anthropic {
        let data: Vec<Value> = models
            .iter()
            .map(|m| {
                json!({
                    "id": m,
                    "type": "model",
                    "display_name": m,
                    "created_at": "1970-01-01T00:00:00Z",
                })
            })
            .collect();
        return json_response(
            &json!({
                "data": data,
                "has_more": false,
                "first_id": models.first(),
                "last_id": models.last(),
            }),
            200,
            &[],
        );
    }
    let data: Vec<Value> = models
        .iter()
        .map(|m| {
            json!({
                "id": m,
                "object": "model",
                "created": 0,
                "owned_by": "untethered-router",
            })
        })
        .collect();
    json_response(&json!({ "object": "list", "data": data }), 200, &[])
}

pub fn format_error(dialect: Dialect, status: u16, message: &str) -> RenderedResponse {
    let err_type = match status {
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        s if s >= 500 => "api_error",
        _ => "invalid_request_error",
    };
    let extra: &[(&str, &str)] = if status == 402 || status == 409 {
        &[("x-should-retry", "false")]
    } else {
        &[]
    };
    let body = if dialect == Dialect::Anthropic {
        json!({ "type": "error", "error": { "type": err_type, "message": message } })
    } else {
        json!({ "error": { "type": err_type, "message": message, "param": null, "code": null } })
    };
    json_response(&body, status, extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_result() -> InferenceResult {
        InferenceResult {
            content: vec![
                AssistantBlock::Text(TextBlock {
                    block_type: "text".into(),
                    text: "I'll check.".into(),
                }),
                AssistantBlock::ToolCall(ToolCallBlock {
                    block_type: "tool_call".into(),
                    id: "call_1".into(),
                    name: "lookup".into(),
                    input: serde_json::from_value(json!({ "item": "ticket" })).unwrap(),
                }),
            ],
            stop_reason: StopReason::ToolUse,
            stop_sequence: None,
            usage: TokenUsage {
                input: 10,
                output: 11,
                cache_read: 13,
                cache_write: 17,
            },
        }
    }

    #[test]
    fn chat_effort_is_optional_and_validated() {
        let mut body = json!({"model":"example", "messages":[{"role":"user","content":"Hi"}]});
        let parse = |input: &Value| parse_request(Dialect::Chat, input);
        assert!(parse(&body).unwrap().reasoning_effort.is_none());
        body["reasoning_effort"] = Value::Null;
        assert!(parse(&body).unwrap().reasoning_effort.is_none());
        for value in ["none", "minimal", "low", "medium", "high", "xhigh", "max"] {
            body["reasoning_effort"] = json!(value);
            assert_eq!(
                json!(parse(&body).unwrap().reasoning_effort.unwrap()),
                value
            );
        }
        for invalid in [json!("unknown"), json!(true), json!({"level": "high"})] {
            body["reasoning_effort"] = invalid;
            assert!(parse(&body).is_err());
        }
    }

    #[test]
    fn anthropic_round_trip_and_sse() {
        let req = parse_request(
            Dialect::Anthropic,
            &json!({
                "model": "test-model",
                "system": [{ "type": "text", "text": "Use named tools." }],
                "max_tokens": 64,
                "tools": [{ "name": "lookup", "input_schema": { "type": "object" }, "strict": true }],
                "tool_choice": { "type": "tool", "name": "lookup", "disable_parallel_tool_use": true },
                "messages": [
                    { "role": "assistant", "content": [{ "type": "tool_use", "id": "call_1", "name": "lookup", "input": { "item": "ticket" } }] },
                    { "role": "user", "content": [{ "type": "tool_result", "tool_use_id": "call_1", "content": "done", "is_error": false }] }
                ]
            }),
        )
        .unwrap();
        assert_eq!(req.parallel_tool_calls, Some(false));
        let rendered = render_result(Dialect::Anthropic, &req, &sample_result());
        let val: Value = serde_json::from_slice(rendered.bytes()).unwrap();
        assert_eq!(val["usage"]["input_tokens"], 10);
        assert_eq!(val["content"][1]["type"], "tool_use");

        let mut stream_req = req;
        stream_req.stream = true;
        let sse = render_result(Dialect::Anthropic, &stream_req, &sample_result());
        let text = std::str::from_utf8(sse.bytes()).unwrap();
        assert!(text.contains("event: message_start\n"));
        assert!(text.contains("event: message_stop\n"));
    }

    #[test]
    fn rejects_stateful_features() {
        for feature in [
            json!({ "model": "m", "input": "x", "store": true }),
            json!({ "model": "m", "input": "x", "background": true }),
            json!({ "model": "m", "input": "x", "previous_response_id": "r1" }),
            json!({ "model": "m", "input": "x", "tools": [{ "type": "web_search" }] }),
        ] {
            assert!(parse_request(Dialect::Responses, &feature).is_err());
        }
    }

    #[test]
    fn message_limit_accepts_4096_and_rejects_4097_across_dialects() {
        let make_chat = |count: usize| -> Value {
            let msgs: Vec<Value> = (0..count)
                .map(|i| json!({ "role": "user", "content": format!("msg {i}") }))
                .collect();
            json!({ "model": "test-model", "messages": msgs })
        };

        let parsed = parse_request(Dialect::Chat, &make_chat(4096)).unwrap();
        assert_eq!(parsed.messages.len(), 4096);

        let err = parse_request(Dialect::Chat, &make_chat(4097)).unwrap_err();
        assert_eq!(
            err,
            ProtocolError::Invalid("Too many messages in request".into())
        );

        let make_anthropic = |count: usize| -> Value {
            let msgs: Vec<Value> = (0..count)
                .map(|i| json!({ "role": "user", "content": format!("msg {i}") }))
                .collect();
            json!({
                "model": "test-model",
                "system": "sys",
                "max_tokens": 16,
                "messages": msgs
            })
        };
        assert_eq!(
            parse_request(Dialect::Anthropic, &make_anthropic(4095))
                .unwrap()
                .messages
                .len(),
            4096
        );
        assert_eq!(
            parse_request(Dialect::Anthropic, &make_anthropic(4096)).unwrap_err(),
            ProtocolError::Invalid("Too many messages in request".into())
        );

        let make_responses = |count: usize| -> Value {
            let inputs: Vec<Value> = (0..count)
                .map(|i| json!({ "role": "user", "content": format!("msg {i}") }))
                .collect();
            json!({
                "model": "test-model",
                "instructions": "sys",
                "input": inputs
            })
        };
        assert_eq!(
            parse_request(Dialect::Responses, &make_responses(4095))
                .unwrap()
                .messages
                .len(),
            4096
        );
        assert_eq!(
            parse_request(Dialect::Responses, &make_responses(4096)).unwrap_err(),
            ProtocolError::Invalid("Too many messages in request".into())
        );
    }

    #[test]
    fn parses_images_across_chat_responses_and_anthropic_dialects() {
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        let data_uri = format!("data:image/png;base64,{png_b64}");

        let chat = parse_request(
            Dialect::Chat,
            &json!({
                "model": "deepseek-v4.1-flash",
                "messages": [{
                    "role": "user",
                    "content": [
                        { "type": "image_url", "image_url": { "url": format!("data:IMAGE/PNG;base64,{png_b64}"), "detail": "high" } },
                        { "type": "text", "text": "What is in this image?" }
                    ]
                }]
            }),
        )
        .unwrap();
        assert_eq!(
            chat.messages[0].content,
            vec![
                ContentBlock::Image(ImageBlock {
                    block_type: "image".into(),
                    url: data_uri.clone(),
                    detail: Some(ImageDetail::High),
                }),
                ContentBlock::Text(TextBlock {
                    block_type: "text".into(),
                    text: "What is in this image?".into(),
                }),
            ]
        );

        let responses = parse_request(
            Dialect::Responses,
            &json!({
                "model": "deepseek-v4.1-flash",
                "input": [{
                    "role": "user",
                    "content": [
                        { "type": "input_image", "image_url": "https://cdn.example.com/photo.jpg", "detail": "low" },
                        { "type": "input_text", "text": "Describe it." }
                    ]
                }]
            }),
        )
        .unwrap();
        assert_eq!(
            responses.messages[0].content,
            vec![
                ContentBlock::Image(ImageBlock {
                    block_type: "image".into(),
                    url: "https://cdn.example.com/photo.jpg".into(),
                    detail: Some(ImageDetail::Low),
                }),
                ContentBlock::Text(TextBlock {
                    block_type: "text".into(),
                    text: "Describe it.".into(),
                }),
            ]
        );

        let anthropic = parse_request(
            Dialect::Anthropic,
            &json!({
                "model": "deepseek-v4.1-flash",
                "max_tokens": 128,
                "messages": [{
                    "role": "user",
                    "content": [
                        { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": png_b64 } },
                        { "type": "image", "source": { "type": "url", "url": "https://cdn.example.com/chart.webp" } },
                        { "type": "text", "text": "Compare both." }
                    ]
                }]
            }),
        )
        .unwrap();
        assert_eq!(
            anthropic.messages[0].content,
            vec![
                ContentBlock::Image(ImageBlock {
                    block_type: "image".into(),
                    url: data_uri,
                    detail: None,
                }),
                ContentBlock::Image(ImageBlock {
                    block_type: "image".into(),
                    url: "https://cdn.example.com/chart.webp".into(),
                    detail: None,
                }),
                ContentBlock::Text(TextBlock {
                    block_type: "text".into(),
                    text: "Compare both.".into(),
                }),
            ]
        );
    }

    #[test]
    fn rejects_unsafe_malformed_non_user_or_excessive_images() {
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        let data_uri = format!("data:image/png;base64,{png_b64}");

        for bad_url in [
            "aéééé",
            "a🚀🚀",
            "http://cdn.example.com/a.png",
            "https:cdn.example.com/a.png",
            "https://cdn.example.com\\@169.254.169.254/latest/meta-data",
            "https://cdn.example.com\\@127.0.0.1:8080/a.png",
            "https://@cdn.example.com/a.png",
            "https://:@cdn.example.com/a.png",
            "https://localhost/a.png",
            "https://foo.localhost/a.png",
            "https://service.internal/a.png",
            "https://.foo/a.png",
            "https://cdn.example.com./a.png",
            "https://127.0.0.1/a.png",
            "https://127.0.0.1../a.png",
            "https://169.254.169.254/latest/meta-data",
            "https://169.254.169.254../latest/meta-data",
            "https://127.1../a.png",
            "https://0x7f000001../a.png",
            "https://10.0.0.1/a.png",
            "https://192.0.0.1/a.png",
            "https://192.88.99.1/a.png",
            "https://192.168.1.1/a.png",
            "https://100.64.0.1/a.png",
            "https://[::1]/a.png",
            "https://[fdaa:0:1::2]/a.png",
            "https://[::ffff:127.0.0.1]/a.png",
            "https://[2002:7f00:0001::1]/a.png",
            "https://[2001:0::1]/a.png",
            "https://[2001:db8::1]/a.png",
            "https://[3fff::1]/a.png",
            "https://user:pass@cdn.example.com/a.png",
            "https://cdn.example.com:8443/a.png",
            "file:///etc/passwd",
            "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
            "data:image/png;base64,not-valid-base64!!!",
            "data:image/png;base64,",
            "data:image/png,raw",
        ] {
            assert!(
                parse_request(
                    Dialect::Chat,
                    &json!({
                        "model": "m",
                        "messages": [{ "role": "user", "content": [{ "type": "image_url", "image_url": { "url": bad_url } }] }]
                    }),
                )
                .is_err(),
                "expected bad URL to be rejected: {bad_url}"
            );
        }

        // Reject invalid detail and file_id
        assert!(parse_request(
            Dialect::Chat,
            &json!({
                "model": "m",
                "messages": [{ "role": "user", "content": [{ "type": "image_url", "image_url": { "url": data_uri, "detail": "ultra" } }] }]
            }),
        )
        .is_err());
        assert!(parse_request(
            Dialect::Responses,
            &json!({
                "model": "m",
                "input": [{ "role": "user", "content": [{ "type": "input_image", "file_id": "file_123" }] }]
            }),
        )
        .is_err());

        // Reject images in system / assistant messages across dialects
        assert!(parse_request(
            Dialect::Chat,
            &json!({
                "model": "m",
                "messages": [
                    { "role": "system", "content": [{ "type": "image_url", "image_url": { "url": data_uri } }] },
                    { "role": "user", "content": "hi" }
                ]
            }),
        )
        .is_err());
        assert!(parse_request(
            Dialect::Anthropic,
            &json!({
                "model": "m",
                "max_tokens": 16,
                "messages": [{
                    "role": "assistant",
                    "content": [{ "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": png_b64 } }]
                }]
            }),
        )
        .is_err());

        // Enforce MAX_IMAGES = 16
        let make_images = |n: usize| -> Value {
            let parts: Vec<Value> = (0..n)
                .map(|_| json!({ "type": "image_url", "image_url": { "url": data_uri } }))
                .collect();
            json!({ "model": "m", "messages": [{ "role": "user", "content": parts }] })
        };
        assert!(parse_request(Dialect::Chat, &make_images(16)).is_ok());
        assert_eq!(
            parse_request(Dialect::Chat, &make_images(17)).unwrap_err(),
            ProtocolError::Invalid("Too many images in request".into())
        );
    }
}
