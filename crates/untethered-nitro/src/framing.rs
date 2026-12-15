use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use url::Url;

use crate::attestation::NitroError;

pub const FRAME_LIMIT: usize = 16 * 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_BODY: usize = 8 * 1024 * 1024 + 64 * 1024;
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;
pub const MAX_HEADERS: usize = 16 * 1024;

pub const FORWARDED_METHODS: [&str; 5] = ["GET", "HEAD", "POST", "DELETE", "OPTIONS"];
pub const HOP_HEADERS: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
];

pub fn parse_endpoint_host_port(endpoint: &str) -> Result<(String, u16, String), NitroError> {
    let url =
        Url::parse(endpoint).map_err(|_| NitroError::Rejected("expected HTTPS origin".into()))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || (url.path() != "" && url.path() != "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(NitroError::Rejected("expected HTTPS origin".into()));
    }
    let host = url.host_str().unwrap().to_string();
    let port = url.port().unwrap_or(443);
    Ok((host, port, url.origin().ascii_serialization()))
}

pub fn check_request_target(method: &str, target: &str) -> Result<(), NitroError> {
    if !FORWARDED_METHODS.contains(&method)
        || target.len() > 4096
        || !target.starts_with("/v1")
        || target.contains('#')
    {
        return Err(NitroError::Rejected("invalid HTTP request".into()));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if path != "/v1" && !path.starts_with("/v1/") {
        return Err(NitroError::Rejected("invalid HTTP request".into()));
    }
    let valid_path_char = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'%'
                    | b'/'
                    | b'-'
            )
    };
    if !path.bytes().all(valid_path_char) {
        return Err(NitroError::Rejected("invalid HTTP request".into()));
    }
    if let Some(q) = query {
        if !q.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(NitroError::Rejected("invalid HTTP request".into()));
        }
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(NitroError::Rejected("invalid HTTP request path".into()));
            }
            let hex = &path[i + 1..i + 3];
            let decoded = u8::from_str_radix(hex, 16)
                .map_err(|_| NitroError::Rejected("invalid HTTP request path".into()))?;
            if matches!(decoded, b'.' | b'/' | b'\\' | 0) {
                return Err(NitroError::Rejected("invalid HTTP request path".into()));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    for part in path.split('/').skip(1) {
        if part.is_empty() || part == "." || part == ".." {
            return Err(NitroError::Rejected("invalid HTTP request path".into()));
        }
    }
    Ok(())
}

/// Reads a single `\n`-terminated UTF-8 line with a hard upper bound before allocation.
/// Returns `Ok(None)` on clean EOF with zero bytes read.
pub async fn read_line_limited<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<String>, NitroError> {
    let mut buf = Vec::with_capacity(limit.min(1024));
    let n = reader
        .take((limit as u64).saturating_add(1))
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit {
        return Err(NitroError::Rejected(
            "HTTP line exceeds maximum size".into(),
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| NitroError::Rejected("invalid UTF-8 in HTTP line".into()))
}

/// Reads an exact number of bytes incrementally without eagerly pre-allocating large buffers.
pub async fn read_exact_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    total_len: usize,
) -> Result<Vec<u8>, NitroError> {
    let mut out = Vec::with_capacity(total_len.min(64 * 1024));
    let mut remaining = total_len;
    let mut chunk = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let n = reader.read(&mut chunk[..want]).await?;
        if n == 0 {
            return Err(NitroError::Rejected("unexpected EOF in HTTP body".into()));
        }
        out.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(out)
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                        | b'-'
                )
        })
}

fn is_visible_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub fn normalize_headers(
    headers: &[(String, String)],
) -> Result<HashMap<String, String>, NitroError> {
    let mut out = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        if !is_valid_header_name(name) || !is_visible_ascii(value) {
            return Err(NitroError::Rejected("invalid HTTP header".into()));
        }
        let lower = name.to_ascii_lowercase();
        if out.insert(lower, value.clone()).is_some() {
            return Err(NitroError::Rejected("duplicate HTTP header".into()));
        }
    }
    Ok(out)
}

pub async fn send_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    payload: &T,
) -> Result<(), NitroError> {
    let data = serde_json::to_vec(payload)
        .map_err(|_| NitroError::Rejected("failed to encode frame".into()))?;
    if data.is_empty() || data.len() > FRAME_LIMIT {
        return Err(NitroError::Rejected("invalid frame length".into()));
    }
    let len = (data.len() as u32).to_be_bytes();
    timeout(HANDSHAKE_TIMEOUT, async {
        writer.write_all(&len).await?;
        writer.write_all(&data).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| NitroError::Rejected("frame write timed out".into()))??;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Value, NitroError> {
    let data = timeout(HANDSHAKE_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > FRAME_LIMIT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid frame length",
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| NitroError::Rejected("frame read timed out".into()))??;

    // Parse strict JSON (no duplicate object keys).
    parse_unique_json(&data)
}

fn parse_unique_json(bytes: &[u8]) -> Result<Value, NitroError> {
    struct UniqueVisitor;
    impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
        type Value = Value;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("valid JSON with unique object keys")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("non-finite JSON number"))
        }
        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Value, E> {
            Ok(Value::String(v))
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            let mut out = Vec::new();
            while let Some(elem) = seq.next_element_seed(UniqueSeed)? {
                out.push(elem);
            }
            Ok(Value::Array(out))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom("duplicate JSON key"));
                }
                let val = map.next_value_seed(UniqueSeed)?;
                out.insert(key, val);
            }
            Ok(Value::Object(out))
        }
    }
    struct UniqueSeed;
    impl<'de> serde::de::DeserializeSeed<'de> for UniqueSeed {
        type Value = Value;
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Value, D::Error> {
            deserializer.deserialize_any(UniqueVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = serde::de::DeserializeSeed::deserialize(UniqueSeed, &mut de)
        .map_err(|_| NitroError::Rejected("invalid JSON frame".into()))?;
    de.end()
        .map_err(|_| NitroError::Rejected("trailing JSON frame data".into()))?;
    Ok(val)
}
