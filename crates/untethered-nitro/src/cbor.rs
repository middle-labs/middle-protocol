//! Strict, zero-dependency RFC 8949 CBOR decoder and minimal encoder for AWS Nitro COSE documents.
//! Enforces maximum nesting depth, rejects indefinite-length items, rejects duplicate map keys,
//! and rejects trailing bytes.

use crate::attestation::NitroError;

const MAX_DEPTH: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Bool(bool),
    Null,
}

impl CborValue {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            CborValue::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            CborValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_i128(&self) -> Option<i128> {
        match self {
            CborValue::Unsigned(u) => Some(i128::from(*u)),
            CborValue::Negative(n) => Some(*n),
            _ => None,
        }
    }

    pub fn map_get_text(&self, key: &str) -> Option<&CborValue> {
        self.as_map()?.iter().find_map(|(k, v)| match k {
            CborValue::Text(s) if s == key => Some(v),
            _ => None,
        })
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read_byte(&mut self) -> Result<u8, NitroError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| NitroError::Rejected("unexpected end of CBOR".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], NitroError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| NitroError::Rejected("CBOR length overflow".into()))?;
        if end > self.data.len() {
            return Err(NitroError::Rejected("unexpected end of CBOR".into()));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, NitroError> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => {
                let v = self.read_byte()?;
                if v < 24 {
                    return Err(NitroError::Rejected(
                        "non-canonical CBOR integer encoding".into(),
                    ));
                }
                Ok(u64::from(v))
            }
            25 => {
                let bytes: [u8; 2] = self.read_slice(2)?.try_into().unwrap();
                let v = u16::from_be_bytes(bytes);
                if v <= u16::from(u8::MAX) {
                    return Err(NitroError::Rejected(
                        "non-canonical CBOR integer encoding".into(),
                    ));
                }
                Ok(u64::from(v))
            }
            26 => {
                let bytes: [u8; 4] = self.read_slice(4)?.try_into().unwrap();
                let v = u32::from_be_bytes(bytes);
                if v <= u32::from(u16::MAX) {
                    return Err(NitroError::Rejected(
                        "non-canonical CBOR integer encoding".into(),
                    ));
                }
                Ok(u64::from(v))
            }
            27 => {
                let bytes: [u8; 8] = self.read_slice(8)?.try_into().unwrap();
                let v = u64::from_be_bytes(bytes);
                if v <= u64::from(u32::MAX) {
                    return Err(NitroError::Rejected(
                        "non-canonical CBOR integer encoding".into(),
                    ));
                }
                Ok(v)
            }
            // Reject indefinite-length (31) and reserved values (28..=30).
            _ => Err(NitroError::Rejected(
                "indefinite or reserved CBOR additional info".into(),
            )),
        }
    }

    fn decode_item(&mut self, depth: usize) -> Result<CborValue, NitroError> {
        if depth > MAX_DEPTH {
            return Err(NitroError::Rejected("CBOR nesting depth exceeded".into()));
        }
        let head = self.read_byte()?;
        let major = head >> 5;
        let ai = head & 0x1f;
        match major {
            0 => Ok(CborValue::Unsigned(self.read_arg(ai)?)),
            1 => {
                let val = self.read_arg(ai)?;
                Ok(CborValue::Negative(-1 - i128::from(val)))
            }
            2 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| NitroError::Rejected("CBOR bytes too large".into()))?;
                Ok(CborValue::Bytes(self.read_slice(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| NitroError::Rejected("CBOR text too large".into()))?;
                let slice = self.read_slice(len)?;
                let text = std::str::from_utf8(slice)
                    .map_err(|_| NitroError::Rejected("invalid UTF-8 in CBOR text".into()))?;
                Ok(CborValue::Text(text.to_string()))
            }
            4 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| NitroError::Rejected("CBOR array too large".into()))?;
                if len > self.data.len() - self.pos {
                    return Err(NitroError::Rejected(
                        "CBOR array length exceeds input".into(),
                    ));
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.decode_item(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| NitroError::Rejected("CBOR map too large".into()))?;
                if len.saturating_mul(2) > self.data.len() - self.pos {
                    return Err(NitroError::Rejected("CBOR map length exceeds input".into()));
                }
                let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(len);
                for _ in 0..len {
                    let key = self.decode_item(depth + 1)?;
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err(NitroError::Rejected("duplicate CBOR map key".into()));
                    }
                    let val = self.decode_item(depth + 1)?;
                    entries.push((key, val));
                }
                Ok(CborValue::Map(entries))
            }
            6 => {
                let tag = self.read_arg(ai)?;
                let inner = self.decode_item(depth + 1)?;
                Ok(CborValue::Tag(tag, Box::new(inner)))
            }
            7 => match ai {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                _ => Err(NitroError::Rejected("unsupported CBOR simple value".into())),
            },
            _ => unreachable!(),
        }
    }
}

pub fn decode_strict(data: &[u8]) -> Result<CborValue, NitroError> {
    let mut reader = Reader { data, pos: 0 };
    let value = reader.decode_item(0)?;
    if reader.pos != data.len() {
        return Err(NitroError::Rejected("trailing CBOR data".into()));
    }
    Ok(value)
}

fn encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val <= 23 {
        out.push(m | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub fn encode(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, value);
    out
}

fn encode_into(out: &mut Vec<u8>, value: &CborValue) {
    match value {
        CborValue::Unsigned(u) => encode_head(out, 0, *u),
        CborValue::Negative(n) => {
            let encoded = (-1 - *n) as u64;
            encode_head(out, 1, encoded);
        }
        CborValue::Bytes(b) => {
            encode_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            encode_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            encode_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(out, item);
            }
        }
        CborValue::Map(entries) => {
            encode_head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode_into(out, k);
                encode_into(out, v);
            }
        }
        CborValue::Tag(tag, inner) => {
            encode_head(out, 6, *tag);
            encode_into(out, inner);
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
    }
}

/// Encodes COSE_Sign1 `Sig_structure`: `["Signature1", protected, b"", payload]`.
pub fn encode_cose_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    encode(&CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(protected.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload.to_vec()),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strict_rejections() {
        let doc = CborValue::Tag(
            18,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(encode(&CborValue::Map(vec![(
                    CborValue::Unsigned(1),
                    CborValue::Negative(-35),
                )]))),
                CborValue::Map(vec![]),
                CborValue::Bytes(b"payload".to_vec()),
                CborValue::Bytes(vec![1u8; 96]),
            ])),
        );
        let bytes = encode(&doc);
        assert_eq!(decode_strict(&bytes).unwrap(), doc);

        // Reject trailing bytes
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_strict(&trailing).is_err());

        // Reject duplicate map keys
        let dup_map = [0xa2, 0x01, 0x02, 0x01, 0x03];
        assert!(decode_strict(&dup_map).is_err());

        // Reject indefinite length array
        assert!(decode_strict(&[0x9f, 0xff]).is_err());
    }
}
