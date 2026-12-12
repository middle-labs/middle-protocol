use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::Mutex;
use untethered_protocol::receipt::TrustCertification;
use untethered_protocol::{
    account_discriminator, check_channel, check_labels, config_pda, decode_anchor_account,
    encode_voucher_message, governance_pda, hash_manifest, intent_bytes, judge_increment,
    parse_solana_address, parse_u64_decimal, printable, provider_pda, read_trust, trust_pda,
    verify_ed25519, Channel, Config, GovernanceQueue, IncrementClaim, IncrementVerdict,
    LabelCheckVerdict, LabelDef, Provider, ProviderTrust, RouteManifest, SignedIntent, TrustView,
    Voucher,
};
use url::Url;

use crate::payment_http::{PaymentAuthorizer, PaymentError};
use crate::store::{open_voucher_journal, VoucherJournal};

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("{0}")]
    Invalid(String),
    #[error("RPC error: {0}")]
    Rpc(String),
}

const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHAIN_CACHE_ENTRIES: usize = 4096;

pub fn validate_rpc_url(raw: &str) -> Result<Url, ChainError> {
    let url = Url::parse(raw).map_err(|_| ChainError::Invalid("Invalid Solana RPC URL".into()))?;
    let local = url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        );
    if !url.username().is_empty() || url.password().is_some() || (url.scheme() != "https" && !local)
    {
        return Err(ChainError::Invalid(
            "Solana RPC must use HTTPS or local HTTP without credentials".into(),
        ));
    }
    Ok(url)
}

#[derive(Clone)]
pub struct SolanaRpcClient {
    http: reqwest::Client,
    url: Url,
    program_id: [u8; 32],
    program_str: String,
}

impl SolanaRpcClient {
    pub fn new(rpc_url: &str, program_address: &str) -> Result<Self, ChainError> {
        let url = validate_rpc_url(rpc_url)?;
        let program_id = parse_solana_address(program_address)
            .map_err(|e| ChainError::Invalid(e.to_string()))?;
        let tls_config = crate::tls_pq::build_pq_client_tls_config(
            false,
            untethered_nitro::pq::required_from_env("ROUTER_RPC_REQUIRE_PQ")
                .map_err(ChainError::Invalid)?,
        )
        .map_err(ChainError::Rpc)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| ChainError::Rpc(e.to_string()))?;
        Ok(Self {
            http,
            url,
            program_id,
            program_str: program_address.to_string(),
        })
    }

    pub fn program_address(&self) -> &str {
        &self.program_str
    }

    pub fn program_id(&self) -> &[u8; 32] {
        &self.program_id
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut resp = self
            .http
            .post(self.url.clone())
            .json(&body)
            .send()
            .await
            .map_err(|e| ChainError::Rpc(e.without_url().to_string()))?;
        if !resp.status().is_success() {
            return Err(ChainError::Rpc(format!("HTTP {}", resp.status())));
        }
        let mut raw = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ChainError::Rpc(e.without_url().to_string()))?
        {
            if raw.len().saturating_add(chunk.len()) > MAX_RPC_RESPONSE_BYTES {
                return Err(ChainError::Rpc("RPC response exceeds limit".into()));
            }
            raw.extend_from_slice(&chunk);
        }
        let payload: Value =
            serde_json::from_slice(&raw).map_err(|e| ChainError::Rpc(e.to_string()))?;
        if let Some(err) = payload.get("error") {
            return Err(ChainError::Rpc(err.to_string()));
        }
        payload
            .get("result")
            .cloned()
            .ok_or_else(|| ChainError::Rpc("missing RPC result".into()))
    }

    pub async fn get_genesis_hash(&self) -> Result<String, ChainError> {
        let res = self.rpc_call("getGenesisHash", json!([])).await?;
        res.as_str()
            .map(str::to_string)
            .ok_or_else(|| ChainError::Rpc("invalid genesis hash response".into()))
    }

    fn decode_owned_account<T: borsh::BorshDeserialize>(
        &self,
        name: &str,
        raw: &Value,
    ) -> Result<T, ChainError> {
        let owner = raw.get("owner").and_then(Value::as_str).unwrap_or("");
        let executable = raw
            .get("executable")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if owner != self.program_str || executable {
            return Err(ChainError::Invalid(
                "Expected an account owned by the marketplace program".into(),
            ));
        }
        let b64 = raw
            .get("data")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .ok_or_else(|| ChainError::Rpc("missing base64 account data".into()))?;
        let bytes = BASE64
            .decode(b64)
            .map_err(|_| ChainError::Rpc("invalid base64 account data".into()))?;
        decode_anchor_account(name, &bytes).map_err(|e| ChainError::Invalid(e.to_string()))
    }

    pub async fn fetch_paid_context(
        &self,
        channel_address: &str,
        manifest: &RouteManifest,
    ) -> Result<(Config, GovernanceQueue, Provider, Channel), ChainError> {
        let provider_bytes = parse_solana_address(&manifest.provider)
            .map_err(|e| ChainError::Invalid(e.to_string()))?;
        let cfg_key = bs58::encode(config_pda(&self.program_id)).into_string();
        let gov_key = bs58::encode(governance_pda(&self.program_id)).into_string();
        let prov_key = bs58::encode(provider_pda(&self.program_id, &provider_bytes)).into_string();

        let result = self
            .rpc_call(
                "getMultipleAccounts",
                json!([
                    [cfg_key, gov_key, prov_key, channel_address],
                    { "commitment": "finalized", "encoding": "base64" }
                ]),
            )
            .await?;
        let values = result
            .get("value")
            .and_then(Value::as_array)
            .filter(|arr| arr.len() == 4)
            .ok_or_else(|| ChainError::Rpc("invalid getMultipleAccounts response".into()))?;
        if values.iter().any(Value::is_null) {
            return Err(ChainError::Invalid("Missing marketplace account".into()));
        }
        let config: Config = self.decode_owned_account("Config", &values[0])?;
        let governance: GovernanceQueue =
            self.decode_owned_account("GovernanceQueue", &values[1])?;
        let provider: Provider = self.decode_owned_account("Provider", &values[2])?;
        let channel: Channel = self.decode_owned_account("Channel", &values[3])?;
        Ok((config, governance, provider, channel))
    }

    pub async fn fetch_trust(&self, provider_address: &str) -> Result<TrustView, ChainError> {
        let provider_bytes = parse_solana_address(provider_address)
            .map_err(|e| ChainError::Invalid(e.to_string()))?;
        let cfg_key = bs58::encode(config_pda(&self.program_id)).into_string();
        let trust_key = bs58::encode(trust_pda(&self.program_id, &provider_bytes)).into_string();
        let label_disc = bs58::encode(account_discriminator("LabelDef")).into_string();

        let (accounts_res, labels_res) = tokio::try_join!(
            self.rpc_call(
                "getMultipleAccounts",
                json!([
                    [cfg_key, trust_key],
                    { "commitment": "finalized", "encoding": "base64" }
                ]),
            ),
            self.rpc_call(
                "getProgramAccounts",
                json!([
                    self.program_str,
                    {
                        "commitment": "finalized",
                        "encoding": "base64",
                        "filters": [
                            { "memcmp": { "offset": 0, "bytes": label_disc } }
                        ]
                    }
                ]),
            )
        )?;

        let values = accounts_res
            .get("value")
            .and_then(Value::as_array)
            .filter(|arr| arr.len() == 2)
            .ok_or_else(|| ChainError::Rpc("invalid getMultipleAccounts response".into()))?;
        if values[0].is_null() {
            return Err(ChainError::Invalid(
                "Missing marketplace Config account".into(),
            ));
        }
        let config: Config = self.decode_owned_account("Config", &values[0])?;
        let trust: Option<ProviderTrust> = if values[1].is_null() {
            None
        } else {
            let parsed: ProviderTrust = self.decode_owned_account("ProviderTrust", &values[1])?;
            if parsed.provider != provider_bytes {
                return Err(ChainError::Invalid(
                    "Trust record belongs to another provider".into(),
                ));
            }
            Some(parsed)
        };

        let mut vocabulary: Vec<(u8, String)> = Vec::new();
        if let Some(rows) = labels_res.as_array() {
            for row in rows {
                if let Some(acct) = row.get("account") {
                    if let Ok(def) = self.decode_owned_account::<LabelDef>("LabelDef", acct) {
                        vocabulary.push((def.id, printable(&def.name)));
                    }
                }
            }
        }
        vocabulary.sort_by_key(|(id, _)| *id);

        let now_secs = unix_now_secs();
        Ok(read_trust(&config, &vocabulary, trust.as_ref(), now_secs))
    }
}

/// Extracts the Anchor program address from an IDL JSON file (`address` or `metadata.address`).
pub fn read_program_id_from_idl(idl_path: &str) -> Result<String, ChainError> {
    let text = std::fs::read_to_string(idl_path)
        .map_err(|_| ChainError::Invalid(format!("Failed to read IDL at {idl_path}")))?;
    let val: Value = serde_json::from_str(&text)
        .map_err(|_| ChainError::Invalid("Invalid marketplace IDL JSON".into()))?;
    let addr = val
        .get("address")
        .and_then(Value::as_str)
        .or_else(|| {
            val.get("metadata")
                .and_then(|m| m.get("address"))
                .and_then(Value::as_str)
        })
        .ok_or_else(|| ChainError::Invalid("IDL is missing program address".into()))?;
    parse_solana_address(addr).map_err(|e| ChainError::Invalid(e.to_string()))?;
    Ok(addr.to_string())
}

struct CachedContext {
    fetched_at: Instant,
    config: Config,
    provider: Provider,
    channel: Channel,
}

/// Solana-backed payment authorizer with optional short-TTL caching of chain context
/// to eliminate redundant RPC round-trips between `start` and `release` commits.
pub struct SolanaPaymentAuthorizer {
    rpc: SolanaRpcClient,
    network: String,
    chain_genesis: [u8; 32],
    manifest: RouteManifest,
    manifest_hash_hex: String,
    store: Arc<dyn VoucherJournal>,
    cache_ttl: Duration,
    cache: Mutex<HashMap<String, CachedContext>>,
    require_pq_vouchers: bool,
}

impl SolanaPaymentAuthorizer {
    pub async fn connect(
        rpc_url: &str,
        idl_path: &str,
        manifest: RouteManifest,
        database_target: &str,
        cache_ttl: Duration,
    ) -> Result<Self, ChainError> {
        let program_addr = read_program_id_from_idl(idl_path)?;
        let rpc = SolanaRpcClient::new(rpc_url, &program_addr)?;
        let network = rpc.get_genesis_hash().await?;
        let chain_genesis =
            parse_solana_address(&network).map_err(|e| ChainError::Invalid(e.to_string()))?;
        if chain_genesis == [0u8; 32] {
            return Err(ChainError::Invalid("RPC returned zero genesis hash".into()));
        }
        let manifest_hash_hex =
            hex::encode(hash_manifest(&manifest).map_err(|e| ChainError::Invalid(e.to_string()))?);
        let store = open_voucher_journal(database_target)
            .await
            .map_err(|e| ChainError::Invalid(format!("Failed to open voucher journal: {e}")))?;
        Ok(Self {
            rpc,
            network,
            chain_genesis,
            manifest,
            manifest_hash_hex,
            store,
            cache_ttl,
            cache: Mutex::new(HashMap::new()),
            require_pq_vouchers: crate::pq_voucher::require_pq_vouchers_from_env(),
        })
    }

    async fn paid_context(&self, channel: &str) -> Result<(Config, Provider, Channel), ChainError> {
        if !self.cache_ttl.is_zero() {
            let guard = self.cache.lock().await;
            if let Some(entry) = guard.get(channel) {
                if entry.fetched_at.elapsed() < self.cache_ttl {
                    return Ok((
                        entry.config.clone(),
                        entry.provider.clone(),
                        entry.channel.clone(),
                    ));
                }
            }
        }
        let (config, governance, provider, state) =
            self.rpc.fetch_paid_context(channel, &self.manifest).await?;
        if governance.chain_genesis == [0u8; 32] || governance.chain_genesis != self.chain_genesis {
            return Err(ChainError::Invalid(
                "On-chain GovernanceQueue.chain_genesis does not match RPC genesis hash".into(),
            ));
        }
        if !self.cache_ttl.is_zero() {
            let mut guard = self.cache.lock().await;
            if guard.len() >= MAX_CHAIN_CACHE_ENTRIES {
                guard.retain(|_, v| v.fetched_at.elapsed() < self.cache_ttl);
                if guard.len() >= MAX_CHAIN_CACHE_ENTRIES {
                    if let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.fetched_at)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest_key);
                    }
                }
            }
            guard.insert(
                channel.to_string(),
                CachedContext {
                    fetched_at: Instant::now(),
                    config: config.clone(),
                    provider: provider.clone(),
                    channel: state.clone(),
                },
            );
        }
        Ok((config, provider, state))
    }

    async fn journal_position(&self, channel: &str, settled: u64) -> Result<u64, PaymentError> {
        let latest = self
            .store
            .latest(&self.network, self.rpc.program_address(), channel)
            .await
            .map_err(|_| PaymentError::Unavailable)?;
        let recorded = match latest {
            Some(v) => {
                parse_u64_decimal(&v.cumulative_units).map_err(|_| PaymentError::Refused(None))?
            }
            None => 0,
        };
        Ok(recorded.max(settled))
    }
}

impl PaymentAuthorizer for SolanaPaymentAuthorizer {
    fn commit<'a>(
        &'a self,
        intent: &'a SignedIntent,
        amount: u64,
        voucher: &'a Voucher,
    ) -> Pin<Box<dyn Future<Output = Result<(), PaymentError>> + Send + 'a>> {
        Box::pin(async move {
            let now_ms = unix_now_ms();
            if intent.network != self.network
                || intent.program != self.rpc.program_address()
                || intent.manifest_hash != self.manifest_hash_hex
                || intent.expires_at <= now_ms
            {
                return Err(PaymentError::Refused(None));
            }
            let channel_bytes =
                parse_solana_address(&intent.channel).map_err(|_| PaymentError::Refused(None))?;
            let (config, record, state) =
                self.paid_context(&intent.channel)
                    .await
                    .map_err(|e| match e {
                        ChainError::Rpc(_) => PaymentError::Unavailable,
                        ChainError::Invalid(_) => PaymentError::Refused(None),
                    })?;
            check_channel(&config, &record, &state, &self.manifest, unix_now_secs())
                .map_err(|_| PaymentError::Refused(None))?;

            let intent_sig =
                untethered_protocol::payment::decode_signature_base64(&intent.signature)
                    .map_err(|_| PaymentError::Refused(None))?;
            let intent_msg =
                intent_bytes(&intent.as_spend_intent()).map_err(|_| PaymentError::Refused(None))?;
            if !verify_ed25519(&state.buyer, &intent_msg, &intent_sig) {
                return Err(PaymentError::Refused(None));
            }

            let baseline =
                parse_u64_decimal(&intent.baseline).map_err(|_| PaymentError::Refused(None))?;
            let max_charge =
                parse_u64_decimal(&intent.max_charge).map_err(|_| PaymentError::Refused(None))?;
            let cumulative = parse_u64_decimal(&voucher.cumulative_units)
                .map_err(|_| PaymentError::Refused(None))?;
            let paid = self
                .journal_position(&intent.channel, state.settled)
                .await?;

            if let IncrementVerdict::Refused { recorded } = judge_increment(IncrementClaim {
                baseline,
                max_charge,
                amount,
                cumulative,
                paid,
                deposit: state.deposit,
            }) {
                return Err(PaymentError::Refused(recorded));
            }

            let voucher_sig =
                untethered_protocol::payment::decode_signature_base64(&voucher.signature)
                    .map_err(|_| PaymentError::Refused(None))?;
            let voucher_msg = encode_voucher_message(
                &self.chain_genesis,
                self.rpc.program_id(),
                &channel_bytes,
                &state.channel_id,
                cumulative,
            );
            if !verify_ed25519(&state.buyer, &voucher_msg, &voucher_sig) {
                return Err(PaymentError::Refused(None));
            }
            if crate::pq_voucher::verify_pq_voucher_cosignatures(
                &self.chain_genesis,
                &state.channel_id,
                intent,
                &intent_msg,
                voucher,
                &voucher_msg,
                self.require_pq_vouchers,
            )
            .is_err()
            {
                return Err(PaymentError::Refused(None));
            }

            let accepted = self
                .store
                .accept(
                    &self.network,
                    self.rpc.program_address(),
                    &intent.channel,
                    voucher,
                    state.settled,
                    amount,
                )
                .await
                .map_err(|_| PaymentError::Unavailable)?;
            if !accepted {
                let recorded = self
                    .journal_position(&intent.channel, state.settled)
                    .await
                    .ok();
                return Err(PaymentError::Refused(recorded));
            }
            Ok(())
        })
    }
}

pub type TrustReader =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<TrustView, String>> + Send>> + Send + Sync>;

const TRUST_TTL: Duration = Duration::from_secs(30);
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

struct TrustCacheEntry {
    expires_at: Instant,
    refusal: Option<String>,
    certifications: Vec<TrustCertification>,
}

fn is_valid_receipt_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if !(2..=32).contains(&bytes.len()) {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

fn is_nonzero_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}

pub fn active_certifications_from_view(view: &TrustView, now_secs: i64) -> Vec<TrustCertification> {
    view.labels
        .iter()
        .filter(|g| {
            g.current
                && !g.lapsed
                && !g.voided
                && g.expires_at > now_secs
                && g.expires_at > 0
                && (g.expires_at as u64) <= MAX_SAFE_INTEGER
                && is_valid_receipt_label(&g.name)
                && is_nonzero_hex64(&g.evidence_hash)
        })
        .map(|g| TrustCertification {
            label: g.name.clone(),
            expires_at: g.expires_at as u64,
            evidence_hash: g.evidence_hash.clone(),
        })
        .collect()
}

/// Buyer label gate: re-reads provider labels at most every 30s (capped by grant expiry),
/// fails closed when required labels are configured, and never caches read failures.
pub struct TrustGate {
    reader: TrustReader,
    required: Vec<String>,
    state: Mutex<Option<TrustCacheEntry>>,
}

impl TrustGate {
    pub fn new(reader: TrustReader, required: Vec<String>) -> Self {
        Self::with_initial(reader, required, None)
    }

    pub fn with_initial(
        reader: TrustReader,
        required: Vec<String>,
        initial_view: Option<&TrustView>,
    ) -> Self {
        let initial_entry = initial_view.map(|view| {
            let now_secs = unix_now_secs();
            let (refusal, ttl) = Self::evaluate_view(view, &required, now_secs);
            TrustCacheEntry {
                expires_at: Instant::now() + ttl,
                refusal,
                certifications: active_certifications_from_view(view, now_secs),
            }
        });
        Self {
            reader,
            required,
            state: Mutex::new(initial_entry),
        }
    }

    fn evaluate_view(
        view: &TrustView,
        required: &[String],
        now_secs: i64,
    ) -> (Option<String>, Duration) {
        let min_active_rem = view
            .labels
            .iter()
            .filter(|l| l.current && !l.lapsed && !l.voided && l.expires_at > now_secs)
            .map(|l| l.expires_at.saturating_sub(now_secs))
            .min();
        let mut ttl = match min_active_rem {
            Some(rem) => TRUST_TTL.min(Duration::from_secs(rem.max(0) as u64)),
            None => TRUST_TTL,
        };
        if required.is_empty() {
            return (None, ttl);
        }
        let refusal = match check_labels(&view.labels, required, now_secs) {
            LabelCheckVerdict::Ok => None,
            LabelCheckVerdict::Unmet(unmet) => Some(
                unmet
                    .into_iter()
                    .map(|u| format!("{} ({})", u.label, u.reason))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        };
        if refusal.is_none() {
            if let Some(min_req_rem) = view
                .labels
                .iter()
                .filter(|l| {
                    l.current
                        && !l.voided
                        && l.expires_at > now_secs
                        && required.iter().any(|r| r == &l.name)
                })
                .map(|l| l.expires_at.saturating_sub(now_secs))
                .min()
            {
                ttl = ttl.min(Duration::from_secs(min_req_rem.max(0) as u64));
            }
        }
        (refusal, ttl)
    }

    pub async fn check(&self) -> Option<String> {
        if self.required.is_empty() {
            return None;
        }
        let mut guard = self.state.lock().await;
        if let Some(entry) = guard.as_ref() {
            if Instant::now() < entry.expires_at {
                return entry.refusal.clone();
            }
        }
        match (self.reader)().await {
            Ok(view) => {
                let now_secs = unix_now_secs();
                let (refusal, ttl) = Self::evaluate_view(&view, &self.required, now_secs);
                let certifications = active_certifications_from_view(&view, now_secs);
                *guard = Some(TrustCacheEntry {
                    expires_at: Instant::now() + ttl,
                    refusal: refusal.clone(),
                    certifications,
                });
                refusal
            }
            Err(_) => {
                *guard = None;
                Some("Provider labels could not be read".into())
            }
        }
    }

    pub async fn certifications(&self) -> Vec<TrustCertification> {
        let mut guard = self.state.lock().await;
        if let Some(entry) = guard.as_ref() {
            if Instant::now() < entry.expires_at {
                let now_secs = unix_now_secs().max(0) as u64;
                return entry
                    .certifications
                    .iter()
                    .filter(|c| c.expires_at > now_secs)
                    .cloned()
                    .collect();
            }
        }
        match (self.reader)().await {
            Ok(view) => {
                let now_secs = unix_now_secs();
                let (refusal, ttl) = Self::evaluate_view(&view, &self.required, now_secs);
                let certifications = active_certifications_from_view(&view, now_secs);
                *guard = Some(TrustCacheEntry {
                    expires_at: Instant::now() + ttl,
                    refusal,
                    certifications: certifications.clone(),
                });
                certifications
            }
            Err(_) => {
                if self.required.is_empty() {
                    let now_secs = unix_now_secs().max(0) as u64;
                    guard
                        .as_ref()
                        .map(|e| {
                            e.certifications
                                .iter()
                                .filter(|c| c.expires_at > now_secs)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    *guard = None;
                    Vec::new()
                }
            }
        }
    }
}

pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use untethered_protocol::LabelGrantView;

    #[tokio::test]
    async fn trust_gate_caches_valid_verdict_and_fails_closed_without_caching_errors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let reader: TrustReader = Arc::new(move || {
            let c = c.clone();
            Box::pin(async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    return Err("rpc down".into());
                }
                Ok(TrustView {
                    curator_appointed: true,
                    labels: vec![LabelGrantView {
                        name: "soc2".into(),
                        id: 0,
                        expires_at: unix_now_secs() + 3600,
                        current: true,
                        lapsed: false,
                        voided: false,
                        evidence_hash: String::new(),
                        granted_at: 0,
                        granted_by: String::new(),
                    }],
                })
            })
        });
        let gate = TrustGate::new(reader, vec!["soc2".into()]);
        assert_eq!(
            gate.check().await,
            Some("Provider labels could not be read".into())
        );
        assert_eq!(gate.check().await, None);
        // Second valid check hits 30s cache.
        assert_eq!(gate.check().await, None);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn trust_gate_certifications_filters_expired_cached_entries_on_rpc_failure() {
        let now = unix_now_secs();
        let initial = TrustView {
            curator_appointed: true,
            labels: vec![
                LabelGrantView {
                    name: "expired-cached".into(),
                    id: 0,
                    expires_at: now + 3600,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "aa".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
                LabelGrantView {
                    name: "still-valid".into(),
                    id: 1,
                    expires_at: now + 7200,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "bb".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
            ],
        };
        let reader: TrustReader = Arc::new(|| Box::pin(async { Err("rpc down".into()) }));
        let gate = TrustGate::with_initial(reader, Vec::new(), Some(&initial));
        {
            let mut guard = gate.state.lock().await;
            let entry = guard.as_mut().expect("initial cache entry");
            entry.expires_at = Instant::now() - Duration::from_secs(1);
            entry.certifications[0].expires_at = (now - 5).max(0) as u64;
        }
        let certs = gate.certifications().await;
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].label, "still-valid");
    }

    #[test]
    fn active_certifications_from_view_filters_expires_at_above_max_safe_integer() {
        use untethered_protocol::receipt::{
            validate_trust_receipt_v1, TrustPayment, TrustPaymentMode, TrustPrivacy,
            TrustReceiptV1, TrustRegistry, TrustRetention, TRUST_RECEIPT_SCHEMA_V1,
        };

        let now = 1_796_000_000i64;
        let view = TrustView {
            curator_appointed: true,
            labels: vec![
                LabelGrantView {
                    name: "too-large-i64-max".into(),
                    id: 0,
                    expires_at: i64::MAX,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "aa".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
                LabelGrantView {
                    name: "too-large-safe-plus-one".into(),
                    id: 1,
                    expires_at: (MAX_SAFE_INTEGER + 1) as i64,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "bb".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
                LabelGrantView {
                    name: "at-max-safe".into(),
                    id: 2,
                    expires_at: MAX_SAFE_INTEGER as i64,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "cc".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
                LabelGrantView {
                    name: "valid-grant".into(),
                    id: 3,
                    expires_at: now + 3600,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "dd".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
            ],
        };

        let certifications = active_certifications_from_view(&view, now);
        assert_eq!(certifications.len(), 2);
        assert_eq!(certifications[0].label, "at-max-safe");
        assert_eq!(certifications[0].expires_at, MAX_SAFE_INTEGER);
        assert_eq!(certifications[1].label, "valid-grant");
        assert_eq!(certifications[1].expires_at, (now + 3600) as u64);

        let receipt = TrustReceiptV1 {
            schema: TRUST_RECEIPT_SCHEMA_V1.into(),
            timestamp_bucket: Some("2026-11-30T17:45:00Z".into()),
            privacy: TrustPrivacy::Zde {
                policy_hash: "11".repeat(32),
                tls_peer_key_sha256: None,
            },
            registry: TrustRegistry {
                network: "devnet".into(),
                program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP".into(),
                provider: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP".into(),
                manifest_hash: "22".repeat(32),
                evidence_hash: "33".repeat(32),
                certifications,
            },
            retention: TrustRetention {
                prompt_stored: false,
                response_stored: false,
                cache_retained_tokens: 0,
                zdr_canary_image_digest: None,
            },
            payment: TrustPayment {
                mode: TrustPaymentMode::DirectChannel,
                cost_units: "100".into(),
                content_sent_to_billing: false,
            },
        };
        assert!(validate_trust_receipt_v1(&receipt).is_ok());
    }

    #[tokio::test]
    async fn trust_gate_certifications_drops_expired_non_required_grant_within_required_window() {
        let now = unix_now_secs();
        let view = TrustView {
            curator_appointed: true,
            labels: vec![
                LabelGrantView {
                    name: "soc2".into(),
                    id: 0,
                    expires_at: now + 3600,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "aa".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
                LabelGrantView {
                    name: "hipaa".into(),
                    id: 1,
                    expires_at: now + 1,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "bb".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
            ],
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let view_clone = view.clone();
        let reader: TrustReader = Arc::new(move || {
            let calls_clone = calls_clone.clone();
            let view_clone = view_clone.clone();
            Box::pin(async move {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                Ok(view_clone)
            })
        });
        let gate = TrustGate::with_initial(reader, vec!["soc2".into()], Some(&view));

        tokio::time::sleep(Duration::from_millis(2100)).await;
        let certs = gate.certifications().await;
        let labels: Vec<&str> = certs.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["soc2"]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn trust_gate_certifications_filters_expired_entries_on_warm_cache_hit() {
        let now = unix_now_secs();
        let initial = TrustView {
            curator_appointed: true,
            labels: vec![
                LabelGrantView {
                    name: "soc2".into(),
                    id: 0,
                    expires_at: now + 3600,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "aa".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
                LabelGrantView {
                    name: "hipaa".into(),
                    id: 1,
                    expires_at: now + 3600,
                    current: true,
                    lapsed: false,
                    voided: false,
                    evidence_hash: "bb".repeat(32),
                    granted_at: 0,
                    granted_by: String::new(),
                },
            ],
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let reader: TrustReader = Arc::new(move || {
            let calls_clone = calls_clone.clone();
            Box::pin(async move {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                Err("should not be called on warm cache hit".into())
            })
        });
        let gate = TrustGate::with_initial(reader, vec!["soc2".into()], Some(&initial));
        {
            let mut guard = gate.state.lock().await;
            let entry = guard.as_mut().expect("initial cache entry");
            entry.expires_at = Instant::now() + Duration::from_secs(20);
            entry.certifications[1].expires_at = now.max(0) as u64;
        }
        let certs = gate.certifications().await;
        let labels: Vec<&str> = certs.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["soc2"]);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
