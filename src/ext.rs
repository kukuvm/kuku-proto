//! Forward-compatible, security-bounded extension containers and two-stage wire envelope
//! inspection for KuKu Remote Protocol (`KRP`, `docs/08` & `docs/14`).
//!
//! Security Guarantees (Seven Red-Lines):
//! 1. **Streaming Deserialization Quotas (Anti-OOM / Anti-JSON-Bomb)**:
//!    [`KrpExtBag`] and [`KrpExtPayload`] count depth (`<= 6`), map keys (`<= 64`), array items
//!    (`<= 128`), and cumulative byte budget (`<= 16 KiB` for real-time signaling, `<= 4 KiB` for
//!    directory storage) *during* serde deserialization before allocating unbounded ASTs.
//! 2. **Prototype-Pollution Hard Rejection**:
//!    `"__proto__"`, `"constructor"`, and `"prototype"` are rejected at every nesting depth.
//! 3. **Server-Authoritative Field Anti-Shadowing**:
//!    Reserved routing, identity, billing, and cryptographic keys (`device_id`, `user_id`,
//!    `observed_wan_ip`, `from_device_id`, `policy`, `signature_hex`, etc.) are automatically
//!    stripped from flattened extension bags while still charging their byte cost against the
//!    caller's DoS budget.
//! 4. **Poison-Pill-Proof Collection Deserialization**:
//!    [`deserialize_lossy_vec`] skips individual unrecognized enum elements (e.g. a future
//!    `VideoFrameCodec`) instead of failing deserialization of an entire device directory.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

/// Extension protocol capability revision advertised by upgraded clients on `/v1/signal`.
pub const KRP_EXT_PROTO_VERSION: u8 = 1;
/// Optional server-injected host safety warning payload carried inside `RelayOpen` / `PunchHoleOffer`.
pub const EXT_KEY_SESSION_SAFETY_NOTICE: &str = "_safety_notice";

/// Maximum top-level or nested keys allowed in a single extension JSON object.
pub const MAX_EXT_KEYS_PER_MAP: usize = 64;
/// Maximum elements allowed in a single extension JSON array.
pub const MAX_EXT_ARRAY_LEN: usize = 128;
/// Maximum byte length of an extension JSON object key.
pub const MAX_EXT_KEY_LEN: usize = 64;
/// Maximum nesting depth allowed inside any [`KrpExtBag`] or [`KrpExtPayload`].
pub const MAX_EXT_DEPTH: usize = 6;
/// Maximum cumulative byte budget for real-time signaling / RPC extension envelopes (`16 KiB`).
pub const MAX_SIGNAL_EXT_BYTES: usize = 16 * 1024;
/// Maximum cumulative byte budget for persisted / directory-broadcast extension bags (`4 KiB`).
pub const MAX_DIRECTORY_EXT_BYTES: usize = 4 * 1024;
/// Maximum semantic schema identifier length on `KrpExtension` envelopes.
pub const MAX_EXT_SCHEMA_LEN: usize = 96;
/// Maximum dynamic substream lanes allowed per root relay `session_id` (anti-ticket-amplification).
pub const MAX_RELAY_SUBSTREAMS_PER_SESSION: usize = 32;
/// Maximum character length of a dynamic relay substream lane suffix (`{sid}__{tag}`).
pub const MAX_RELAY_SUBSTREAM_TAG_LEN: usize = 32;

/// Returns `true` if `key` is a JavaScript prototype-pollution vector that must be rejected at
/// every nesting level.
#[inline]
pub fn is_forbidden_prototype_key(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

/// Returns `true` if `key` is a server-authoritative identity, routing, quota, or signature field
/// that untrusted peers must never shadow or inject via `#[serde(flatten)]` extension bags.
pub fn is_reserved_server_ext_key(key: &str) -> bool {
    matches!(
        key,
        "device_id"
            | "user_id"
            | "owner_user_id"
            | "from_device_id"
            | "target_device_id"
            | "observed_wan_ip"
            | "observed_ip"
            | "online"
            | "last_seen_ms"
            | "policy"
            | "quota_exhausted"
            | "granted_limit_bytes"
            | "relay_cert"
            | "relay_node_cert"
            | "official_verified"
            | "signature_hex"
            | "release_signature_hex"
            | "is_blind_canary"
            | "verified"
            | "type"
            | "payload"
            | "method"
            | "params"
            | "event"
            | "data"
            | "req_id"
            | "role"
            | "token"
            | "access_token"
            | "host_token"
            | "controller_token"
    )
}

/// Validates a map key inside an extension object: non-empty, `<= 64` bytes, no control chars,
/// and not a prototype-pollution vector.
pub fn validate_ext_map_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_EXT_KEY_LEN {
        return Err(format!(
            "extension key length out of bounds (1..={MAX_EXT_KEY_LEN})"
        ));
    }
    if is_forbidden_prototype_key(key) {
        return Err(format!("forbidden prototype key '{key}' in KRP extension"));
    }
    if key.chars().any(|c| c.is_control()) {
        return Err("control characters forbidden in KRP extension key".into());
    }
    Ok(())
}

/// Validates a semantic extension schema identifier (e.g. `"krp.quic.offer.v1"`).
pub fn is_valid_ext_schema(schema: &str) -> bool {
    let trimmed = schema.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_EXT_SCHEMA_LEN
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

/// Validates a dynamic relay substream lane suffix (`{base_sid}__{lane_tag}`).
///
/// Allowed: `1..=32` lowercase/uppercase ASCII alphanumeric, `_`, or `-`, without embedded `__`.
pub fn is_valid_relay_substream_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= MAX_RELAY_SUBSTREAM_TAG_LEN
        && !tag.contains("__")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[inline]
fn charge_budget<E: de::Error>(remaining: &mut usize, cost: usize) -> Result<(), E> {
    if cost > *remaining {
        return Err(E::custom(
            "KRP extension payload exceeds maximum allowed byte budget",
        ));
    }
    *remaining -= cost;
    Ok(())
}

/// Recursive streaming deserializer seed enforcing depth, key count, array size, and byte budget
/// without buffering unbounded `serde_json::Value` trees first.
struct BoundedValueSeed<'a> {
    depth: usize,
    remaining_bytes: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_EXT_DEPTH {
            return Err(de::Error::custom(format!(
                "KRP extension nesting exceeds maximum depth ({MAX_EXT_DEPTH})"
            )));
        }
        deserializer.deserialize_any(BoundedValueVisitor {
            depth: self.depth,
            remaining_bytes: self.remaining_bytes,
        })
    }
}

struct BoundedValueVisitor<'a> {
    depth: usize,
    remaining_bytes: &'a mut usize,
}

impl<'de> Visitor<'de> for BoundedValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded KRP extension JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, 5)?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, 8)?;
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, 8)?;
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, 8)?;
        Ok(serde_json::Number::from_f64(v)
            .map(Value::Number)
            .unwrap_or(Value::Null))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, v.len().saturating_add(2))?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, v.len().saturating_add(2))?;
        Ok(Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, 4)?;
        Ok(Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        charge_budget(self.remaining_bytes, 4)?;
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        BoundedValueSeed {
            depth: self.depth,
            remaining_bytes: self.remaining_bytes,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= MAX_EXT_DEPTH {
            return Err(de::Error::custom(format!(
                "KRP extension array exceeds maximum nesting depth ({MAX_EXT_DEPTH})"
            )));
        }
        charge_budget(self.remaining_bytes, 2)?;
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(BoundedValueSeed {
            depth: self.depth + 1,
            remaining_bytes: self.remaining_bytes,
        })? {
            if items.len() >= MAX_EXT_ARRAY_LEN {
                return Err(de::Error::custom(format!(
                    "KRP extension array exceeds maximum length ({MAX_EXT_ARRAY_LEN})"
                )));
            }
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= MAX_EXT_DEPTH {
            return Err(de::Error::custom(format!(
                "KRP extension object exceeds maximum nesting depth ({MAX_EXT_DEPTH})"
            )));
        }
        charge_budget(self.remaining_bytes, 2)?;
        let mut obj = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            validate_ext_map_key(&key).map_err(de::Error::custom)?;
            if obj.len() >= MAX_EXT_KEYS_PER_MAP {
                return Err(de::Error::custom(format!(
                    "KRP extension object exceeds maximum key count ({MAX_EXT_KEYS_PER_MAP})"
                )));
            }
            charge_budget(self.remaining_bytes, key.len().saturating_add(3))?;
            let val = map.next_value_seed(BoundedValueSeed {
                depth: self.depth + 1,
                remaining_bytes: self.remaining_bytes,
            })?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

/// Validates an already-constructed [`serde_json::Value`] against KRP extension depth, key, and
/// byte-budget limits.
pub fn validate_ext_value_bounds(val: &Value, max_bytes: usize) -> Result<(), String> {
    #[inline]
    fn take_bytes(rem: &mut usize, n: usize) -> Result<(), String> {
        if n > *rem {
            return Err("KRP extension payload exceeds maximum allowed byte budget".into());
        }
        *rem -= n;
        Ok(())
    }

    fn walk(v: &Value, depth: usize, rem: &mut usize) -> Result<(), String> {
        if depth > MAX_EXT_DEPTH {
            return Err(format!(
                "KRP extension nesting exceeds maximum depth ({MAX_EXT_DEPTH})"
            ));
        }
        match v {
            Value::Null => take_bytes(rem, 4),
            Value::Bool(_) => take_bytes(rem, 5),
            Value::Number(_) => take_bytes(rem, 8),
            Value::String(s) => take_bytes(rem, s.len().saturating_add(2)),
            Value::Array(arr) => {
                if arr.len() > MAX_EXT_ARRAY_LEN {
                    return Err(format!(
                        "KRP extension array exceeds maximum length ({MAX_EXT_ARRAY_LEN})"
                    ));
                }
                take_bytes(rem, 2)?;
                for item in arr {
                    walk(item, depth + 1, rem)?;
                }
                Ok(())
            }
            Value::Object(map) => {
                if map.len() > MAX_EXT_KEYS_PER_MAP {
                    return Err(format!(
                        "KRP extension object exceeds maximum key count ({MAX_EXT_KEYS_PER_MAP})"
                    ));
                }
                take_bytes(rem, 2)?;
                for (k, child) in map {
                    validate_ext_map_key(k)?;
                    take_bytes(rem, k.len().saturating_add(3))?;
                    walk(child, depth + 1, rem)?;
                }
                Ok(())
            }
        }
    }
    let mut rem = max_bytes;
    walk(val, 0, &mut rem)
}

/// Security-bounded catch-all extension map attached via `#[serde(default, flatten)]` on KRP DTOs
/// so Official Cloud (`KuKu Cloud`) and Relays (`kuku-relay`) losslessly preserve future KRP
/// structures and fields without upgrading server binaries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KrpExtBag(BTreeMap<String, Value>);

impl KrpExtBag {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }

    #[inline]
    pub fn as_map(&self) -> &BTreeMap<String, Value> {
        &self.0
    }

    pub fn remove(&mut self, key: &str) -> Option<Value> {
        self.0.remove(key)
    }

    /// Inserts a validated extension field, rejecting prototype-pollution keys, reserved
    /// server-authoritative field names, or values exceeding [`MAX_SIGNAL_EXT_BYTES`].
    pub fn insert_checked(&mut self, key: impl Into<String>, value: Value) -> Result<(), String> {
        let key = key.into();
        validate_ext_map_key(&key)?;
        if is_reserved_server_ext_key(&key) {
            return Err(format!(
                "key '{key}' is reserved and cannot be stored in KrpExtBag"
            ));
        }
        if !self.0.contains_key(&key) && self.0.len() >= MAX_EXT_KEYS_PER_MAP {
            return Err(format!(
                "KrpExtBag exceeds maximum key count ({MAX_EXT_KEYS_PER_MAP})"
            ));
        }
        validate_ext_value_bounds(&value, MAX_SIGNAL_EXT_BYTES)?;
        let mut candidate = self.0.clone();
        candidate.insert(key, value);
        let as_obj = Value::Object(candidate.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        validate_ext_value_bounds(&as_obj, MAX_SIGNAL_EXT_BYTES)?;
        self.0 = candidate;
        Ok(())
    }

    /// Verifies that this extension bag fits within [`MAX_DIRECTORY_EXT_BYTES`] (`4 KiB`) before
    /// persisting or broadcasting inside multi-peer device directories.
    pub fn validate_directory_budget(&self) -> Result<(), String> {
        if self.0.is_empty() {
            return Ok(());
        }
        let as_obj = Value::Object(self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        validate_ext_value_bounds(&as_obj, MAX_DIRECTORY_EXT_BYTES)
    }

    /// Enforces [`MAX_DIRECTORY_EXT_BYTES`] (`4 KiB`) in-place; if oversized, clears untrusted
    /// bulk extension entries rather than poisoning device registration.
    pub fn clamp_to_directory_budget(&mut self) {
        if self.validate_directory_budget().is_err() {
            self.0.clear();
        }
    }
}

impl Serialize for KrpExtBag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            if !is_reserved_server_ext_key(k) && !is_forbidden_prototype_key(k) {
                map.serialize_entry(k, v)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for KrpExtBag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ExtBagVisitor;

        impl<'de> Visitor<'de> for ExtBagVisitor {
            type Value = KrpExtBag;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded map of forward-compatible KRP extension fields")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut remaining_bytes = MAX_SIGNAL_EXT_BYTES;
                let mut out = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    validate_ext_map_key(&key).map_err(de::Error::custom)?;
                    charge_budget(&mut remaining_bytes, key.len().saturating_add(3))?;
                    // Always deserialize value through BoundedValueSeed so discarded reserved keys
                    // still charge their full byte/depth budget against DoS limits.
                    let val = map.next_value_seed(BoundedValueSeed {
                        depth: 1,
                        remaining_bytes: &mut remaining_bytes,
                    })?;
                    if is_reserved_server_ext_key(&key) {
                        continue;
                    }
                    if out.len() >= MAX_EXT_KEYS_PER_MAP {
                        return Err(de::Error::custom(format!(
                            "KRP extension bag exceeds maximum key count ({MAX_EXT_KEYS_PER_MAP})"
                        )));
                    }
                    out.insert(key, val);
                }
                Ok(KrpExtBag(out))
            }
        }

        deserializer.deserialize_map(ExtBagVisitor)
    }
}

/// Security-bounded JSON payload carried inside universal `KrpExtension` envelopes across
/// `/v1/signal`, `/v1/self-hosted/signal`, and E2EE `ch-rpc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KrpExtPayload(Value);

impl Default for KrpExtPayload {
    fn default() -> Self {
        Self(Value::Object(serde_json::Map::new()))
    }
}

impl KrpExtPayload {
    pub fn try_new(value: Value) -> Result<Self, String> {
        validate_ext_value_bounds(&value, MAX_SIGNAL_EXT_BYTES)?;
        Ok(Self(value))
    }

    #[inline]
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    #[inline]
    pub fn into_value(self) -> Value {
        self.0
    }
}

impl Serialize for KrpExtPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KrpExtPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut remaining_bytes = MAX_SIGNAL_EXT_BYTES;
        let val = BoundedValueSeed {
            depth: 0,
            remaining_bytes: &mut remaining_bytes,
        }
        .deserialize(deserializer)?;
        Ok(Self(val))
    }
}

/// Deserializes a `Vec<T>` resiliently: elements that fail `T::deserialize` (for instance, a
/// future `VideoFrameCodec` or unrecognized enum variant advertised by a newer peer) are skipped
/// individually instead of poison-pilling the entire list.
///
/// Structural/syntax JSON errors or excessively large elements (`> 64 KiB` per item) still fail
/// immediately to preserve DoS safety.
pub fn deserialize_lossy_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: for<'a> Deserialize<'a>,
{
    struct LossyVecVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T> Visitor<'de> for LossyVecVisitor<T>
    where
        T: for<'a> Deserialize<'a>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON array with forward-compatible element skipping")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = Vec::new();
            while let Some(raw_val) = seq.next_element::<Value>()? {
                if let Ok(parsed) = T::deserialize(raw_val) {
                    out.push(parsed);
                }
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(LossyVecVisitor(std::marker::PhantomData))
}

/// Lightweight header summary extracted from an unrecognized tagged JSON envelope (`SignalEnvelope`,
/// `SelfHostedSignalEnvelope`, `KrpRpcRequest`, or `KrpRpcMessage`) so servers, relays, and clients
/// can return deterministic `unsupported_extension` errors with the caller's `req_id` / `session_id`
/// instead of silently dropping frames and causing 10-second timeouts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnrecognizedEnvelopeProbe {
    pub tag: String,
    pub req_id: Option<u64>,
    pub session_id: Option<String>,
    pub target_device_id: Option<String>,
    pub must_understand: bool,
}

/// Probes raw JSON text (`<= 64 KiB`) when typed enum deserialization fails, extracting the
/// outer tag (`type` / `method` / `event`), optional `req_id`, `session_id`, `target_device_id`,
/// and `must_understand` flag.
pub fn inspect_unrecognized_tagged_json(raw_json: &str) -> Option<UnrecognizedEnvelopeProbe> {
    if raw_json.len() > 64 * 1024 {
        return None;
    }
    #[derive(Deserialize)]
    struct RawProbePayload {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        target_device_id: Option<String>,
        #[serde(default)]
        must_understand: Option<bool>,
    }

    #[derive(Deserialize)]
    struct RawProbeOuter {
        #[serde(default, rename = "type")]
        kind_type: Option<String>,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        event: Option<String>,
        #[serde(default)]
        req_id: Option<u64>,
        #[serde(default)]
        payload: Option<RawProbePayload>,
        #[serde(default)]
        params: Option<RawProbePayload>,
        #[serde(default)]
        data: Option<RawProbePayload>,
        #[serde(default)]
        must_understand: Option<bool>,
    }

    let parsed: RawProbeOuter = serde_json::from_str(raw_json).ok()?;
    let tag = parsed
        .kind_type
        .or(parsed.method)
        .or(parsed.event)?
        .trim()
        .chars()
        .take(MAX_EXT_SCHEMA_LEN)
        .collect::<String>();
    if tag.is_empty() {
        return None;
    }
    let inner = parsed.payload.or(parsed.params).or(parsed.data);
    let session_id = inner
        .as_ref()
        .and_then(|p| p.session_id.clone())
        .map(|s| s.chars().take(128).collect());
    let target_device_id = inner
        .as_ref()
        .and_then(|p| p.target_device_id.clone())
        .map(|s| s.chars().take(128).collect());
    let inner_must = inner.as_ref().and_then(|p| p.must_understand);
    let must_understand = parsed
        .must_understand
        .or(inner_must)
        .unwrap_or(parsed.req_id.is_some());

    Some(UnrecognizedEnvelopeProbe {
        tag,
        req_id: parsed.req_id,
        session_id,
        target_device_id,
        must_understand,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ext_bag_preserves_unknown_nested_structs_and_strips_reserved_keys() {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        struct SampleDto {
            pub device_id: String,
            #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
            pub ext: KrpExtBag,
        }

        let incoming = json!({
            "device_id": "dev-real",
            "observed_wan_ip": "198.51.100.99",
            "user_id": "spoofed-user",
            "policy": { "hack": true },
            "future_quic_offer": {
                "alpn": "krp-v2",
                "port": 17599,
                "cert_sha256": "abcdef0123456789"
            },
            "hdr10_supported": true
        });

        let dto: SampleDto = serde_json::from_value(incoming).expect("valid extensible DTO");
        assert_eq!(dto.device_id, "dev-real");
        // Reserved server-authoritative fields are stripped from `ext`
        assert!(dto.ext.get("observed_wan_ip").is_none());
        assert!(dto.ext.get("user_id").is_none());
        assert!(dto.ext.get("policy").is_none());
        // Legitimate new KRP nested struct & flag survive intact
        assert_eq!(dto.ext.get("hdr10_supported"), Some(&json!(true)));
        assert_eq!(
            dto.ext.get("future_quic_offer"),
            Some(&json!({
                "alpn": "krp-v2",
                "port": 17599,
                "cert_sha256": "abcdef0123456789"
            }))
        );

        let reserialized = serde_json::to_value(&dto).expect("reserialize");
        assert_eq!(reserialized["future_quic_offer"]["port"], json!(17599));
        assert!(reserialized.get("observed_wan_ip").is_none());
    }

    #[test]
    fn ext_bag_rejects_prototype_pollution_deep_nesting_and_oversize_bombs() {
        // 1. Prototype pollution at nested depth
        let proto_attack = json!({
            "nested": {
                "__proto__": { "admin": true }
            }
        });
        assert!(serde_json::from_value::<KrpExtPayload>(proto_attack).is_err());

        // 2. Excess nesting depth (> MAX_EXT_DEPTH = 6)
        let deep = json!({"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h": 1}}}}}}}});
        assert!(serde_json::from_value::<KrpExtPayload>(deep).is_err());

        // 3. Oversize byte budget (> 16 KiB)
        let huge_str = "X".repeat(MAX_SIGNAL_EXT_BYTES + 128);
        let bomb = json!({ "blob": huge_str });
        assert!(serde_json::from_value::<KrpExtPayload>(bomb).is_err());
    }

    #[test]
    fn lossy_vec_skips_unknown_future_enum_without_poison_pilling_list() {
        #[derive(Debug, PartialEq, Eq, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum KnownCodec {
            H264AnnexB,
            HevcAnnexB,
        }

        #[derive(Debug, Deserialize)]
        struct Caps {
            #[serde(deserialize_with = "deserialize_lossy_vec")]
            codecs: Vec<KnownCodec>,
        }

        let parsed: Caps = serde_json::from_value(json!({
            "codecs": ["hevc_annex_b", "av1_annex_b", "vvc_future_2028", "h264_annex_b"]
        }))
        .expect("future codecs must not break older peers");
        assert_eq!(
            parsed.codecs,
            vec![KnownCodec::HevcAnnexB, KnownCodec::H264AnnexB]
        );
    }

    #[test]
    fn inspect_unrecognized_tagged_json_extracts_routing_and_req_id() {
        let probe = inspect_unrecognized_tagged_json(
            r#"{"type":"ice_trickle_v3","payload":{"target_device_id":"dev-2","session_id":"s-1","must_understand":true}}"#,
        )
        .expect("probe signal");
        assert_eq!(probe.tag, "ice_trickle_v3");
        assert_eq!(probe.target_device_id.as_deref(), Some("dev-2"));
        assert_eq!(probe.session_id.as_deref(), Some("s-1"));
        assert!(probe.must_understand);

        let rpc_probe = inspect_unrecognized_tagged_json(
            r#"{"event":"quantum_stream_ready","req_id":99,"data":{"ok":true}}"#,
        )
        .expect("probe rpc reply");
        assert_eq!(rpc_probe.tag, "quantum_stream_ready");
        assert_eq!(rpc_probe.req_id, Some(99));
        assert!(rpc_probe.must_understand);
    }
}
