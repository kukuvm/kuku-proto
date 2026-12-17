//! RFC 9449 Device-Bound Session Proof-of-Possession (`DPoP`) and monotonic server clock
//! calibration (`ServerClockOffset`).
//!
//! Protects persisted `cloud_session.json` Bearer credentials against cross-machine token theft
//! (Infostealer replay) while tolerating skewed local CMOS/OS clocks without adding external crate
//! or OpenSSL dependencies.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::DateTime;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// HTTP request header carrying per-request RFC 9449-style Proof-of-Possession token.
pub const HEADER_SESSION_DPOP: &str = "x-kuku-dpop";
/// HTTP request header carrying initial or refreshed device session key binding metadata.
pub const HEADER_SESSION_BIND: &str = "x-kuku-session-bind";
/// HTTP request header carrying one-way SHA-256 hardware/device environment fingerprint (`hfp1_<48hex>`).
pub const HEADER_DEVICE_FP: &str = "x-kuku-device-fp";
/// Fallback `KrpExtBag` key carrying `HEADER_SESSION_DPOP` when corporate proxies strip custom headers.
pub const EXT_KEY_SESSION_DPOP: &str = "_dpop";
/// Fallback `KrpExtBag` key carrying `HEADER_SESSION_BIND` over WebSocket signaling or stripped-header proxies.
pub const EXT_KEY_SESSION_BIND: &str = "_sbind";
/// Fallback WebSocket Upgrade URL query parameter carrying `HEADER_SESSION_DPOP`.
pub const QUERY_KEY_SESSION_DPOP: &str = "dpop";

/// Maximum accepted wire byte length of a `SessionDpopProof` compact token.
pub const MAX_DPOP_TOKEN_BYTES: usize = 1024;
/// Maximum accepted encoded header / extension byte length of a `SessionKeyBindEnvelope`.
pub const MAX_SESSION_BIND_BYTES: usize = 12 * 1024;
/// Default clock-skew acceptance window (`±120,000 ms`) applied after monotonic server clock calibration.
pub const DEFAULT_DPOP_MAX_SKEW_MS: u64 = 120_000;

/// Supported asymmetric device session key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionKeyAlg {
    /// Pure-Rust Ed25519 (`32-byte` verifying key, `64-byte` signature).
    #[serde(rename = "EdDSA", alias = "ed25519")]
    EdDsa,
    /// NIST P-256 / `secp256r1` (`ES256`, hardware KeyStore / Secure Enclave / HUKS / WebCrypto).
    #[serde(rename = "ES256", alias = "es256")]
    Es256,
}

impl SessionKeyAlg {
    #[inline]
    pub const fn as_wire_tag(self) -> &'static str {
        match self {
            Self::EdDsa => "ed25519",
            Self::Es256 => "es256",
        }
    }

    pub fn from_wire_tag(tag: &str) -> Option<Self> {
        match tag.trim() {
            "ed25519" | "EdDSA" => Some(Self::EdDsa),
            "es256" | "ES256" => Some(Self::Es256),
            _ => None,
        }
    }
}

/// Encodes `bytes` as URL-safe Base64 without trailing `=` padding (RFC 4648 §5).
pub fn base64url_encode_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

/// Decodes URL-safe Base64 (with or without `=` padding) into raw bytes.
pub fn base64url_decode_nopad(input: &str) -> Option<Vec<u8>> {
    #[inline]
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    }

    let clean = input.trim().trim_end_matches('=').as_bytes();
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= clean.len() {
        let a = val(clean[i])?;
        let b = val(clean[i + 1])?;
        let c = val(clean[i + 2])?;
        let d = val(clean[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    let rem = clean.len() - i;
    if rem == 2 {
        let a = val(clean[i])?;
        let b = val(clean[i + 1])?;
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = val(clean[i])?;
        let b = val(clean[i + 1])?;
        let c = val(clean[i + 2])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }
    Some(out)
}

/// Computes a deterministic 32-char URL-safe Base64 (`192-bit`) public-key thumbprint (`jkt`).
pub fn compute_session_jkt(alg: SessionKeyAlg, pubkey_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"kuku-jkt-v1:");
    hasher.update(alg.as_wire_tag().as_bytes());
    hasher.update(b":");
    hasher.update(pubkey_bytes);
    let digest = hasher.finalize();
    base64url_encode_nopad(&digest[..24])
}

/// Computes the 16-hex-char access token hash (`ath`) bound inside a DPoP proof, or `""` when unauthenticated.
pub fn compute_access_token_hash16(access_token: Option<&str>) -> String {
    let Some(tok) = access_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let digest = Sha256::digest(tok.as_bytes());
    crate::hex_encode(&digest[..8])
}

/// Lock-free server clock offset calibrator (`server_epoch_ms - local_system_epoch_ms`).
pub struct ServerClockOffset {
    offset_ms: AtomicI64,
    calibrated: AtomicBool,
}

impl ServerClockOffset {
    pub const fn new() -> Self {
        Self {
            offset_ms: AtomicI64::new(0),
            calibrated: AtomicBool::new(false),
        }
    }

    pub fn local_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Updates the offset using an authoritative `server_epoch_ms` and `local_epoch_ms` sample.
    pub fn record_sample(&self, server_epoch_ms: u64, local_epoch_ms: u64) {
        if server_epoch_ms < 1_700_000_000_000 {
            return;
        }
        let delta = (server_epoch_ms as i128) - (local_epoch_ms as i128);
        let clamped = delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        self.offset_ms.store(clamped, Ordering::Release);
        self.calibrated.store(true, Ordering::Release);
    }

    pub fn calibrate_from_epoch_ms(&self, server_epoch_ms: u64) {
        self.record_sample(server_epoch_ms, Self::local_epoch_ms());
    }

    /// Parses an HTTP `Date` header (RFC 7231 / RFC 2822) and updates the clock offset.
    pub fn calibrate_from_http_date(&self, http_date: &str) -> Option<u64> {
        let server_ms = parse_http_date_epoch_ms(http_date)?;
        self.calibrate_from_epoch_ms(server_ms);
        Some(server_ms)
    }

    pub fn offset_ms(&self) -> i64 {
        self.offset_ms.load(Ordering::Acquire)
    }

    pub fn is_calibrated(&self) -> bool {
        self.calibrated.load(Ordering::Acquire)
    }

    pub fn estimated_server_now_ms(&self) -> u64 {
        let local = Self::local_epoch_ms() as i128;
        let off = self.offset_ms() as i128;
        (local + off).max(0) as u64
    }
}

impl Default for ServerClockOffset {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_SERVER_CLOCK_OFFSET: ServerClockOffset = ServerClockOffset::new();

/// Parses an RFC 7231 / RFC 2822 HTTP `Date` string into Unix epoch milliseconds.
pub fn parse_http_date_epoch_ms(http_date: &str) -> Option<u64> {
    let trimmed = http_date.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        let ms = dt.timestamp_millis();
        if ms > 0 {
            return Some(ms as u64);
        }
    }
    if let Some(without_gmt) = trimmed.strip_suffix(" GMT") {
        let with_offset = format!("{without_gmt} +0000");
        if let Ok(dt) = DateTime::parse_from_rfc2822(&with_offset) {
            let ms = dt.timestamp_millis();
            if ms > 0 {
                return Some(ms as u64);
            }
        }
    }
    None
}

pub fn calibrate_server_clock_from_epoch_ms(server_epoch_ms: u64) {
    GLOBAL_SERVER_CLOCK_OFFSET.calibrate_from_epoch_ms(server_epoch_ms);
}

pub fn calibrate_server_clock_from_http_date(http_date: &str) -> Option<u64> {
    GLOBAL_SERVER_CLOCK_OFFSET.calibrate_from_http_date(http_date)
}

pub fn estimated_server_now_ms() -> u64 {
    GLOBAL_SERVER_CLOCK_OFFSET.estimated_server_now_ms()
}

pub fn current_server_clock_offset_ms() -> i64 {
    GLOBAL_SERVER_CLOCK_OFFSET.offset_ms()
}

pub fn is_server_clock_calibrated() -> bool {
    GLOBAL_SERVER_CLOCK_OFFSET.is_calibrated()
}

/// Canonical ASCII transcript signed by a device session key for each DPoP proof.
pub fn canonical_dpop_signing_input(
    alg: SessionKeyAlg,
    method: &str,
    target: &str,
    iat_ms: u64,
    jti: &str,
    access_token: Option<&str>,
) -> String {
    let ath = compute_access_token_hash16(access_token);
    format!(
        "kuku-dpop-v1:{}:{}:{}:{}:{}:{}",
        alg.as_wire_tag(),
        method.trim().to_ascii_uppercase(),
        target.trim(),
        iat_ms,
        jti.trim(),
        ath
    )
}

/// Signs a compact `v1.<alg>.<iat_ms>.<jti>.<pubkey_b64url>.<sig_b64url>` DPoP token with Ed25519.
pub fn sign_ed25519_dpop(
    secret_seed_32: &[u8; 32],
    method: &str,
    target: &str,
    iat_ms: u64,
    jti: &str,
    access_token: Option<&str>,
) -> String {
    let clean_jti = jti.trim();
    let signing_key = SigningKey::from_bytes(secret_seed_32);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let msg = canonical_dpop_signing_input(
        SessionKeyAlg::EdDsa,
        method,
        target,
        iat_ms,
        clean_jti,
        access_token,
    );
    let sig = signing_key.sign(msg.as_bytes());
    format!(
        "v1.{}.{}.{}.{}.{}",
        SessionKeyAlg::EdDsa.as_wire_tag(),
        iat_ms,
        clean_jti,
        base64url_encode_nopad(&pubkey_bytes),
        base64url_encode_nopad(&sig.to_bytes())
    )
}

/// Formats a pre-signed DPoP token (used by hardware P-256 / WebCrypto providers).
pub fn format_presigned_dpop(
    alg: SessionKeyAlg,
    iat_ms: u64,
    jti: &str,
    pubkey_bytes: &[u8],
    sig_bytes: &[u8],
) -> String {
    format!(
        "v1.{}.{}.{}.{}.{}",
        alg.as_wire_tag(),
        iat_ms,
        jti.trim(),
        base64url_encode_nopad(pubkey_bytes),
        base64url_encode_nopad(sig_bytes)
    )
}

/// Decoded components of a wire DPoP token prior to or following cryptographic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSessionDpop {
    pub alg: SessionKeyAlg,
    pub iat_ms: u64,
    pub jti: String,
    pub pubkey_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub jkt: String,
}

impl ParsedSessionDpop {
    pub fn signing_input(
        &self,
        expected_method: &str,
        expected_target: &str,
        expected_access_token: Option<&str>,
    ) -> String {
        canonical_dpop_signing_input(
            self.alg,
            expected_method,
            expected_target,
            self.iat_ms,
            &self.jti,
            expected_access_token,
        )
    }
}

/// Parses and bounds-checks a compact DPoP token without running signature verification yet.
pub fn parse_dpop_token(raw: &str) -> Result<ParsedSessionDpop, String> {
    let clean = raw.trim();
    if clean.is_empty() || clean.len() > MAX_DPOP_TOKEN_BYTES {
        return Err("missing or oversized session DPoP token".into());
    }
    let mut parts = clean.split('.');
    let ver = parts.next().ok_or_else(|| "malformed DPoP version".to_owned())?;
    if ver != "v1" {
        return Err("unsupported DPoP token version".into());
    }
    let alg_str = parts.next().ok_or_else(|| "missing DPoP alg".to_owned())?;
    let alg = SessionKeyAlg::from_wire_tag(alg_str)
        .ok_or_else(|| "unsupported DPoP key algorithm".to_owned())?;
    let iat_str = parts.next().ok_or_else(|| "missing DPoP iat".to_owned())?;
    let iat_ms = iat_str
        .parse::<u64>()
        .map_err(|_| "invalid DPoP iat timestamp".to_owned())?;
    let jti = parts.next().ok_or_else(|| "missing DPoP jti".to_owned())?;
    if jti.is_empty()
        || jti.len() > 64
        || !jti
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid DPoP jti format".into());
    }
    let pk_b64 = parts.next().ok_or_else(|| "missing DPoP pubkey".to_owned())?;
    let sig_b64 = parts.next().ok_or_else(|| "missing DPoP signature".to_owned())?;
    if parts.next().is_some() {
        return Err("unexpected trailing segments in DPoP token".into());
    }
    let pubkey_bytes =
        base64url_decode_nopad(pk_b64).ok_or_else(|| "invalid DPoP pubkey encoding".to_owned())?;
    let signature_bytes = base64url_decode_nopad(sig_b64)
        .ok_or_else(|| "invalid DPoP signature encoding".to_owned())?;

    match alg {
        SessionKeyAlg::EdDsa => {
            if pubkey_bytes.len() != 32 || signature_bytes.len() != 64 {
                return Err("invalid Ed25519 DPoP key or signature length".into());
            }
        }
        SessionKeyAlg::Es256 => {
            // Uncompressed SEC1 P-256 public key (65B starting with 0x04) or compressed (33B);
            // signature may be IEEE P1363 raw r||s (64B) or ASN.1 DER (68..=74B).
            if !matches!(pubkey_bytes.len(), 33 | 65)
                || !(64..=76).contains(&signature_bytes.len())
            {
                return Err("invalid ES256 DPoP key or signature length".into());
            }
        }
    }

    let jkt = compute_session_jkt(alg, &pubkey_bytes);
    Ok(ParsedSessionDpop {
        alg,
        iat_ms,
        jti: jti.to_owned(),
        pubkey_bytes,
        signature_bytes,
        jkt,
    })
}

/// Verifies timestamp skew and Ed25519 cryptographic signature on a `v1.ed25519...` DPoP token.
pub fn verify_ed25519_dpop(
    raw: &str,
    expected_method: &str,
    expected_target: &str,
    expected_access_token: Option<&str>,
    server_now_ms: u64,
    max_skew_ms: u64,
) -> Result<ParsedSessionDpop, String> {
    let parsed = parse_dpop_token(raw)?;
    if parsed.alg != SessionKeyAlg::EdDsa {
        return Err("expected Ed25519 DPoP token".into());
    }
    let skew = server_now_ms.abs_diff(parsed.iat_ms);
    if skew > max_skew_ms {
        return Err(format!(
            "DPoP timestamp skew {skew}ms exceeds allowed {max_skew_ms}ms window"
        ));
    }
    let pk_arr: [u8; 32] = parsed
        .pubkey_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "bad Ed25519 pubkey bytes".to_owned())?;
    let sig_arr: [u8; 64] = parsed
        .signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "bad Ed25519 sig bytes".to_owned())?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = parsed.signing_input(expected_method, expected_target, expected_access_token);
    vk.verify(msg.as_bytes(), &sig)
        .map_err(|e| format!("invalid Ed25519 DPoP signature: {e}"))?;
    Ok(parsed)
}

/// Stateless challenge payload returned by `POST /v1/auth/session-key/challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionKeyChallengeResponse {
    pub nonce: String,
    pub server_time_ms: u64,
    pub ttl_ms: u64,
}

/// Canonical signing input for binding a device session key against a stateless challenge nonce.
pub fn canonical_session_bind_challenge_input(
    nonce: &str,
    device_id: &str,
    native_ver: &str,
    os: &str,
    arch: &str,
) -> String {
    format!(
        "kuku-sbind-v1:{}:{}:{}:{}:{}",
        nonce.trim(),
        device_id.trim(),
        native_ver.trim(),
        os.trim(),
        arch.trim()
    )
}

/// Computes an optional build-provenance tag bound to `(native_ver, os, arch, jkt)` using a
/// build-time derived per-release HMAC key (`32-byte` hex or raw string).
pub fn compute_release_build_tag_hex(
    derived_release_key: &str,
    native_ver: &str,
    os: &str,
    arch: &str,
    jkt: &str,
) -> String {
    let payload = format!(
        "kuku-rel-tag-v1:{}:{}:{}:{}",
        native_ver.trim(),
        os.trim(),
        arch.trim(),
        jkt.trim()
    );
    crate::hmac_sha256_hex(derived_release_key.trim().as_bytes(), payload.as_bytes())
}

/// Session key registration envelope sent alongside authentication, token refresh, QR creation,
/// App-SSO start, headless enrollment, or initial `/v1/signal` registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionKeyBindEnvelope {
    pub alg: SessionKeyAlg,
    pub pubkey_b64url: String,
    pub jkt: String,
    pub native_ver: String,
    pub os: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_sig_b64url: Option<String>,
    /// Optional X.509 certificate chain (DER encoded as standard Base64/Base64url) from hardware
    /// keystore providers (Android KeyStore / iOS Secure Enclave / HarmonyOS HUKS).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hw_key_certs_b64: Vec<String>,
    /// Optional build-provenance tag bound to `native_ver`, target OS/arch, and `jkt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_tag_hex: Option<String>,
    /// Optional one-way SHA-256 hardware fingerprint (`hfp1_<48hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_fp: Option<String>,
    /// Optional sanitized hardware summary (`<model> · <cpu> · <cores>C · <ram>G`, max 120 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_summary: Option<String>,
}

impl SessionKeyBindEnvelope {
    pub fn encode_compact(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self)
            .map_err(|e| format!("serialize SessionKeyBindEnvelope failed: {e}"))?;
        if json.len() > MAX_SESSION_BIND_BYTES {
            return Err("SessionKeyBindEnvelope exceeds byte budget".into());
        }
        Ok(base64url_encode_nopad(&json))
    }

    pub fn decode_compact(encoded: &str) -> Result<Self, String> {
        let clean = encoded.trim();
        if clean.is_empty() || clean.len() > MAX_SESSION_BIND_BYTES * 2 {
            return Err("missing or oversized SessionKeyBindEnvelope".into());
        }
        let raw = base64url_decode_nopad(clean)
            .ok_or_else(|| "invalid SessionKeyBindEnvelope base64url".to_owned())?;
        if raw.len() > MAX_SESSION_BIND_BYTES {
            return Err("decoded SessionKeyBindEnvelope exceeds byte budget".into());
        }
        let env: Self = serde_json::from_slice(&raw)
            .map_err(|e| format!("invalid SessionKeyBindEnvelope JSON: {e}"))?;
        let pk = base64url_decode_nopad(&env.pubkey_b64url)
            .ok_or_else(|| "invalid pubkey_b64url in SessionKeyBindEnvelope".to_owned())?;
        let expected_jkt = compute_session_jkt(env.alg, &pk);
        if env.jkt != expected_jkt {
            return Err("SessionKeyBindEnvelope jkt mismatch".into());
        }
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip_all_remainders() {
        for len in 0..=35 {
            let sample: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
            let enc = base64url_encode_nopad(&sample);
            assert!(!enc.contains('='), "must omit padding");
            let dec = base64url_decode_nopad(&enc).expect("decode valid base64url");
            assert_eq!(dec, sample);
        }
    }

    #[test]
    fn ed25519_dpop_sign_verify_and_tamper_rejection() {
        let seed = [0x42u8; 32];
        let now_ms = 1_797_420_000_000u64;
        let tok = sign_ed25519_dpop(
            &seed,
            "POST",
            "/v1/mesh/relay/session",
            now_ms,
            "jti_abc123",
            Some("access_tok_secret"),
        );

        let verified = verify_ed25519_dpop(
            &tok,
            "post",
            "/v1/mesh/relay/session",
            Some("access_tok_secret"),
            now_ms + 15_000,
            DEFAULT_DPOP_MAX_SKEW_MS,
        )
        .expect("valid DPoP must verify");
        assert_eq!(verified.jkt.len(), 32);

        // Wrong path must fail
        assert!(
            verify_ed25519_dpop(
                &tok,
                "POST",
                "/v1/auth/refresh",
                Some("access_tok_secret"),
                now_ms,
                DEFAULT_DPOP_MAX_SKEW_MS,
            )
            .is_err()
        );
        // Stolen token bound to a different access_token must fail
        assert!(
            verify_ed25519_dpop(
                &tok,
                "POST",
                "/v1/mesh/relay/session",
                Some("different_access_token"),
                now_ms,
                DEFAULT_DPOP_MAX_SKEW_MS,
            )
            .is_err()
        );
        // Expired timestamp beyond skew window must fail
        assert!(
            verify_ed25519_dpop(
                &tok,
                "POST",
                "/v1/mesh/relay/session",
                Some("access_tok_secret"),
                now_ms + DEFAULT_DPOP_MAX_SKEW_MS + 1,
                DEFAULT_DPOP_MAX_SKEW_MS,
            )
            .is_err()
        );
    }

    #[test]
    fn server_clock_offset_calibrates_from_http_date_and_skewed_local_clock() {
        let clock = ServerClockOffset::new();
        assert!(!clock.is_calibrated());
        let parsed = parse_http_date_epoch_ms("Wed, 16 Dec 2026 14:08:12 GMT")
            .expect("RFC 7231 GMT date must parse");
        // Simulate local CMOS clock 6 hours behind server
        let skewed_local = parsed - 6 * 3600 * 1000;
        clock.record_sample(parsed, skewed_local);
        assert!(clock.is_calibrated());
        assert_eq!(clock.offset_ms(), 6 * 3600 * 1000);
    }

    #[test]
    fn session_key_bind_envelope_compact_roundtrip_and_jkt_check() {
        let seed = [7u8; 32];
        let vk = SigningKey::from_bytes(&seed).verifying_key();
        let pk_b64 = base64url_encode_nopad(&vk.to_bytes());
        let jkt = compute_session_jkt(SessionKeyAlg::EdDsa, &vk.to_bytes());
        let env = SessionKeyBindEnvelope {
            alg: SessionKeyAlg::EdDsa,
            pubkey_b64url: pk_b64,
            jkt: jkt.clone(),
            native_ver: "0.1.9.010".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            challenge_nonce: None,
            challenge_sig_b64url: None,
            hw_key_certs_b64: Vec::new(),
            build_tag_hex: Some(compute_release_build_tag_hex(
                "derived_key_sample",
                "0.1.9.010",
                "windows",
                "x86_64",
                &jkt,
            )),
            hw_fp: Some("hfp1_0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            hw_summary: Some("Sample-PC · Intel64 · 8C · 16G".into()),
        };
        let encoded = env.encode_compact().expect("encode envelope");
        let decoded = SessionKeyBindEnvelope::decode_compact(&encoded).expect("decode envelope");
        assert_eq!(decoded, env);
    }

    #[test]
    fn pure_rust_build_script_hmac_matches_proto_hmac_sha256() {
        fn sha256_digest_ref(data: &[u8]) -> [u8; 32] {
            const K: [u32; 64] = [
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
            ];
            let mut state: [u32; 8] = [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ];
            let bit_len = (data.len() as u64) * 8;
            let mut padded = Vec::with_capacity(data.len() + 72);
            padded.extend_from_slice(data);
            padded.push(0x80);
            while (padded.len() % 64) != 56 {
                padded.push(0);
            }
            padded.extend_from_slice(&bit_len.to_be_bytes());
            for chunk in padded.as_chunks::<64>().0 {
                let mut w = [0u32; 64];
                for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                    w[i] = u32::from_be_bytes(*word);
                }
                for i in 16..64 {
                    let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                    let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
                }
                let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
                for i in 0..64 {
                    let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                    let ch = (e & f) ^ ((!e) & g);
                    let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                    let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                    let maj = (a & b) ^ (a & c) ^ (b & c);
                    let t2 = s0.wrapping_add(maj);
                    h = g;
                    g = f;
                    f = e;
                    e = d.wrapping_add(t1);
                    d = c;
                    c = b;
                    b = a;
                    a = t1.wrapping_add(t2);
                }
                for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                    *st = st.wrapping_add(add);
                }
            }
            let mut out = [0u8; 32];
            for (i, word) in state.iter().enumerate() {
                out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
            }
            out
        }

        fn hmac_const_ref(secret: &[u8], message: &[u8]) -> String {
            let mut key_block = [0u8; 64];
            if secret.len() > 64 {
                key_block[..32].copy_from_slice(&sha256_digest_ref(secret));
            } else {
                key_block[..secret.len()].copy_from_slice(secret);
            }
            let mut i_buf = Vec::with_capacity(64 + message.len());
            for &kb in &key_block {
                i_buf.push(kb ^ 0x36);
            }
            i_buf.extend_from_slice(message);
            let inner = sha256_digest_ref(&i_buf);
            let mut o_buf = Vec::with_capacity(96);
            for &kb in &key_block {
                o_buf.push(kb ^ 0x5c);
            }
            o_buf.extend_from_slice(&inner);
            crate::hex_encode(&sha256_digest_ref(&o_buf))
        }

        for (seed, msg) in [
            ("short_seed", "kuku-rel-v1:0.1.9.010:macos:aarch64"),
            (
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "kuku-rel-v1:0.1.9.010:windows:x86_64",
            ),
            (
                "oversized_65plus_byte_master_seed_0123456789abcdef0123456789abcdef_extra",
                "kuku-rel-v1:0.1.9.010:linux:aarch64",
            ),
        ] {
            assert_eq!(
                hmac_const_ref(seed.as_bytes(), msg.as_bytes()),
                crate::hmac_sha256_hex(seed.as_bytes(), msg.as_bytes())
            );
        }
    }
}
