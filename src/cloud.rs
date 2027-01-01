//! Shared wire contracts for `KuKu Cloud` (Account, 7-day `DeviceMeshLease`, WSS Signaling,
//! Rate-Limited Relay, Release Catalog, and Release Catalog).
//!
//! Shared identically between `crates/kuku-remote`, `apps/kuku-remote`, `apps/kukuvm`, and
//! `services/KuKu Cloud` (`docs/08` §8 & `docs/09`).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ext::{
    KrpExtBag, KrpExtPayload, deserialize_lossy_vec, is_valid_relay_substream_tag,
};
use crate::{AndroidApkFlavor, EntitlementPolicy, RemoteNodeKind, RemoteTargetSummary};

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

pub const RELAY_UPDATE_TRACK_OFFICIAL: &str = "official_managed";
pub const RELAY_UPDATE_TRACK_CONTRIBUTED: &str = "community_contributed";

fn default_official_relay_track() -> String {
    RELAY_UPDATE_TRACK_OFFICIAL.to_owned()
}

pub const CLOUD_DEFAULT_HTTP_PORT: u16 = 17680;
pub const DEFAULT_OFFICIAL_CLOUD_URL: &str = "https://api.kukuvm.com";
pub const DEFAULT_REMOTE_CONTROL_CENTER_URL: &str = "https://control-remote.kukuvm.com";
pub const DEFAULT_VM_CONTROL_CENTER_URL: &str = "https://control.kukuvm.com";

/// Neutral HTTP response header carrying the cloud-observed ISO 3166-1 alpha-2 client
/// country code (e.g. `"CN"`, `"US"`) on dynamic auth/mesh/network-profile responses.
pub const HEADER_CLIENT_COUNTRY: &str = "x-kuku-client-country";
/// Air-gapped offline Ed25519 verifying key (`~/.kukuvm/signing/kuku-offline-ota-ed25519.pem`)
/// for official `KuKu` Client Split OTA (`UI OTA` & Desktop `Core OTA`) and root control-plane
/// endpoint migration (`SignedCloudEndpointDirective`).
///
/// Zero Server-Trust Invariant: The corresponding private key NEVER resides on Signaling Server or inside
/// `KuKu Cloud`; Signaling Server only verifies pre-signed manifests against this public key.
pub const OFFICIAL_OTA_AUTHORITY_PUBKEY_HEX: &str =
    "3560eafd1fe5ec6ae60d4a55062cad37da7a46d1b6b16f9f20e5270c939a022a";
pub const RELAY_DEFAULT_NODE_PORT: u16 = 17690;
pub const CLOUD_LEASE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const MIN_SELF_HOSTED_ACCESS_KEY_LEN: usize = 8;

/// Validates that a customer self-hosted node Access Key is non-empty and at least 8 characters.
/// Self-hosted nodes strictly reject unauthenticated / keyless connections (`安全第一`).
pub fn validate_self_hosted_access_key(raw: Option<&str>) -> Result<String, String> {
    let clean = raw.map(str::trim).unwrap_or("");
    if clean.is_empty() {
        return Err("自建节点必须配置连接密钥（Access Key），未携带密钥的连接一律拒绝".into());
    }
    if clean.len() < MIN_SELF_HOSTED_ACCESS_KEY_LEN {
        return Err(format!(
            "自建节点连接密钥（Access Key）长度不能少于 {MIN_SELF_HOSTED_ACCESS_KEY_LEN} 位"
        ));
    }
    Ok(clean.to_owned())
}

/// Parses `"v1.2.3"`, `"1.2.3-rc1"`, or 4-part `"0.1.8.0009"` into `(major, minor, patch)`.
pub fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    let (maj, min, pat, _) = parse_version_quad(raw)?;
    Some((maj, min, pat))
}

/// Parses 3-part SemVer (`"0.1.9"`) or 4-part KuKu dev build version (`"0.1.9.039"`) into `(major, minor, patch, rank)`.
///
/// Dual-track ranking rules (`docs/39`):
/// - 4-segment dev build `X.Y.Z.BBB` -> `(X, Y, Z, BBB)` (`BBB` capped below `u32::MAX`)
/// - 3-segment stable/store release `X.Y.Z` (no `-` pre-release) -> `(X, Y, Z, u32::MAX)`
///   so `0.1.9.001 < 0.1.9.039 < 0.1.9 (stable/store) < 0.1.10.001 (next dev) < 0.1.10`
/// - 3-segment pre-release `X.Y.Z-rc1` -> `(X, Y, Z, 0)`
pub fn parse_version_quad(raw: &str) -> Option<(u32, u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let has_prerelease = match (trimmed.find('-'), trimmed.find('+')) {
        (Some(dash), Some(plus)) => dash < plus,
        (Some(_), None) => true,
        _ => false,
    };
    let core = trimmed.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let build = match parts.next() {
        Some(b) => b.parse::<u32>().ok()?.min(u32::MAX - 1),
        None if has_prerelease => 0,
        None => u32::MAX,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, build))
}

/// Returns `true` iff `raw` is a strict 3-segment SemVer `X.Y.Z` (no `-`/`+` suffix),
/// matching Stable & Store release rules (`docs/39`, `scripts/build-store-release.sh`).
pub fn is_stable_semver_triple(raw: &str) -> bool {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() || trimmed.contains(['-', '+']) {
        return false;
    }
    let mut count = 0usize;
    for seg in trimmed.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 3
}

/// Returns `true` iff `raw` is a strict 4-segment KuKu dev build version `X.Y.Z.BBB`.
pub fn is_dev_build_version(raw: &str) -> bool {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() || trimmed.contains(['-', '+']) {
        return false;
    }
    let mut count = 0usize;
    for seg in trimmed.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 4
}

/// Extracts the canonical 3-segment base SemVer (`"X.Y.Z"`) from a 3- or 4-segment version string.
pub fn stable_base_semver(raw: &str) -> Option<String> {
    let (maj, min, pat) = parse_semver_triple(raw)?;
    Some(format!("{maj}.{min}.{pat}"))
}

/// Infers the dual-track release channel from the version format (`X.Y.Z` -> `"stable"`, otherwise `"dev"`).
pub fn inferred_release_channel_from_version(raw: &str) -> &'static str {
    if is_stable_semver_triple(raw) {
        "stable"
    } else {
        "dev"
    }
}

/// Returns `true` iff `candidate` is strictly newer than `current` (supports both `X.Y.Z` and `X.Y.Z.BBBB`).
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    match (parse_version_quad(candidate), parse_version_quad(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

/// Returns `true` iff `a` and `b` share the exact same 3-segment `(major, minor, patch)` baseline
/// (e.g. `"0.1.8.0035"` and `"0.1.8.0036"` -> `true`, whereas `"0.1.8.0035"` and `"0.1.9.0001"` -> `false`).
pub fn is_same_major_minor_patch(a: &str, b: &str) -> bool {
    match (parse_semver_triple(a), parse_semver_triple(b)) {
        (Some(ta), Some(tb)) => ta == tb,
        _ => false,
    }
}

fn default_ota_enabled() -> bool {
    true
}

/// Split hot-update package kind for `kuku-remote` (`UI OTA` vs `Core OTA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtaArtifactKind {
    /// Platform-agnostic React/TS/CSS/i18n static bundle (`ui-bundle-X.Y.Z.BBBB.tar.gz`).
    /// Enabled on Desktop (`win-x64`, `darwin-arm64`, `linux-x64`) and Website Android (`full`, `agent`);
    /// strictly disabled on Store Android (`controller`) and iOS (`ios` uses merged `.ipa`).
    UiBundle,
    /// Compressed native core engine patch (`win-x64`, `darwin-arm64`, `linux-x64`, `linux-arm64`, `darwin-agent-arm64`).
    /// Applied silently in-place after Ed25519 + SHA-256 verification without launching an OS installer wizard.
    CorePatch,
}

/// Ed25519-signed split hot-update package descriptor issued by `KuKu Cloud`.
///
/// Security & compatibility invariants:
/// - Signed under `OFFICIAL_AUTHORITY_PUBKEY_HEX` across every version, ABI, URL, hash, size, and TTL field.
/// - `UiBundle` updates ONLY apply within the same `X.Y.Z` baseline (`0.1.8.00xx` minor builds) AND
///   when `required_ipc_abi == client_ipc_abi`. Crossing `X.Y.Z` (`0.1.9.xxxx` major/patch release)
///   or bumping `required_ipc_abi` requires upgrading native `CorePatch` or the full baseline installer.
fn default_ota_allow_rollback() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedClientOtaArtifact {
    pub id: String,
    pub product: String,
    pub kind: OtaArtifactKind,
    pub platform: String,
    pub channel: String,
    pub version: String,
    pub baseline_semver: String,
    pub required_ipc_abi: u32,
    #[serde(default)]
    pub min_native_version: String,
    pub download_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_urls: Vec<String>,
    pub sha256_hex: String,
    pub file_size_bytes: u64,
    #[serde(default = "default_ota_enabled")]
    pub enabled: bool,
    #[serde(default = "default_ota_allow_rollback")]
    pub allow_rollback: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl SignedClientOtaArtifact {
    pub fn canonical_payload(&self) -> String {
        let kind_str = match self.kind {
            OtaArtifactKind::UiBundle => "ui_bundle",
            OtaArtifactKind::CorePatch => "core_patch",
        };
        format!(
            "kuku-client-ota-v1:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.product.trim().to_ascii_lowercase(),
            kind_str,
            self.platform.trim().to_ascii_lowercase(),
            self.channel.trim().to_ascii_lowercase(),
            self.version.trim(),
            self.baseline_semver.trim(),
            self.required_ipc_abi,
            self.min_native_version.trim(),
            self.download_url.trim(),
            self.sha256_hex.trim().to_ascii_lowercase(),
            self.file_size_bytes,
            self.issued_at_ms,
            self.expires_at_ms,
        )
    }

    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
        allow_loopback: bool,
    ) -> Result<(), String> {
        if !self.enabled {
            return Err("OTA artifact is disabled".into());
        }
        if now_ms.saturating_add(300_000) < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("OTA artifact manifest expired or not yet valid".into());
        }
        let clean_url = self.download_url.trim();
        let url_ok = clean_url.starts_with("https://")
            || (allow_loopback
                && (clean_url.starts_with("http://127.0.0.1")
                    || clean_url.starts_with("http://localhost")));
        if !url_ok {
            return Err("OTA artifact download_url must use HTTPS".into());
        }
        let max_bytes: u64 = match self.kind {
            OtaArtifactKind::UiBundle => 24 * 1024 * 1024,
            OtaArtifactKind::CorePatch => 128 * 1024 * 1024,
        };
        if self.file_size_bytes < 128 || self.file_size_bytes > max_bytes {
            return Err("OTA artifact file_size_bytes out of allowed bounds".into());
        }
        let clean_sha = self.sha256_hex.trim();
        if clean_sha.len() != 64 || !clean_sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("OTA artifact sha256_hex must be 64 hex chars".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid client OTA Ed25519 signature: {e}"))
    }

    /// Checks whether this `UiBundle` is safe to hot-mount on a client running `native_version` and `client_ipc_abi`.
    pub fn is_ui_compatible_with_client(&self, native_version: &str, client_ipc_abi: u32) -> bool {
        if self.kind != OtaArtifactKind::UiBundle || !self.enabled {
            return false;
        }
        if self.required_ipc_abi != client_ipc_abi {
            return false;
        }
        // User rule #2: `0.1.8.00xx` minor builds hot-update UI directly; `0.1.9.xxxx` (3rd segment change)
        // is a major baseline update and MUST NOT hot-mount onto an older `0.1.8` native binary.
        if !is_same_major_minor_patch(&self.version, native_version) {
            return false;
        }
        let min_nat = self.min_native_version.trim();
        min_nat.is_empty() || !is_newer_semver(min_nat, native_version)
    }

    /// Returns deduplicated, SSRF-validated download candidates ordered by priority (`mirror_urls`
    /// followed by the signed primary `download_url`).
    pub fn effective_download_candidates(&self, allow_loopback: bool) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for raw in self
            .mirror_urls
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(self.download_url.as_str()))
        {
            if let Some(clean) = sanitize_https_download_candidate(raw, allow_loopback)
                && !out.iter().any(|existing| existing == &clean)
            {
                out.push(clean);
            }
        }
        out
    }
}

/// Validates an OTA or installer mirror URL before a client attempts to fetch from it.
/// Rejects control characters, whitespace, embedded userinfo (`user@host`), non-HTTPS schemes
/// (except `http://127.0.0.1` / `http://localhost` when `allow_loopback` is true), and private /
/// loopback / link-local hosts.
pub fn sanitize_https_download_candidate(raw: &str, allow_loopback: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme_is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if allow_loopback && let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let host_raw = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let after = &authority[end + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return None;
        }
        &authority[1..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    let is_loopback_host = host == "localhost"
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !scheme_is_https {
        return if allow_loopback && is_loopback_host {
            Some(trimmed.to_owned())
        } else {
            None
        };
    }

    if !allow_loopback && is_loopback_host {
        return None;
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") || host.ends_with(".internal") {
        return if allow_loopback && is_loopback_host {
            Some(trimmed.to_owned())
        } else {
            None
        };
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let oct = v4.octets();
        let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
        if v4.is_private()
            || v4.is_loopback()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || is_cgnat
        {
            return if allow_loopback && v4.is_loopback() {
                Some(trimmed.to_owned())
            } else {
                None
            };
        }
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        let seg0 = v6.segments()[0];
        let is_ula = (seg0 & 0xfe00) == 0xfc00;
        let is_link_local = (seg0 & 0xffc0) == 0xfe80;
        if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local {
            return if allow_loopback && v6.is_loopback() {
                Some(trimmed.to_owned())
            } else {
                None
            };
        }
    }
    Some(trimmed.to_owned())
}

/// Public response returned by `GET /v1/releases/ota-manifest` telling the client the fastest safe
/// upgrade path (`none`, `ui_hot`, `core_silent`, or `full_installer`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientOtaManifestResponse {
    pub product: String,
    pub platform_slot: String,
    pub authority_pubkey_hex: String,
    /// `"none"` | `"ui_hot"` | `"core_silent"` | `"full_installer"`
    pub recommended_action: String,
    /// True when the latest available version crosses a 3-segment SemVer boundary (`0.1.8` -> `0.1.9`).
    #[serde(default)]
    pub is_major_baseline_update: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_bundle: Option<SignedClientOtaArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_patch: Option<SignedClientOtaArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_full_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_full_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub latest_full_mirrors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_full_sha256: Option<String>,
    #[serde(default)]
    pub latest_full_size_bytes: u64,
    #[serde(default)]
    pub latest_full_file_name: String,
    /// Optional structured bilingual changelog entry matching the target update version so clients
    /// can display release notes immediately before downloading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_changelog: Option<PublicChangelogEntry>,
    /// Whether manual single-step OTA rollback from this update is permitted (defaults to `true`;
    /// emergency security updates may set this to `false`).
    #[serde(default = "default_ota_allow_rollback")]
    pub allow_rollback: bool,
}

/// Ed25519-signed immutable binary update manifest pushed from `KuKu Cloud` to Official and
/// Community Contributed Relay Nodes.
///
/// Zero-RCE & dual-signature anti-tamper guarantees:
/// - Track-isolated Ed25519 rollout signature (`signature_hex` under `OFFICIAL_AUTHORITY_PUBKEY_HEX`)
///   covers `version`, `arch`, `download_url`, `sha256_hex`, `file_size_bytes`, `issued_at_ms`, and
///   `expires_at_ms` BEFORE a single byte is fetched.
/// - Air-gapped offline release signature (`release_signature_hex` under
///   [`OFFICIAL_OTA_AUTHORITY_PUBKEY_HEX`]) cryptographically pins `{track}:{version}:{arch}:{sha256_hex}:{file_size_bytes}`
///   so even a compromised Cloud server cannot push unauthorized binaries to edge or community VPS nodes.
/// - Strict monotonic SemVer gate (`is_newer_semver`) blocks rollback/downgrade attacks.
/// - Relay nodes enforce HTTPS, cap download size (`<= 64 MiB`), verify SHA-256 + ELF/Mach-O magic,
///   and atomically rename over `current_exe()` without ever invoking `/bin/sh` or `Command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayUpdateManifest {
    pub version: String,
    pub arch: String,
    pub download_url: String,
    pub sha256_hex: String,
    pub file_size_bytes: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
    /// Binary track (`"official_managed"` vs `"community_contributed"`).
    /// Defaults to `"official_managed"` so pre-v2 official nodes deserialize seamlessly.
    #[serde(default = "default_official_relay_track")]
    pub track: String,
    /// Air-gapped offline Ed25519 signature over [`Self::canonical_release_payload`] verified
    /// against [`OFFICIAL_OTA_AUTHORITY_PUBKEY_HEX`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_signature_hex: String,
    /// When `true`, shortens active-session drain timeout from 600s to 30s for urgent security patches.
    #[serde(default)]
    pub urgent_security: bool,
}

impl SignedRelayUpdateManifest {
    pub fn normalized_track(&self) -> &'static str {
        if self
            .track
            .trim()
            .eq_ignore_ascii_case(RELAY_UPDATE_TRACK_CONTRIBUTED)
        {
            RELAY_UPDATE_TRACK_CONTRIBUTED
        } else {
            RELAY_UPDATE_TRACK_OFFICIAL
        }
    }

    pub fn canonical_release_payload_for(
        track: &str,
        version: &str,
        arch: &str,
        sha256_hex: &str,
        file_size_bytes: u64,
    ) -> String {
        let norm_track = if track
            .trim()
            .eq_ignore_ascii_case(RELAY_UPDATE_TRACK_CONTRIBUTED)
        {
            RELAY_UPDATE_TRACK_CONTRIBUTED
        } else {
            RELAY_UPDATE_TRACK_OFFICIAL
        };
        format!(
            "kuku-relay-release-v2:{}:{}:{}:{}:{}",
            norm_track,
            version.trim().trim_start_matches(['v', 'V']),
            arch.trim().to_ascii_lowercase(),
            sha256_hex.trim().to_ascii_lowercase(),
            file_size_bytes,
        )
    }

    pub fn canonical_release_payload(&self) -> String {
        Self::canonical_release_payload_for(
            self.normalized_track(),
            &self.version,
            &self.arch,
            &self.sha256_hex,
            self.file_size_bytes,
        )
    }

    pub fn canonical_payload(&self) -> String {
        if self.normalized_track() == RELAY_UPDATE_TRACK_CONTRIBUTED {
            format!(
                "kuku-relay-update-v2:community_contributed:{}:{}:{}:{}:{}:{}:{}:{}",
                self.version.trim(),
                self.arch.trim(),
                self.download_url.trim(),
                self.sha256_hex.trim().to_ascii_lowercase(),
                self.file_size_bytes,
                self.issued_at_ms,
                self.expires_at_ms,
                if self.urgent_security { 1 } else { 0 },
            )
        } else {
            // Keep v1 canonical string for official_managed track so live pre-v2 official edge nodes
            // seamlessly auto-update themselves across the v1 -> v2 transition without manual SSH.
            format!(
                "kuku-relay-update-v1:{}:{}:{}:{}:{}:{}:{}",
                self.version.trim(),
                self.arch.trim(),
                self.download_url.trim(),
                self.sha256_hex.trim().to_ascii_lowercase(),
                self.file_size_bytes,
                self.issued_at_ms,
                self.expires_at_ms,
            )
        }
    }

    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn sign_release_with_offline_secret_hex(
        &mut self,
        offline_secret_hex: &str,
    ) -> Result<(), String> {
        let seed = hex_decode_32(offline_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_release_payload().as_bytes());
        self.release_signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn verify_release_signature(&self, offline_pubkey_hex: &str) -> Result<(), String> {
        if self.release_signature_hex.trim().is_empty() {
            return Err("missing air-gapped offline release_signature_hex".into());
        }
        let pk_bytes = hex_decode_32(offline_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.release_signature_hex)?;
        let verifying = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| format!("bad offline release pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_release_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid offline relay release Ed25519 signature: {e}"))
    }

    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if now_ms < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("relay update manifest expired or not yet valid".into());
        }
        if self.file_size_bytes < 4096 || self.file_size_bytes > 64 * 1024 * 1024 {
            return Err("relay update binary size out of allowed bounds (4 KiB ..= 64 MiB)".into());
        }
        let clean_sha = self.sha256_hex.trim();
        if clean_sha.len() != 64 || !clean_sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("relay update sha256_hex must be 64 hex chars".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid relay update Ed25519 signature: {e}"))
    }

    /// Full dual-signature & track-isolation verification enforced by v2 relay nodes:
    /// 1. Asserts `manifest.normalized_track() == expected_track`;
    /// 2. Verifies Cloud Authority rollout envelope signature & 15-minute TTL;
    /// 3. Verifies air-gapped offline release signature (`OFFICIAL_OTA_AUTHORITY_PUBKEY_HEX`) when
    ///    present (mandatory on `community_contributed`, and verified whenever supplied on `official_managed`).
    pub fn verify_for_track(
        &self,
        expected_track: &str,
        authority_pubkey_hex: &str,
        offline_release_pubkey_hex: &str,
        require_offline_sig: bool,
        now_ms: u64,
    ) -> Result<(), String> {
        let norm_expected = if expected_track
            .trim()
            .eq_ignore_ascii_case(RELAY_UPDATE_TRACK_CONTRIBUTED)
        {
            RELAY_UPDATE_TRACK_CONTRIBUTED
        } else {
            RELAY_UPDATE_TRACK_OFFICIAL
        };
        if self.normalized_track() != norm_expected {
            return Err(format!(
                "relay update track mismatch: expected '{norm_expected}', got '{}'",
                self.normalized_track()
            ));
        }
        self.verify_with_authority_pubkey(authority_pubkey_hex, now_ms)?;
        if require_offline_sig || !self.release_signature_hex.trim().is_empty() {
            self.verify_release_signature(offline_release_pubkey_hex)?;
        }
        Ok(())
    }
}

/// Ed25519-signed Cloud Control-Plane URL migration & HA failover directive pushed from `KuKu Cloud`
/// to Official Relay Nodes (`/v1/relay/heartbeat`) and Mesh Clients (`/v1/signal`).
///
/// Allows seamlessly relocating `cloud.kukuvm.com` / `api.kukuvm.com` to a new server or domain
/// without touching `/etc/kuku-relay/relay.env` or stranding remote edge nodes, while preventing
/// unauthenticated MITM endpoint hijacking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCloudEndpointDirective {
    pub primary_cloud_base_url: String,
    #[serde(default)]
    pub fallback_cloud_base_urls: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl SignedCloudEndpointDirective {
    pub fn canonical_payload(&self) -> String {
        let primary = self.primary_cloud_base_url.trim().trim_end_matches('/');
        let fallbacks: Vec<&str> = self
            .fallback_cloud_base_urls
            .iter()
            .map(|u| u.trim().trim_end_matches('/'))
            .filter(|u| !u.is_empty())
            .collect();
        format!(
            "kuku-cloud-endpoint-v1:{primary}:{}:{}:{}",
            fallbacks.join(","),
            self.issued_at_ms,
            self.expires_at_ms,
        )
    }

    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        self.primary_cloud_base_url = self
            .primary_cloud_base_url
            .trim()
            .trim_end_matches('/')
            .to_owned();
        self.fallback_cloud_base_urls = self
            .fallback_cloud_base_urls
            .iter()
            .map(|u| u.trim().trim_end_matches('/').to_owned())
            .filter(|u| !u.is_empty())
            .take(6)
            .collect();
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
        allow_loopback_http: bool,
    ) -> Result<(), String> {
        if now_ms < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("cloud endpoint directive expired or not yet valid".into());
        }
        let check_url = |u: &str| -> Result<(), String> {
            let clean = u.trim();
            if clean.is_empty() || clean.len() > 256 {
                return Err("cloud endpoint URL must be 1..=256 chars".into());
            }
            let https_ok = clean.starts_with("https://");
            let loop_ok = allow_loopback_http
                && (clean.starts_with("http://127.0.0.1")
                    || clean.starts_with("http://localhost")
                    || clean.starts_with("http://[::1]"));
            if !https_ok && !loop_ok {
                return Err(format!("cloud endpoint URL '{clean}' must use https://"));
            }
            Ok(())
        };
        check_url(&self.primary_cloud_base_url)?;
        for fb in &self.fallback_cloud_base_urls {
            check_url(fb)?;
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid cloud endpoint Ed25519 signature: {e}"))
    }

    pub fn primary_heartbeat_url(&self) -> String {
        format!(
            "{}/v1/relay/heartbeat",
            self.primary_cloud_base_url.trim().trim_end_matches('/')
        )
    }

    pub fn fallback_heartbeat_urls(&self) -> Vec<String> {
        self.fallback_cloud_base_urls
            .iter()
            .map(|u| u.trim().trim_end_matches('/'))
            .filter(|u| !u.is_empty())
            .map(|u| format!("{u}/v1/relay/heartbeat"))
            .collect()
    }
}

/// Live protocol & concurrency capabilities advertised by Official and Self-Hosted `kuku-relay`
/// nodes in `/healthz`, `/v1/relay/capabilities`, and `X-KuKu-Relay-Caps` handshake headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTransportCapabilities {
    pub protocol_version: u32,
    pub max_parallel_lanes: u8,
    pub supports_raw_stream: bool,
    pub supports_udp_fast: bool,
    pub supports_diag_speedtest: bool,
    pub socket_buf_mb: u32,
    #[serde(default)]
    pub supports_http_tunnel: bool,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_session_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_port: Option<u16>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

impl Default for RelayTransportCapabilities {
    fn default() -> Self {
        Self {
            protocol_version: 2,
            max_parallel_lanes: 8,
            supports_raw_stream: true,
            supports_udp_fast: true,
            supports_diag_speedtest: true,
            socket_buf_mb: 8,
            supports_http_tunnel: true,
            tls_enabled: false,
            effective_session_kbps: None,
            udp_port: None,
            ext: KrpExtBag::new(),
        }
    }
}

/// Splits a relay `session_id` into `(base_ticket_sid, Option<substream_tag>)` supporting:
/// - `{sid}__media` -> `(sid, Some("media:0"))`
/// - `{sid}__media_{0..15}` -> `(sid, Some("media:{idx}"))`
/// - `{sid}__raw` / `{sid}__raw_{0..15}` -> `(sid, Some("raw:{idx}"))`
/// - Any future dynamic KRP substream `{sid}__{lane_tag}` (`1..=32` `[A-Za-z0-9_-]`) ->
///   `(sid, Some("ext:{lane_tag}"))`, preserving backward-compatible JTI keys while enabling
///   un-upgraded relays to authenticate, meter, and tear down new KRP stream lanes automatically.
pub fn split_relay_substream_sid(raw_sid: &str) -> (&str, Option<String>) {
    let clean = raw_sid.trim();
    if clean.starts_with("__") || clean.ends_with("__") {
        return (clean, None);
    }
    if let Some(base) = clean.strip_suffix("__media")
        && !base.is_empty()
        && !base.ends_with('_')
    {
        return (base, Some("media:0".to_owned()));
    }
    if let Some((base, idx_str)) = clean.rsplit_once("__media_")
        && !base.is_empty()
        && !base.ends_with('_')
        && let Ok(idx) = idx_str.parse::<u8>()
        && idx < 16
    {
        return (base, Some(format!("media:{idx}")));
    }
    if let Some(base) = clean.strip_suffix("__raw")
        && !base.is_empty()
        && !base.ends_with('_')
    {
        return (base, Some("raw:0".to_owned()));
    }
    if let Some((base, idx_str)) = clean.rsplit_once("__raw_")
        && !base.is_empty()
        && !base.ends_with('_')
        && let Ok(idx) = idx_str.parse::<u8>()
        && idx < 16
    {
        return (base, Some(format!("raw:{idx}")));
    }
    if let Some((base, tag)) = clean.rsplit_once("__")
        && !base.is_empty()
        && !base.ends_with('_')
        && is_valid_relay_substream_tag(tag)
    {
        return (base, Some(format!("ext:{tag}")));
    }
    (clean, None)
}

/// Transport path actually selected when pairing two KRP endpoints (`docs/08` §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportPathKind {
    #[default]
    DirectP2p,
    OfficialRelay,
    SelfHostedRelay,
}

/// Cryptographic distinction between Official Managed Relay Nodes and Customer Self-Hosted Nodes.
/// Self-hosted nodes are NEVER managed by or reported to Official Cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayNodeOwnership {
    OfficialManaged,
    CustomerSelfHosted,
}

/// Ed25519-attested Official Managed Relay Node descriptor issued by `KuKu Cloud`.
/// Any customer-deployed node lacks Official Authority's Ed25519 private signature and is
/// cryptographically classified as self-hosted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialRelayNodeCert {
    pub node_id: String,
    pub display_name: String,
    pub region: String,
    pub ws_url: String,
    pub node_pubkey_hex: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl OfficialRelayNodeCert {
    /// Derives the `https://` origin corresponding to a `wss://` (or `https://`) relay node URL.
    pub fn https_base_url(&self) -> Option<String> {
        let trimmed = self.ws_url.trim().trim_end_matches('/');
        if let Some(rest) = trimmed.strip_prefix("wss://") {
            Some(format!("https://{rest}"))
        } else if trimmed.starts_with("https://") {
            Some(trimmed.to_owned())
        } else {
            None
        }
    }

    pub fn canonical_payload(&self) -> String {
        format!(
            "kuku-official-relay-v1:{}:{}:{}:{}:{}:{}:{}",
            self.node_id,
            self.display_name,
            self.region,
            self.ws_url,
            self.node_pubkey_hex,
            self.issued_at_ms,
            self.expires_at_ms
        )
    }

    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if now_ms.saturating_add(300_000) < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("official relay certificate expired or not yet valid".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid official relay Ed25519 signature: {e}"))
    }
}

/// Client-managed configuration for a customer's self-hosted `kuku-relay` node.
/// Stays strictly local-only on disk by default; only synchronizes across same-account devices when
/// the user explicitly opts into Self-Hosted Relay Sync (either passphrase-derived E2EE bundle mode
/// or metadata-only mode without `access_token`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedRelayNode {
    pub id: String,
    pub name: String,
    pub ws_url: String,
    #[serde(default)]
    pub access_token: Option<String>,
    /// Optional Ed25519 public key pin (`hex`), matching RustDesk self-hosted key verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pubkey_hex: Option<String>,
    /// `"auto"` (Direct P2P first + Self-Hosted Relay fallback, default) or `"relay_only"` (Force Self-Hosted Relay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_mode: Option<String>,
    /// Web controller HTTPS tunnel preference: `"auto" | "https_stream" | "https_poll"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_mode: Option<String>,
    /// Unix epoch ms for deterministic multi-device LWW sync (`0` for legacy entries).
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Deterministic privacy-safe account fingerprint (`sha256(user_id)[..16 hex]`) for LAN beacons.
pub fn account_hint_for_user(user_id: &str) -> String {
    let digest = Sha256::digest(user_id.as_bytes());
    hex_encode(&digest[..8])
}

/// Derives a deterministic RustDesk-style 9-digit numeric Peer ID (`100000000..999999999`)
/// from a persistent UUID/device_id.
pub fn derive_peer_code(device_id: &str) -> String {
    let digest = Sha256::digest(device_id.trim().as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let val = u64::from_le_bytes(bytes);
    let code = 100_000_000 + (val % 900_000_000);
    format!("{code:09}")
}

/// Formats a 9-digit Peer ID with spaces (`384 920 174`) for human-friendly display.
pub fn format_peer_code(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if digits.len() == 9 && digits.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {} {}", &digits[0..3], &digits[3..6], &digits[6..9])
    } else {
        code.trim().to_owned()
    }
}

/// Strips spaces/hyphens from a typed Peer ID / room code (`"384 920 174"` -> `"384920174"`).
pub fn normalize_peer_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

/// Domain-separated shared-key authorization scope for zero-login Private Cloud nodes.
/// Matching Node Access Keys yield matching scope IDs without transmitting the raw key in KRP LAN beacons.
pub fn private_node_scope_id(access_key: Option<&str>) -> String {
    let clean = access_key.unwrap_or("").trim();
    let mac = hmac_sha256_hex(b"kuku-private-cloud-scope-v1", clean.as_bytes());
    format!("private:{}", &mac[..32])
}

/// Normalizes user-entered self-hosted relay URLs (`ip:port`, `host`, `http(s)://...`, `ws(s)://...`)
/// into a canonical WebSocket base URL (`ws://...` or `wss://...`) while blocking official
/// `kukuvm.com` domains and cloud IMDS / link-local metadata endpoints.
pub fn normalize_private_node_ws_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("自建中继节点地址不能为空".into());
    }
    let with_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_owned()
    } else if trimmed.contains("://") {
        return Err("不支持的节点协议（请使用 ws://、wss://、http://、https:// 或 host:port）".into());
    } else {
        // Check if bare authority specifies an explicit port (supporting `[::1]:port` and `host:port`).
        let host_part = trimmed.split('/').next().unwrap_or(trimmed);
        let has_port = if let Some(after_bracket) = host_part.strip_prefix('[') {
            after_bracket.contains("]:")
        } else {
            host_part.contains(':')
        };
        if has_port {
            format!("ws://{trimmed}")
        } else {
            format!("ws://{trimmed}:{RELAY_DEFAULT_NODE_PORT}")
        }
    };
    let canonical = with_scheme.trim_end_matches('/').to_owned();
    let without_scheme = canonical
        .strip_prefix("wss://")
        .or_else(|| canonical.strip_prefix("ws://"))
        .unwrap_or(&canonical);
    let authority = without_scheme.split(['/', '?']).next().unwrap_or("");
    let host_only = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(after_bracket) = host_only.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        host_only.split(':').next().unwrap_or("")
    }
    .trim()
    .trim_end_matches('.')
    .to_ascii_lowercase();
    if host.is_empty() {
        return Err("自建中继节点主机名不能为空".into());
    }
    if host == "kukuvm.com" || host.ends_with(".kukuvm.com") {
        return Err("不能将官方 kukuvm.com 域名添加为自建中继节点".into());
    }
    let is_blocked_ipv4 = |v4: std::net::Ipv4Addr| -> bool {
        let oct = v4.octets();
        v4.is_link_local() || oct == [100, 100, 100, 200]
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4),
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    is_blocked_ipv4(mapped)
                } else {
                    let segs = v6.segments();
                    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
                    let is_aws_ec2_imds =
                        segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
                    is_link_local || is_aws_ec2_imds
                }
            }
        };
        if blocked {
            return Err("自建中继节点不能指向云厂商元数据或链路本地保留地址".into());
        }
    }
    Ok(canonical)
}

/// Converts a `ws://` or `wss://` relay base URL into its `http://` / `https://` sibling base URL.
pub fn ws_to_http_base(ws_url: &str) -> String {
    let trimmed = ws_url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    }
}

/// Zero-login presence payload sent by a Host Agent to a self-hosted `kuku-relay` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPeerAnnounce {
    pub device_id: String,
    pub peer_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// Zero-login peer entry returned by `GET /v1/self-hosted/peers` on a `kuku-relay` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPeerSummary {
    pub device_id: String,
    pub peer_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    pub last_seen_ms: u64,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPeersResponse {
    #[serde(default, deserialize_with = "deserialize_lossy_vec")]
    pub peers: Vec<SelfHostedPeerSummary>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub observed_ip: String,
}

/// Zero-login P2P hole-punch request posted to `POST /v1/self-hosted/punch` on a `kuku-relay` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPunchRequest {
    pub target: String,
    #[serde(default)]
    pub controller_device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default)]
    pub controller_addrs: Vec<String>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// Zero-login P2P hole-punch response returned by `POST /v1/self-hosted/punch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPunchResponse {
    pub ok: bool,
    #[serde(default)]
    pub punched: bool,
    #[serde(default)]
    pub observed_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<SelfHostedPeerSummary>,
    #[serde(default)]
    pub host_addrs: Vec<String>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// Real-time WebSocket signaling envelope exchanged over `GET /v1/self-hosted/signal` on `kuku-relay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum SelfHostedSignalEnvelope {
    RegisterHost {
        registration: SelfHostedPeerAnnounce,
    },
    Registered {
        peer_code: String,
        #[serde(default)]
        observed_ip: String,
        #[serde(default)]
        server_time_ms: u64,
    },
    Heartbeat {
        device_id: String,
        #[serde(default)]
        lan_addrs: Vec<String>,
        #[serde(default)]
        wan_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        targets: Option<Vec<RemoteTargetSummary>>,
    },
    HeartbeatAck {
        server_time_ms: u64,
        #[serde(default)]
        observed_ip: String,
    },
    PunchHoleOffer {
        session_id: String,
        controller_device_id: String,
        peer_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    PunchHoleReady {
        session_id: String,
        host_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    /// Universal forward-compatible extension envelope allowing newer clients to exchange arbitrary
    /// new KRP signaling structures through un-upgraded `kuku-relay` nodes.
    KrpExtension {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        schema: String,
        #[serde(default)]
        must_understand: bool,
        #[serde(default)]
        payload: KrpExtPayload,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Computes `HMAC-SHA256(secret, message)` hex without C OpenSSL bindings (matching Node.js `node:crypto`).
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut o_pad = [0x5cu8; 64];
    let mut i_pad = [0x36u8; 64];
    for i in 0..64 {
        o_pad[i] ^= key_block[i];
        i_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    hex_encode(&outer.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_vec(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for &pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", b as char)),
    }
}

fn hex_decode_32(hex: &str) -> Result<[u8; 32], String> {
    let v = hex_decode_vec(hex)?;
    v.try_into()
        .map_err(|_| "expected 32-byte hex string".to_owned())
}

fn hex_decode_64(hex: &str) -> Result<[u8; 64], String> {
    let v = hex_decode_vec(hex)?;
    v.try_into()
        .map_err(|_| "expected 64-byte hex string".to_owned())
}

/// 7-day offline mutual-trust certificate issued by `KuKu Cloud` for LAN direct connections
/// even when WAN internet is unavailable (`docs/08` §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMeshLease {
    pub lease_id: String,
    pub user_id: String,
    pub email: String,
    pub device_id: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub display_name: String,
    pub os_platform: String,
    pub public_key_hex: String,
    pub policy: EntitlementPolicy,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl DeviceMeshLease {
    /// Returns true if the lease has not expired at `now_ms` (allowing 5-minute clock skew).
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms.saturating_add(300_000) >= self.issued_at_ms
            && now_ms < self.expires_at_ms
            && !self.signature_hex.is_empty()
    }

    /// Canonical deterministic signing payload verified by `KuKu Cloud` and mesh peers.
    pub fn canonical_signing_payload(&self) -> String {
        format!(
            "kuku-lease-v2:{}:{}:{}:{}:{:?}:{:?}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.lease_id,
            self.user_id,
            self.email,
            self.device_id,
            self.node_kind,
            self.apk_flavor,
            self.public_key_hex,
            self.policy.plan_id,
            self.policy.max_lan_fps,
            self.policy.max_wan_fps,
            self.policy.relay_rate_limit_kbps,
            self.policy.max_bound_nodes,
            self.policy.max_apk_upload_mb,
            self.issued_at_ms,
            self.expires_at_ms
        )
    }

    /// Signs the lease with Cloud Authority's 32-byte Ed25519 private key.
    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_signing_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    /// Cryptographically verifies expiry and Ed25519 signature against Cloud Authority's public key.
    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if now_ms.saturating_add(300_000) < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("device mesh lease expired or not yet valid".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_signing_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid device mesh lease Ed25519 signature: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLoginRequest {
    pub email: String,
    #[serde(default)]
    pub password: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRegisterRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

fn default_auth_ctx_true() -> bool {
    true
}

/// Native client auth policy & Cloudflare Turnstile context returned by `GET /v1/auth/context`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudAuthContextResponse {
    #[serde(default = "default_auth_ctx_true", alias = "allow_member_login")]
    pub allow_member_login: bool,
    #[serde(default = "default_auth_ctx_true", alias = "allow_member_register")]
    pub allow_member_register: bool,
    #[serde(default = "default_auth_ctx_true", alias = "allow_oauth_register")]
    pub allow_oauth_register: bool,
    #[serde(default, alias = "require_email_code_for_register")]
    pub require_email_code_for_register: bool,
    #[serde(default, alias = "enable_email_code_login")]
    pub enable_email_code_login: bool,
    #[serde(
        default = "default_auth_ctx_true",
        alias = "require_captcha_for_email_code"
    )]
    pub require_captcha_for_email_code: bool,
    #[serde(default, alias = "allowed_registration_email_domains")]
    pub allowed_registration_email_domains: Vec<String>,
    #[serde(default, alias = "smtp_configured")]
    pub smtp_configured: bool,
    #[serde(default, alias = "turnstile_enabled")]
    pub turnstile_enabled: bool,
    #[serde(default, alias = "turnstile_site_key")]
    pub turnstile_site_key: String,
    #[serde(default, alias = "turnstile_require_on_register")]
    pub turnstile_require_on_register: bool,
    #[serde(default, alias = "turnstile_require_on_login")]
    pub turnstile_require_on_login: bool,
    #[serde(default, alias = "turnstile_require_on_email_code")]
    pub turnstile_require_on_email_code: bool,
    #[serde(default, alias = "turnstile_embed_url")]
    pub turnstile_embed_url: String,
}

/// Graphic SVG CAPTCHA challenge returned by `GET /v1/auth/captcha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudAuthCaptchaResponse {
    #[serde(alias = "captcha_id")]
    pub captcha_id: String,
    #[serde(alias = "svg_data_uri")]
    pub svg_data_uri: String,
    #[serde(default, alias = "expires_in_secs")]
    pub expires_in_secs: u64,
}

/// Request body for `POST /v1/auth/email-code/send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSendAuthEmailCodeRequest {
    pub purpose: String,
    pub email: String,
    #[serde(default, alias = "captcha_id", skip_serializing_if = "Option::is_none")]
    pub captcha_id: Option<String>,
    #[serde(default, alias = "captcha_code", skip_serializing_if = "Option::is_none")]
    pub captcha_code: Option<String>,
    #[serde(
        default,
        alias = "turnstile_token",
        alias = "cfTurnstileResponse",
        alias = "cf_turnstile_response",
        skip_serializing_if = "Option::is_none"
    )]
    pub turnstile_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// Response body returned by `POST /v1/auth/email-code/send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSendAuthEmailCodeResponse {
    #[serde(default)]
    pub sent: bool,
    #[serde(default, alias = "target_email")]
    pub target_email: String,
    #[serde(default, alias = "cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default, alias = "expires_in_secs")]
    pub expires_in_secs: u64,
}

/// Native client passwordless email OTP login request (`POST /v1/auth/login-code`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudEmailCodeLoginRequest {
    pub email: String,
    #[serde(default, alias = "emailCode", alias = "code")]
    pub email_code: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLoginResponse {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub avatar: String,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CloudUpdateProfileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_prefs_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudUserProfileResponse {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub avatar: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_prefs_json: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRefreshRequest {
    pub refresh_token: String,
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudForgotPasswordRequest {
    pub email: String,
    #[serde(default)]
    pub locale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudForgotPasswordResponse {
    pub ok: bool,
    pub cooldown_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudResetPasswordRequest {
    pub email: String,
    pub code: String,
    pub new_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicChangelogEntry {
    pub version: String,
    pub date: String,
    /// `"all"` | `"kuku-remote"` | `"kukuvm"`
    pub product: String,
    pub title_zh: String,
    pub title_en: String,
    #[serde(default)]
    pub items_zh: Vec<String>,
    #[serde(default)]
    pub items_en: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackScreenshotUpload {
    pub file_name: String,
    pub content_type: String,
    pub data_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FeedbackSystemDiagnostics {
    #[serde(default)]
    pub os_platform: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub cpu_arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackSubmitRequest {
    /// `"kuku-remote"` | `"kukuvm"`
    pub product: String,
    /// `"bug"` | `"connection"` | `"performance"` | `"kuku_gfx"` | `"feature"` | `"account"` | `"other"`
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_info: Option<FeedbackSystemDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_email: Option<String>,
    #[serde(default)]
    pub screenshots: Vec<FeedbackScreenshotUpload>,
    /// Optional scrubbed diagnostic log excerpt attached when `"diagnostic_log"` is in `consented_fields`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_log: Option<String>,
    /// Explicit list of optional metadata keys the user consented to share:
    /// `"app_version"`, `"system_info"`, `"contact_email"`, `"screenshots"`, `"diagnostic_log"`, `"account_identity"`.
    #[serde(default)]
    pub consented_fields: Vec<String>,
    /// When signed in, whether to bind this feedback ticket to the authenticated cloud account
    /// (`None` / `Some(true)` binds by default; `Some(false)` forces anonymous unlinked submission).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_account: Option<bool>,
    /// Explicit user opt-in for outbound email notifications on support replies (`Some(false)` or `None` disables emails).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_notify: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackSubmitResponse {
    pub feedback_id: String,
    pub lookup_token: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackLookupTicket {
    pub feedback_id: String,
    pub lookup_token: String,
}

fn default_true_claim() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CloudFeedbackLookupRequest {
    #[serde(default)]
    pub tickets: Vec<CloudFeedbackLookupTicket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// When true and authenticated, also claim any HMAC-verified local tickets onto the signed-in account.
    #[serde(default = "default_true_claim")]
    pub claim_to_account: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackReplyPublic {
    pub reply_id: String,
    pub responder_name: String,
    pub body_text: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackFollowUpPublic {
    pub followup_id: String,
    /// `"comment"` (追评/补充) | `"reopen"` (新版本未解决，带日志重开)
    pub action: String,
    pub body_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default)]
    pub has_diagnostic_log: bool,
    #[serde(default)]
    pub screenshot_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<u8>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackStatusItem {
    pub feedback_id: String,
    pub product: String,
    pub category: String,
    pub description_excerpt: String,
    pub status: String,
    pub screenshot_count: usize,
    pub created_at_ms: u64,
    #[serde(default)]
    pub replies: Vec<CloudFeedbackReplyPublic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_app_version: Option<String>,
    #[serde(default)]
    pub has_diagnostic_log: bool,
    #[serde(default)]
    pub bound_to_account: bool,
    #[serde(default)]
    pub reopen_count: u32,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub followups: Vec<CloudFeedbackFollowUpPublic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackFollowUpRequest {
    /// `"comment"` (追评/补充) | `"reopen"` (新版本未解决，带日志重开)
    #[serde(default)]
    pub action: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_info: Option<FeedbackSystemDiagnostics>,
    #[serde(default)]
    pub screenshots: Vec<FeedbackScreenshotUpload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_log: Option<String>,
    #[serde(default)]
    pub consented_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackFollowUpResponse {
    pub feedback_id: String,
    pub followup_id: String,
    pub status: String,
    pub reopen_count: u32,
    pub updated_at_ms: u64,
    pub item: CloudFeedbackStatusItem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDeleteAccountRequest {
    pub password: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshDeviceRegistration {
    pub device_id: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub wol_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wol_macs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wol_broadcast_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNodeSummary {
    pub device_id: String,
    pub user_id: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub wol_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wol_macs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wol_broadcast_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    pub last_seen_ms: u64,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// S12: Optional 32-bit FNV-1a hash of the primary physical LAN default gateway IP/MAC stored
/// inside `MeshDeviceRegistration.ext` / `MeshNodeSummary.ext` (`#[serde(flatten)]`) so two
/// devices sharing common RFC1918 `192.168.{0,1}.0/24` behind different routers without `wan_v4`
/// never falsely classify as `SameLan` while keeping 100% wire & IPC ABI compatibility.
pub const EXT_KEY_PRIMARY_LAN_GW_HASH32: &str = "primary_lan_gw_hash32";

/// Monotonic epoch-ms timestamp stored inside `MeshNodeSummary.ext` (`#[serde(flatten)]`) when
/// a device's canonical `display_name` has been explicitly renamed via Cloud API / Control Center,
/// allowing controlled hosts and all clients to converge to the authoritative global name with
/// zero wire or IPC ABI breakage.
pub const EXT_KEY_DISPLAY_NAME_UPDATED_AT_MS: &str = "display_name_updated_at_ms";

impl MeshDeviceRegistration {
    pub fn primary_lan_gw_hash32(&self) -> Option<u32> {
        self.ext
            .get(EXT_KEY_PRIMARY_LAN_GW_HASH32)
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&h| h != 0)
    }

    pub fn set_primary_lan_gw_hash32(&mut self, hash: Option<u32>) {
        match hash.filter(|&h| h != 0) {
            Some(h) => {
                let _ = self.ext.insert_checked(
                    EXT_KEY_PRIMARY_LAN_GW_HASH32,
                    serde_json::Value::from(h),
                );
            }
            None => {
                self.ext.remove(EXT_KEY_PRIMARY_LAN_GW_HASH32);
            }
        }
    }
}

impl MeshNodeSummary {
    /// Returns `true` only when the controlled host has explicitly configured and enabled WoL
    /// with at least one normalized hardware MAC address.
    pub fn is_wol_ready(&self) -> bool {
        self.wol_enabled && !self.wol_macs.is_empty()
    }

    pub fn primary_lan_gw_hash32(&self) -> Option<u32> {
        self.ext
            .get(EXT_KEY_PRIMARY_LAN_GW_HASH32)
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&h| h != 0)
    }

    /// Returns the authoritative global device rename timestamp (epoch ms), or `0` if unset.
    pub fn display_name_updated_at_ms(&self) -> u64 {
        self.ext
            .get(EXT_KEY_DISPLAY_NAME_UPDATED_AT_MS)
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    }

    /// Records the authoritative global device rename timestamp in `ext`.
    pub fn set_display_name_updated_at_ms(&mut self, updated_at_ms: u64) {
        if updated_at_ms > 0 {
            let _ = self.ext.insert_checked(
                EXT_KEY_DISPLAY_NAME_UPDATED_AT_MS,
                serde_json::Value::from(updated_at_ms),
            );
        } else {
            self.ext.remove(EXT_KEY_DISPLAY_NAME_UPDATED_AT_MS);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WakeOnLanHttpRequest {
    #[serde(default)]
    pub macs: Vec<String>,
    #[serde(default)]
    pub broadcast_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_device_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeOnLanHttpResponse {
    pub target_device_id: String,
    pub target_online: bool,
    #[serde(default)]
    pub normalized_macs: Vec<String>,
    pub dispatched_peer_count: usize,
    #[serde(default)]
    pub dispatched_peer_ids: Vec<String>,
}

/// Parses a MAC address string (`AA:BB:CC:DD:EE:FF`, `AA-BB-CC-DD-EE-FF`, `AABB.CCDD.EEFF`, or
/// `AABBCCDDEEFF`), rejecting all-zero, broadcast (`FF:FF:FF:FF:FF:FF`), and multicast (`lsb(byte0)=1`) MACs.
pub fn parse_unicast_wol_mac(raw: &str) -> Option<[u8; 6]> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if clean.len() != 12 {
        return None;
    }
    let mut mac = [0u8; 6];
    let bytes = clean.as_bytes();
    for (i, slot) in mac.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    if mac == [0u8; 6] || mac == [0xff; 6] || (mac[0] & 0x01) != 0 {
        return None;
    }
    Some(mac)
}

/// Formats a 6-byte hardware MAC address as uppercase colon-delimited `AA:BB:CC:DD:EE:FF`.
pub fn format_wol_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Normalizes and deduplicates unicast hardware MAC addresses (max 16).
pub fn normalize_wol_mac_list(macs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in macs {
        if let Some(parsed) = parse_unicast_wol_mac(raw) {
            let formatted = format_wol_mac(parsed);
            if !out.contains(&formatted) {
                out.push(formatted);
                if out.len() >= 16 {
                    break;
                }
            }
        }
    }
    out
}

/// Sanitizes broadcast IPv4 destinations (`a.b.c.d` or `a.b.c.d:port`) into normalized IPv4 strings (max 16).
pub fn normalize_wol_broadcast_addrs(addrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        let ip_opt = trimmed
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .or_else(|| {
                trimmed
                    .parse::<std::net::SocketAddrV4>()
                    .ok()
                    .map(|sa| *sa.ip())
            });
        if let Some(ip) = ip_opt
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
        {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
                if out.len() >= 16 {
                    break;
                }
            }
        }
    }
    out
}

/// Builds a standard 102-byte IEEE 802.3 Wake-on-LAN magic packet (`6 x 0xFF` + `16 x MAC`).
pub fn build_wol_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0xffu8; 102];
    for chunk in pkt[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&mac);
    }
    pkt
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNodeRttProbe {
    pub node_id: String,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySessionRequest {
    pub target_device_id: String,
    #[serde(
        default,
        alias = "controllerDeviceId",
        skip_serializing_if = "Option::is_none"
    )]
    pub controller_device_id: Option<String>,
    #[serde(
        default,
        alias = "controllerDeviceName",
        skip_serializing_if = "Option::is_none"
    )]
    pub controller_device_name: Option<String>,
    #[serde(
        default,
        alias = "controllerOs",
        skip_serializing_if = "Option::is_none"
    )]
    pub controller_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_relay_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_rtts: Vec<RelayNodeRttProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_node_ids: Vec<String>,
    /// When `true`, restricts relay scheduling strictly to `OfficialManaged` backbone nodes,
    /// bypassing `CommunityContributed` nodes even if they have lower RTT.
    #[serde(default, alias = "officialOnly")]
    pub official_only: bool,
    /// When `true` (e.g. `https://web-remote.kukuvm.com` browser controller), restricts relay
    /// scheduling strictly to `wss://` TLS-terminated nodes and falls back to the built-in Cloud
    /// WSS relay rather than plain `ws://` endpoints blocked by browser Mixed Content policy.
    #[serde(default, alias = "requireWss")]
    pub require_wss: bool,
    /// When `true`, forces allocation on the built-in Cloud relay so browser clients behind
    /// WebSocket-blocking / WebRTC-blocking firewalls can tunnel KRP E2EE frames over pure HTTPS
    /// (`/v1/relay-http/{session_id}/{down,poll,up,close}`).
    #[serde(default, alias = "forceHttpTunnel")]
    pub force_http_tunnel: bool,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// Client-attested transport byte counter receipt sent by Controller (`POST /v1/relay/client-receipt`)
/// or Host (`SignalEnvelope::RelayTrafficReceipt`) so `KuKu Cloud` cross-checks untrusted community
/// relay `RelayUsageSliceReport` claims without exposing any billing logic on clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTrafficReceiptRequest {
    pub session_id: String,
    /// `"controller"` or `"host"`
    pub role: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    #[serde(default)]
    pub closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySessionTicket {
    pub session_id: String,
    pub target_device_id: String,
    pub relay_ws_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_https_url: Option<String>,
    pub controller_token: String,
    pub host_token: String,
    pub policy: EntitlementPolicy,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_node_id: Option<String>,
    #[serde(default)]
    pub official_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_parallel_lanes: Option<u8>,
    /// Top ranked standby Official Relay certificates returned by `KuKu Cloud` so clients can
    /// warm secondary candidates and fail over in <200ms without an extra directory round-trip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby_candidates: Vec<OfficialRelayNodeCert>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// Converts a `/v1/relay/{session_id}` WebSocket URL into its corresponding `KRP-HTTP v1`
/// `/v1/relay-http/{session_id}` HTTPS/HTTP base URL.
pub fn relay_ws_to_http_tunnel_url(relay_ws_url: &str) -> Option<String> {
    let trimmed = relay_ws_url.trim().trim_end_matches('/');
    let http_url = if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_owned()
    } else {
        return None;
    };
    if let Some((prefix, sid)) = http_url.rsplit_once("/v1/relay/") {
        Some(format!("{prefix}/v1/relay-http/{sid}"))
    } else if http_url.contains("/v1/relay-http/") {
        Some(http_url)
    } else {
        None
    }
}

impl RelaySessionTicket {
    pub fn controller_ws_url(&self) -> String {
        let sep = if self.relay_ws_url.contains('?') { '&' } else { '?' };
        format!(
            "{}{sep}role=controller&token={}",
            self.relay_ws_url, self.controller_token
        )
    }

    pub fn host_ws_url(&self) -> String {
        let sep = if self.relay_ws_url.contains('?') { '&' } else { '?' };
        format!("{}{sep}role=host&token={}", self.relay_ws_url, self.host_token)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTrustMode {
    #[default]
    Trusted,
    Temporary,
    PivPortable,
}

/// Derives the deterministic single-slot logical device ID for a bound PIV hardware key so
/// roaming across multiple office PCs never pollutes user device quotas (`docs/22` §5.4).
pub fn derive_piv_portable_device_id(key_id: &str) -> String {
    let digest = Sha256::digest(format!("kuku-piv-dev-v1:{}", key_id.trim()).as_bytes());
    format!("piv-{}", hex_encode(&digest[..8]))
}

/// Returns `true` when `device_id` matches the deterministic `"piv-<16hex>"` format.
pub fn is_piv_portable_device_id(device_id: &str) -> bool {
    let trimmed = device_id.trim();
    trimmed.starts_with("piv-")
        && trimmed.len() == 20
        && trimmed[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalizes an HTTP/HTTPS origin for domain-bound PIV challenge signing (`docs/22` §4.4).
pub fn normalize_piv_cloud_origin(cloud_origin: &str) -> String {
    let trimmed = cloud_origin.trim().trim_end_matches('/');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let host = rest.split(['/', '?']).next().unwrap_or("").trim();
        format!("{}://{}", scheme.to_ascii_lowercase(), host.to_ascii_lowercase())
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Builds the canonical message string whose SHA-256 digest is signed by PIV Slot `9A`/`82`
/// during login/renewal (allowing `ring::signature::UnparsedPublicKey::verify` on `KuKu Cloud`
/// to verify raw hardware `GENERAL AUTHENTICATE` signatures over `SHA256(message)` directly).
pub fn canonical_piv_auth_message(
    cloud_origin: &str,
    challenge_id: &str,
    server_nonce: &str,
    client_nonce: &str,
    portable_device_id: &str,
    pub_fp: &str,
) -> String {
    format!(
        "kuku-piv-auth-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        normalize_piv_cloud_origin(cloud_origin),
        challenge_id.trim(),
        server_nonce.trim(),
        client_nonce.trim(),
        portable_device_id.trim(),
        pub_fp.trim().to_ascii_lowercase(),
    )
}

/// Computes the canonical SHA-256 digest signed by PIV Slot `9A`/`82` during login/renewal.
pub fn canonical_piv_auth_transcript(
    cloud_origin: &str,
    challenge_id: &str,
    server_nonce: &str,
    client_nonce: &str,
    portable_device_id: &str,
    pub_fp: &str,
) -> [u8; 32] {
    let payload = canonical_piv_auth_message(
        cloud_origin,
        challenge_id,
        server_nonce,
        client_nonce,
        portable_device_id,
        pub_fp,
    );
    let digest = Sha256::digest(payload.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Builds the canonical Proof-of-Possession message signed during PIV enrollment.
pub fn canonical_piv_enroll_message(
    user_id: &str,
    enroll_nonce: &str,
    auth_pubkey_hex: &str,
    km_pubkey_hex: &str,
) -> String {
    format!(
        "kuku-piv-enroll-v1\n{}\n{}\n{}\n{}",
        user_id.trim(),
        enroll_nonce.trim(),
        auth_pubkey_hex.trim().to_ascii_lowercase(),
        km_pubkey_hex.trim().to_ascii_lowercase(),
    )
}

/// Computes the canonical SHA-256 Proof-of-Possession digest signed by PIV Slot `9A`/`82` during enrollment.
pub fn canonical_piv_enroll_transcript(
    user_id: &str,
    enroll_nonce: &str,
    auth_pubkey_hex: &str,
    km_pubkey_hex: &str,
) -> [u8; 32] {
    let payload = canonical_piv_enroll_message(user_id, enroll_nonce, auth_pubkey_hex, km_pubkey_hex);
    let digest = Sha256::digest(payload.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PivEnrollStartRequest {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivEnrollStartResponse {
    pub enroll_nonce: String,
    pub expires_at_ms: u64,
    pub recommended_auth_slot: String,
    pub recommended_km_slot: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivEnrollFinishRequest {
    pub enroll_nonce: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub auth_slot: String,
    #[serde(default)]
    pub key_mgmt_slot: String,
    #[serde(default)]
    pub algorithm: String,
    pub auth_pubkey_hex: String,
    pub km_pubkey_hex: String,
    pub pop_signature_hex: String,
    #[serde(default)]
    pub attestation_vendor: String,
    #[serde(default)]
    pub touch_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivCredentialSummary {
    pub key_id: String,
    pub label: String,
    pub auth_slot: String,
    pub key_mgmt_slot: String,
    pub algorithm: String,
    pub auth_pubkey_fp_hex: String,
    pub km_pubkey_hex: String,
    pub attestation_vendor: String,
    pub touch_policy: String,
    pub status: String,
    pub created_at_ms: u64,
    pub last_used_at_ms: u64,
    pub last_used_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivEnrollFinishResponse {
    pub credential: PivCredentialSummary,
    pub cert_der_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivChallengeRequest {
    pub key_id: String,
    pub portable_device_id: String,
    pub client_nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivChallengeResponse {
    pub challenge_id: String,
    pub server_nonce: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivVerifyRequest {
    pub challenge_id: String,
    pub key_id: String,
    pub portable_device_id: String,
    pub client_nonce: String,
    pub signature_hex: String,
    #[serde(default)]
    pub host_label: String,
    #[serde(default)]
    pub os_platform: String,
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default)]
    pub trust_mode: DeviceTrustMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivRenewRequest {
    pub key_id: String,
    pub challenge_id: String,
    pub client_nonce: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PivRevokeRequest {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncPolicy {
    #[default]
    PivOrPassphrase,
    HardwareOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncKeyslotKind {
    PivEcdhP256,
    Argon2idPassphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncKeyslotEntry {
    pub slot_id: String,
    pub kind: SyncKeyslotKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piv_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piv_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_pub_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_m_kib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_t: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_p: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_salt_hex: Option<String>,
    pub wrapped_sync_dek: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncKeyringPayload {
    pub keyring_version: u32,
    #[serde(default)]
    pub sync_policy: SyncPolicy,
    #[serde(default)]
    pub pending_dek_rotation: bool,
    #[serde(default)]
    pub keyslots: Vec<SyncKeyslotEntry>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPrefField {
    pub value: serde_json::Value,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub rev: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncPrefsV2Payload {
    pub version: u32,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub fields: std::collections::BTreeMap<String, SyncPrefField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EncryptedVaultSyncPayload {
    pub revision: u64,
    pub keyring_version: u32,
    pub ciphertext_b64: String,
    #[serde(default)]
    pub payload_sha256: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultSyncConflict {
    pub error: String,
    pub current: EncryptedVaultSyncPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrCreateRequest {
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrCreateResponse {
    pub qr_id: String,
    pub secret: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrConfirmRequest {
    pub trust_mode: DeviceTrustMode,
    #[serde(default = "default_temp_idle_timeout_mins")]
    pub idle_timeout_mins: u32,
}

fn default_temp_idle_timeout_mins() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrStatusResponse {
    /// `"pending" | "scanned" | "confirmed" | "expired"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_name: Option<String>,
    #[serde(default)]
    pub trust_mode: DeviceTrustMode,
    #[serde(default = "default_temp_idle_timeout_mins")]
    pub idle_timeout_mins: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<CloudLoginResponse>,
}

/// Request sent by an already signed-in KuKu Remote client (`+ Add Device -> One-Click Linux Setup`)
/// to mint a short-lived, single-use device enrollment token (`kkenr_<hex>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDeviceEnrollCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
    #[serde(default)]
    pub allow_mcp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDeviceEnrollCreateResponse {
    pub enroll_token: String,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_name: Option<String>,
    #[serde(default)]
    pub allow_mcp: bool,
}

/// Redeemed once by `kuku-remote-agent enroll --token <kkenr_...>` (or `install.sh --token <kkenr_...>`)
/// to register its locally-generated Ed25519 host identity into the owner's account mesh without
/// typing passwords or scanning a QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDeviceEnrollRedeemRequest {
    pub enroll_token: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDeviceEnrollRedeemResponse {
    pub login: CloudLoginResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_name: Option<String>,
    #[serde(default)]
    pub allow_mcp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicOAuthProviderBrief {
    pub provider_code: String,
    pub display_name: String,
    #[serde(default)]
    pub icon_url: String,
    /// Owning Control Center scope (`"kuku_remote"` | `"kukuvm"`) holding the IdP app & callback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_scope: Option<String>,
    /// `true` when inherited from the sibling Control Center via cross-scope OAuth sharing.
    #[serde(default)]
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAppSsoStartRequest {
    /// `"kuku-remote"` (`control-remote.kukuvm.com`) | `"kukuvm"` (`control.kukuvm.com`)
    pub product: String,
    /// Optional target Control Center scope (`"kuku_remote"` | `"kukuvm"`) to handle browser consent.
    /// Defaults to `product`'s native Control Center when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scope: Option<String>,
    /// Lowercase 64-char SHA-256 hex digest of the client's 256-bit `code_verifier`.
    pub code_challenge_sha256: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAppSsoStartResponse {
    pub ticket_id: String,
    pub verification_code: String,
    pub authorize_url: String,
    pub control_origin: String,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub oauth_providers: Vec<PublicOAuthProviderBrief>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAppSsoPollRequest {
    pub code_verifier: String,
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAppSsoPollResponse {
    /// `"pending" | "approved" | "expired" | "cancelled"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_name: Option<String>,
    #[serde(default)]
    pub trust_mode: DeviceTrustMode,
    #[serde(default = "default_temp_idle_timeout_mins")]
    pub idle_timeout_mins: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<CloudLoginResponse>,
}

/// Computes lowercase 64-char SHA-256 hex digest of `input` (used for App SSO PKCE `S256` verification).
pub fn sha256_hex_str(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex_encode(&digest)
}

/// Resolves the canonical Control Center origin (`https://control-remote.kukuvm.com` vs
/// `https://control.kukuvm.com`) for `product`, while preserving custom/loopback dev origins.
pub fn resolve_control_center_origin_for_product(
    product: &str,
    configured_cloud_url: Option<&str>,
) -> String {
    if let Some(raw) = configured_cloud_url {
        let clean = raw.trim().trim_end_matches('/');
        if !clean.is_empty()
            && !clean.eq_ignore_ascii_case("https://api.kukuvm.com")
            && !clean.eq_ignore_ascii_case("https://cloud.kukuvm.com")
            && !clean.eq_ignore_ascii_case("https://control-remote.kukuvm.com")
            && !clean.eq_ignore_ascii_case("https://control.kukuvm.com")
        {
            return clean.to_owned();
        }
    }
    if matches!(
        product.trim().to_ascii_lowercase().as_str(),
        "kukuvm" | "kuku_vm" | "vm"
    ) {
        DEFAULT_VM_CONTROL_CENTER_URL.to_owned()
    } else {
        DEFAULT_REMOTE_CONTROL_CENTER_URL.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRemoteDeviceSignOutRequest {
    pub caller_platform: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRenameMeshDeviceRequest {
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRenameMeshDeviceResponse {
    pub device_id: String,
    pub display_name: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudPolicyRefreshResponse {
    pub user_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub avatar: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_prefs_json: Option<String>,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
}

/// Persistent WebSocket envelope on `KuKu Cloud` `/v1/signal` (`docs/08` §3 & `docs/09` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum SignalEnvelope {
    AuthenticateSession {
        access_token: String,
        #[serde(default)]
        controller_device_id: String,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        ext_proto_ver: u8,
    },
    RegisterDevice {
        access_token: String,
        registration: MeshDeviceRegistration,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        ext_proto_ver: u8,
    },
    Registered {
        device_id: String,
        policy: EntitlementPolicy,
        #[serde(default, deserialize_with = "deserialize_lossy_vec")]
        nodes: Vec<MeshNodeSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_profile: Option<Box<crate::policy::DynamicNetworkProfile>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        relay_nodes: Vec<OfficialRelayNodeCert>,
        #[serde(default)]
        display_name: String,
        #[serde(default)]
        avatar: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_prefs_json: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_country_code: Option<String>,
    },
    Heartbeat {
        device_id: String,
        targets: Vec<RemoteTargetSummary>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        lan_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        wan_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reauth_dpop: Option<String>,
    },
    /// Application-layer `Message::Text` keepalive ACK from `KuKu Cloud` so CDN edge proxies
    /// (e.g. Cloudflare, which terminates RFC 6455 `Ping`/`Pong` hop-by-hop) deliver real bytes
    /// to client `reader.read()` every heartbeat cycle without triggering idle or dead-man drops.
    HeartbeatAck {
        #[serde(default)]
        server_time_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reauth_nonce: Option<String>,
    },
    DirectorySnapshot {
        #[serde(default, deserialize_with = "deserialize_lossy_vec")]
        nodes: Vec<MeshNodeSummary>,
    },
    RelayOpen {
        session_id: String,
        host_device_id: String,
        relay_ws_url: String,
        host_token: String,
        policy: EntitlementPolicy,
        #[serde(default)]
        is_self_hosted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_cert: Option<OfficialRelayNodeCert>,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    /// Ephemeral client-to-host custom self-hosted relay trigger forwarded purely in RAM by signaling.
    /// `KuKu Cloud` NEVER stores, logs, inspects, or dials `relay_ws_url`.
    EphemeralSelfHostedBridge {
        target_device_id: String,
        session_id: String,
        relay_ws_url: String,
        host_token: String,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    /// RustDesk `hbbs`-inspired WAN/LAN P2P hole-punch negotiation (same-account devices ONLY).
    PunchHoleRequest {
        target_device_id: String,
        session_id: String,
        controller_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    PunchHoleOffer {
        session_id: String,
        controller_device_id: String,
        peer_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    PunchHoleReady {
        target_device_id: String,
        session_id: String,
        host_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
        ext: KrpExtBag,
    },
    /// Universal forward-compatible extension envelope routed across same-account devices on
    /// `KuKu Cloud` `/v1/signal` (or handled as a server extension when `target_device_id` is `None`).
    /// `from_device_id` is unconditionally stamped by the server from the authenticated socket.
    KrpExtension {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        schema: String,
        #[serde(default)]
        must_understand: bool,
        #[serde(default)]
        payload: KrpExtPayload,
    },
    PolicyUpdated {
        policy: EntitlementPolicy,
    },
    /// Real-time profile (nickname / avatar) sync pushed to all online devices of the same account.
    ProfileUpdated {
        display_name: String,
        #[serde(default)]
        avatar: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_prefs_json: Option<String>,
        #[serde(default)]
        updated_at_ms: u64,
    },
    /// Hot-reloaded transport, P2P race & QoS profile broadcast live to all connected devices.
    NetworkProfileUpdated {
        network_profile: crate::policy::DynamicNetworkProfile,
    },
    /// Signed Cloud Control-Plane URL migration broadcast so connected devices seamlessly follow domain/IP changes.
    CloudEndpointMigrated {
        directive: SignedCloudEndpointDirective,
    },
    /// Pushed by `KuKu Cloud` when a mobile phone signs out a desktop device's account remotely.
    RemoteAccountSignOut {
        target_device_id: String,
        #[serde(default)]
        reason: String,
    },
    /// Pushed by `KuKu Cloud` to remaining online hosts whenever a peer device is kicked,
    /// removed, or revoked so controlled hosts immediately sever any active KRP session
    /// from that controller and revoke its local trusted-controller entry & stale offline lease.
    PeerDeviceRevoked {
        revoked_device_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revoked_pubkey_hex: Option<String>,
        #[serde(default)]
        reason: String,
        #[serde(default)]
        revoked_at_ms: u64,
    },
    /// Sent by a Host or Controller over `/v1/signal` to attest raw encrypted bytes sent/received
    /// across a relay session, defeating byte-inflation attacks by untrusted community relay nodes.
    RelayTrafficReceipt {
        session_id: String,
        role: String,
        tx_bytes: u64,
        rx_bytes: u64,
        #[serde(default)]
        closed: bool,
    },
    /// Same-account Wake-on-LAN forward dispatched by `KuKu Cloud` to online peers on the offline target's LAN.
    WakeOnLanRequest {
        target_device_id: String,
        #[serde(default)]
        controller_device_id: String,
        #[serde(default)]
        macs: Vec<String>,
        #[serde(default)]
        broadcast_addrs: Vec<String>,
        #[serde(default)]
        lan_addrs: Vec<String>,
    },
    /// Broadcast when encrypted Plane B vault or keyring advances so active devices pull/merge.
    VaultSyncUpdated {
        revision: u64,
        keyring_version: u32,
        #[serde(default)]
        updated_at_ms: u64,
    },
    /// Broadcast immediately when a user revokes a PIV hardware key in Control Center.
    PivKeyRevoked {
        key_id: String,
        #[serde(default)]
        revoked_at_ms: u64,
        #[serde(default)]
        reason: String,
    },
    Error {
        code: String,
        message: String,
    },
}

// ==================== Authenticator TOTP 2FA DTOs (Issue #39 / docs/30) ====================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaChallengeResponse {
    pub mfa_required: bool,
    pub mfa_methods: Vec<String>,
    pub mfa_challenge_token: String,
    pub expires_in_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CloudLoginOrMfaResponse {
    MfaRequired(MfaChallengeResponse),
    Authenticated(Box<CloudLoginResponse>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpStatusResponse {
    pub totp_enabled: bool,
    #[serde(default)]
    pub pending_setup: bool,
    #[serde(default)]
    pub recovery_codes_remaining: usize,
    #[serde(default)]
    pub piv_key_count: usize,
    #[serde(default)]
    pub require_totp_even_with_piv: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TotpSetupRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piv_step_up_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpSetupResponse {
    pub secret_base32: String,
    pub otpauth_uri: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub digits: u8,
    #[serde(default)]
    pub period: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfirmRequest {
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfirmResponse {
    pub totp_enabled: bool,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TotpVerifyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_challenge_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpStepUpVerifyResponse {
    pub verified: bool,
    pub method: String,
    pub step_up_token: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TotpDisableRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piv_step_up_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpRegenerateRecoveryRequest {
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpRecoveryCodesResponse {
    pub recovery_codes: Vec<String>,
    pub recovery_codes_remaining: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpPolicyRequest {
    pub require_totp_even_with_piv: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpPolicyResponse {
    pub require_totp_even_with_piv: bool,
}

// ============================================================================
// Touch Virtual Key Mapping Cloud Library, Roaming & Short Share Codes (`docs/36`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKeymapPlanSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub game_tag: String,
    #[serde(default)]
    pub target_os: String,
    #[serde(default)]
    pub is_official: bool,
    #[serde(default)]
    pub is_recommended: bool,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub control_count: u32,
    #[serde(default)]
    pub download_count: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKeymapPlanDetail {
    #[serde(flatten)]
    pub summary: CloudKeymapPlanSummary,
    pub plan_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CloudKeymapPlanListResponse {
    #[serde(default)]
    pub items: Vec<CloudKeymapPlanSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKeymapPlanUpsertRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub game_tag: String,
    #[serde(default)]
    pub target_os: String,
    #[serde(default)]
    pub control_count: u32,
    pub plan_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CloudKeymapShareRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKeymapShareResponse {
    pub share_code: String,
    pub plan_name: String,
    pub control_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKeymapImportRequest {
    pub share_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKeymapImportResponse {
    pub share_code: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub category: String,
    pub plan_json: String,
    #[serde(default)]
    pub author_hint: String,
    #[serde(default)]
    pub import_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminOfficialKeymapUpsertRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub game_tag: String,
    #[serde(default)]
    pub target_os: String,
    #[serde(default)]
    pub is_recommended: bool,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub control_count: u32,
    pub plan_json: String,
}

#[cfg(test)]
mod self_hosted_relay_schema_tests {
    use super::*;

    #[test]
    fn self_hosted_relay_node_backward_compat_and_additive_fields() {
        let legacy_json = r#"{"id":"sh-1","name":"NAS","ws_url":"ws://192.168.1.10:17690","access_token":"secret123"}"#;
        let parsed: SelfHostedRelayNode =
            serde_json::from_str(legacy_json).expect("deserialize legacy SelfHostedRelayNode");
        assert_eq!(parsed.id, "sh-1");
        assert_eq!(parsed.connection_mode, None);
        assert_eq!(parsed.link_mode, None);
        assert_eq!(parsed.updated_at_ms, 0);

        let enriched = SelfHostedRelayNode {
            id: "sh-2".into(),
            name: "Edge".into(),
            ws_url: "wss://relay.example.com:17690".into(),
            access_token: None,
            server_pubkey_hex: Some("ab".repeat(32)),
            connection_mode: Some("relay_only".into()),
            link_mode: Some("https_stream".into()),
            updated_at_ms: 1_760_000_999_000,
        };
        let serialized = serde_json::to_string(&enriched).unwrap();
        let roundtrip: SelfHostedRelayNode = serde_json::from_str(&serialized).unwrap();
        assert_eq!(roundtrip, enriched);
    }

    #[test]
    fn relay_cert_and_mesh_lease_allow_5min_clock_skew_but_reject_far_future_or_expired() {
        let authority_secret = [11u8; 32];
        let signing = SigningKey::from_bytes(&authority_secret);
        let pub_hex = hex_encode(&signing.verifying_key().to_bytes());
        let sec_hex = hex_encode(&authority_secret);

        let issued = 1_000_000u64;
        let expires = 2_000_000u64;
        let mut cert = OfficialRelayNodeCert {
            node_id: "hk-edge-1".into(),
            display_name: "HK Edge 1".into(),
            region: "ap-east-1".into(),
            ws_url: "wss://relay-hk.kukuvm.com:17690".into(),
            node_pubkey_hex: hex_encode(&[22u8; 32]),
            issued_at_ms: issued,
            expires_at_ms: expires,
            signature_hex: String::new(),
        };
        cert.sign_with_secret_hex(&sec_hex).unwrap();
        // Local host clock lagging Cloud by 120s (within 300s leeway) must succeed
        assert!(cert.verify_with_authority_pubkey(&pub_hex, issued - 120_000).is_ok());
        assert!(cert.verify_with_authority_pubkey(&pub_hex, issued - 300_000).is_ok());
        // Beyond 300s future skew or expired must be rejected
        assert!(cert.verify_with_authority_pubkey(&pub_hex, issued - 300_001).is_err());
        assert!(cert.verify_with_authority_pubkey(&pub_hex, expires).is_err());

        let mut lease = DeviceMeshLease {
            lease_id: "lease-skew".into(),
            user_id: "u-1".into(),
            email: "u@kukuvm.com".into(),
            device_id: "dev-win-1".into(),
            node_kind: RemoteNodeKind::WindowsDesktop,
            apk_flavor: None,
            display_name: "Win Host".into(),
            os_platform: "windows".into(),
            public_key_hex: hex_encode(&[33u8; 32]),
            policy: EntitlementPolicy::pioneer_free(),
            issued_at_ms: issued,
            expires_at_ms: expires,
            signature_hex: String::new(),
        };
        lease.sign_with_secret_hex(&sec_hex).unwrap();
        assert!(lease.is_valid_at(issued - 120_000));
        assert!(lease.verify_with_authority_pubkey(&pub_hex, issued - 120_000).is_ok());
        assert!(!lease.is_valid_at(issued - 300_001));
        assert!(lease.verify_with_authority_pubkey(&pub_hex, issued - 300_001).is_err());
        assert!(lease.verify_with_authority_pubkey(&pub_hex, expires).is_err());
    }

    #[test]
    fn wol_mac_normalization_and_magic_packet_construction() {
        assert_eq!(parse_unicast_wol_mac("00:00:00:00:00:00"), None);
        assert_eq!(parse_unicast_wol_mac("ff:ff:ff:ff:ff:ff"), None);
        // Multicast bit set on first octet (`01:...`) is rejected for unicast NICs
        assert_eq!(parse_unicast_wol_mac("01:00:5e:00:00:01"), None);
        assert_eq!(parse_unicast_wol_mac("not-a-mac"), None);

        let mac = parse_unicast_wol_mac("a4-bb-6d-12-34-56").expect("valid mac");
        assert_eq!(mac, [0xa4, 0xbb, 0x6d, 0x12, 0x34, 0x56]);
        assert_eq!(format_wol_mac(mac), "A4:BB:6D:12:34:56");

        let normalized = normalize_wol_mac_list(&[
            "a4-bb-6d-12-34-56".into(),
            "A4:BB:6D:12:34:56".into(),
            "00:00:00:00:00:00".into(),
            "38f9.d301.0203".into(),
        ]);
        assert_eq!(
            normalized,
            vec!["A4:BB:6D:12:34:56".to_owned(), "38:F9:D3:01:02:03".to_owned()]
        );

        let bcasts = normalize_wol_broadcast_addrs(&[
            "192.168.1.255:9".into(),
            "192.168.1.255".into(),
            "127.0.0.1".into(),
            "0.0.0.0".into(),
            "255.255.255.255".into(),
        ]);
        assert_eq!(
            bcasts,
            vec!["192.168.1.255".to_owned(), "255.255.255.255".to_owned()]
        );

        let pkt = build_wol_magic_packet(mac);
        assert_eq!(&pkt[..6], &[0xff; 6]);
        for rep in 0..16 {
            let start = 6 + rep * 6;
            assert_eq!(&pkt[start..start + 6], &mac);
        }

        let summary_json = r#"{
            "device_id":"d1","user_id":"u1","display_name":"Win","os_platform":"windows",
            "node_kind":"windows_desktop","online":false,"krp_port":17582,
            "wol_macs":["AA:BB:CC:DD:EE:FF"],"requires_pin":false,"targets":[],"last_seen_ms":1
        }"#;
        let parsed_default: MeshNodeSummary = serde_json::from_str(summary_json).unwrap();
        assert!(!parsed_default.wol_enabled);
        assert!(!parsed_default.is_wol_ready());

        let mut ready = parsed_default;
        ready.wol_enabled = true;
        assert!(ready.is_wol_ready());
        ready.wol_macs.clear();
        assert!(!ready.is_wol_ready());
    }

    #[test]
    fn piv_portable_device_id_and_transcript_are_deterministic() {
        let dev_id = derive_piv_portable_device_id("pivk_01JABC123");
        assert!(is_piv_portable_device_id(&dev_id));
        assert_eq!(dev_id, derive_piv_portable_device_id("  pivk_01JABC123  "));
        assert!(!is_piv_portable_device_id("dev-win-1"));

        let d1 = canonical_piv_auth_transcript(
            "HTTPS://API.KUKUVM.COM/",
            "ch-1",
            "sn-1",
            "cn-1",
            &dev_id,
            "AABB",
        );
        let d2 = canonical_piv_auth_transcript(
            "https://api.kukuvm.com/v1/auth/piv",
            "ch-1",
            "sn-1",
            "cn-1",
            &dev_id,
            "aabb",
        );
        assert_eq!(d1, d2);
        let d3 = canonical_piv_auth_transcript(
            "https://evil.example.com",
            "ch-1",
            "sn-1",
            "cn-1",
            &dev_id,
            "aabb",
        );
        assert_ne!(d1, d3);

        let mode: DeviceTrustMode = serde_json::from_str("\"piv_portable\"").unwrap();
        assert_eq!(mode, DeviceTrustMode::PivPortable);
    }

    #[test]
    fn ota_mirror_urls_preserve_ed25519_sig_and_enforce_ssrf_hygiene() {
        let secret = [0x33u8; 32];
        let secret_hex = hex_encode(&secret);
        let pubkey_hex = hex_encode(&SigningKey::from_bytes(&secret).verifying_key().to_bytes());

        let mut art = SignedClientOtaArtifact {
            id: "ota-ui-test".into(),
            product: "kuku-remote".into(),
            kind: OtaArtifactKind::UiBundle,
            platform: "any".into(),
            channel: "stable".into(),
            version: "0.1.9.008".into(),
            baseline_semver: "0.1.9".into(),
            required_ipc_abi: 3,
            min_native_version: String::new(),
            download_url: "https://downloads.kukuvm.com/remote/ota/ui-bundle-0.1.9.008.tar.gz".into(),
            mirror_urls: Vec::new(),
            sha256_hex: "c".repeat(64),
            file_size_bytes: 512_000,
            enabled: true,
            allow_rollback: true,
            issued_at_ms: 10_000,
            expires_at_ms: 90_000,
            signature_hex: String::new(),
        };
        art.sign_with_secret_hex(&secret_hex).unwrap();

        // Injecting mirror_urls dynamically on server MUST keep canonical_payload signature valid!
        art.mirror_urls = vec![
            "https://github.com/kukuvm/kuku-remote/releases/download/v0.1.9.008/ui-bundle-0.1.9.008.tar.gz".into(),
            "https://r2-dl.kukuvm.com/remote/ota/ui-bundle-0.1.9.008.tar.gz".into(),
            "http://insecure.example.com/ui.tar.gz".into(),
            "https://192.168.1.10/ui.tar.gz".into(),
            "https://127.0.0.1/ui.tar.gz".into(),
            "https://user@evil.example.com/ui.tar.gz".into(),
            "https://downloads.kukuvm.com/remote/ota/ui-bundle-0.1.9.008.tar.gz".into(),
        ];
        assert!(art.verify_with_authority_pubkey(&pubkey_hex, 20_000, false).is_ok());

        let candidates = art.effective_download_candidates(false);
        assert_eq!(
            candidates,
            vec![
                "https://github.com/kukuvm/kuku-remote/releases/download/v0.1.9.008/ui-bundle-0.1.9.008.tar.gz".to_owned(),
                "https://r2-dl.kukuvm.com/remote/ota/ui-bundle-0.1.9.008.tar.gz".to_owned(),
                "https://downloads.kukuvm.com/remote/ota/ui-bundle-0.1.9.008.tar.gz".to_owned(),
            ]
        );
        assert!(sanitize_https_download_candidate("http://127.0.0.1:8080/a.gz", false).is_none());
        assert!(sanitize_https_download_candidate("http://127.0.0.1:8080/a.gz", true).is_some());
    }

    #[test]
    fn dual_track_stable_triple_outranks_dev_quad_and_precedes_next_cycle() {
        assert!(is_stable_semver_triple("0.1.9"));
        assert!(!is_stable_semver_triple("0.1.9.039"));
        assert!(!is_stable_semver_triple("0.1.9-rc1"));
        assert!(is_dev_build_version("0.1.9.039"));
        assert!(!is_dev_build_version("0.1.9"));
        assert_eq!(stable_base_semver("0.1.9.039").as_deref(), Some("0.1.9"));
        assert_eq!(inferred_release_channel_from_version("0.1.9"), "stable");
        assert_eq!(inferred_release_channel_from_version("0.1.9.039"), "dev");

        assert!(is_newer_semver("0.1.9", "0.1.9.039"));
        assert!(!is_newer_semver("0.1.9.039", "0.1.9"));
        assert!(is_newer_semver("0.1.10.001", "0.1.9"));
        assert!(is_newer_semver("0.1.10", "0.1.9"));
        assert!(is_newer_semver("0.1.9.040", "0.1.9.039"));
        assert!(is_newer_semver("0.1.9", "0.1.9-rc1"));
        assert!(!is_newer_semver("0.1.9", "0.1.9"));
        assert!(is_same_major_minor_patch("0.1.9", "0.1.9.039"));
    }

    #[test]
    fn normalize_private_node_ws_url_blocks_imds_and_official_domains() {
        assert_eq!(
            normalize_private_node_ws_url("127.0.0.1:17690").unwrap(),
            "ws://127.0.0.1:17690"
        );
        assert_eq!(
            normalize_private_node_ws_url("192.168.1.10:17690").unwrap(),
            "ws://192.168.1.10:17690"
        );
        assert_eq!(
            normalize_private_node_ws_url("https://relay.example.com").unwrap(),
            "wss://relay.example.com"
        );
        assert_eq!(
            normalize_private_node_ws_url("[::1]:17690").unwrap(),
            "ws://[::1]:17690"
        );

        for blocked in [
            "169.254.169.254",
            "http://169.254.169.254:80",
            "100.100.100.200",
            "ws://[fd00:ec2::254]:17690",
            "ws://[fe80::1]:17690",
            "wss://relay.kukuvm.com",
            "https://api.kukuvm.com:17680",
            "kukuvm.com",
        ] {
            assert!(
                normalize_private_node_ws_url(blocked).is_err(),
                "expected {blocked} to be rejected"
            );
        }
    }
}
