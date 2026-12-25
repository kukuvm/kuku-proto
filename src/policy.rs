//! Dynamic account entitlement & quota gate (`docs/08-KUKU-REMOTE-ARCHITECTURE.md` §8.1).
//!
//! In v1 (Pioneer Early-Access), all authenticated & LAN sessions receive [`EntitlementPolicy::pioneer_free`],
//! unlocking full high-FPS streaming, multi-host binding, and unlimited desktop app shortcuts at zero charge.
//! Future commercialization narrows only the server-issued `free` policy parameters without breaking wire compatibility.

use std::sync::RwLock;

use serde::{Deserialize, Serialize};

/// 3-segment baseline SemVer (`X.Y.Z`).
///
/// Updated ONLY when major/minor/patch changes (`0.1.8` -> `0.1.9`), NEVER on routine 4th-segment
/// `--build` increments (`0.1.8.0035` -> `0.1.8.0036`), keeping `kuku-proto` and all downstream
/// library crates 100% cached across daily releases.
pub const KUKU_APP_BASE_SEMVER: &str = "0.1.9";

/// Compile-time fallback version string for pure library unit tests when no leaf binary has
/// registered its 4-segment `VERSION` yet. Runtime code should read [`app_display_version`] or
/// [`native_build_version`].
pub const KUKU_APP_DISPLAY_VERSION: &str = KUKU_APP_BASE_SEMVER;

/// Monotonically incremented ONLY when Tauri `@tauri-apps/api` `invoke(...)` command names or
/// payload schemas break backward compatibility. Used by `UI OTA` to prevent an older native shell
/// from loading a hot UI bundle that calls not-yet-compiled Rust commands.
///
/// ABI 14: includes `begin_mobile_host_antifraud_challenge` and `cancel_mobile_host_antifraud_challenge`
/// introduced in `0.1.9.011`.
///
/// ABI 15: adds `advance_mobile_host_antifraud_step` and `submit_mobile_host_antifraud_quiz` for the
/// 9-step mobile controlled-side anti-fraud flow.
///
/// ABI 16: covers `totp_2fa_*` (`docs/30`), `get_host_totp_status`/`setup_host_totp`/... (`docs/32`),
/// `set_hybrid_gfx_mode` (`docs/34`), `get_window_notch_geometry`, and `set_skipped_update_version`.
///
/// ABI 17: adds `get_cloud_auth_context` / `get_cloud_auth_captcha` / `send_cloud_auth_email_code`,
/// extends `sign_in_pioneer_account` with `email_code` / `turnstile_token` / `login_method`, and
/// adds `frame-src` CSP for in-app Turnstile embed.
///
/// ABI 18: adds `export_remote_host_diagnostic_logs_zip` Tauri command for Issue #82.
///
/// ABI 19: adds `fetch_remote_host_diagnostic_log_summary` Tauri command for Issue #82 feedback attachment.
///
/// ABI 20: adds Touch Keymap cloud library/roaming/share commands (`docs/36`) and Windows GPU adapter / encoder preference commands (`docs/37`).
///
/// ABI 21: adds `hide_host_guard_for_session` Tauri command for hideable Host Guard banner.
///
/// ABI 22: adds `set_host_guard_theme_layout` and Microkernel Plugin Host / Marketplace IPC commands (`docs/38`).
///
/// ABI 23: adds `set_stage_window_viewport_rect` and `route_cross_window_stage_pointer` for dual-fullscreen cross-window drag.
pub const KUKU_REMOTE_IPC_ABI: u32 = 23;

#[derive(Default)]
struct RuntimeVersionRegistry {
    native_build_version: Option<String>,
    ota_ui_version: Option<String>,
    native_release_key: Option<String>,
}

static RUNTIME_VERSIONS: RwLock<RuntimeVersionRegistry> = RwLock::new(RuntimeVersionRegistry {
    native_build_version: None,
    ota_ui_version: None,
    native_release_key: None,
});

/// Registers the leaf binary's exact 4-segment build version (`X.Y.Z.BBBB`, injected by the leaf
/// crate's `build.rs` from `VERSION`) at process startup.
pub fn register_native_build_version(version: &str) {
    let clean = version.trim().trim_start_matches(['v', 'V']).trim();
    if clean.is_empty() {
        return;
    }
    if let Ok(mut guard) = RUNTIME_VERSIONS.write() {
        guard.native_build_version = Some(clean.to_owned());
    }
}

/// Registers an optional leaf-binary derived release key (`K_chan`) at startup without invalidating
/// shared library crate caches across 4th-segment `BBB` build bumps (`docs/16` §3 & `docs/25` §3.2).
pub fn register_native_release_key(key: &str) {
    let clean = key.trim();
    if clean.is_empty() {
        return;
    }
    if let Ok(mut guard) = RUNTIME_VERSIONS.write() {
        guard.native_release_key = Some(clean.to_owned());
    }
}

/// Returns the registered leaf-binary derived release key, if configured at build time.
pub fn native_release_key() -> Option<String> {
    RUNTIME_VERSIONS
        .read()
        .ok()
        .and_then(|g| g.native_release_key.clone())
}

/// Returns the compiled native binary's 4-segment version (`X.Y.Z.BBBB`), falling back to
/// [`KUKU_APP_BASE_SEMVER`] in pure library unit tests.
pub fn native_build_version() -> String {
    if let Ok(guard) = RUNTIME_VERSIONS.read()
        && let Some(ref v) = guard.native_build_version
    {
        return v.clone();
    }
    KUKU_APP_BASE_SEMVER.to_owned()
}

/// Records or clears the currently active Ed25519-verified `UI OTA` bundle version (`X.Y.Z.BBBB`).
pub fn set_active_ota_ui_version(version: Option<String>) {
    if let Ok(mut guard) = RUNTIME_VERSIONS.write() {
        guard.ota_ui_version = version
            .map(|v| v.trim().trim_start_matches(['v', 'V']).trim().to_owned())
            .filter(|v| !v.is_empty());
    }
}

/// Returns the active verified `UI OTA` bundle version if one is mounted and newer than the native binary.
pub fn active_ota_ui_version() -> Option<String> {
    let guard = RUNTIME_VERSIONS.read().ok()?;
    let ota = guard.ota_ui_version.as_ref()?;
    let native = guard
        .native_build_version
        .as_deref()
        .unwrap_or(KUKU_APP_BASE_SEMVER);
    if crate::is_newer_semver(ota, native) {
        Some(ota.clone())
    } else {
        None
    }
}

/// Returns the effective user-facing version (`max(native_build_version, active_ota_ui_version)`).
pub fn app_display_version() -> String {
    if let Ok(guard) = RUNTIME_VERSIONS.read() {
        let native = guard
            .native_build_version
            .as_deref()
            .unwrap_or(KUKU_APP_BASE_SEMVER);
        if let Some(ref ota) = guard.ota_ui_version
            && crate::is_newer_semver(ota, native)
        {
            return ota.clone();
        }
        return native.to_owned();
    }
    KUKU_APP_BASE_SEMVER.to_owned()
}

fn default_true() -> bool {
    true
}

fn default_max_port_mapping_rules() -> u32 {
    32
}

fn default_max_port_mapping_streams() -> u32 {
    128
}

fn default_max_port_mapping_scope() -> String {
    "routable".to_owned()
}

/// Ordered privilege rank for TCP port-mapping target scopes (`docs/20` & `docs/25` §3.3.3):
/// `"disabled" (0) < "loopback_only" (1) < "lan_private_only" (2) < "routable" (3)`.
pub fn port_mapping_scope_rank(scope: &str) -> u8 {
    match scope.trim() {
        "routable" => 3,
        "lan_private_only" => 2,
        "loopback_only" => 1,
        _ => 0,
    }
}

/// Clamps a host's local `port_mapping_scope` against a session/policy ceiling (`max_port_mapping_scope`).
pub fn clamp_port_mapping_scope(host_scope: &str, max_policy_scope: &str) -> &'static str {
    let eff_rank = port_mapping_scope_rank(host_scope).min(port_mapping_scope_rank(max_policy_scope));
    match eff_rank {
        3 => "routable",
        2 => "lan_private_only",
        1 => "loopback_only",
        _ => "disabled",
    }
}

/// Returns `true` if `v4` is a loopback (`127.0.0.0/8`), RFC 1918 private (`10/8`, `172.16/12`,
/// `192.168/16`), or RFC 6598 CGNAT / overlay mesh (`100.64.0.0/10`, explicitly excluding Alibaba
/// Cloud metadata `100.100.100.200`) IPv4 address permitted under `lan_private_only`.
pub fn is_lan_private_or_loopback_ipv4(v4: std::net::Ipv4Addr) -> bool {
    if v4 == std::net::Ipv4Addr::new(100, 100, 100, 200) {
        return false;
    }
    let oct = v4.octets();
    let is_cgnat_mesh = oct[0] == 100 && (oct[1] & 0xc0) == 64;
    v4.is_loopback() || v4.is_private() || is_cgnat_mesh
}

/// Returns `true` if `ip` is a loopback, private LAN, CGNAT overlay (`100.64/10` minus
/// `100.100.100.200`), or IPv6 Unique Local Address (`fc00::/7` minus AWS IMDS `fd00:ec2::254`)
/// permitted under `lan_private_only`.
pub fn is_lan_private_or_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_lan_private_or_loopback_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_lan_private_or_loopback_ipv4(mapped);
            }
            let aws_imds_v6 = std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if v6 == aws_imds_v6 {
                return false;
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            v6.is_loopback() || is_ula
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementPolicy {
    pub plan_id: String,
    pub badge_label: String,
    pub max_bound_nodes: u32,
    pub max_concurrent_streams: u32,
    pub max_lan_fps: u32,
    pub max_wan_height_px: u32,
    pub max_wan_fps: u32,
    pub max_stream_bitrate_kbps: u32,
    pub relay_rate_limit_kbps: u32,
    pub max_desktop_shortcuts: Option<u32>,
    pub max_apk_upload_mb: u32,
    pub allow_cross_device_sync: bool,
    /// Free users are explicitly allowed to route through customer self-hosted relay nodes without official throttling.
    #[serde(default = "default_true")]
    pub allow_self_hosted_relay: bool,
    #[serde(default = "default_true")]
    pub allow_port_mapping: bool,
    #[serde(default = "default_max_port_mapping_rules")]
    pub max_port_mapping_rules: u32,
    #[serde(default = "default_max_port_mapping_streams")]
    pub max_port_mapping_streams_per_host: u32,
    /// Server-enforced ceiling on TCP port-mapping target scope (`"disabled"` | `"loopback_only"` |
    /// `"lan_private_only"` | `"routable"`). Defaults to `"routable"` when omitted.
    #[serde(default = "default_max_port_mapping_scope")]
    pub max_port_mapping_scope: String,
}

impl Default for EntitlementPolicy {
    fn default() -> Self {
        Self::pioneer_free()
    }
}

impl EntitlementPolicy {
    /// Default full-featured policy (`docs/08` §8.1).
    pub fn pioneer_free() -> Self {
        let disp = app_display_version();
        Self {
            plan_id: "pioneer_free".to_owned(),
            badge_label: format!("v{disp}"),
            max_bound_nodes: 20,
            max_concurrent_streams: 8,
            max_lan_fps: 144,
            max_wan_height_px: 2160,
            max_wan_fps: 144,
            max_stream_bitrate_kbps: 100_000,
            relay_rate_limit_kbps: 100_000,
            max_desktop_shortcuts: None,
            max_apk_upload_mb: 4_096,
            allow_cross_device_sync: true,
            allow_self_hosted_relay: true,
            allow_port_mapping: true,
            max_port_mapping_rules: 32,
            max_port_mapping_streams_per_host: 128,
            max_port_mapping_scope: "routable".to_owned(),
        }
    }

    /// Reference narrowed tier for future commercialization verification tests (`docs/08` §9 R3 DoD).
    pub fn narrowed_standard_free() -> Self {
        Self {
            plan_id: "free".to_owned(),
            badge_label: "Standard".to_owned(),
            max_bound_nodes: 2,
            max_concurrent_streams: 1,
            max_lan_fps: 60,
            max_wan_height_px: 720,
            max_wan_fps: 30,
            max_stream_bitrate_kbps: 4_000,
            relay_rate_limit_kbps: 1_500,
            max_desktop_shortcuts: Some(2),
            max_apk_upload_mb: 200,
            allow_cross_device_sync: false,
            allow_self_hosted_relay: true,
            allow_port_mapping: true,
            max_port_mapping_rules: 2,
            max_port_mapping_streams_per_host: 16,
            max_port_mapping_scope: "routable".to_owned(),
        }
    }

    /// Clamps requested FPS according to whether the transport is LAN-direct or WAN.
    pub fn effective_fps(&self, requested_fps: u32, is_lan: bool) -> u32 {
        let cap = if is_lan {
            self.max_lan_fps
        } else {
            self.max_wan_fps
        };
        requested_fps.clamp(1, cap.max(1))
    }

    /// Clamps requested bitrate in kbps to the policy ceiling.
    pub fn effective_bitrate_kbps(&self, requested_kbps: u32, via_relay: bool) -> u32 {
        let mut cap = self.max_stream_bitrate_kbps.max(500);
        if via_relay {
            cap = cap.min(self.relay_rate_limit_kbps.max(500));
        }
        requested_kbps.clamp(500, cap)
    }

    /// Verifies whether uploading a package of `size_bytes` is allowed under this policy.
    pub fn allows_package_upload(&self, size_bytes: u64) -> bool {
        let limit_bytes = u64::from(self.max_apk_upload_mb) * 1024 * 1024;
        size_bytes <= limit_bytes
    }
}

fn default_profile_rev() -> u64 {
    1
}
fn default_profile_label() -> String {
    "balanced_default".to_owned()
}
fn default_stun_servers() -> Vec<String> {
    vec![
        "stun.miwifi.com:3478".to_owned(),
        "stun.chat.bilibili.com:3478".to_owned(),
        "stun.qq.com:3478".to_owned(),
        "stun.hitv.com:3478".to_owned(),
        "stun.cloudflare.com:3478".to_owned(),
        "stun.syncthing.net:3478".to_owned(),
    ]
}
fn default_stun_timeout_ms() -> u32 {
    140
}
fn default_lan_probe_timeout_ms() -> u32 {
    650
}
fn default_wan_probe_timeout_ms() -> u32 {
    1200
}
fn default_lan_head_start_ms() -> u32 {
    260
}
fn default_ipv6_head_start_ms() -> u32 {
    340
}
fn default_wan_ipv4_head_start_ms() -> u32 {
    240
}
fn default_relay_tiebreak_ms() -> u32 {
    400
}
fn default_wan_inflight_kb() -> u32 {
    640
}
fn default_lan_fps() -> u32 {
    60
}
fn default_wan_fps() -> u32 {
    60
}
fn default_relay_fps() -> u32 {
    60
}
fn default_lan_bitrate_kbps() -> u32 {
    50_000
}
fn default_wan_bitrate_kbps() -> u32 {
    24_000
}
fn default_relay_bitrate_kbps() -> u32 {
    10_000
}
fn default_wan_height_px() -> u32 {
    0
}
fn default_relay_height_px() -> u32 {
    0
}
fn default_multi_viewer_fps() -> u32 {
    60
}
fn default_relay_parallel_lanes() -> u8 {
    4
}

/// Hot-reloadable, Cloud-pushed network transport, P2P race, and video QoS profile.
///
/// Allows operators to dynamically tune LAN/WAN/Relay P2P timeouts, STUN endpoints, IPv6/UDP
/// switches, congestion windows, and encoder presets across all connected clients in `<50ms`
/// over `/v1/signal` WebSocket + `/v1/public/network-profile` WITHOUT updating client binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicNetworkProfile {
    #[serde(default = "default_profile_rev")]
    pub revision: u64,
    #[serde(default = "default_profile_label")]
    pub profile_label: String,
    #[serde(default)]
    pub updated_at_ms: u64,

    // --- 1. Connection & P2P Race Strategy ---
    #[serde(default = "default_true")]
    pub enable_ipv6_direct: bool,
    #[serde(default = "default_true")]
    pub enable_cgnat_direct: bool,
    #[serde(default = "default_true")]
    pub enable_stun_discovery: bool,
    #[serde(default = "default_stun_servers")]
    pub stun_servers: Vec<String>,
    #[serde(default = "default_stun_timeout_ms")]
    pub stun_timeout_ms: u32,
    #[serde(default = "default_true")]
    pub enable_udp_hole_punch: bool,
    #[serde(default = "default_true")]
    pub enable_tcp_simul_open: bool,
    /// Automatic consumer router `UPnP / NAT-PMP / PCP` WAN port mapping (`portmap.rs`).
    /// Defaults to `false` (Zero Standing WAN Port Exposure) so online devices stay invisible to
    /// internet-wide Shodan/Censys port scanners and rely on stateful STUN pinholes or E2EE relays.
    #[serde(default)]
    pub enable_upnp_portmap: bool,
    #[serde(default)]
    pub force_relay_only: bool,
    #[serde(default = "default_lan_probe_timeout_ms")]
    pub lan_probe_timeout_ms: u32,
    #[serde(default = "default_wan_probe_timeout_ms")]
    pub wan_probe_timeout_ms: u32,
    #[serde(default = "default_lan_head_start_ms")]
    pub lan_head_start_ms: u32,
    #[serde(default = "default_ipv6_head_start_ms")]
    pub ipv6_head_start_ms: u32,
    #[serde(default = "default_wan_ipv4_head_start_ms")]
    pub wan_ipv4_head_start_ms: u32,
    #[serde(default = "default_relay_tiebreak_ms")]
    pub relay_p2p_tiebreak_ms: u32,

    // --- 2. Media Datagram Fast-Path, Striped Multi-Lane & Congestion Window ---
    #[serde(default = "default_true")]
    pub enable_krp_udp_lan: bool,
    #[serde(default = "default_true")]
    pub enable_krp_udp_wan: bool,
    #[serde(default = "default_true")]
    pub enable_relay_udp: bool,
    #[serde(default = "default_relay_parallel_lanes")]
    pub relay_parallel_lanes: u8,
    #[serde(default = "default_true")]
    pub fec_enabled: bool,
    #[serde(default = "default_wan_inflight_kb")]
    pub wan_max_inflight_kb: u32,

    // --- 3. Adaptive Stream & Encoder Tuning ---
    #[serde(default = "default_lan_fps")]
    pub lan_default_fps: u32,
    #[serde(default = "default_wan_fps")]
    pub wan_p2p_default_fps: u32,
    #[serde(default = "default_relay_fps")]
    pub relay_default_fps: u32,
    #[serde(default = "default_lan_bitrate_kbps")]
    pub lan_auto_bitrate_kbps: u32,
    #[serde(default = "default_wan_bitrate_kbps")]
    pub wan_p2p_auto_bitrate_kbps: u32,
    #[serde(default = "default_relay_bitrate_kbps")]
    pub relay_auto_bitrate_kbps: u32,
    #[serde(default = "default_wan_height_px")]
    pub wan_max_height_px: u32,
    #[serde(default = "default_relay_height_px")]
    pub relay_max_height_px: u32,
    #[serde(default = "default_multi_viewer_fps")]
    pub multi_viewer_fps_cap: u32,
    #[serde(default = "default_true")]
    pub win_prefer_hw_mft: bool,
    /// Global default video codec preference when client selects `Auto` (`auto` = Dynamic Codec Balance).
    #[serde(default)]
    pub preferred_video_codec: crate::PreferredVideoCodec,
    /// Enables runtime dynamic codec balancing across `AV1 / HEVC / VP9 / H.264` based on resolution, FPS, link headroom, and decode delay.
    #[serde(default = "default_true")]
    pub dynamic_codec_balance: bool,

    // --- 4. Control-Plane Endpoint Migration & HA Failover ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_cloud_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_cloud_base_urls: Vec<String>,
}

impl Default for DynamicNetworkProfile {
    fn default() -> Self {
        Self {
            revision: 1,
            profile_label: default_profile_label(),
            updated_at_ms: 0,
            enable_ipv6_direct: true,
            enable_cgnat_direct: true,
            enable_stun_discovery: true,
            stun_servers: default_stun_servers(),
            stun_timeout_ms: default_stun_timeout_ms(),
            enable_udp_hole_punch: true,
            enable_tcp_simul_open: true,
            enable_upnp_portmap: false,
            force_relay_only: false,
            lan_probe_timeout_ms: default_lan_probe_timeout_ms(),
            wan_probe_timeout_ms: default_wan_probe_timeout_ms(),
            lan_head_start_ms: default_lan_head_start_ms(),
            ipv6_head_start_ms: default_ipv6_head_start_ms(),
            wan_ipv4_head_start_ms: default_wan_ipv4_head_start_ms(),
            relay_p2p_tiebreak_ms: default_relay_tiebreak_ms(),
            enable_krp_udp_lan: true,
            enable_krp_udp_wan: true,
            enable_relay_udp: true,
            relay_parallel_lanes: default_relay_parallel_lanes(),
            fec_enabled: true,
            wan_max_inflight_kb: default_wan_inflight_kb(),
            lan_default_fps: default_lan_fps(),
            wan_p2p_default_fps: default_wan_fps(),
            relay_default_fps: default_relay_fps(),
            lan_auto_bitrate_kbps: default_lan_bitrate_kbps(),
            wan_p2p_auto_bitrate_kbps: default_wan_bitrate_kbps(),
            relay_auto_bitrate_kbps: default_relay_bitrate_kbps(),
            wan_max_height_px: default_wan_height_px(),
            relay_max_height_px: default_relay_height_px(),
            multi_viewer_fps_cap: default_multi_viewer_fps(),
            win_prefer_hw_mft: true,
            preferred_video_codec: crate::PreferredVideoCodec::Auto,
            dynamic_codec_balance: true,
            preferred_cloud_base_url: None,
            fallback_cloud_base_urls: Vec::new(),
        }
    }
}

impl DynamicNetworkProfile {
    /// Clamps all numeric knobs and STUN server lists to safe operational boundaries.
    pub fn sanitized(&self) -> Self {
        let mut out = self.clone();
        out.revision = out.revision.max(1);
        if out.profile_label.trim().is_empty() {
            out.profile_label = default_profile_label();
        }
        out.stun_servers = out
            .stun_servers
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && s.contains(':') && s.len() <= 128)
            .take(6)
            .collect();
        if out.stun_servers.is_empty() {
            out.stun_servers = default_stun_servers();
        }
        out.stun_timeout_ms = out.stun_timeout_ms.clamp(60, 1500);
        out.lan_probe_timeout_ms = out.lan_probe_timeout_ms.clamp(150, 3000);
        out.wan_probe_timeout_ms = out.wan_probe_timeout_ms.clamp(250, 5000);
        out.lan_head_start_ms = out.lan_head_start_ms.clamp(0, 1500);
        out.ipv6_head_start_ms = out.ipv6_head_start_ms.clamp(0, 1500);
        out.wan_ipv4_head_start_ms = out.wan_ipv4_head_start_ms.clamp(0, 1500);
        out.relay_p2p_tiebreak_ms = out.relay_p2p_tiebreak_ms.clamp(0, 800);
        out.relay_parallel_lanes = out.relay_parallel_lanes.clamp(1, 8);
        out.wan_max_inflight_kb = out.wan_max_inflight_kb.clamp(160, 8192);
        out.lan_default_fps = out.lan_default_fps.clamp(15, 144);
        out.wan_p2p_default_fps = out.wan_p2p_default_fps.clamp(15, 144);
        out.relay_default_fps = out.relay_default_fps.clamp(15, 144);
        // Migrate legacy uncustomized default (`rev<=1, updated_at_ms==0, balanced_default`) and
        // legacy control-center hardcoded `balanced-v1` / `balanced-fast-v1` templates to high-clarity
        // viewport-matched relay defaults while strictly honoring operator-saved custom caps.
        if out.updated_at_ms == 0 && out.revision <= 1 && out.profile_label == "balanced_default" {
            if out.wan_max_height_px == 1080 {
                out.wan_max_height_px = 0;
            }
            if matches!(out.relay_max_height_px, 1080 | 1440) {
                out.relay_max_height_px = default_relay_height_px();
            }
            if out.lan_auto_bitrate_kbps == 20_000 {
                out.lan_auto_bitrate_kbps = default_lan_bitrate_kbps();
            }
            if out.wan_p2p_auto_bitrate_kbps == 12_000 {
                out.wan_p2p_auto_bitrate_kbps = default_wan_bitrate_kbps();
            }
            if out.relay_auto_bitrate_kbps == 6_000 {
                out.relay_auto_bitrate_kbps = default_relay_bitrate_kbps();
            }
        } else if matches!(out.profile_label.as_str(), "balanced-v1" | "balanced-fast-v1") {
            if matches!(out.relay_max_height_px, 1080 | 1440) {
                out.relay_max_height_px = 0;
            }
            if out.updated_at_ms == 0 && out.wan_p2p_auto_bitrate_kbps == 12_000 {
                out.wan_p2p_auto_bitrate_kbps = default_wan_bitrate_kbps();
            }
            if out.relay_auto_bitrate_kbps == 6_000 {
                out.relay_auto_bitrate_kbps = default_relay_bitrate_kbps();
            }
            out.win_prefer_hw_mft = true;
        }
        out.lan_auto_bitrate_kbps = out.lan_auto_bitrate_kbps.clamp(1_500, 100_000);
        out.wan_p2p_auto_bitrate_kbps = out.wan_p2p_auto_bitrate_kbps.clamp(1_000, 80_000);
        out.relay_auto_bitrate_kbps = out.relay_auto_bitrate_kbps.clamp(800, 50_000);
        out.wan_max_height_px = if out.wan_max_height_px == 0 {
            0
        } else {
            out.wan_max_height_px.clamp(720, 4320)
        };
        out.relay_max_height_px = if out.relay_max_height_px == 0 {
            0
        } else {
            out.relay_max_height_px.clamp(720, 4320)
        };
        out.multi_viewer_fps_cap = out.multi_viewer_fps_cap.clamp(15, 144);
        out.preferred_cloud_base_url = out
            .preferred_cloud_base_url
            .map(|u| u.trim().trim_end_matches('/').to_owned())
            .filter(|u| {
                (u.starts_with("https://") || u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost"))
                    && u.len() <= 256
            });
        out.fallback_cloud_base_urls = out
            .fallback_cloud_base_urls
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_owned())
            .filter(|u| {
                (u.starts_with("https://") || u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost"))
                    && u.len() <= 256
            })
            .take(6)
            .collect();
        out
    }

    /// Sanitizes an unsigned `DynamicNetworkProfile` received over `/v1/signal`,
    /// `/v1/public/network-profile`, or peer-to-peer KRP `Welcome` by strictly stripping any
    /// control-plane URL overrides (`preferred_cloud_base_url` / `fallback_cloud_base_urls`).
    ///
    /// Control-plane domain migration is ONLY permitted via an offline-signed
    /// [`crate::cloud::SignedCloudEndpointDirective`] verified against
    /// [`crate::cloud::OFFICIAL_OTA_AUTHORITY_PUBKEY_HEX`].
    pub fn sanitized_untrusted(&self) -> Self {
        let mut out = self.sanitized();
        out.preferred_cloud_base_url = None;
        out.fallback_cloud_base_urls.clear();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn port_mapping_scope_clamp_and_lan_private_ip_boundaries() {
        assert_eq!(clamp_port_mapping_scope("routable", "lan_private_only"), "lan_private_only");
        assert_eq!(clamp_port_mapping_scope("loopback_only", "lan_private_only"), "loopback_only");
        assert_eq!(clamp_port_mapping_scope("lan_private_only", "disabled"), "disabled");
        assert_eq!(clamp_port_mapping_scope("routable", "routable"), "routable");

        for allowed in [
            "127.0.0.1",
            "::1",
            "10.0.0.12",
            "172.16.5.4",
            "192.168.1.100",
            "100.64.0.1",
            "100.127.255.254",
            "fd12:3456:789a::1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_lan_private_or_loopback_ip(ip), "{allowed} should be allowed");
        }

        for blocked in [
            "8.8.8.8",
            "1.1.1.1",
            "100.100.100.200",
            "169.254.169.254",
            "fd00:ec2::254",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_lan_private_or_loopback_ip(ip), "{blocked} must be blocked");
        }
    }

    #[test]
    fn balanced_template_migrates_stale_12m_wan_p2p_cap_only_when_uncustomized() {
        let legacy = DynamicNetworkProfile {
            profile_label: "balanced-v1".to_owned(),
            updated_at_ms: 0,
            wan_p2p_auto_bitrate_kbps: 12_000,
            ..DynamicNetworkProfile::default()
        }
        .sanitized();
        assert_eq!(legacy.wan_p2p_auto_bitrate_kbps, default_wan_bitrate_kbps());

        let customized = DynamicNetworkProfile {
            profile_label: "balanced-v1".to_owned(),
            updated_at_ms: 1_700_000_000_000,
            wan_p2p_auto_bitrate_kbps: 12_000,
            ..DynamicNetworkProfile::default()
        }
        .sanitized();
        assert_eq!(customized.wan_p2p_auto_bitrate_kbps, 12_000);
    }
}
