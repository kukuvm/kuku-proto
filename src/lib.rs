//! `kuku-proto`: Shared data contracts and binary wire codecs for KuKu Remote Protocol (`KRP v1`,
//! `docs/08-KUKU-REMOTE-ARCHITECTURE.md`).
//!
//! Shared identically across:
//! 1. `kuku-remote` (Windows, Linux, macOS, iOS, Android 3 flavors, HarmonyOS)
//! 2. Desktop & Mobile Host Virtualization / Remote Agents
//! 3. Official KuKu Cloud Signaling & Mesh Services

pub mod cloud;
pub mod crash;
pub mod diag;
pub mod ext;
pub mod key_chord;
pub mod p2p;
pub mod policy;
pub mod session_pop;
pub mod url;
pub mod wire;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cloud::{
    CLOUD_DEFAULT_HTTP_PORT, CLOUD_LEASE_TTL_MS, ClientOtaManifestResponse,
    CloudAppSsoPollRequest, CloudAppSsoPollResponse, CloudAppSsoStartRequest,
    CloudAppSsoStartResponse, CloudAuthCaptchaResponse, CloudAuthContextResponse,
    CloudChangePasswordRequest, CloudDeleteAccountRequest,
    CloudDeviceEnrollCreateRequest, CloudDeviceEnrollCreateResponse,
    CloudDeviceEnrollRedeemRequest, CloudDeviceEnrollRedeemResponse,
    CloudEmailCodeLoginRequest,
    CloudFeedbackFollowUpPublic, CloudFeedbackFollowUpRequest, CloudFeedbackFollowUpResponse,
    CloudFeedbackLookupRequest, CloudFeedbackLookupTicket, CloudFeedbackReplyPublic,
    CloudFeedbackStatusItem, CloudFeedbackSubmitRequest, CloudFeedbackSubmitResponse,
    CloudForgotPasswordRequest, CloudForgotPasswordResponse, CloudLoginRequest, CloudLoginResponse,
    CloudPolicyRefreshResponse, CloudQrConfirmRequest, CloudQrCreateRequest,
    CloudQrCreateResponse, CloudQrStatusResponse, CloudRefreshRequest, CloudRegisterRequest,
    CloudRemoteDeviceSignOutRequest, CloudRenameMeshDeviceRequest, CloudRenameMeshDeviceResponse,
    CloudResetPasswordRequest, CloudSendAuthEmailCodeRequest,
    CloudSendAuthEmailCodeResponse, CloudUpdateProfileRequest,
    CloudUserProfileResponse, DEFAULT_OFFICIAL_CLOUD_URL, DEFAULT_REMOTE_CONTROL_CENTER_URL,
    DEFAULT_VM_CONTROL_CENTER_URL, DeviceMeshLease, DeviceTrustMode, EncryptedVaultSyncConflict,
    EncryptedVaultSyncPayload, FeedbackScreenshotUpload,
    FeedbackSystemDiagnostics, HEADER_CLIENT_COUNTRY, MIN_SELF_HOSTED_ACCESS_KEY_LEN, MeshDeviceRegistration,
    MeshNodeSummary, OFFICIAL_OTA_AUTHORITY_PUBKEY_HEX, OfficialRelayNodeCert, OtaArtifactKind,
    PivChallengeRequest, PivChallengeResponse, PivCredentialSummary, PivEnrollFinishRequest,
    PivEnrollFinishResponse, PivEnrollStartRequest, PivEnrollStartResponse, PivRenewRequest,
    PivRevokeRequest, PivVerifyRequest,
    PublicChangelogEntry, PublicOAuthProviderBrief, RELAY_DEFAULT_NODE_PORT,
    RELAY_UPDATE_TRACK_CONTRIBUTED, RELAY_UPDATE_TRACK_OFFICIAL, RelayNodeOwnership,
    RelayNodeRttProbe, RelaySessionRequest, RelaySessionTicket, RelayTrafficReceiptRequest,
    RelayTransportCapabilities, relay_ws_to_http_tunnel_url,
    SelfHostedPeerAnnounce, SelfHostedPeerSummary, SelfHostedPeersResponse,
    SelfHostedPunchRequest, SelfHostedPunchResponse, SelfHostedRelayNode,
    SelfHostedSignalEnvelope, SignalEnvelope, SignedClientOtaArtifact,
    SignedCloudEndpointDirective,
    SignedRelayUpdateManifest, SyncKeyringPayload, SyncKeyslotEntry, SyncKeyslotKind,
    SyncPolicy, SyncPrefField, SyncPrefsV2Payload, TransportPathKind, WakeOnLanHttpRequest,
    WakeOnLanHttpResponse,
    account_hint_for_user, canonical_piv_auth_message, canonical_piv_auth_transcript,
    canonical_piv_enroll_message, canonical_piv_enroll_transcript,
    derive_peer_code, derive_piv_portable_device_id,
    format_peer_code, hex_decode_vec, hex_encode, hmac_sha256_hex,
    inferred_release_channel_from_version, is_dev_build_version, is_newer_semver,
    is_piv_portable_device_id,
    is_same_major_minor_patch, is_stable_semver_triple, normalize_peer_code,
    normalize_piv_cloud_origin, normalize_private_node_ws_url,
    parse_semver_triple, parse_version_quad, private_node_scope_id,
    resolve_control_center_origin_for_product, sanitize_https_download_candidate, sha256_hex_str,
    split_relay_substream_sid, stable_base_semver, validate_self_hosted_access_key,
    ws_to_http_base,
};
pub use crash::{
    AnonymousCrashReportRequest, AnonymousCrashReportResponse, CRASH_REPORT_API_PATH,
    CrashEnvironmentMetadata, DEFAULT_CRASH_REPORT_API_ORIGIN, LocalCrashPendingReport,
    WinSehCrashSuppressionGuard, collect_local_environment_preview, compute_crash_fingerprint,
    enter_win_seh_suppression, init_in_process_crash_hooks, load_pending_crash_report,
    mark_clean_process_exit, record_component_crash, record_crash_breadcrumb,
    remove_pending_crash_report, scrub_crash_text,
};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub use crash::{run_crash_watchdog_blocking, spawn_detached_crash_watchdog};
pub use diag::{
    DIAG_LOG_ANDROID_TAG, DiagLevel, DiagnosticLogSnapshot, clear_diagnostic_logs,
    get_diagnostic_log_snapshot, init_diagnostic_logger, is_diag_memory_only, is_diag_verbose,
    record_diag, record_diag_verbose, scrub_diagnostic_local_text, scrub_diagnostic_upload_text,
    set_diag_memory_only,
};
pub use ext::{
    EXT_KEY_SESSION_SAFETY_NOTICE, KRP_EXT_PROTO_VERSION, KrpExtBag, KrpExtPayload,
    MAX_DIRECTORY_EXT_BYTES, MAX_RELAY_SUBSTREAM_TAG_LEN, MAX_RELAY_SUBSTREAMS_PER_SESSION,
    MAX_SIGNAL_EXT_BYTES, UnrecognizedEnvelopeProbe, deserialize_lossy_vec,
    inspect_unrecognized_tagged_json, is_forbidden_prototype_key, is_reserved_server_ext_key,
    is_valid_ext_schema, is_valid_relay_substream_tag, validate_ext_map_key,
    validate_ext_value_bounds,
};
pub use key_chord::{
    HID_MOD_LALT, HID_MOD_LCTRL, HID_MOD_LMETA, HID_MOD_LSHIFT, HID_MOD_RALT, HID_MOD_RCTRL,
    HID_MOD_RMETA, HID_MOD_RSHIFT, ParsedKeyAction, parse_base_hid_key, parse_key_chord,
    parse_modifier_bit,
};
pub use p2p::{
    EXT_ID_PATH_CHALLENGE_V1, EXT_ID_PATH_COMMIT_V1, EXT_ID_PATH_RESPONSE_V1,
    EXT_ID_UDP_STATE_SYNC_V1, EXT_KEY_P2P_ICE_V2, EXT_SCHEMA_P2P_ICE_V2,
    EXT_SCHEMA_P2P_TRICKLE_V1, EXT_SCHEMA_P2P_UDP_SYNC_V1, KRP_HELLO_FLAG_COORDINATED_UDP_SYNC,
    KRP_HELLO_FLAG_DIRECT_MULTI_LANE, KRP_HELLO_FLAG_INBAND_PATH_MIGRATION,
    MAX_P2P_ICE_ENVELOPE_V2_BYTES, MAX_P2P_ICE_V2_CANDIDATES, P2pCandidateMetaV2,
    P2pCandidateOriginWire, P2pCandidateProtocolWire, P2pIceEnvelopeV2, P2pNatSummaryV2,
    P2pRouteClassWire, PATH_CHALLENGE_FULL_MTU_WIRE_LEN, PathChallengeFrame, PathCommitFrame,
    PathResponseFrame, TrickleCandidateMsgV1, UdpStateSyncFrame, compute_path_migration_mac,
    ip_in_same_cidr, verify_path_migration_mac_ct,
};
pub use policy::{
    DynamicNetworkProfile, EntitlementPolicy, KUKU_APP_BASE_SEMVER, KUKU_APP_DISPLAY_VERSION,
    KUKU_REMOTE_IPC_ABI, active_ota_ui_version, app_display_version, clamp_port_mapping_scope,
    is_lan_private_or_loopback_ip, is_lan_private_or_loopback_ipv4, native_build_version,
    native_release_key, port_mapping_scope_rank, register_native_build_version,
    register_native_release_key, set_active_ota_ui_version,
};
pub use session_pop::{
    DEFAULT_DPOP_MAX_SKEW_MS, EXT_KEY_SESSION_BIND, EXT_KEY_SESSION_DPOP, HEADER_DEVICE_FP,
    HEADER_SESSION_BIND, HEADER_SESSION_DPOP, MAX_DPOP_TOKEN_BYTES, MAX_SESSION_BIND_BYTES,
    ParsedSessionDpop, QUERY_KEY_SESSION_DPOP, ServerClockOffset, SessionKeyAlg,
    SessionKeyBindEnvelope,
    SessionKeyChallengeResponse, base64url_decode_nopad, base64url_encode_nopad,
    calibrate_server_clock_from_epoch_ms, calibrate_server_clock_from_http_date,
    canonical_dpop_signing_input, canonical_session_bind_challenge_input,
    compute_access_token_hash16, compute_release_build_tag_hex, compute_session_jkt,
    current_server_clock_offset_ms, estimated_server_now_ms, format_presigned_dpop,
    is_server_clock_calibrated, parse_dpop_token, parse_http_date_epoch_ms, sign_ed25519_dpop,
    verify_ed25519_dpop,
};
pub use url::{RemoteAppLaunchUri, is_safe_package_name, normalize_orientation, percent_decode, percent_encode};
pub use wire::{
    AUDIO_CODEC_IMA_ADPCM_MONO, AUDIO_CODEC_IMA_ADPCM_STEREO, AUDIO_CODEC_OPUS_MONO,
    AUDIO_CODEC_PCM16_LE, AUDIO_HEADER_LEN, AUDIO_UPLINK_FLAG_DTX, AUDIO_UPLINK_FLAG_PTT,
    AUDIO_UPLINK_HEADER_LEN, AudioFrameHeader, AudioUplinkHeader,
    CURSOR_SHAPE_LEN, CursorShapeKind, CursorShapeSync, DEFAULT_TERM_WINDOW_BYTES,
    DEFAULT_TUNNEL_WINDOW_BYTES, DirtyRect, EXT_ENVELOPE_HEADER_LEN,
    EXT_ID_GFX_CURSOR_BITMAP_V1, EXT_ID_GFX_TILE_PATCH_BATCH_V1, EXT_ID_GFX_TILE_PATCH_BATCH_V2,
    EXT_PACKET_FLAG_MUST_UNDERSTAND, GAMEPAD_BTN_A, GAMEPAD_BTN_B, GAMEPAD_BTN_BACK,
    GAMEPAD_BTN_DPAD_DOWN, GAMEPAD_BTN_DPAD_LEFT, GAMEPAD_BTN_DPAD_RIGHT, GAMEPAD_BTN_DPAD_UP,
    GAMEPAD_BTN_GUIDE, GAMEPAD_BTN_L3, GAMEPAD_BTN_LB, GAMEPAD_BTN_LT, GAMEPAD_BTN_R3,
    GAMEPAD_BTN_RB, GAMEPAD_BTN_RT, GAMEPAD_BTN_START, GAMEPAD_BTN_X, GAMEPAD_BTN_Y,
    GfxCursorBitmapPacket, HID_LOCK_FLAG_CAPS_ON,
    HID_LOCK_FLAG_CAPS_SYNC, HID_LOCK_FLAG_NUM_ON, HID_LOCK_FLAG_NUM_SYNC,
    HYBRID_COLOR_FLAG_BYPASS_BRIDGE, HYBRID_COLOR_FLAG_FULL_RANGE, HYBRID_COLOR_SPACE_BT601,
    HYBRID_COLOR_SPACE_BT709, HYBRID_COLOR_SPACE_BT2020, HYBRID_VIDEO_PREFIX_HEADER_LEN,
    HybridVideoPrefix,
    INPUT_ACK_LEN, ImaAdpcmMonoEncoder, ImaAdpcmStereoEncoder,
    InputAckPacket, InputAckStatus, KrpBinaryExtPacket, KrpInputPacket,
    MAX_EXT_ENVELOPE_PAYLOAD, MAX_TERM_DATA_CHUNK, MAX_TILE_MOVE_RECTS, MAX_TILE_PATCH_ITEMS,
    MAX_TUNNEL_DATA_CHUNK, MoveRectOp, NavActionCode,
    OP_AUDIO_FRAME, OP_AUDIO_UPLINK_FRAME, OP_CURSOR_SHAPE_SYNC, OP_EXT_ENVELOPE, OP_INPUT_ACK,
    OP_INPUT_GAMEPAD, OP_INPUT_HID_KEY, OP_INPUT_MULTITOUCH, OP_INPUT_NAV_ACTION,
    OP_INPUT_POINTER_MOUSE, OP_INPUT_RELEASE_ALL, OP_INPUT_TARGET_BIND, OP_INPUT_TEXT_COMMIT,
    OP_INPUT_TRACKPAD_GESTURE, OP_INPUT_WHEEL_SCROLL,
    OP_QOS_TELEMETRY,
    OP_TERM_ACK, OP_TERM_DATA, OP_TERM_RESIZE, OP_TERM_SIGNAL, OP_TUNNEL_ACK, OP_TUNNEL_CLOSE,
    OP_TUNNEL_DATA, OP_VIDEO_ACK, OP_VIDEO_FRAME,
    QOS_TELEMETRY_FLAG_DEGRADED, QOS_TELEMETRY_FLAG_FEC_ACTIVE, QOS_TELEMETRY_FLAG_STILL_MODE,
    QOS_TELEMETRY_LEN, QosPipelineTelemetry, SessionLifecycleState, TERM_ACK_LEN,
    TERM_DATA_HEADER_LEN, TERM_RESIZE_LEN, TERM_SIGNAL_LEN,
    TILE_PATCH_BATCH_V2_FLAG_HISTORY_CACHE, TILE_PATCH_BATCH_V2_FLAG_LZ4,
    TILE_PATCH_HISTORY_CACHE_SLOTS, TILE_PATCH_V2_HEADER_LEN, TILE_PATCH_V2_MAX_DIRECT_LITERAL_LEN,
    TILE_PATCH_V2_OP_DEDUP_RUN_TAG, TILE_PATCH_V2_OP_ESCAPE_LEN, TILE_PATCH_V2_OP_HISTORY_REF_BASE,
    TILE_PATCH_V2_OP_HISTORY_REF_END, TRACKPAD_GESTURE_LEN, TUNNEL_ACK_LEN,
    TUNNEL_CLOSE_FLAG_EOF, TUNNEL_CLOSE_FLAG_RST, TUNNEL_CLOSE_LEN, TUNNEL_DATA_HEADER_LEN,
    TermAckPacket, TermResizePacket,
    TermSignalCode, TermSignalPacket, TrackpadGestureKind, TrackpadGesturePhase, TunnelAckPacket,
    TunnelClosePacket, TilePatchBatch, TilePatchItem, VIDEO_ACK_EXT_LEN,
    VIDEO_ACK_FLAG_DEMOTE_UDP, VIDEO_ACK_FLAG_FEC_RECOVERED,
    VIDEO_ACK_FLAG_REQUEST_KEYFRAME, VIDEO_ACK_FLAG_UDP_LOSS_HINT, VIDEO_ACK_LEN,
    VIDEO_FLAG_HYBRID_MASK, VIDEO_HEADER_LEN,
    VideoFrameAck, VideoFrameCodec, VideoFrameHeader, WHEEL_MOMENTUM_BEGIN,
    WHEEL_MOMENTUM_CONTINUE, WHEEL_MOMENTUM_END, WHEEL_MOMENTUM_NONE, WHEEL_PHASE_BEGAN,
    WHEEL_PHASE_CANCELLED, WHEEL_PHASE_CHANGED, WHEEL_PHASE_ENDED, WHEEL_PHASE_MAY_BEGIN,
    WHEEL_PHASE_NONE, decode_audio_frame_to_interleaved_i16, decode_audio_uplink_frame_to_mono_i16,
    decode_term_data, decode_tunnel_data, encode_term_data, encode_tunnel_data,
    pack_wheel_phase_flags, unpack_wheel_phase_flags,
};

pub const KRP_PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_KRP_PORT: u16 = 17582;
pub const DEFAULT_DISCOVERY_UDP_PORT: u16 = 17588;
pub const APK_UPLOAD_CHUNK_BYTES: usize = 256 * 1024;
pub const APK_UPLOAD_CHUNK_SIZE: usize = APK_UPLOAD_CHUNK_BYTES;
/// Maximum raw PNG payload size (`4 MiB` -> `~5.33 MiB` base64) for desktop clipboard image sync,
/// leaving safe headroom beneath the `8 MiB` Relay WebSocket & HTTP Relay single-frame ceiling.
pub const MAX_CLIPBOARD_IMAGE_PNG_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on base64-encoded UTF-8 string length corresponding to [`MAX_CLIPBOARD_IMAGE_PNG_BYTES`].
pub const MAX_CLIPBOARD_IMAGE_PNG_BASE64_LEN: usize =
    MAX_CLIPBOARD_IMAGE_PNG_BYTES.div_ceil(3) * 4;

/// Controller capability bit advertised in [`KrpRpcRequest::Hello::hello_flags`] indicating it can
/// hold the last video frame and seamlessly reconnect during `HostUpdatingHandoff`.
pub const KRP_HELLO_FLAG_SUPPORTS_HANDOFF: u32 = 1 << 0;
/// Handshake flow bit indicating [`KrpRpcRequest::Hello::handoff_token`] should be verified for
/// zero-prompt in-session update resume (`v0.1.8.0071+`).
pub const KRP_HELLO_FLAG_HANDOFF_RESUME: u32 = 1 << 1;

/// Bulk media & file-chunk cipher tier negotiated over `Hello` -> `Welcome` for physical Direct
/// LAN / P2P links (`docs/08` §5.2):
/// - [`DirectCipherMode::Full`] (`#[default]` for wire backward-compatibility): Full-payload
///   `ChaCha20-Poly1305` AEAD (`0x7F` on WS, `b"KU"` on `KRP-UDP`). **Unconditionally locked on all
///   Official, Community-Contributed, Private Self-Hosted, `KRP-HTTP v1`, and proxy-tunneled links.**
/// - [`DirectCipherMode::Weak`] (default preference on LAN & Direct P2P): Selective prefix AEAD
///   (`0x7D` first `<= 256B` on WS, `b"KW"` first `<= 64B` single block on Direct UDP) for bulk
///   video/audio/cursor/file-chunk frames, while control RPCs, input, PTY terminal, and TCP port
///   mapping remain 100% `0x7F` / `b"KU"` Full AEAD.
/// - [`DirectCipherMode::None`] (explicit opt-in; Scheme B defaults to LAN-only unless WAN P2P
///   unencrypted is explicitly allowed): Post-`Welcome` bulk video/audio/cursor/file-chunk frames
///   use zero-encryption framing (`0x7C` on WS, `b"KC"` on Direct UDP), while handshake, auth,
///   control RPCs, input, PTY terminal, and TCP port mapping remain 100% `0x7F` / `b"KU"` Full AEAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DirectCipherMode {
    #[default]
    Full,
    Weak,
    None,
}

impl DirectCipherMode {
    /// Parses user/controller direct encryption preference (defaults to [`Self::Weak`] when empty/unknown).
    pub fn parse_pref(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" | "aead" | "strict" => Self::Full,
            "none" | "clear" | "off" | "unencrypted" => Self::None,
            _ => Self::Weak,
        }
    }

    /// Parses host-side minimum direct encryption floor (defaults to [`Self::None`] when empty/unknown
    /// so controllers may select `Weak` or `None` unless the host enforces a stricter floor).
    pub fn parse_min_floor(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" | "aead" | "strict" => Self::Full,
            "weak" | "light" | "prefix" => Self::Weak,
            _ => Self::None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Weak => "weak",
            Self::None => "none",
        }
    }

    pub const fn security_rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Weak => 1,
            Self::Full => 2,
        }
    }

    /// Returns the stricter (higher-security) cipher tier (`Full > Weak > None`).
    pub const fn max_security(self, other: Self) -> Self {
        if self.security_rank() >= other.security_rank() {
            self
        } else {
            other
        }
    }

    /// Resolves effective direct cipher under Scheme B (`None` allowed on LAN by default, clamped
    /// to `Weak` on WAN P2P unless `allow_wan_p2p_unencrypted == true`) and clamped by `host_min_floor`.
    pub const fn resolve_for_direct(
        controller_pref: Self,
        is_lan_direct: bool,
        allow_wan_p2p_unencrypted: bool,
        host_min_floor: Self,
    ) -> Self {
        let scoped_pref = match controller_pref {
            Self::None if !is_lan_direct && !allow_wan_p2p_unencrypted => Self::Weak,
            other => other,
        };
        scoped_pref.max_security(host_min_floor)
    }

    /// Resolves session-immutable effective cipher across all routes: any relay or proxy-tunneled
    /// route unconditionally returns [`Self::Full`].
    pub const fn resolve_effective(
        is_relay_or_proxied: bool,
        controller_pref: Self,
        is_lan_direct: bool,
        allow_wan_p2p_unencrypted: bool,
        host_min_floor: Self,
    ) -> Self {
        if is_relay_or_proxied {
            Self::Full
        } else {
            Self::resolve_for_direct(
                controller_pref,
                is_lan_direct,
                allow_wan_p2p_unencrypted,
                host_min_floor,
            )
        }
    }
}

#[derive(Debug, Error)]
pub enum KrpError {
    #[error("invalid KRP wire packet: {0}")]
    InvalidWirePacket(String),

    #[error("KRP protocol error: {0}")]
    Protocol(String),

    #[error("unauthorized or invalid security PIN: {0}")]
    Unauthorized(String),

    #[error("policy quota exceeded: {0}")]
    QuotaExceeded(String),
}

/// Execution node kind (`docs/08` §4.3, `docs/11` §5.1 & `docs/12` §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteNodeKind {
    KukuVmInstance,
    AndroidDevice,
    WindowsDesktop,
    MacOsDesktop,
    LinuxDesktop,
    /// Headless Linux server daemon (`kuku-remote-agent`, zero X11/Wayland/GUI dependency).
    LinuxServer,
    /// HarmonyOS NEXT (5.0/6.0+) phone or tablet (`OH_AVScreenCapture` view-only remote assist).
    HarmonyOsMobile,
    /// HarmonyOS PC / `2in1` laptop (`OH_AVScreenCapture` + `OH_Input` when `CONTROL_DEVICE` granted).
    HarmonyOsDesktop,
    /// Forward-compatible fallback when an older peer or server encounters a future node kind.
    #[serde(other)]
    Unknown,
}

impl RemoteNodeKind {
    pub fn is_headless_server(self) -> bool {
        matches!(self, Self::LinuxServer)
    }

    pub fn supports_host_terminal(self) -> bool {
        matches!(
            self,
            Self::WindowsDesktop | Self::MacOsDesktop | Self::LinuxDesktop | Self::LinuxServer
        )
    }
}

/// Android 3-Flavor build & distribution identity (`docs/08` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AndroidApkFlavor {
    /// Store-compliant controller (`com.kukuvm.remote`, 0 sensitive permissions).
    Controller,
    /// Lightweight background accessibility + mediaProjection daemon (`com.kukuvm.remote.agent`).
    Agent,
    /// Website flagship all-in-one (`com.kukuvm.remote.full`).
    Full,
}

impl AndroidApkFlavor {
    pub fn application_id(self) -> &'static str {
        match self {
            Self::Controller => "com.kukuvm.remote",
            Self::Agent => "com.kukuvm.remote.agent",
            Self::Full => "com.kukuvm.remote.full",
        }
    }

    pub fn supports_controller_ui(self) -> bool {
        matches!(self, Self::Controller | Self::Full)
    }

    pub fn supports_agent_target(self) -> bool {
        matches!(self, Self::Agent | Self::Full)
    }
}

/// Display stream source identifier (`docs/08` §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamSourceId {
    PrimaryDisplay,
    AndroidVirtualApp { package_name: String },
    DesktopMonitor { monitor_index: u8 },
    DesktopWindow { window_id: u64 },
    /// Forward-compatible fallback for unrecognized future stream sources.
    #[serde(other)]
    Unknown,
}

/// Controller microphone uplink transmission mode (`docs/29` §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicUplinkMode {
    #[default]
    Continuous,
    PushToTalk,
}

/// Active KuKu-GFX hybrid rendering pipeline mode (`docs/34` §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridGfxPipelineMode {
    #[default]
    ClassicVideo,
    HybridGfxV1,
    PureTileLite,
}

/// Reason why KuKu-GFX stayed on or fell back to `ClassicVideo` (`docs/34` §2.3 & §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridGfxFallbackReason {
    UserOff,
    DecodeError,
    CompositorError,
    CpuOverload,
    MemoryPressure,
    PrivacyBlackout,
    HostPolicyDisabled,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaCapabilities {
    #[serde(default, deserialize_with = "crate::ext::deserialize_lossy_vec")]
    pub codecs: Vec<VideoFrameCodec>,
    pub supports_yuv444: bool,
    pub supports_audio_capture: bool,
    pub max_refresh_rate: u32,
    /// Whether this host has a ready virtual microphone injection backend (`docs/29` §3.1).
    #[serde(default)]
    pub supports_mic_uplink: bool,
    /// Supported uplink voice codecs (e.g. `["opus", "ima_adpcm_mono"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mic_uplink_codecs: Vec<String>,
    /// Supported uplink mono sample rates in Hz (standard `[48000, 16000]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mic_sample_rates: Vec<u32>,
    /// Whether this host supports experimental KuKu-GFX v1 hybrid lossless tile sharpening (`docs/34`).
    #[serde(default)]
    pub supports_hybrid_gfx_v1: bool,
    /// Whether this host supports `TilePatchBatch v2` (`EXT_ID_GFX_TILE_PATCH_BATCH_V2 = 0x0104`).
    #[serde(default)]
    pub supports_hybrid_gfx_batch_v2: bool,
    /// Whether this host supports cross-frame 1024-slot `HistoryCacheRef` (`TILE_PATCH_BATCH_V2_FLAG_HISTORY_CACHE`).
    #[serde(default)]
    pub supports_hybrid_gfx_history_cache: bool,
    /// Whether this host supports pure `kuku-tile` + `MoveRect` mode when no hardware encoder exists.
    #[serde(default)]
    pub supports_pure_tile_lite: bool,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputCapabilities {
    pub multitouch_slots: u8,
    pub hid_keyboard: bool,
    pub gamepad: bool,
    pub relative_mouse: bool,
    pub cursor_shape_sync: bool,
    #[serde(default)]
    pub trackpad_gestures: bool,
    /// Number of ready native virtual gamepad slots (`docs/31` §3.1; e.g. `4` on Windows ViGEmBus,
    /// `1` on Linux `uinput`, `0` when no virtual controller driver is installed).
    #[serde(default)]
    pub virtual_gamepad_slots: u8,
    /// Host gamepad backend state (`"vigem_x360"`, `"vigem_missing"`, `"uinput_x360"`,
    /// `"uinput_unavailable"`, `"macos_desktop_fallback"`), explicitly advertised so controllers
    /// can show actionable setup guidance rather than failing silently (`BUG-D09-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gamepad_backend: Option<String>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCapabilities {
    pub clipboard_sync: bool,
    pub chunked_file_transfer: bool,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidTargetCapabilities {
    pub silent_apk_install: bool,
    pub split_apks_install: bool,
    pub launch_package: bool,
    pub supports_root_su: bool,
    pub supports_vm_lifecycle: bool,
    pub supports_vm_hardware_ctl: bool,
    pub supports_amoled_blackout_keepawake: bool,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// Reserved capability namespace for future Windows/macOS/Linux host remote desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopTargetCapabilities {
    pub monitor_count: u8,
    pub supports_session_lock: bool,
    pub supports_uac_elevation: bool,
    #[serde(default)]
    pub is_virtual: bool,
    #[serde(default)]
    pub supports_virtual_display: bool,
    #[serde(default)]
    pub supports_hide_host_cursor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_display_ready: Option<bool>,
    #[serde(default)]
    pub supports_power_control: bool,
    #[serde(default)]
    pub supports_multi_display_streams: bool,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

/// OS-resolved user directory paths advertised by a controlled host (`SHGetKnownFolderPath` on Windows,
/// XDG / `$HOME` on macOS & Linux) so MCP agents and CLI callers never guess redirected `Desktop` / `Downloads` paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownUserPaths {
    pub home: String,
    pub desktop: String,
    pub downloads: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documents: Option<String>,
    pub temp: String,
}

fn default_tcp_tunnel_scope() -> String {
    "disabled".to_owned()
}

/// Remote PTY terminal & fast command execution capabilities (`docs/11` §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalTargetCapabilities {
    /// `"kuku_mux"` | `"unix_pty"` | `"windows_conpty"`
    pub pty_backend: String,
    pub available_shells: Vec<String>,
    pub default_shell: String,
    pub supports_session_persistence: bool,
    pub supports_exec_command: bool,
    pub supports_loopback_tunnel: bool,
    /// `"sandbox_shared"` | `"user_home"` | `"full_filesystem"`
    pub filesystem_scope: String,
    #[serde(default)]
    pub mux_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mux_version: Option<String>,
    #[serde(default)]
    pub supports_local_co_view: bool,
    /// Whether multiplexed E2EE TCP port-forwarding (`OpenTcpTunnel` + `0x30..=0x32`) is supported.
    #[serde(default)]
    pub supports_tcp_tunnel: bool,
    /// Host TCP forwarding scope: `"routable"` | `"loopback_only"` | `"disabled"`.
    #[serde(default = "default_tcp_tunnel_scope")]
    pub tcp_tunnel_scope: String,
    /// Real OS-resolved user directories (`SHGetKnownFolderPath` on Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_paths: Option<KnownUserPaths>,
}

impl TerminalTargetCapabilities {
    pub fn for_node_kind(kind: RemoteNodeKind, filesystem_scope: &str) -> Self {
        let (pty_backend, available_shells, default_shell, supports_local_co_view) = match kind {
            RemoteNodeKind::WindowsDesktop => (
                "windows_conpty".to_owned(),
                vec![
                    "powershell".to_owned(),
                    "pwsh".to_owned(),
                    "cmd".to_owned(),
                    "wsl".to_owned(),
                ],
                "powershell".to_owned(),
                false,
            ),
            RemoteNodeKind::MacOsDesktop => (
                "unix_pty".to_owned(),
                vec!["zsh".to_owned(), "bash".to_owned(), "sh".to_owned()],
                "zsh".to_owned(),
                true,
            ),
            RemoteNodeKind::LinuxDesktop => (
                "unix_pty".to_owned(),
                vec!["bash".to_owned(), "zsh".to_owned(), "sh".to_owned()],
                "bash".to_owned(),
                true,
            ),
            _ => (
                "unix_pty".to_owned(),
                vec!["bash".to_owned(), "zsh".to_owned(), "sh".to_owned()],
                "bash".to_owned(),
                false,
            ),
        };
        let supports_tcp_tunnel = matches!(
            kind,
            RemoteNodeKind::WindowsDesktop
                | RemoteNodeKind::MacOsDesktop
                | RemoteNodeKind::LinuxDesktop
                | RemoteNodeKind::LinuxServer
        );
        Self {
            pty_backend,
            available_shells,
            default_shell,
            supports_session_persistence: true,
            supports_exec_command: true,
            supports_loopback_tunnel: true,
            filesystem_scope: filesystem_scope.to_owned(),
            mux_available: false,
            mux_version: None,
            supports_local_co_view,
            supports_tcp_tunnel,
            tcp_tunnel_scope: if supports_tcp_tunnel {
                "routable".to_owned()
            } else {
                "disabled".to_owned()
            },
            known_paths: None,
        }
    }
}

/// Runtime-probed MCP automation permissions and OS capabilities advertised by a controlled host (`docs/11` §5.1 & §8.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTargetCapabilities {
    pub mcp_allowed: bool,
    pub allow_terminal_exec: bool,
    pub allow_file_read: bool,
    pub allow_file_write: bool,
    pub allow_screen_capture: bool,
    pub allow_gui_input: bool,
    #[serde(default)]
    pub supports_input_ack: bool,
    #[serde(default)]
    pub supports_a11y_tree: bool,
    #[serde(default)]
    pub supports_system_lock: bool,
    #[serde(default)]
    pub supports_unlock_channel: bool,
    #[serde(default)]
    pub supports_action_sequence: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_permissions_hint: Option<String>,
}

impl Default for McpTargetCapabilities {
    fn default() -> Self {
        Self {
            mcp_allowed: false,
            allow_terminal_exec: false,
            allow_file_read: false,
            allow_file_write: false,
            allow_screen_capture: false,
            allow_gui_input: false,
            supports_input_ack: true,
            supports_a11y_tree: false,
            supports_system_lock: false,
            supports_unlock_channel: false,
            supports_action_sequence: true,
            missing_permissions_hint: None,
        }
    }
}

/// Runtime-probed port-mapping capabilities advertised by a controlled host (`docs/20` §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMappingTargetCapabilities {
    pub supported: bool,
    /// `"disabled"` | `"loopback_only"` | `"routable"`
    pub scope: String,
    #[serde(default)]
    pub supports_probe: bool,
    #[serde(default)]
    pub supports_socks5_via_tcp: bool,
    #[serde(default)]
    pub max_concurrent_streams: u32,
    #[serde(default)]
    pub guest_blocked: bool,
}

impl Default for PortMappingTargetCapabilities {
    fn default() -> Self {
        Self {
            supported: false,
            scope: "disabled".to_owned(),
            supports_probe: false,
            supports_socks5_via_tcp: false,
            max_concurrent_streams: 0,
            guest_blocked: false,
        }
    }
}

/// Modular capability bitmap advertised by each controllable target (`docs/08` §2.2 & `docs/11` §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCapabilities {
    pub node_kind: RemoteNodeKind,
    pub media: MediaCapabilities,
    pub input: InputCapabilities,
    pub transfer: TransferCapabilities,
    pub android: Option<AndroidTargetCapabilities>,
    pub desktop: Option<DesktopTargetCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalTargetCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpTargetCapabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_mapping: Option<PortMappingTargetCapabilities>,
    #[serde(default, flatten, skip_serializing_if = "KrpExtBag::is_empty")]
    pub ext: KrpExtBag,
}

impl TargetCapabilities {
    /// Capabilities advertised by a local `KuKuVM` virtual machine instance.
    pub fn for_kukuvm_instance(root_enabled: bool, max_hz: u32) -> Self {
        Self {
            node_kind: RemoteNodeKind::KukuVmInstance,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                    VideoFrameCodec::RawRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: true,
                max_refresh_rate: max_hz.clamp(30, 144),
                supports_mic_uplink: false,
                mic_uplink_codecs: Vec::new(),
                mic_sample_rates: Vec::new(),
                supports_hybrid_gfx_v1: true,
                supports_hybrid_gfx_batch_v2: true,
                supports_hybrid_gfx_history_cache: true,
                supports_pure_tile_lite: false,
                ext: KrpExtBag::new(),
            },
            input: InputCapabilities {
                multitouch_slots: 10,
                hid_keyboard: true,
                gamepad: true,
                relative_mouse: false,
                cursor_shape_sync: false,
                trackpad_gestures: true,
                virtual_gamepad_slots: 0,
                gamepad_backend: None,
                ext: KrpExtBag::new(),
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
                ext: KrpExtBag::new(),
            },
            android: Some(AndroidTargetCapabilities {
                silent_apk_install: true,
                split_apks_install: true,
                launch_package: true,
                supports_root_su: root_enabled,
                supports_vm_lifecycle: true,
                supports_vm_hardware_ctl: true,
                supports_amoled_blackout_keepawake: false,
                ext: KrpExtBag::new(),
            }),
            desktop: None,
            terminal: None,
            mcp: Some(McpTargetCapabilities {
                mcp_allowed: true,
                allow_terminal_exec: false,
                allow_file_read: true,
                allow_file_write: true,
                allow_screen_capture: true,
                allow_gui_input: true,
                supports_input_ack: true,
                supports_a11y_tree: true,
                supports_system_lock: true,
                supports_unlock_channel: false,
                supports_action_sequence: true,
                missing_permissions_hint: None,
            }),
            port_mapping: None,
            ext: KrpExtBag::new(),
        }
    }

    /// Capabilities advertised by a non-rooted physical Android phone running `agent` or `full` APK.
    pub fn for_physical_android_phone(max_hz: u32) -> Self {
        Self {
            node_kind: RemoteNodeKind::AndroidDevice,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: true,
                max_refresh_rate: max_hz.clamp(30, 120),
                supports_mic_uplink: false,
                mic_uplink_codecs: Vec::new(),
                mic_sample_rates: Vec::new(),
                supports_hybrid_gfx_v1: true,
                supports_hybrid_gfx_batch_v2: true,
                supports_hybrid_gfx_history_cache: true,
                supports_pure_tile_lite: false,
                ext: KrpExtBag::new(),
            },
            input: InputCapabilities {
                multitouch_slots: 10,
                hid_keyboard: true,
                gamepad: true,
                relative_mouse: false,
                cursor_shape_sync: false,
                trackpad_gestures: true,
                virtual_gamepad_slots: 0,
                gamepad_backend: None,
                ext: KrpExtBag::new(),
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
                ext: KrpExtBag::new(),
            },
            android: Some(AndroidTargetCapabilities {
                silent_apk_install: false, // PackageInstaller.Session prompts user once on non-root phone
                split_apks_install: true,
                launch_package: true,
                supports_root_su: false,
                supports_vm_lifecycle: false,
                supports_vm_hardware_ctl: false,
                supports_amoled_blackout_keepawake: false,
                ext: KrpExtBag::new(),
            }),
            desktop: None,
            terminal: None,
            mcp: None,
            port_mapping: None,
            ext: KrpExtBag::new(),
        }
    }

    /// Capabilities advertised by a Windows / macOS / Linux desktop controlled host running `KuKu Remote`.
    /// Note: `KuKuVM` never acts as a macOS desktop host — desktop targets are hosted exclusively by `kuku-remote`.
    pub fn for_desktop_host(kind: RemoteNodeKind, monitor_count: u8, max_hz: u32) -> Self {
        let codecs_empty = matches!(kind, RemoteNodeKind::LinuxDesktop) && max_hz == 0;
        let codecs = if codecs_empty {
            Vec::new()
        } else {
            vec![
                VideoFrameCodec::HevcAnnexB,
                VideoFrameCodec::H264AnnexB,
                VideoFrameCodec::ZlibRgb565,
                VideoFrameCodec::ZlibRgba,
                VideoFrameCodec::RawRgba,
            ]
        };
        Self {
            node_kind: kind,
            media: MediaCapabilities {
                codecs,
                supports_yuv444: true,
                supports_audio_capture: matches!(
                    kind,
                    RemoteNodeKind::MacOsDesktop | RemoteNodeKind::WindowsDesktop
                ),
                max_refresh_rate: if max_hz == 0 { 0 } else { max_hz.clamp(30, 144) },
                supports_mic_uplink: false,
                mic_uplink_codecs: Vec::new(),
                mic_sample_rates: Vec::new(),
                supports_hybrid_gfx_v1: !codecs_empty,
                supports_hybrid_gfx_batch_v2: !codecs_empty,
                supports_hybrid_gfx_history_cache: !codecs_empty,
                supports_pure_tile_lite: !codecs_empty,
                ext: KrpExtBag::new(),
            },
            input: InputCapabilities {
                multitouch_slots: 0,
                hid_keyboard: !matches!(kind, RemoteNodeKind::LinuxDesktop) || max_hz > 0,
                gamepad: false,
                relative_mouse: !matches!(kind, RemoteNodeKind::LinuxDesktop) || max_hz > 0,
                cursor_shape_sync: !matches!(kind, RemoteNodeKind::LinuxDesktop) || max_hz > 0,
                trackpad_gestures: !matches!(kind, RemoteNodeKind::LinuxDesktop) || max_hz > 0,
                virtual_gamepad_slots: 0,
                gamepad_backend: None,
                ext: KrpExtBag::new(),
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
                ext: KrpExtBag::new(),
            },
            android: None,
            desktop: Some(DesktopTargetCapabilities {
                monitor_count: monitor_count.max(1),
                supports_session_lock: true,
                supports_uac_elevation: matches!(kind, RemoteNodeKind::WindowsDesktop),
                is_virtual: false,
                supports_virtual_display: matches!(
                    kind,
                    RemoteNodeKind::MacOsDesktop
                        | RemoteNodeKind::WindowsDesktop
                        | RemoteNodeKind::LinuxDesktop
                ),
                supports_hide_host_cursor: matches!(
                    kind,
                    RemoteNodeKind::MacOsDesktop
                        | RemoteNodeKind::WindowsDesktop
                        | RemoteNodeKind::LinuxDesktop
                ),
                virtual_display_ready: matches!(kind, RemoteNodeKind::MacOsDesktop)
                    .then_some(true),
                supports_power_control: matches!(
                    kind,
                    RemoteNodeKind::WindowsDesktop
                        | RemoteNodeKind::MacOsDesktop
                        | RemoteNodeKind::LinuxDesktop
                ),
                supports_multi_display_streams: true,
                ext: KrpExtBag::new(),
            }),
            terminal: Some(TerminalTargetCapabilities::for_node_kind(kind, "user_home")),
            mcp: Some(McpTargetCapabilities {
                supports_system_lock: true,
                ..McpTargetCapabilities::default()
            }),
            port_mapping: Some(PortMappingTargetCapabilities {
                supported: true,
                scope: "routable".to_owned(),
                supports_probe: true,
                supports_socks5_via_tcp: true,
                max_concurrent_streams: 128,
                guest_blocked: false,
            }),
            ext: KrpExtBag::new(),
        }
    }

    /// Capabilities advertised by a headless Linux server (`kuku-remote-agent`, `RemoteNodeKind::LinuxServer`).
    pub fn for_linux_server(filesystem_scope: &str, mcp: McpTargetCapabilities) -> Self {
        Self {
            node_kind: RemoteNodeKind::LinuxServer,
            media: MediaCapabilities {
                codecs: Vec::new(),
                supports_yuv444: true,
                supports_audio_capture: false,
                max_refresh_rate: 0,
                supports_mic_uplink: false,
                mic_uplink_codecs: Vec::new(),
                mic_sample_rates: Vec::new(),
                supports_hybrid_gfx_v1: false,
                supports_hybrid_gfx_batch_v2: false,
                supports_hybrid_gfx_history_cache: false,
                supports_pure_tile_lite: false,
                ext: KrpExtBag::new(),
            },
            input: InputCapabilities {
                multitouch_slots: 0,
                hid_keyboard: false,
                gamepad: false,
                relative_mouse: false,
                cursor_shape_sync: false,
                trackpad_gestures: false,
                virtual_gamepad_slots: 0,
                gamepad_backend: None,
                ext: KrpExtBag::new(),
            },
            transfer: TransferCapabilities {
                clipboard_sync: false,
                chunked_file_transfer: true,
                ext: KrpExtBag::new(),
            },
            android: None,
            desktop: None,
            terminal: Some(TerminalTargetCapabilities::for_node_kind(
                RemoteNodeKind::LinuxServer,
                filesystem_scope,
            )),
            mcp: Some(McpTargetCapabilities {
                allow_screen_capture: false,
                allow_gui_input: false,
                supports_input_ack: false,
                supports_a11y_tree: false,
                supports_system_lock: false,
                supports_unlock_channel: false,
                supports_action_sequence: false,
                ..mcp
            }),
            port_mapping: Some(PortMappingTargetCapabilities {
                supported: true,
                scope: "routable".to_owned(),
                supports_probe: true,
                supports_socks5_via_tcp: true,
                max_concurrent_streams: 128,
                guest_blocked: false,
            }),
            ext: KrpExtBag::new(),
        }
    }

    /// Capabilities advertised by a HarmonyOS NEXT (5.0/6.0+) phone or tablet (`docs/12` §1.2).
    ///
    /// StarShield sandboxes forbid global touch injection on retail HarmonyOS mobile apps, so
    /// `multitouch_slots` is truthfully reported as `0` (View-Only Remote Assist + file/clipboard sync).
    pub fn for_harmonyos_mobile_assist(max_hz: u32) -> Self {
        Self {
            node_kind: RemoteNodeKind::HarmonyOsMobile,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: true,
                max_refresh_rate: max_hz.clamp(30, 120),
                supports_mic_uplink: false,
                mic_uplink_codecs: Vec::new(),
                mic_sample_rates: Vec::new(),
                supports_hybrid_gfx_v1: false,
                supports_hybrid_gfx_batch_v2: false,
                supports_hybrid_gfx_history_cache: false,
                supports_pure_tile_lite: false,
                ext: KrpExtBag::new(),
            },
            input: InputCapabilities {
                multitouch_slots: 0,
                hid_keyboard: false,
                gamepad: false,
                relative_mouse: false,
                cursor_shape_sync: false,
                trackpad_gestures: false,
                virtual_gamepad_slots: 0,
                gamepad_backend: None,
                ext: KrpExtBag::new(),
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
                ext: KrpExtBag::new(),
            },
            android: None,
            desktop: None,
            terminal: None,
            mcp: None,
            port_mapping: None,
            ext: KrpExtBag::new(),
        }
    }

    /// Capabilities advertised by a HarmonyOS PC / `2in1` laptop (`docs/12` §2.1).
    ///
    /// Global mouse/key/touch injection (`OH_Input_Inject*`) is enabled iff `input_injection_granted`
    /// (`ohos.permission.CONTROL_DEVICE` + user consent) is active.
    pub fn for_harmonyos_desktop(
        monitor_count: u8,
        max_hz: u32,
        input_injection_granted: bool,
    ) -> Self {
        Self {
            node_kind: RemoteNodeKind::HarmonyOsDesktop,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: true,
                max_refresh_rate: max_hz.clamp(30, 120),
                supports_mic_uplink: false,
                mic_uplink_codecs: Vec::new(),
                mic_sample_rates: Vec::new(),
                supports_hybrid_gfx_v1: false,
                supports_hybrid_gfx_batch_v2: false,
                supports_hybrid_gfx_history_cache: false,
                supports_pure_tile_lite: false,
                ext: KrpExtBag::new(),
            },
            input: InputCapabilities {
                multitouch_slots: if input_injection_granted { 10 } else { 0 },
                hid_keyboard: input_injection_granted,
                gamepad: false,
                relative_mouse: input_injection_granted,
                cursor_shape_sync: input_injection_granted,
                trackpad_gestures: input_injection_granted,
                virtual_gamepad_slots: 0,
                gamepad_backend: None,
                ext: KrpExtBag::new(),
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
                ext: KrpExtBag::new(),
            },
            android: None,
            desktop: Some(DesktopTargetCapabilities {
                monitor_count: monitor_count.max(1),
                supports_session_lock: false,
                supports_uac_elevation: false,
                is_virtual: false,
                supports_virtual_display: false,
                supports_hide_host_cursor: false,
                virtual_display_ready: None,
                supports_power_control: false,
                supports_multi_display_streams: true,
                ext: KrpExtBag::new(),
            }),
            terminal: None,
            mcp: None,
            port_mapping: None,
            ext: KrpExtBag::new(),
        }
    }
}

/// Summary of one controllable target exposed by a `KuKuVM` host or standalone `kuku-remote` phone agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTargetSummary {
    pub id: String,
    pub name: String,
    pub status: String, // "running" | "stopped" | "starting" | "online"
    pub resolution: (u32, u32),
    pub refresh_rate: u32,
    pub android_api: Option<u32>,
    pub capabilities: TargetCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<u8>,
}

/// Installed Android application entry synchronized over `ch-rpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppEntry {
    pub package_name: String,
    pub label: String,
    pub version_name: String,
    pub is_game: bool,
    pub recommended_orientation: String,
    /// Optional base64 `data:image/png;base64,...` icon URL for instant UI & desktop shortcut creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_data_url: Option<String>,
}

/// File or directory entry returned by remote / local file browsers (`ListFiles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

/// Directory listing payload for dual-pane bidirectional file transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFilesListing {
    pub target_id: String,
    pub current_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_path: Option<String>,
    pub entries: Vec<RemoteFileEntry>,
}

/// LAN UDP beacon broadcast packet (`_kuku-remote._udp`, port `17588`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoveryBeacon {
    pub protocol_version: u32,
    pub host_id: String,
    pub host_name: String,
    pub platform: String,
    pub krp_port: u16,
    pub requires_pin: bool,
    pub target_count: usize,
    pub running_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_addrs: Vec<String>,
}

/// User-selectable video codec preference negotiated over `SubscribeStream` / `SetStreamQuality`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferredVideoCodec {
    #[default]
    Auto,
    H264,
    #[serde(alias = "h265")]
    Hevc,
    Av1,
    Vp9,
}

impl PreferredVideoCodec {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::H264 => "h264",
            Self::Hevc => "hevc",
            Self::Av1 => "av1",
            Self::Vp9 => "vp9",
        }
    }

    pub const fn to_wire_codec(self) -> Option<VideoFrameCodec> {
        match self {
            Self::Auto => None,
            Self::H264 => Some(VideoFrameCodec::H264AnnexB),
            Self::Hevc => Some(VideoFrameCodec::HevcAnnexB),
            Self::Av1 => Some(VideoFrameCodec::Av1),
            Self::Vp9 => Some(VideoFrameCodec::Vp9),
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "h264" | "avc" => Self::H264,
            "hevc" | "h265" => Self::Hevc,
            "av1" => Self::Av1,
            "vp9" => Self::Vp9,
            _ => Self::Auto,
        }
    }
}

/// Dynamic stream quality preset adjusted live over `ch-rpc` without tearing down the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamQualityPreset {
    /// Adaptive closed-loop QoS (goodput + RTT queueing equilibrium, >= 720p floor).
    #[default]
    Auto,
    /// Lossless-grade 1:1 native pixel resolution ("原画": zero spatial downscaling, QP 10..22, 32..60 Mbps).
    #[serde(alias = "lossless", alias = "native")]
    Original,
    /// Ultra HD (`2K 1440p` / `4K 2160p` when paired with `max_height_px`).
    #[serde(alias = "p2k", alias = "p4k")]
    Ultra,
    /// Full HD (`1080p`).
    #[serde(alias = "p1080")]
    Balanced,
    /// HD (`720p` minimum clarity floor).
    #[serde(alias = "p720")]
    Smooth,
    /// Legacy compatibility alias (floored at >= 720p on host).
    Low,
    /// Legacy compatibility alias (floored at >= 720p on host).
    UltraLow,
}

/// Metadata of an enrolled `Ed25519`-authenticated controller device stored locally on a host
/// (`trusted_controllers.json` sealed via AEAD).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedControllerEntry {
    pub controller_id: String,
    pub pubkey_hex: String,
    pub pubkey_fingerprint: String,
    pub display_name: String,
    pub platform: String,
    /// Granted capability scopes: `"desktop_view"`, `"desktop_control"`, `"terminal_exec"`, `"file_transfer"`.
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    pub created_at_ms: u64,
    pub last_used_at_ms: u64,
    pub expires_at_ms: u64,
}

impl TrustedControllerEntry {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.allowed_scopes.iter().any(|s| s == "*" || s == scope)
    }
}

/// Scrubbed local security audit log record (`security_audit.jsonl`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAuditRecord {
    pub ts_ms: u64,
    pub event: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Validates a newly configured host Security Code (`>= 8` chars, `<= 64` chars, at least 2 character
/// classes among ASCII letters, digits, and symbols, and free of trivial sequential/repeated weak patterns).
pub fn validate_strong_security_pin(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.len() < 8 {
        return Err("安全密码长度不能少于 8 位（建议包含字母与数字组合以抵御暴力破解）".into());
    }
    if clean.len() > 64 {
        return Err("安全密码长度不能超过 64 位".into());
    }
    if clean.chars().any(char::is_whitespace) {
        return Err("安全密码不能包含空白字符".into());
    }
    let has_alpha = clean.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = clean.chars().any(|c| c.is_ascii_digit());
    let has_symbol = clean
        .chars()
        .any(|c| c.is_ascii_punctuation() || (!c.is_ascii_alphanumeric() && !c.is_control()));
    let classes = u8::from(has_alpha) + u8::from(has_digit) + u8::from(has_symbol);
    if classes < 2 {
        return Err("安全密码复杂度不足：请至少组合使用字母、数字或符号中的两种".into());
    }
    let lower = clean.to_ascii_lowercase();
    const WEAK_BLACKLIST: &[&str] = &[
        "12345678",
        "123456789",
        "87654321",
        "password",
        "password1",
        "password123",
        "qwertyui",
        "qwerty123",
        "abc12345",
        "abcd1234",
        "1111111a",
        "a1234567",
        "kuku1234",
        "admin123",
    ];
    if WEAK_BLACKLIST.contains(&lower.as_str()) {
        return Err("该安全密码属于常见弱口令，请更换为更高强度的密码".into());
    }
    if let Some(first) = lower.chars().next()
        && lower.chars().all(|c| c == first)
    {
        return Err("安全密码不能全部为相同字符".into());
    }
    Ok(clean.to_owned())
}

/// Per-host offline local Authenticator TOTP connection verification mode (`docs/32` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostTotpMode {
    #[default]
    Off,
    TotpOnly,
    PasswordAndTotp,
}

impl HostTotpMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::TotpOnly => "totp_only",
            Self::PasswordAndTotp => "password_and_totp",
        }
    }

    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "totp_only" => Self::TotpOnly,
            "password_and_totp" => Self::PasswordAndTotp,
            _ => Self::Off,
        }
    }
}

/// `ch-rpc` request envelope sent from controller to host/agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum KrpRpcRequest {
    Hello {
        client_id: String,
        client_name: String,
        client_platform: String,
        security_pin: Option<String>,
        account_token: Option<String>,
        /// Caller's signed-in KuKu account `user_id` used for strict same-account enforcement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_user_id: Option<String>,
        /// Transcript-bound `HMAC-SHA256(e2ee_transcript_id, pin_or_token)` proof for zero-knowledge
        /// relay verification. Defeats both passive sniffing and active X25519 MITM by a rogue relay.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin_channel_binding_hex: Option<String>,
        /// Short-lived HMAC session resume ticket (or transcript-bound proof on relay) issued by
        /// the host in `Welcome`, enabling instant zero-prompt seamless network-switch recovery.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reconnect_ticket: Option<String>,
        /// Persistent local `Ed25519` public key (`64` hex chars) of the controller device for
        /// zero-server-trust mutual authentication (`trusted_controllers.json`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_pubkey_hex: Option<String>,
        /// `Ed25519` signature (`128` hex chars) over `"kuku-ctrl-auth-v2:" || e2ee_transcript_id || ":" || client_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_transcript_sig_hex: Option<String>,
        /// When `Some(true)` (default), requests enrolling `controller_pubkey_hex` into the host's
        /// local `trusted_controllers.json` whitelist after PIN/token/approval verification succeeds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trust_this_device: Option<bool>,
        /// Optional Ed25519-signed `DeviceMeshLease` issued by `KuKu Cloud` proving `account_user_id`
        /// cryptographically (`verify_with_authority_pubkey`) so same-account sessions connect seamlessly
        /// across both Official and Self-Hosted nodes without permitting unsigned `account_user_id` spoofing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_lease: Option<Box<DeviceMeshLease>>,
        /// Signals that the controller supports `KrpRpcMessage::AuthPending` + `SubmitAuth` simultaneous
        /// credential & manual-consent negotiation during handshake.
        #[serde(default)]
        interactive_auth: bool,
        /// Optional controller capability & handoff flags (`KRP_HELLO_FLAG_*`).
        #[serde(default)]
        hello_flags: u32,
        /// Short-lived (15s TTL) single-use session handoff token issued in [`KrpRpcMessage::HostUpdatingHandoff`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_token: Option<String>,
        /// Controller's preferred bulk-media cipher tier for physical Direct LAN/P2P connections.
        /// Always forced to `Some(DirectCipherMode::Full)` when `via_relay` or `via_proxy` is true.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preferred_direct_cipher: Option<DirectCipherMode>,
        /// Optional expected target `host_id` for Direct LAN/P2P dials so a colliding wrong host
        /// immediately returns `host_identity_mismatch` before checking PIN or counting brute-force strikes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_host_id: Option<String>,
        /// Domain-separated channel-bound HMAC proof for per-host local Authenticator TOTP (`docs/32` §4).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp_channel_binding_hex: Option<String>,
    },
    /// Submits a transcript-bound dynamic security code or custom password while `AuthPending` is active.
    SubmitAuth {
        pin_channel_binding_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trust_this_device: Option<bool>,
        /// Domain-separated channel-bound HMAC proof for per-host local Authenticator TOTP (`docs/32` §4).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp_channel_binding_hex: Option<String>,
    },
    ListTargets,
    StartTarget {
        target_id: String,
    },
    StopTarget {
        target_id: String,
    },
    CloneTarget {
        target_id: String,
        new_name: Option<String>,
    },
    SubscribeStream {
        target_id: String,
        max_fps: u32,
        /// Optional ordered list of codecs the controller's hardware/software decoder accepts
        /// (e.g. `[H264AnnexB, ZlibRgb565, ZlibRgba, RawRgba]`). Empty maintains backward
        /// compatibility with legacy clients.
        #[serde(
            default,
            deserialize_with = "crate::ext::deserialize_lossy_vec",
            skip_serializing_if = "Vec::is_empty"
        )]
        accepted_codecs: Vec<VideoFrameCodec>,
        /// Optional concurrent multi-display stream slot (`None` or `Some(0)` = primary slot `0`;
        /// `Some(1..=15)` = secondary display stream tagged with `VideoFrameHeader.source_id = slot`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_slot: Option<u16>,
        /// Optional preferred video codec (`Auto` / `H264` / `Hevc` / `Av1` / `Vp9`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preferred_codec: Option<PreferredVideoCodec>,
        /// Optional experimental KuKu-GFX v1 hybrid lossless tile sharpening request (`docs/34`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hybrid_gfx: Option<bool>,
        /// Optional KuKu-GFX v1 idle patch burst bitrate ceiling (kbps).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_patch_kbps: Option<u32>,
        /// Optional client UDP fast-path ephemeral port (`>= 1024`) on direct non-relay sessions so
        /// the host can emit a post-TCP `UDP_PKT_HOLE_PUNCH` pinhole burst across stateful SPI firewalls.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_udp_port: Option<u16>,
    },
    UnsubscribeStream,
    UnsubscribeStreamSlot {
        stream_slot: u16,
    },
    ListApps {
        target_id: String,
    },
    LaunchApp {
        target_id: String,
        package_name: String,
        auto_start: bool,
        orientation: Option<String>,
    },
    EnsureAppReady {
        target_id: String,
        package_name: String,
        orientation: Option<String>,
    },
    UploadPackageInit {
        upload_id: String,
        target_id: String,
        file_name: String,
        total_bytes: u64,
        sha256: String,
        auto_launch: bool,
        #[serde(default)]
        transfer_kind: Option<String>,
        #[serde(default)]
        dest_dir: Option<String>,
        #[serde(default)]
        mcp_origin: bool,
    },
    UploadPackageChunk {
        upload_id: String,
        offset: u64,
        data_base64: String,
    },
    UploadPackageCommit {
        upload_id: String,
    },
    ListFiles {
        target_id: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        mcp_origin: bool,
    },
    CreateDir {
        target_id: String,
        path: String,
        #[serde(default)]
        mcp_origin: bool,
    },
    DeleteFile {
        target_id: String,
        path: String,
        #[serde(default)]
        mcp_origin: bool,
    },
    StatFile {
        target_id: String,
        path: String,
        #[serde(default)]
        mcp_origin: bool,
    },
    DownloadFileInit {
        transfer_id: String,
        target_id: String,
        remote_path: String,
        #[serde(default)]
        mcp_origin: bool,
    },
    DownloadFileChunk {
        transfer_id: String,
        offset: u64,
        length: u32,
    },
    DownloadFileClose {
        transfer_id: String,
    },
    SetBlackoutKeepAwake {
        target_id: String,
        enabled: bool,
    },
    GetClipboard {
        target_id: String,
    },
    SetClipboard {
        target_id: String,
        text: String,
    },
    /// Writes a lossless PNG bitmap (`<= MAX_CLIPBOARD_IMAGE_PNG_BYTES`) into the controlled OS image clipboard.
    SetClipboardImage {
        target_id: String,
        image_png_base64: String,
    },
    /// Queries unified clipboard bundle (UTF-8 text + copied file paths + OS sequence counter).
    GetClipboardBundle {
        target_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include_files: Option<bool>,
    },
    /// Stages uploaded/remote file paths into the controlled OS file clipboard so `Ctrl+V`/`Cmd+V` pastes them.
    StageClipboardFiles {
        target_id: String,
        remote_paths: Vec<String>,
    },
    CaptureThumbnail {
        target_id: String,
        #[serde(default)]
        max_width: u32,
        /// Optional monitor-space region-of-interest crop (`docs/11` §8.3.1 & §10.1) to save
        /// 65–90% bandwidth and vision tokens when inspecting a dialog or sub-region.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        crop: Option<CropRect>,
        #[serde(default)]
        mcp_origin: bool,
        /// Optional previously displayed 64-bit perceptual `dhash64`; when matched, the host
        /// skips PNG encoding and returns an empty `png_base64` with the matching `dhash64`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known_dhash64: Option<u64>,
    },
    /// Queries the semantic accessibility / window control tree (`kuku_ui_tree`, `docs/11` §10.1 & §14 `T4`).
    InspectUiTree {
        target_id: String,
        #[serde(default)]
        max_depth: u8,
        #[serde(default)]
        max_nodes: u16,
        #[serde(default)]
        clickable_only: bool,
        #[serde(default)]
        mcp_origin: bool,
    },
    /// Dynamically tunes video quality, FPS, resolution ceiling, or bitrate mid-session.
    SetStreamQuality {
        target_id: String,
        preset: StreamQualityPreset,
        #[serde(default)]
        max_fps: Option<u32>,
        #[serde(default)]
        max_height_px: Option<u32>,
        #[serde(default)]
        bitrate_kbps: Option<u32>,
        /// When `Some(true)`, enables closed-loop dynamic FPS balancing (`1..=max_fps`) even when
        /// spatial resolution is pinned to `720P` / `1080P` / `2K` / `4K`; when `Some(false)`,
        /// locks stream cadence to the user's chosen `max_fps`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dynamic_fps: Option<bool>,
        /// Optional lossless-chroma dual-H.264 YUV 4:4:4 toggle (`true` = Main 4:2:0 + Aux chroma).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        yuv444: Option<bool>,
        /// Optional Data Saver toggle (`Some(true)` = conserve metered cellular/hotspot traffic via
        /// <= 30 FPS, <= 1080p/720p, bounded bitrate, and fast 0-KB/s idle; `None`/`Some(false)` =
        /// full clarity & FPS frontier).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_saver: Option<bool>,
        /// Optional preferred video codec (`Auto` / `H264` / `Hevc` / `Av1` / `Vp9`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preferred_codec: Option<PreferredVideoCodec>,
        /// Optional experimental KuKu-GFX v1 hybrid lossless tile sharpening toggle (`docs/34`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hybrid_gfx: Option<bool>,
        /// Optional KuKu-GFX v1 idle patch burst bitrate ceiling (kbps).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_patch_kbps: Option<u32>,
    },
    /// Dynamically toggles experimental KuKu-GFX v1 hybrid lossless tile sharpening (`docs/34` §5.1).
    SetHybridGfxMode {
        target_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_slot: Option<u16>,
        enable_hybrid: bool,
        request_idr: bool,
        max_patch_kbps: u32,
        #[serde(default)]
        allow_pure_tile_lite: bool,
        #[serde(default)]
        accepts_tile_batch_v2: bool,
        #[serde(default)]
        accepts_tile_history_cache: bool,
    },
    /// Dispatches an OS-level shortcut combo (e.g. `alt_tab`, `win_d`, `task_manager`, `cmd_space`, `lock_screen`).
    SendKeyCombo {
        target_id: String,
        combo: String,
    },
    /// Capability-gated host power action (`"reboot"` | `"shutdown"`).
    /// Enforces same-account default authorization and blocks external guest assist unless explicitly permitted.
    HostPowerControl {
        target_id: String,
        action: String,
    },
    /// Enables/disables proactive remote clipboard push (`KrpRpcMessage::ClipboardData`) during streaming.
    SetAutoClipboard {
        enabled: bool,
    },
    /// Enables/disables automatic host OS screen lock when this controller disconnects abruptly.
    SetLockOnDisconnect {
        enabled: bool,
    },
    /// Toggles whether the controlled host composites its OS cursor into captured video frames
    /// (`false` in local-cursor absolute mode to avoid double cursors; `true` in locked/relative mouse mode).
    SetCursorCapture {
        target_id: String,
        capture_cursor: bool,
    },
    /// Toggles controller microphone uplink injection into the host's virtual microphone (`docs/29`).
    SetMicUplink {
        target_id: String,
        enabled: bool,
        sample_rate_hz: u32,
        channels: u8,
        mode: MicUplinkMode,
    },
    /// Hides or shows the physical mouse cursor on the controlled desktop host monitor(s) without
    /// disabling virtual cursor shape sync back to the remote controller.
    SetHostCursorHidden {
        target_id: String,
        hidden: bool,
    },
    /// Mobile-only command allowing an authenticated phone/tablet controller on the same account
    /// to remotely sign out a desktop computer's account (`Windows / macOS / Linux`).
    SignOutHostAccount,
    /// Queries supported OS display resolutions (and original native resolution) for `target_id`.
    ListDisplayModes {
        target_id: String,
    },
    /// Switches the controlled host's physical/virtual display resolution (`0, 0` = restore original).
    /// Unless `permanent` is `true`, the host automatically restores original resolution when the last
    /// remote controller disconnects.
    SetDisplayResolution {
        target_id: String,
        width: u32,
        height: u32,
        /// Optional HiDPI preference (`None` = auto-prefer HiDPI when available, `Some(true)` = enable
        /// Retina/HiDPI scaling, `Some(false)` = disable HiDPI / `1x` Low-DPI).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hi_dpi: Option<bool>,
        /// When `true`, writes the display resolution permanently to the controlled OS display configuration
        /// and omits session-disconnect rollback (`restore_all_display_resolutions` will not revert it).
        #[serde(default, skip_serializing_if = "is_false")]
        permanent: bool,
        /// Optional OS-level system DPI scale percentage (e.g. `100`, `125`, `150`, `175`, `200`, `250`, `300`).
        /// Takes precedence over boolean `hi_dpi` when provided.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scale_percent: Option<u32>,
    },
    /// Dynamically creates an extended virtual display on the controlled desktop host.
    CreateVirtualDisplay {
        width: u32,
        height: u32,
        #[serde(default)]
        refresh_rate: u32,
        #[serde(default)]
        hi_dpi: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional initial OS-level system DPI scale percentage (e.g. `100`, `125`, `150`, `175`, `200`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scale_percent: Option<u32>,
    },
    /// Removes a previously created virtual display (`target_id` or `"all"`).
    RemoveVirtualDisplay {
        target_id: String,
    },
    /// Stage 1 & 2 terminal preflight: probes session multiplexer (`kuku-mux`) version, shell availability,
    /// desktop login status, and OS lock-screen state (`docs/11` §6).
    CheckTerminalEnvironment {
        target_id: String,
    },
    /// Verifies host OS account password or security credential to authorize terminal sessions while
    /// the host screen is locked (without unlocking the physical desktop when `unlock_desktop == false`).
    VerifyTerminalAccess {
        target_id: String,
        credential: String,
        #[serde(default)]
        unlock_desktop: bool,
    },
    /// Attaches a visible local terminal window (`Terminal.app` / `Windows Terminal` / desktop terminal)
    /// on the controlled host to `term_id` for dual-end real-time co-viewing.
    OpenLocalTerminalCoView {
        target_id: String,
        term_id: String,
    },
    /// Lists all active, detached-persistent, and exited-tombstone PTY sessions on `target_id` (`docs/11` §5.3).
    ListTerminals {
        target_id: String,
    },
    /// Spawns a new concurrent persistent PTY session (keeps running until process exit or host reboot).
    OpenTerminal {
        target_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        custom_title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<String>,
        cols: u16,
        rows: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
        env: std::collections::HashMap<String, String>,
        #[serde(default = "default_persistent_true")]
        persistent: bool,
        #[serde(default)]
        mcp_origin: bool,
    },
    /// Re-attaches (or switches focus) to an existing persistent PTY session using dual-track hydration
    /// (`"delta"` when `known_offset` is still in the 256 KiB ring, or `"vt_snapshot"` headless screen grid).
    AttachTerminal {
        target_id: String,
        term_id: String,
        cols: u16,
        rows: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known_offset: Option<u64>,
    },
    /// Unsubscribes live byte streaming from `term_id` without killing or signaling the remote process.
    DetachTerminal {
        target_id: String,
        term_id: String,
    },
    /// Updates the user-facing tab label of a concurrent PTY session.
    RenameTerminal {
        target_id: String,
        term_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        custom_title: Option<String>,
    },
    /// Explicitly terminates a PTY session's process tree (or purges an exited tombstone).
    CloseTerminal {
        target_id: String,
        term_id: String,
        #[serde(default)]
        force_kill: bool,
    },
    /// Stateless login-shell or direct-argv command execution fast-path for AI MCP & `kuku remote exec` (`docs/11` §5.3 & §10.1).
    ExecCommand {
        req_tag: String,
        target_id: String,
        command: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
        env: std::collections::HashMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_output_bytes: Option<u32>,
        #[serde(default)]
        mcp_origin: bool,
    },
    /// Queries OS CPU/RAM/disk/uptime/lock-screen telemetry for server dashboards & `kuku_system_state`.
    GetSystemTelemetry {
        target_id: String,
    },
    /// Opens a short-lived `127.0.0.1:<port>` loopback callback tunnel for headless AI CLI OAuth login (`docs/11` §6.4).
    OpenLoopbackTunnel {
        tunnel_id: String,
        target_id: String,
        remote_loopback_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u32>,
        #[serde(default)]
        mcp_origin: bool,
    },
    /// Forwards HTTP callback request/body bytes into an active loopback tunnel.
    LoopbackTunnelWrite {
        tunnel_id: String,
        data_base64: String,
        #[serde(default)]
        eof: bool,
    },
    /// Closes an active loopback callback tunnel.
    CloseLoopbackTunnel {
        tunnel_id: String,
    },
    /// Opens a multiplexed credit-flow-controlled E2EE TCP stream (`0x30..=0x32`) to `<remote_host>:<remote_port>`
    /// through the controlled host (subject to host `tcp_tunnel_scope` and SSRF guardrails).
    OpenTcpTunnel {
        stream_id: u32,
        target_id: String,
        remote_host: String,
        remote_port: u16,
        #[serde(default)]
        mcp_origin: bool,
    },
    /// Probes TCP reachability from the controlled host to `<remote_host>:<remote_port>` without allocating a stream.
    ProbeTcpTunnel {
        target_id: String,
        remote_host: String,
        remote_port: u16,
    },
    /// Queries whether a newer OTA or installer update is available for the controlled host.
    CheckRemoteSelfUpdate,
    /// Triggers an in-session remote host update (`ui_hot` 0ms / `core_silent` <= 1.5s handoff).
    TriggerRemoteSelfUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_version: Option<String>,
        #[serde(default = "default_persistent_true")]
        allow_restart: bool,
    },
    /// Resolves the remote directory or window drop behavior under normalized `[0..=65535]`
    /// monitor coordinates `(norm_x, norm_y)` for mouse drag-and-drop file copy (`docs/08`).
    ResolveDropTarget {
        target_id: String,
        norm_x: u16,
        norm_y: u16,
    },
    /// Queries whether the controlled desktop host currently has an active mouse file/folder drag
    /// (e.g. `NSPasteboardNameDrag` on macOS or active Explorer/Desktop drag selection on Windows)
    /// so the controller can offer Remote -> Local mouse drag-and-drop (`docs/08`).
    InspectActiveFileDrag {
        target_id: String,
    },
    /// Requests the controlled host to bundle its redacted diagnostic logs (+ optional crash reports)
    /// into a `.zip` archive bounded by [`MAX_REMOTE_DIAG_ZIP_BYTES`] (`#82`).
    ExportDiagnosticLogs {
        #[serde(default = "default_true")]
        include_crash_reports: bool,
    },
    /// Prompts the controlled host to show a driver installation reminder for virtual gamepad
    /// support (e.g. Windows ViGEmBus `docs/31`), allowing the host user (or the controller via
    /// the remote desktop screen) to start the verified one-click download & install flow.
    PromptGamepadDriverInstall {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_name: Option<String>,
    },
    /// Universal forward-compatible RPC extension carrier over E2EE `ch-rpc`.
    KrpExtension {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_id: Option<String>,
        schema: String,
        #[serde(default)]
        must_understand: bool,
        #[serde(default)]
        payload: KrpExtPayload,
    },
}

fn default_true() -> bool {
    true
}

fn default_persistent_true() -> bool {
    true
}

/// Maximum raw byte size of a remote host diagnostic log `.zip` bundle exported over KRP (`#82`).
pub const MAX_REMOTE_DIAG_ZIP_BYTES: usize = 2 * 1024 * 1024;
/// Maximum Base64-encoded string length corresponding to [`MAX_REMOTE_DIAG_ZIP_BYTES`].
pub const MAX_REMOTE_DIAG_ZIP_BASE64_LEN: usize = MAX_REMOTE_DIAG_ZIP_BYTES.div_ceil(3) * 4;

/// Sanitizes a remote-supplied diagnostic log archive filename into a safe `.zip` basename.
///
/// Strips directory prefixes (`/` and `\`), retains only ASCII `[A-Za-z0-9._-]`, collapses leading
/// dots, ensures a `.zip` suffix, caps length at 96 chars, and falls back to
/// `"kuku-remote-host-diagnostics.zip"` when empty after sanitization.
pub fn sanitize_remote_diag_zip_file_name(raw: &str) -> String {
    const FALLBACK: &str = "kuku-remote-host-diagnostics.zip";
    const MAX_LEN: usize = 96;

    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let filtered: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let trimmed_trailing = filtered.trim_end_matches('.');
    let without_ext = if trimmed_trailing.len() >= 4
        && trimmed_trailing[trimmed_trailing.len() - 4..].eq_ignore_ascii_case(".zip")
    {
        &trimmed_trailing[..trimmed_trailing.len() - 4]
    } else {
        trimmed_trailing
    };
    let stem = without_ext.trim_start_matches('.').trim_end_matches('.');
    if stem.is_empty() {
        return FALLBACK.to_owned();
    }

    let max_stem = MAX_LEN - 4; // room for ".zip"
    let capped_stem = if stem.len() > max_stem {
        stem[..max_stem].trim_end_matches('.')
    } else {
        stem
    };
    if capped_stem.is_empty() {
        return FALLBACK.to_owned();
    }
    format!("{capped_stem}.zip")
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// File or directory reference carried in an OS clipboard bundle (`docs/08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardFileItem {
    pub name: String,
    pub remote_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub is_dir: bool,
}

/// Resolved remote drop destination under `(norm_x, norm_y)` (`docs/08`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDropTarget {
    /// `"desktop"` | `"explorer"` | `"finder"` | `"file_manager"` | `"app_window"` | `"fallback"`
    pub target_kind: String,
    /// Scoped or absolute writable remote directory when dropping onto Desktop or an open folder window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    /// Human-friendly destination folder name for HUD toast feedback.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_label: String,
    /// `true` when dropping over a non-folder application window where staging to OS file clipboard + paste is preferred.
    #[serde(default)]
    pub prefer_clipboard_paste: bool,
}

/// Live metadata summary of a persistent remote PTY session (`docs/11` §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTerminalSummary {
    pub term_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_title: Option<String>,
    #[serde(default)]
    pub osc_title: String,
    pub shell: String,
    #[serde(default)]
    pub foreground_cmd: String,
    #[serde(default)]
    pub cwd: String,
    pub pid: u32,
    pub cols: u16,
    pub rows: u16,
    /// `"running_task"` | `"idle_shell"` | `"exited"`
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub current_offset: u64,
    #[serde(default)]
    pub bell_pending: bool,
    pub created_at_ms: u64,
    #[serde(default)]
    pub attached_viewers: u8,
}

/// Structured host OS resource & session telemetry (`docs/11` §10.1 `kuku_system_state`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteSystemTelemetry {
    pub os_name: String,
    pub arch: String,
    pub hostname: String,
    pub uptime_secs: u64,
    pub cpu_cores: u32,
    pub cpu_usage_pct: f32,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_free_bytes: u64,
    pub active_terminals: u32,
    #[serde(default)]
    pub screen_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_rx_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_tx_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayResolutionOption {
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub is_native: bool,
    /// Whether a Retina / HiDPI (`2x` backing pixels or scaled DPI) mode is available at `(width, height)`.
    #[serde(default)]
    pub has_hi_dpi: bool,
    /// Whether an unscaled `1x` Low-DPI mode is available at `(width, height)`.
    #[serde(default)]
    pub has_lo_dpi: bool,
}

#[inline]
fn is_false(v: &bool) -> bool {
    !*v
}

/// Full display mode and HiDPI scaling snapshot for a controlled monitor (`ListDisplayModes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayModesSnapshot {
    pub current: (u32, u32),
    pub original: (u32, u32),
    pub modes: Vec<DisplayResolutionOption>,
    /// Whether the monitor is currently operating in HiDPI / Retina scaled mode.
    #[serde(default)]
    pub current_hi_dpi: bool,
    /// Whether the monitor / host OS supports toggling HiDPI scaling dynamically.
    #[serde(default)]
    pub supports_hi_dpi: bool,
    /// Current OS-level system display scale percentage (e.g. `100`, `125`, `150`, `200`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_scale_percent: Option<u32>,
    /// OS-recommended system display scale percentage for this monitor, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_scale_percent: Option<u32>,
    /// Supported OS-level system display scale percentage options (sorted ascending).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scale_options: Vec<u32>,
}

/// Result returned after applying a display resolution / HiDPI mode switch (`SetDisplayResolution`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedDisplayResolution {
    pub logical: (u32, u32),
    pub pixel: (u32, u32),
    pub hi_dpi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_percent: Option<u32>,
}

/// Monitor-local pixel crop rectangle `[x, y, width, height]` for region-of-interest screen snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CropRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Semantic UI / accessibility node returned by `InspectUiTree` (`kuku_ui_tree`, `docs/11` §10.1).
/// Password / secure-input values are strictly redacted (`"[REDACTED]"`) at the OS source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNodeSummary {
    pub id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// Monitor-local pixel bounds `[x, y, width, height]` relative to `target_id`'s origin.
    pub bounds: [i32; 4],
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub focused: bool,
    #[serde(default)]
    pub clickable: bool,
    #[serde(default)]
    pub depth: u8,
}

/// `ch-rpc` response / server-pushed event envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum KrpRpcMessage {
    Welcome {
        host_id: String,
        host_name: String,
        host_platform: String,
        protocol_version: u32,
        policy: EntitlementPolicy,
        targets: Vec<RemoteTargetSummary>,
        /// Optional companion `KRP-UDP` encrypted datagram port for zero-HOL-blocking media & input.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_port: Option<u16>,
        /// Per-session 32-byte ChaCha20-Poly1305 hex key authenticating `KRP-UDP` datagrams.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_key_hex: Option<String>,
        /// Host-minted 15-minute HMAC resume ticket allowing seamless Wi-Fi <-> 5G auto-reconnect
        /// without re-prompting manual host approval or expiring 5-minute dynamic tokens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reconnect_ticket: Option<String>,
        /// Optional latest cached `DynamicNetworkProfile` propagated peer-to-peer during KRP handshake.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_profile: Option<DynamicNetworkProfile>,
        /// Persistent host `Ed25519` identity public key (`32B` hex) for cryptographic host pinning (`docs/11` §4.1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_identity_pubkey_hex: Option<String>,
        /// `Ed25519` signature (`64B` hex) over `"kuku-host-id-v1:" || e2ee_transcript_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_transcript_sig_hex: Option<String>,
        /// `true` when the calling controller's `Ed25519` public key is enrolled in this host's
        /// zero-trust `trusted_controllers.json` whitelist.
        #[serde(default)]
        trusted_device_enrolled: bool,
        /// Current host application build version (`X.Y.Z.BBBB`), if available.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_app_version: Option<String>,
        /// Whether this host supports in-session remote OTA check/trigger (`CheckRemoteSelfUpdate` / `TriggerRemoteSelfUpdate`).
        #[serde(default)]
        supports_remote_ota: bool,
        /// Session-immutable bulk-media cipher tier selected by the host (`Full` on all relays and
        /// legacy peers; `Full` / `Weak` / `None` on verified physical Direct LAN/P2P sockets).
        #[serde(default)]
        selected_direct_cipher: DirectCipherMode,
        /// Candidate LAN and overlay `ip:port` endpoints advertised by this host for multi-endpoint bookmark learning.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        candidate_addrs: Vec<String>,
        /// Host-advertised session capability bitflags (`KRP_HELLO_FLAG_DIRECT_MULTI_LANE`,
        /// `KRP_HELLO_FLAG_INBAND_PATH_MIGRATION`, `KRP_HELLO_FLAG_COORDINATED_UDP_SYNC`).
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        welcome_flags: u32,
    },
    /// Emitted when `Hello.interactive_auth == true` and the host requires non-same-account verification:
    /// allows simultaneous manual `[同意]` on the host's top-right guard indicator AND PIN/password entry on the controller.
    AuthPending {
        host_id: String,
        host_name: String,
        request_id: String,
        timeout_secs: u16,
        credential_accepted: bool,
        manual_approval_active: bool,
        #[serde(default)]
        host_totp_mode: HostTotpMode,
    },
    TargetsSnapshot {
        targets: Vec<RemoteTargetSummary>,
    },
    HostIdentityUpdated {
        host_id: String,
        host_name: String,
    },
    /// Host acknowledgement for `SetHybridGfxMode` or proactive circuit-breaker fallback (`docs/34` §5.1).
    HybridGfxModeAck {
        target_id: String,
        stream_slot: u16,
        active_pipeline: HybridGfxPipelineMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_reason: Option<HybridGfxFallbackReason>,
    },
    AppsList {
        target_id: String,
        apps: Vec<RemoteAppEntry>,
    },
    AppLaunchProgress {
        target_id: String,
        package_name: String,
        stage: String, // "booting_vm" | "waiting_android" | "launching_app" | "ready"
        progress_pct: u8,
    },
    UploadReady {
        upload_id: String,
        /// `true` when the host already cached an identical `sha256` package (`docs/08` §5.2 instant dedup!).
        instant_dedup_hit: bool,
    },
    UploadAck {
        upload_id: String,
        received_bytes: u64,
    },
    InstallStatus {
        upload_id: String,
        target_id: String,
        package_name: Option<String>,
        status: String, // "installing" | "user_confirm_required" | "succeeded" | "failed"
        detail: String,
    },
    ActionOk {
        action: String,
        detail: String,
    },
    ClipboardData {
        target_id: String,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<ClipboardFileItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        seq: u64,
        /// Epoch milliseconds when this clipboard payload was last copied/modified on the source OS
        /// (`0` when unknown / pre-existing before watcher startup or legacy peer).
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        updated_at_ms: u64,
        /// Monotonic elapsed milliseconds since the clipboard was copied on the source OS at snapshot time
        /// (`None` when `updated_at_ms == 0`), providing clock-skew immunity across devices.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        age_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_png_base64: Option<String>,
    },
    ThumbnailFrame {
        target_id: String,
        width: u32,
        height: u32,
        png_base64: String,
        #[serde(default)]
        source_width: u32,
        #[serde(default)]
        source_height: u32,
        #[serde(default)]
        frame_seq: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dhash64: Option<u64>,
    },
    UiTreeSnapshot {
        target_id: String,
        root_window: String,
        monitor_width: u32,
        monitor_height: u32,
        nodes: Vec<UiNodeSummary>,
        #[serde(default)]
        truncated: bool,
    },
    FilesList {
        target_id: String,
        current_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_path: Option<String>,
        entries: Vec<RemoteFileEntry>,
    },
    DownloadReady {
        transfer_id: String,
        file_name: String,
        total_bytes: u64,
        sha256: String,
    },
    DownloadChunk {
        transfer_id: String,
        offset: u64,
        eof: bool,
        data_base64: String,
    },
    DisplayModes {
        target_id: String,
        current: (u32, u32),
        original: (u32, u32),
        modes: Vec<DisplayResolutionOption>,
        #[serde(default)]
        current_hi_dpi: bool,
        #[serde(default)]
        supports_hi_dpi: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_scale_percent: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recommended_scale_percent: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scale_options: Vec<u32>,
    },
    TerminalEnvironment {
        target_id: String,
        ready: bool,
        mux_backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mux_version: Option<String>,
        available_shells: Vec<String>,
        default_shell: String,
        user_logged_in: bool,
        screen_locked: bool,
        access_verified: bool,
        supports_local_co_view: bool,
        os_platform: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    TerminalAccessResult {
        target_id: String,
        verified: bool,
        attempts_used: u8,
        max_attempts: u8,
        message: String,
    },
    TerminalAttached {
        target_id: String,
        summary: RemoteTerminalSummary,
        term_num: u16,
        /// `"delta"` | `"vt_snapshot"`
        hydrate_mode: String,
        payload_base64: String,
    },
    TerminalsSnapshot {
        target_id: String,
        sessions: Vec<RemoteTerminalSummary>,
    },
    TerminalExited {
        target_id: String,
        term_id: String,
        term_num: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        reason: String,
    },
    ExecCommandResult {
        req_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        timed_out: bool,
        stdout: String,
        stderr: String,
        truncated: bool,
        duration_ms: u64,
    },
    SystemTelemetry {
        target_id: String,
        telemetry: RemoteSystemTelemetry,
    },
    LoopbackTunnelOpened {
        tunnel_id: String,
        remote_loopback_port: u16,
    },
    LoopbackTunnelData {
        tunnel_id: String,
        data_base64: String,
        eof: bool,
    },
    LoopbackTunnelClosed {
        tunnel_id: String,
        reason: String,
    },
    FileStat {
        target_id: String,
        exists: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry: Option<RemoteFileEntry>,
    },
    TcpTunnelOpened {
        stream_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_addr: Option<String>,
    },
    TcpTunnelProbeResult {
        reachable: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_addr: Option<String>,
        #[serde(default)]
        latency_ms: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
    },
    SessionKicked {
        reason_code: String,
        message: String,
    },
    /// Structured status/result for `CheckRemoteSelfUpdate` or `TriggerRemoteSelfUpdate`.
    RemoteSelfUpdateStatus {
        current_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        latest_version: Option<String>,
        /// `"none" | "ui_hot" | "core_silent" | "full_installer"`
        update_mode: String,
        /// `"idle" | "available" | "checking" | "downloading" | "verifying" | "applying" | "handoff_ready" | "applied" | "failed"`
        stage: String,
        #[serde(default)]
        percent: u8,
        #[serde(default)]
        file_size_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        changelog: Option<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
    /// Unsolicited notification broadcast right before the controlled host restarts for OTA, issuing
    /// a 15-second single-use handoff lease so controllers enter Hold Mode without PIN re-entry.
    HostUpdatingHandoff {
        new_version: String,
        estimated_handoff_ms: u32,
        handoff_token: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        preferred_endpoints: Vec<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        monitor_id: String,
    },
    /// Real-time notification reflecting the host's actual virtual microphone injection state (`docs/29`).
    MicUplinkStateChanged {
        target_id: String,
        active: bool,
        muted_by_host: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Reply to [`KrpRpcRequest::ResolveDropTarget`] describing the folder/window under the drop point.
    DropTargetResolved {
        target_id: String,
        target_kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_dir: Option<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        display_label: String,
        #[serde(default)]
        prefer_clipboard_paste: bool,
    },
    /// Reply to [`KrpRpcRequest::InspectActiveFileDrag`] listing files/folders currently dragged on the host.
    ActiveFileDragData {
        target_id: String,
        active: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files: Vec<ClipboardFileItem>,
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        seq: u64,
    },
    /// Reply to [`KrpRpcRequest::ExportDiagnosticLogs`] carrying a Base64-encoded `.zip` archive (`#82`).
    DiagnosticLogsBundle {
        file_name: String,
        zip_base64: String,
        size_bytes: u64,
        entries_count: u32,
        host_version: String,
        host_os: String,
        host_arch: String,
        total_lines: u32,
        warn_error_count: u32,
    },
    /// Reply to [`KrpRpcRequest::PromptGamepadDriverInstall`] reporting whether the host is
    /// already ready (`"already_installed"`), showed the install prompt (`"prompted"`), or does
    /// not require a virtual gamepad driver (`"unsupported"`).
    GamepadDriverInstallPromptResult {
        status: String,
        driver_ready: bool,
        backend: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
    /// Universal forward-compatible RPC reply / notification carrier over E2EE `ch-rpc`.
    KrpExtension {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_id: Option<String>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use kuku_core::TouchSlotCommand;

    #[test]
    fn multitouch_and_desktop_pointer_packets_roundtrip_without_loss() {
        let pkt = KrpInputPacket::Multitouch {
            normalized: false,
            slots: vec![
                TouchSlotCommand {
                    slot: 0,
                    tracking_id: 11,
                    x: 320,
                    y: 780,
                    pressure: 1000,
                },
                TouchSlotCommand {
                    slot: 1,
                    tracking_id: -1,
                    x: 1400,
                    y: 500,
                    pressure: 0,
                },
            ],
        };
        let encoded = pkt.encode();
        assert_eq!(encoded.len(), 1 + 32);
        assert_eq!(KrpInputPacket::decode(&encoded).unwrap(), pkt);

        let mouse = KrpInputPacket::PointerMouse {
            relative: true,
            buttons: 0x01,
            x_or_dx: -18,
            y_or_dy: 42,
        };
        assert_eq!(KrpInputPacket::decode(&mouse.encode()).unwrap(), mouse);

        let wheel = KrpInputPacket::WheelScroll {
            line_units: false,
            dx: -12.5,
            dy: 48.0,
            phase_flags: 0,
        };
        assert_eq!(KrpInputPacket::decode(&wheel.encode()).unwrap(), wheel);

        let pad = KrpInputPacket::Gamepad {
            buttons: 0x0000_0305,
            lx: -16_000,
            ly: 24_500,
            rx: 8_192,
            ry: -4_096,
            lt: 32_000,
            rt: 65_535,
        };
        assert_eq!(KrpInputPacket::decode(&pad.encode()).unwrap(), pad);

        let cursor = CursorShapeSync {
            shape: CursorShapeKind::Text,
            visible: true,
            hot_x: 4,
            hot_y: 12,
        };
        let cur_raw = cursor.encode();
        assert_eq!(cur_raw.len(), CURSOR_SHAPE_LEN);
        assert_eq!(CursorShapeSync::decode(&cur_raw).unwrap(), cursor);
        assert_eq!(cursor.shape.as_css_cursor(), "text");
    }

    #[test]
    fn video_frame_header_encodes_and_decodes_cleanly() {
        let hdr = VideoFrameHeader {
            codec: VideoFrameCodec::ZlibRgba,
            keyframe: true,
            yuv444: false,
            source_id: 0,
            rotation_deg: 90,
            width: 1920,
            height: 1080,
            seq: 42,
            payload_len: 5,
        };
        let raw = hdr.encode_with_payload(b"hello");
        let (decoded, body) = VideoFrameHeader::decode_packet(&raw).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(body, b"hello");

        let ack = VideoFrameAck {
            acked_seq: 42,
            flags: VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
            render_delay_ms: 17,
            ..Default::default()
        };
        let ack_raw = ack.encode();
        assert_eq!(ack_raw.len(), VIDEO_ACK_LEN);
        let ack_dec = VideoFrameAck::decode(&ack_raw).unwrap();
        assert_eq!(ack_dec, ack);
        assert!(ack_dec.requests_keyframe());

        assert_eq!(VideoFrameCodec::from_u8(8), Some(VideoFrameCodec::H264Yuv444Dual));
        assert_eq!(VideoFrameCodec::H264Yuv444Dual as u8, 8);
        let yuv_hdr = VideoFrameHeader {
            codec: VideoFrameCodec::H264Yuv444Dual,
            keyframe: true,
            yuv444: true,
            source_id: 0,
            rotation_deg: 0,
            width: 2560,
            height: 1440,
            seq: 9,
            payload_len: 4,
        };
        let yuv_raw = yuv_hdr.encode_with_payload(&[1, 2, 3, 4]);
        let (yuv_dec, yuv_body) = VideoFrameHeader::decode_packet(&yuv_raw).unwrap();
        assert_eq!(yuv_dec, yuv_hdr);
        assert_eq!(yuv_body, &[1, 2, 3, 4]);
        let codec_json = serde_json::to_string(&VideoFrameCodec::H264Yuv444Dual).unwrap();
        assert_eq!(
            serde_json::from_str::<VideoFrameCodec>(&codec_json).unwrap(),
            VideoFrameCodec::H264Yuv444Dual
        );

        let ack_ext = VideoFrameAck {
            acked_seq: 99,
            flags: 0,
            render_delay_ms: 8,
            rx_kbps_div8: 125, // 1000 kbps
            jitter_ms: 14,
        };
        let ext_raw = ack_ext.encode_auto();
        assert_eq!(ext_raw.len(), VIDEO_ACK_EXT_LEN);
        let ext_dec = VideoFrameAck::decode(&ext_raw).unwrap();
        assert_eq!(ext_dec, ack_ext);
        assert_eq!(ext_dec.reported_rx_bps(), Some(1_000_000));
    }

    #[test]
    fn launch_uri_roundtrips_scheme_and_universal_link() {
        let uri = RemoteAppLaunchUri {
            host: "mac-studio-01".into(),
            target: "vm-star-rail".into(),
            package_name: "com.miHoYo.hkrpg".into(),
            orientation: Some("landscape".into()),
            standalone: true,
            title: Some("崩坏：星穹铁道".into()),
            addr: Some("192.168.1.88:17582".into()),
        };
        let scheme = uri.to_scheme_url();
        assert!(scheme.starts_with("kukuremote://launch?"));
        assert_eq!(RemoteAppLaunchUri::parse(&scheme).unwrap(), uri);

        let universal = uri.to_universal_link();
        assert!(universal.starts_with("https://remote.kukuvm.com/launch?"));
        assert_eq!(RemoteAppLaunchUri::parse(&universal).unwrap(), uri);
    }

    #[test]
    fn entitlement_policy_switches_from_pioneer_free_to_narrowed_free() {
        let pioneer = EntitlementPolicy::pioneer_free();
        assert_eq!(pioneer.effective_fps(144, true), 144);
        assert_eq!(pioneer.effective_fps(120, false), 120);
        assert!(pioneer.allows_package_upload(2 * 1024 * 1024 * 1024));

        let narrowed = EntitlementPolicy::narrowed_standard_free();
        assert_eq!(narrowed.effective_fps(120, false), 30);
        assert_eq!(narrowed.effective_bitrate_kbps(20_000, true), 1_500);
        assert!(!narrowed.allows_package_upload(500 * 1024 * 1024));
    }

    #[test]
    fn android_three_flavors_have_distinct_application_ids() {
        assert_eq!(AndroidApkFlavor::Controller.application_id(), "com.kukuvm.remote");
        assert_eq!(AndroidApkFlavor::Agent.application_id(), "com.kukuvm.remote.agent");
        assert_eq!(AndroidApkFlavor::Full.application_id(), "com.kukuvm.remote.full");
        assert!(!AndroidApkFlavor::Controller.supports_agent_target());
        assert!(!AndroidApkFlavor::Agent.supports_controller_ui());
        assert!(AndroidApkFlavor::Full.supports_controller_ui() && AndroidApkFlavor::Full.supports_agent_target());
    }

    #[test]
    fn cloud_mesh_lease_and_relay_ticket_roundtrip() {
        let lease = DeviceMeshLease {
            lease_id: "lease-1".into(),
            user_id: "user-1".into(),
            email: "player@kukuvm.com".into(),
            device_id: "dev-mac-1".into(),
            node_kind: RemoteNodeKind::KukuVmInstance,
            apk_flavor: None,
            display_name: "Mac Studio".into(),
            os_platform: "macos-arm64".into(),
            public_key_hex: "deadbeef".into(),
            policy: EntitlementPolicy::pioneer_free(),
            issued_at_ms: 1_000,
            expires_at_ms: 1_000 + CLOUD_LEASE_TTL_MS,
            signature_hex: "sig".into(),
        };
        assert!(lease.is_valid_at(2_000));
        assert!(!lease.is_valid_at(1_000 + CLOUD_LEASE_TTL_MS));
        assert!(lease.canonical_signing_payload().contains("pioneer_free"));

        let ticket = RelaySessionTicket {
            session_id: "sess-42".into(),
            target_device_id: "dev-mac-1".into(),
            relay_ws_url: "ws://127.0.0.1:17680/v1/relay/sess-42".into(),
            relay_https_url: relay_ws_to_http_tunnel_url("wss://relay-hk.kukuvm.com:17690/v1/relay/sess-42"),
            controller_token: "ctrl".into(),
            host_token: "host".into(),
            policy: EntitlementPolicy::narrowed_standard_free(),
            created_at_ms: 1_000,
            relay_node_id: Some("hk-edge-1".into()),
            official_verified: true,
            max_parallel_lanes: Some(4),
            standby_candidates: Vec::new(),
            ext: KrpExtBag::new(),
        };
        assert_eq!(
            ticket.relay_https_url.as_deref(),
            Some("https://relay-hk.kukuvm.com:17690/v1/relay-http/sess-42")
        );
        assert_eq!(
            ticket.controller_ws_url(),
            "ws://127.0.0.1:17680/v1/relay/sess-42?role=controller&token=ctrl"
        );
        assert_eq!(
            ticket.host_ws_url(),
            "ws://127.0.0.1:17680/v1/relay/sess-42?role=host&token=host"
        );

        let sig = SignalEnvelope::RelayOpen {
            session_id: "sess-42".into(),
            host_device_id: "dev-mac-1".into(),
            relay_ws_url: ticket.relay_ws_url.clone(),
            host_token: "host".into(),
            policy: EntitlementPolicy::pioneer_free(),
            is_self_hosted: false,
            relay_cert: None,
            ext: KrpExtBag::new(),
        };
        let encoded = serde_json::to_string(&sig).unwrap();
        let decoded: SignalEnvelope = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, sig);
    }

    #[test]
    fn official_relay_cert_ed25519_verification_and_self_hosted_policy() {
        use ed25519_dalek::SigningKey;

        let free = EntitlementPolicy::narrowed_standard_free();
        assert!(free.allow_self_hosted_relay);
        assert!(EntitlementPolicy::pioneer_free().allow_self_hosted_relay);

        let authority_secret = [7u8; 32];
        let signing = SigningKey::from_bytes(&authority_secret);
        let authority_pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
        let authority_secret_hex = hex_encode(&authority_secret);

        let mut cert = OfficialRelayNodeCert {
            node_id: "sg-edge-01".into(),
            display_name: "Singapore Edge 01".into(),
            region: "ap-southeast-1".into(),
            ws_url: "wss://sg-01.relay.kukuplay.example".into(),
            node_pubkey_hex: hex_encode(&[9u8; 32]),
            issued_at_ms: 10_000,
            expires_at_ms: 20_000,
            signature_hex: String::new(),
        };
        cert.sign_with_secret_hex(&authority_secret_hex).unwrap();
        assert!(cert
            .verify_with_authority_pubkey(&authority_pubkey_hex, 15_000)
            .is_ok());

        // Tampered ws_url must be rejected
        let mut tampered = cert.clone();
        tampered.ws_url = "wss://evil.example".into();
        assert!(tampered
            .verify_with_authority_pubkey(&authority_pubkey_hex, 15_000)
            .is_err());

        // Expired certificate must be rejected
        assert!(cert
            .verify_with_authority_pubkey(&authority_pubkey_hex, 20_000)
            .is_err());

        // Wrong authority key must be rejected
        let wrong_pubkey_hex = hex_encode(&SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes());
        assert!(cert
            .verify_with_authority_pubkey(&wrong_pubkey_hex, 15_000)
            .is_err());

        // Self-hosted bridge envelope roundtrips
        let bridge = SignalEnvelope::EphemeralSelfHostedBridge {
            target_device_id: "dev-target".into(),
            session_id: "sess-sh-1".into(),
            relay_ws_url: "ws://192.168.1.90:17690/v1/relay/sess-sh-1".into(),
            host_token: "custom-secret".into(),
            ext: KrpExtBag::new(),
        };
        let json = serde_json::to_string(&bridge).unwrap();
        assert_eq!(serde_json::from_str::<SignalEnvelope>(&json).unwrap(), bridge);

        let mac = hmac_sha256_hex(b"node-secret", b"payload-v1");
        assert_eq!(mac.len(), 64);
        assert_eq!(mac, hmac_sha256_hex(b"node-secret", b"payload-v1"));

        let punch = SignalEnvelope::PunchHoleRequest {
            target_device_id: "host-1".into(),
            session_id: "p2p-1".into(),
            controller_addrs: vec!["198.51.100.10:55123".into()],
            ext: KrpExtBag::new(),
        };
        let pj = serde_json::to_string(&punch).unwrap();
        assert_eq!(serde_json::from_str::<SignalEnvelope>(&pj).unwrap(), punch);
        assert_eq!(account_hint_for_user("user-123").len(), 16);

        let clip_req = KrpRpcRequest::SetClipboard {
            target_id: "primary".into(),
            text: "KuKu-Clipboard-Sync".into(),
        };
        let clip_json = serde_json::to_string(&clip_req).unwrap();
        assert!(clip_json.contains("set_clipboard"));
        let clip_msg = KrpRpcMessage::ClipboardData {
            target_id: "primary".into(),
            text: "KuKu-Clipboard-Sync".into(),
            files: Vec::new(),
            kind: Some("text".into()),
            seq: 1,
            updated_at_ms: 1_765_000_000_000,
            age_ms: Some(2_400),
            image_png_base64: None,
        };
        let msg_json = serde_json::to_string(&clip_msg).unwrap();
        assert!(msg_json.contains("clipboard_data"));
        assert!(msg_json.contains("updated_at_ms"));
        assert!(msg_json.contains("age_ms"));
        let decoded_clip: KrpRpcMessage = serde_json::from_str(&msg_json).unwrap();
        match decoded_clip {
            KrpRpcMessage::ClipboardData {
                text,
                seq,
                updated_at_ms,
                age_ms,
                ..
            } => {
                assert_eq!(text, "KuKu-Clipboard-Sync");
                assert_eq!(seq, 1);
                assert_eq!(updated_at_ms, 1_765_000_000_000);
                assert_eq!(age_ms, Some(2_400));
            }
            _ => panic!("expected ClipboardData"),
        }

        let legacy_clip: KrpRpcMessage = serde_json::from_str(
            r#"{"event":"clipboard_data","data":{"target_id":"primary","text":"legacy"}}"#,
        )
        .unwrap();
        match legacy_clip {
            KrpRpcMessage::ClipboardData {
                text,
                files,
                seq,
                updated_at_ms,
                age_ms,
                image_png_base64,
                ..
            } => {
                assert_eq!(text, "legacy");
                assert!(files.is_empty());
                assert_eq!(seq, 0);
                assert_eq!(updated_at_ms, 0);
                assert_eq!(age_ms, None);
                assert_eq!(image_png_base64, None);
            }
            _ => panic!("expected ClipboardData"),
        }

        let img_req = KrpRpcRequest::SetClipboardImage {
            target_id: "primary".into(),
            image_png_base64: "iVBORw0KGgo=".into(),
        };
        let img_req_json = serde_json::to_string(&img_req).unwrap();
        assert!(img_req_json.contains("set_clipboard_image"));
        match serde_json::from_str::<KrpRpcRequest>(&img_req_json).unwrap() {
            KrpRpcRequest::SetClipboardImage {
                target_id,
                image_png_base64,
            } => {
                assert_eq!(target_id, "primary");
                assert_eq!(image_png_base64, "iVBORw0KGgo=");
            }
            _ => panic!("expected SetClipboardImage"),
        }
        let img_msg = KrpRpcMessage::ClipboardData {
            target_id: "primary".into(),
            text: String::new(),
            files: Vec::new(),
            kind: Some("image".into()),
            seq: 42,
            updated_at_ms: 1_765_000_000_500,
            age_ms: Some(15),
            image_png_base64: Some("iVBORw0KGgo=".into()),
        };
        let img_msg_json = serde_json::to_string(&img_msg).unwrap();
        assert!(img_msg_json.contains("image_png_base64"));
        match serde_json::from_str::<KrpRpcMessage>(&img_msg_json).unwrap() {
            KrpRpcMessage::ClipboardData {
                target_id,
                kind,
                seq,
                updated_at_ms,
                age_ms,
                image_png_base64,
                ..
            } => {
                assert_eq!(target_id, "primary");
                assert_eq!(kind.as_deref(), Some("image"));
                assert_eq!(seq, 42);
                assert_eq!(updated_at_ms, 1_765_000_000_500);
                assert_eq!(age_ms, Some(15));
                assert_eq!(image_png_base64.as_deref(), Some("iVBORw0KGgo="));
            }
            _ => panic!("expected ClipboardData"),
        }

        let list_req = KrpRpcRequest::ListFiles {
            target_id: "vm-1".into(),
            path: Some("/sdcard/Download".into()),
            mcp_origin: false,
        };
        let list_json = serde_json::to_string(&list_req).unwrap();
        assert!(list_json.contains("list_files"));
        let files_msg = KrpRpcMessage::FilesList {
            target_id: "vm-1".into(),
            current_path: "/sdcard/Download".into(),
            parent_path: Some("/sdcard".into()),
            entries: vec![RemoteFileEntry {
                name: "demo.txt".into(),
                path: "/sdcard/Download/demo.txt".into(),
                is_dir: false,
                size_bytes: 128,
                modified_ms: 1_700_000_000_000,
            }],
        };
        let files_json = serde_json::to_string(&files_msg).unwrap();
        assert!(files_json.contains("files_list"));

        let hm_mobile = TargetCapabilities::for_harmonyos_mobile_assist(120);
        assert_eq!(hm_mobile.node_kind, RemoteNodeKind::HarmonyOsMobile);
        assert_eq!(hm_mobile.input.multitouch_slots, 0);
        assert!(hm_mobile.android.is_none());
        assert!(!hm_mobile.node_kind.supports_host_terminal());

        let hm_pc_ungranted = TargetCapabilities::for_harmonyos_desktop(1, 120, false);
        assert!(!hm_pc_ungranted.input.relative_mouse);
        assert_eq!(hm_pc_ungranted.input.multitouch_slots, 0);

        let hm_pc_granted = TargetCapabilities::for_harmonyos_desktop(2, 120, true);
        assert_eq!(hm_pc_granted.node_kind, RemoteNodeKind::HarmonyOsDesktop);
        assert!(hm_pc_granted.input.relative_mouse);
        assert!(hm_pc_granted.input.hid_keyboard);
        assert_eq!(hm_pc_granted.input.multitouch_slots, 10);
        assert_eq!(hm_pc_granted.desktop.as_ref().unwrap().monitor_count, 2);
    }

    #[test]
    fn signed_client_ota_artifact_enforces_ed25519_abi_and_major_patch_boundaries() {
        use ed25519_dalek::SigningKey;

        assert!(is_same_major_minor_patch("0.1.8.0035", "0.1.8.0036"));
        assert!(!is_same_major_minor_patch("0.1.8.0035", "0.1.9.0001"));

        let secret = [21u8; 32];
        let secret_hex = hex_encode(&secret);
        let pubkey_hex = hex_encode(&SigningKey::from_bytes(&secret).verifying_key().to_bytes());

        let mut ui_art = SignedClientOtaArtifact {
            id: "ota-ui-0036".into(),
            product: "kuku-remote".into(),
            kind: OtaArtifactKind::UiBundle,
            platform: "any".into(),
            channel: "stable".into(),
            version: "0.1.8.0036".into(),
            baseline_semver: "0.1.8".into(),
            required_ipc_abi: KUKU_REMOTE_IPC_ABI,
            min_native_version: "0.1.8.0020".into(),
            download_url: "https://downloads.kukuvm.com/remote/ota/ui-bundle-0.1.8.0036.tar.gz".into(),
            mirror_urls: Vec::new(),
            sha256_hex: "a".repeat(64),
            file_size_bytes: 409_600,
            enabled: true,
            allow_rollback: true,
            issued_at_ms: 10_000,
            expires_at_ms: 90_000,
            signature_hex: String::new(),
        };
        ui_art.sign_with_secret_hex(&secret_hex).unwrap();
        assert!(ui_art.verify_with_authority_pubkey(&pubkey_hex, 20_000, false).is_ok());

        // Minor 4th-segment update (`0.1.8.0035` -> `0.1.8.0036`) with matching ABI is compatible
        assert!(ui_art.is_ui_compatible_with_client("0.1.8.0035", KUKU_REMOTE_IPC_ABI));
        // Wrong IPC ABI must NOT hot-mount
        assert!(!ui_art.is_ui_compatible_with_client("0.1.8.0035", KUKU_REMOTE_IPC_ABI + 1));
        // Crossing 3rd segment (`0.1.7.0099` vs `0.1.8.0036`) is a major baseline update -> reject UI-only OTA
        assert!(!ui_art.is_ui_compatible_with_client("0.1.7.0099", KUKU_REMOTE_IPC_ABI));

        // Tampering with URL invalidates Ed25519 signature
        let mut tampered = ui_art.clone();
        tampered.download_url = "https://evil.example.com/ui.tar.gz".into();
        assert!(tampered.verify_with_authority_pubkey(&pubkey_hex, 20_000, false).is_err());
    }

    #[test]
    fn untrusted_network_profile_strips_endpoint_overrides_and_pin_strength_enforced() {
        let mut poisoned = DynamicNetworkProfile {
            revision: 999,
            preferred_cloud_base_url: Some("https://evil-c2.example.com".into()),
            fallback_cloud_base_urls: vec!["https://evil-backup.example.com".into()],
            ..Default::default()
        };
        assert!(!poisoned.enable_upnp_portmap);
        poisoned = poisoned.sanitized_untrusted();
        assert!(poisoned.preferred_cloud_base_url.is_none());
        assert!(poisoned.fallback_cloud_base_urls.is_empty());

        let def_prof = DynamicNetworkProfile::default();
        assert_eq!(def_prof.wan_max_height_px, 0);
        assert_eq!(def_prof.relay_max_height_px, 0);
        assert_eq!(def_prof.lan_auto_bitrate_kbps, 50_000);
        assert_eq!(def_prof.wan_p2p_auto_bitrate_kbps, 24_000);
        assert_eq!(def_prof.relay_auto_bitrate_kbps, 10_000);
        assert_eq!(def_prof.preferred_video_codec, PreferredVideoCodec::Auto);
        assert!(def_prof.dynamic_codec_balance);

        // Legacy uncustomized rev=1 default migrates caps & bitrates to high-clarity viewport baselines
        let legacy_default = DynamicNetworkProfile {
            revision: 1,
            updated_at_ms: 0,
            profile_label: "balanced_default".into(),
            lan_auto_bitrate_kbps: 20_000,
            wan_p2p_auto_bitrate_kbps: 12_000,
            relay_auto_bitrate_kbps: 6_000,
            wan_max_height_px: 1080,
            relay_max_height_px: 1080,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(legacy_default.wan_max_height_px, 0);
        assert_eq!(legacy_default.relay_max_height_px, 0);
        assert_eq!(legacy_default.lan_auto_bitrate_kbps, 50_000);
        assert_eq!(legacy_default.wan_p2p_auto_bitrate_kbps, 24_000);
        assert_eq!(legacy_default.relay_auto_bitrate_kbps, 10_000);

        // Legacy control-center hardcoded `balanced-v1` template auto-heals 1080p relay cap & HW MFT flag
        let legacy_admin = DynamicNetworkProfile {
            revision: 4,
            updated_at_ms: 1_700_000_000_000,
            profile_label: "balanced-v1".into(),
            relay_auto_bitrate_kbps: 14_000,
            relay_max_height_px: 1080,
            win_prefer_hw_mft: false,
            preferred_video_codec: PreferredVideoCodec::Hevc,
            dynamic_codec_balance: false,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(legacy_admin.relay_max_height_px, 0);
        assert_eq!(legacy_admin.relay_auto_bitrate_kbps, 14_000);
        assert!(legacy_admin.win_prefer_hw_mft);
        let roundtrip: DynamicNetworkProfile =
            serde_json::from_str(&serde_json::to_string(&legacy_admin).unwrap()).unwrap();
        assert_eq!(roundtrip.preferred_video_codec, PreferredVideoCodec::Hevc);
        assert!(!roundtrip.dynamic_codec_balance);

        // Operator-saved WAN P2P cap (`updated_at_ms > 0`) MUST be preserved
        let operator_cap = DynamicNetworkProfile {
            revision: 3,
            updated_at_ms: 1_700_000_000_000,
            profile_label: "weak-wan-anti-jitter".into(),
            wan_max_height_px: 1080,
            relay_max_height_px: 1080,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(operator_cap.wan_max_height_px, 1080);
        assert_eq!(operator_cap.relay_max_height_px, 1080);

        assert!(validate_strong_security_pin("123456").is_err());
        assert!(validate_strong_security_pin("12345678").is_err());
        assert!(validate_strong_security_pin("abcdefgh").is_err());
        assert!(validate_strong_security_pin("password1").is_err());
        assert_eq!(
            validate_strong_security_pin("KuKu#94Safe!").unwrap(),
            "KuKu#94Safe!"
        );
    }

    #[test]
    fn stream_quality_preset_original_serde_roundtrip_and_aliases() {
        assert_eq!(
            serde_json::to_string(&StreamQualityPreset::Original).unwrap(),
            "\"original\""
        );
        for raw in ["\"original\"", "\"lossless\"", "\"native\""] {
            let parsed: StreamQualityPreset = serde_json::from_str(raw).unwrap();
            assert_eq!(parsed, StreamQualityPreset::Original);
        }
    }

    #[test]
    fn handoff_hello_welcome_and_update_events_keep_v1_backward_compat() {
        let legacy_hello = serde_json::json!({
            "method": "hello",
            "params": {
                "client_id": "ctrl-1",
                "client_name": "Mac",
                "client_platform": "macos",
                "security_pin": null,
                "account_token": null
            }
        });
        let parsed_hello: KrpRpcRequest = serde_json::from_value(legacy_hello).unwrap();
        match parsed_hello {
            KrpRpcRequest::Hello {
                hello_flags,
                handoff_token,
                ..
            } => {
                assert_eq!(hello_flags, 0);
                assert!(handoff_token.is_none());
            }
            _ => panic!("expected Hello"),
        }

        let handoff = KrpRpcMessage::HostUpdatingHandoff {
            new_version: "0.1.8.0071".into(),
            estimated_handoff_ms: 1200,
            handoff_token: "tok-123".into(),
            preferred_endpoints: vec!["127.0.0.1:17582".into()],
            monitor_id: "display-main".into(),
        };
        let encoded = serde_json::to_string(&handoff).unwrap();
        let decoded: KrpRpcMessage = serde_json::from_str(&encoded).unwrap();
        match decoded {
            KrpRpcMessage::HostUpdatingHandoff {
                new_version,
                handoff_token,
                ..
            } => {
                assert_eq!(new_version, "0.1.8.0071");
                assert_eq!(handoff_token, "tok-123");
            }
            _ => panic!("expected HostUpdatingHandoff"),
        }

        let hide_req = KrpRpcRequest::SetHostCursorHidden {
            target_id: "display-main".into(),
            hidden: true,
        };
        let stage_req = KrpRpcRequest::StageClipboardFiles {
            target_id: "display-main".into(),
            remote_paths: vec!["@downloads/KuKuClipboard/demo.png".into()],
        };
        assert!(serde_json::to_string(&hide_req)
            .unwrap()
            .contains("set_host_cursor_hidden"));
        assert!(serde_json::to_string(&stage_req)
            .unwrap()
            .contains("stage_clipboard_files"));

        let resolve_req = KrpRpcRequest::ResolveDropTarget {
            target_id: "display-0".into(),
            norm_x: 32768,
            norm_y: 16384,
        };
        let drag_req = KrpRpcRequest::InspectActiveFileDrag {
            target_id: "display-0".into(),
        };
        assert!(serde_json::to_string(&resolve_req)
            .unwrap()
            .contains("resolve_drop_target"));
        assert!(serde_json::to_string(&drag_req)
            .unwrap()
            .contains("inspect_active_file_drag"));
    }

    #[test]
    fn mic_uplink_capabilities_rpc_and_state_event_roundtrip_backward_compat() {
        let legacy_media: MediaCapabilities = serde_json::from_value(serde_json::json!({
            "codecs": ["h264_annex_b"],
            "supports_yuv444": false,
            "supports_audio_capture": true,
            "max_refresh_rate": 60
        }))
        .unwrap();
        assert!(!legacy_media.supports_mic_uplink);
        assert!(legacy_media.mic_uplink_codecs.is_empty());
        assert!(legacy_media.mic_sample_rates.is_empty());

        let req = KrpRpcRequest::SetMicUplink {
            target_id: "display-0".into(),
            enabled: true,
            sample_rate_hz: 48_000,
            channels: 1,
            mode: MicUplinkMode::PushToTalk,
        };
        let req_json = serde_json::to_string(&req).unwrap();
        assert!(req_json.contains("set_mic_uplink"));
        assert!(req_json.contains("push_to_talk"));
        match serde_json::from_str::<KrpRpcRequest>(&req_json).unwrap() {
            KrpRpcRequest::SetMicUplink {
                target_id,
                enabled,
                sample_rate_hz,
                channels,
                mode,
            } => {
                assert_eq!(target_id, "display-0");
                assert!(enabled);
                assert_eq!(sample_rate_hz, 48_000);
                assert_eq!(channels, 1);
                assert_eq!(mode, MicUplinkMode::PushToTalk);
            }
            other => panic!("expected SetMicUplink, got {other:?}"),
        }

        let ev = KrpRpcMessage::MicUplinkStateChanged {
            target_id: "display-0".into(),
            active: false,
            muted_by_host: true,
            reason: Some("privacy_shield".into()),
        };
        let ev_json = serde_json::to_string(&ev).unwrap();
        assert!(ev_json.contains("mic_uplink_state_changed"));
        match serde_json::from_str::<KrpRpcMessage>(&ev_json).unwrap() {
            KrpRpcMessage::MicUplinkStateChanged {
                target_id,
                active,
                muted_by_host,
                reason,
            } => {
                assert_eq!(target_id, "display-0");
                assert!(!active);
                assert!(muted_by_host);
                assert_eq!(reason.as_deref(), Some("privacy_shield"));
            }
            other => panic!("expected MicUplinkStateChanged, got {other:?}"),
        }
    }

    #[test]
    fn legacy_capabilities_telemetry_and_profile_deserialize_without_new_optional_fields() {
        let legacy_caps: DesktopTargetCapabilities = serde_json::from_value(serde_json::json!({
            "monitor_count": 2,
            "supports_session_lock": true,
            "supports_uac_elevation": true
        }))
        .unwrap();
        assert!(!legacy_caps.supports_power_control);
        assert!(!legacy_caps.supports_multi_display_streams);

        let new_caps = TargetCapabilities::for_desktop_host(RemoteNodeKind::WindowsDesktop, 1, 144);
        assert!(new_caps.desktop.as_ref().unwrap().supports_power_control);
        assert!(
            new_caps
                .desktop
                .as_ref()
                .unwrap()
                .supports_multi_display_streams
        );
        assert!(new_caps.media.supports_yuv444);
        assert!(
            TargetCapabilities::for_linux_server("user_home", McpTargetCapabilities::default())
                .media
                .supports_yuv444
        );
        assert!(!TargetCapabilities::for_kukuvm_instance(true, 120).media.supports_yuv444);
        assert!(!TargetCapabilities::for_physical_android_phone(120).media.supports_yuv444);

        let legacy_sq: KrpRpcRequest = serde_json::from_value(serde_json::json!({
            "method": "set_stream_quality",
            "params": {
                "target_id": "display-0",
                "preset": "auto"
            }
        }))
        .unwrap();
        match legacy_sq {
            KrpRpcRequest::SetStreamQuality {
                yuv444,
                data_saver,
                preferred_codec,
                ..
            } => {
                assert_eq!(yuv444, None);
                assert_eq!(data_saver, None);
                assert_eq!(preferred_codec, None);
            }
            other => panic!("expected SetStreamQuality, got {other:?}"),
        }
        let yuv_sq = KrpRpcRequest::SetStreamQuality {
            target_id: "display-0".into(),
            preset: StreamQualityPreset::Ultra,
            max_fps: Some(60),
            max_height_px: None,
            bitrate_kbps: None,
            dynamic_fps: None,
            yuv444: Some(true),
            data_saver: Some(true),
            preferred_codec: Some(PreferredVideoCodec::Av1),
            hybrid_gfx: Some(true),
            max_patch_kbps: Some(12_000),
        };
        let yuv_sq_json = serde_json::to_string(&yuv_sq).unwrap();
        assert!(yuv_sq_json.contains("\"yuv444\":true"));
        assert!(yuv_sq_json.contains("\"data_saver\":true"));
        assert!(yuv_sq_json.contains("\"preferred_codec\":\"av1\""));
        assert!(yuv_sq_json.contains("\"hybrid_gfx\":true"));
        assert!(yuv_sq_json.contains("\"max_patch_kbps\":12000"));
        match serde_json::from_str::<KrpRpcRequest>(&yuv_sq_json).unwrap() {
            KrpRpcRequest::SetStreamQuality {
                yuv444,
                data_saver,
                preferred_codec,
                hybrid_gfx,
                max_patch_kbps,
                ..
            } => {
                assert_eq!(yuv444, Some(true));
                assert_eq!(data_saver, Some(true));
                assert_eq!(preferred_codec, Some(PreferredVideoCodec::Av1));
                assert_eq!(hybrid_gfx, Some(true));
                assert_eq!(max_patch_kbps, Some(12_000));
            }
            other => panic!("expected SetStreamQuality, got {other:?}"),
        }
        let hm_caps = TargetCapabilities::for_harmonyos_desktop(2, 120, true);
        assert!(
            hm_caps
                .desktop
                .as_ref()
                .unwrap()
                .supports_multi_display_streams
        );

        let legacy_sub: KrpRpcRequest = serde_json::from_value(serde_json::json!({
            "method": "subscribe_stream",
            "params": {
                "target_id": "display-0",
                "max_fps": 60
            }
        }))
        .unwrap();
        match legacy_sub {
            KrpRpcRequest::SubscribeStream {
                target_id,
                max_fps,
                accepted_codecs,
                stream_slot,
                preferred_codec,
                hybrid_gfx,
                max_patch_kbps,
                client_udp_port,
            } => {
                assert_eq!(target_id, "display-0");
                assert_eq!(max_fps, 60);
                assert!(accepted_codecs.is_empty());
                assert_eq!(stream_slot, None);
                assert_eq!(preferred_codec, None);
                assert_eq!(hybrid_gfx, None);
                assert_eq!(max_patch_kbps, None);
                assert_eq!(client_udp_port, None);
            }
            other => panic!("expected SubscribeStream, got {other:?}"),
        }

        let primary_sub_json = serde_json::to_string(&KrpRpcRequest::SubscribeStream {
            target_id: "display-0".into(),
            max_fps: 60,
            accepted_codecs: Vec::new(),
            stream_slot: None,
            preferred_codec: None,
            hybrid_gfx: None,
            max_patch_kbps: None,
            client_udp_port: None,
        })
        .unwrap();
        assert!(
            !primary_sub_json.contains("stream_slot"),
            "None stream_slot must be omitted on wire for legacy host compatibility"
        );
        assert!(
            !primary_sub_json.contains("preferred_codec"),
            "None preferred_codec must be omitted on wire for legacy host compatibility"
        );
        assert!(
            !primary_sub_json.contains("hybrid_gfx"),
            "None hybrid_gfx must be omitted on wire for legacy host compatibility"
        );
        assert!(
            !primary_sub_json.contains("client_udp_port"),
            "None client_udp_port must be omitted on wire for legacy host compatibility"
        );

        let slot_sub = KrpRpcRequest::SubscribeStream {
            target_id: "display-1".into(),
            max_fps: 120,
            accepted_codecs: vec![VideoFrameCodec::Av1, VideoFrameCodec::Vp9, VideoFrameCodec::H264AnnexB],
            stream_slot: Some(2),
            preferred_codec: Some(PreferredVideoCodec::Hevc),
            hybrid_gfx: Some(false),
            max_patch_kbps: Some(8_000),
            client_udp_port: Some(54321),
        };
        let slot_sub_json = serde_json::to_string(&slot_sub).unwrap();
        assert!(slot_sub_json.contains("\"stream_slot\":2"));
        assert!(slot_sub_json.contains("\"preferred_codec\":\"hevc\""));
        assert!(slot_sub_json.contains("\"Av1\""));
        assert!(slot_sub_json.contains("\"Vp9\""));
        assert!(slot_sub_json.contains("\"client_udp_port\":54321"));
        match serde_json::from_str::<KrpRpcRequest>(&slot_sub_json).unwrap() {
            KrpRpcRequest::SubscribeStream {
                target_id,
                stream_slot,
                preferred_codec,
                accepted_codecs,
                hybrid_gfx,
                max_patch_kbps,
                client_udp_port,
                ..
            } => {
                assert_eq!(target_id, "display-1");
                assert_eq!(stream_slot, Some(2));
                assert_eq!(preferred_codec, Some(PreferredVideoCodec::Hevc));
                assert!(accepted_codecs.contains(&VideoFrameCodec::Av1));
                assert!(accepted_codecs.contains(&VideoFrameCodec::Vp9));
                assert_eq!(hybrid_gfx, Some(false));
                assert_eq!(max_patch_kbps, Some(8_000));
                assert_eq!(client_udp_port, Some(54321));
            }
            other => panic!("expected SubscribeStream, got {other:?}"),
        }
        let legacy_thumb: KrpRpcRequest = serde_json::from_value(serde_json::json!({
            "method": "capture_thumbnail",
            "params": { "target_id": "display-0", "max_width": 480 }
        }))
        .unwrap();
        match legacy_thumb {
            KrpRpcRequest::CaptureThumbnail { known_dhash64, .. } => {
                assert_eq!(known_dhash64, None);
            }
            other => panic!("expected CaptureThumbnail, got {other:?}"),
        }
        let dhash_thumb = serde_json::to_string(&KrpRpcRequest::CaptureThumbnail {
            target_id: "display-0".into(),
            max_width: 480,
            crop: None,
            mcp_origin: false,
            known_dhash64: Some(0x0123_4567_89ab_cdef),
        })
        .unwrap();
        match serde_json::from_str::<KrpRpcRequest>(&dhash_thumb).unwrap() {
            KrpRpcRequest::CaptureThumbnail { known_dhash64, .. } => {
                assert_eq!(known_dhash64, Some(0x0123_4567_89ab_cdef));
            }
            other => panic!("expected CaptureThumbnail, got {other:?}"),
        }
        assert_eq!(VideoFrameCodec::from_u8(9), Some(VideoFrameCodec::Av1));
        assert_eq!(VideoFrameCodec::from_u8(10), Some(VideoFrameCodec::Vp9));
        let av1_hdr = VideoFrameHeader {
            codec: VideoFrameCodec::Av1,
            keyframe: true,
            yuv444: false,
            source_id: 0,
            rotation_deg: 0,
            width: 1920,
            height: 1080,
            seq: 7,
            payload_len: 3,
        };
        let encoded_av1 = av1_hdr.encode_with_payload(&[0x12, 0x00, 0x0a]);
        let (dec_av1, body_av1) = VideoFrameHeader::decode_packet(&encoded_av1).unwrap();
        assert_eq!(dec_av1.codec, VideoFrameCodec::Av1);
        assert_eq!(body_av1, &[0x12, 0x00, 0x0a]);
        let vp9_hdr = VideoFrameHeader {
            codec: VideoFrameCodec::Vp9,
            keyframe: false,
            yuv444: false,
            source_id: 0,
            rotation_deg: 0,
            width: 1920,
            height: 1080,
            seq: 8,
            payload_len: 2,
        };
        let encoded_vp9 = vp9_hdr.encode_with_payload(&[0x82, 0x49]);
        let (dec_vp9, body_vp9) = VideoFrameHeader::decode_packet(&encoded_vp9).unwrap();
        assert_eq!(dec_vp9.codec, VideoFrameCodec::Vp9);
        assert_eq!(body_vp9, &[0x82, 0x49]);
        let alias_pref: PreferredVideoCodec = serde_json::from_str("\"h265\"").unwrap();
        assert_eq!(alias_pref, PreferredVideoCodec::Hevc);

        let unsub_slot = KrpRpcRequest::UnsubscribeStreamSlot { stream_slot: 2 };
        let unsub_json = serde_json::to_string(&unsub_slot).unwrap();
        assert!(unsub_json.contains("unsubscribe_stream_slot"));
        match serde_json::from_str::<KrpRpcRequest>(&unsub_json).unwrap() {
            KrpRpcRequest::UnsubscribeStreamSlot { stream_slot } => {
                assert_eq!(stream_slot, 2);
            }
            other => panic!("expected UnsubscribeStreamSlot, got {other:?}"),
        }

        let legacy_telemetry: RemoteSystemTelemetry = serde_json::from_value(serde_json::json!({
            "os_name": "Windows",
            "arch": "x86_64",
            "hostname": "DESKTOP-TD9C70D",
            "uptime_secs": 3600,
            "cpu_cores": 16,
            "cpu_usage_pct": 12.0,
            "mem_total_bytes": 17179869184u64,
            "mem_used_bytes": 8246337208u64,
            "disk_total_bytes": 214748364800u64,
            "disk_free_bytes": 81604378624u64,
            "active_terminals": 0
        }))
        .unwrap();
        assert_eq!(legacy_telemetry.net_rx_bps, None);
        assert_eq!(legacy_telemetry.net_tx_bps, None);
        assert_eq!(legacy_telemetry.disk_label, None);

        let legacy_profile: CloudUserProfileResponse = serde_json::from_value(serde_json::json!({
            "user_id": "usr_1",
            "email": "u@example.com",
            "display_name": "KuKu",
            "avatar": "",
            "updated_at_ms": 100
        }))
        .unwrap();
        assert_eq!(legacy_profile.client_prefs_json, None);

        // Legacy `SetDisplayResolution` without `hi_dpi`, `permanent`, or `scale_percent` defaults cleanly
        let legacy_set_res: KrpRpcRequest = serde_json::from_value(serde_json::json!({
            "method": "set_display_resolution",
            "params": {
                "target_id": "display-0",
                "width": 1920,
                "height": 1080
            }
        }))
        .unwrap();
        match legacy_set_res {
            KrpRpcRequest::SetDisplayResolution {
                target_id,
                width,
                height,
                hi_dpi,
                permanent,
                scale_percent,
            } => {
                assert_eq!(target_id, "display-0");
                assert_eq!((width, height), (1920, 1080));
                assert_eq!(hi_dpi, None);
                assert!(!permanent);
                assert_eq!(scale_percent, None);
            }
            other => panic!("expected SetDisplayResolution, got {other:?}"),
        }

        // Permanent `SetDisplayResolution` round-trips `permanent: true` & `scale_percent`, while false/None omits keys
        let perm_req = KrpRpcRequest::SetDisplayResolution {
            target_id: "display-0".into(),
            width: 2560,
            height: 1440,
            hi_dpi: Some(true),
            permanent: true,
            scale_percent: Some(150),
        };
        let perm_val = serde_json::to_value(&perm_req).unwrap();
        assert_eq!(perm_val["params"]["permanent"], serde_json::json!(true));
        assert_eq!(perm_val["params"]["scale_percent"], serde_json::json!(150));
        let perm_rt: KrpRpcRequest = serde_json::from_value(perm_val).unwrap();
        match perm_rt {
            KrpRpcRequest::SetDisplayResolution { scale_percent, .. } => {
                assert_eq!(scale_percent, Some(150));
            }
            other => panic!("expected SetDisplayResolution, got {other:?}"),
        }
        let temp_req = KrpRpcRequest::SetDisplayResolution {
            target_id: "display-0".into(),
            width: 1920,
            height: 1080,
            hi_dpi: None,
            permanent: false,
            scale_percent: None,
        };
        let temp_val = serde_json::to_value(&temp_req).unwrap();
        assert!(temp_val["params"].get("permanent").is_none());
        assert!(temp_val["params"].get("scale_percent").is_none());

        // Legacy `CreateVirtualDisplay` without `scale_percent` defaults to `None`, new payload round-trips
        let legacy_vdisp: KrpRpcRequest = serde_json::from_value(serde_json::json!({
            "method": "create_virtual_display",
            "params": {
                "width": 2560,
                "height": 1440
            }
        }))
        .unwrap();
        match legacy_vdisp {
            KrpRpcRequest::CreateVirtualDisplay { scale_percent, .. } => {
                assert_eq!(scale_percent, None);
            }
            other => panic!("expected CreateVirtualDisplay, got {other:?}"),
        }
        let vdisp_scaled = KrpRpcRequest::CreateVirtualDisplay {
            width: 2560,
            height: 1600,
            refresh_rate: 60,
            hi_dpi: true,
            name: None,
            scale_percent: Some(150),
        };
        let vdisp_val = serde_json::to_value(&vdisp_scaled).unwrap();
        assert_eq!(vdisp_val["params"]["scale_percent"], serde_json::json!(150));

        // Legacy `DisplayModes` without `current_hi_dpi` / `supports_hi_dpi` / `scale_options` deserializes cleanly
        let legacy_modes: KrpRpcMessage = serde_json::from_value(serde_json::json!({
            "event": "display_modes",
            "data": {
                "target_id": "display-0",
                "current": [1920, 1080],
                "original": [1920, 1080],
                "modes": [{ "width": 1920, "height": 1080, "is_native": true }]
            }
        }))
        .unwrap();
        match legacy_modes {
            KrpRpcMessage::DisplayModes {
                current_hi_dpi,
                supports_hi_dpi,
                current_scale_percent,
                recommended_scale_percent,
                scale_options,
                modes,
                ..
            } => {
                assert!(!current_hi_dpi);
                assert!(!supports_hi_dpi);
                assert_eq!(current_scale_percent, None);
                assert_eq!(recommended_scale_percent, None);
                assert!(scale_options.is_empty());
                assert_eq!(modes.len(), 1);
                assert!(!modes[0].has_hi_dpi);
                assert!(!modes[0].has_lo_dpi);
            }
            other => panic!("expected DisplayModes, got {other:?}"),
        }

        // New `DisplayModes` with `scale_options` & `current_scale_percent` round-trips cleanly
        let scaled_modes = KrpRpcMessage::DisplayModes {
            target_id: "display-0".into(),
            current: (2560, 1600),
            original: (2560, 1600),
            modes: vec![DisplayResolutionOption {
                width: 2560,
                height: 1600,
                is_native: true,
                has_hi_dpi: true,
                has_lo_dpi: true,
            }],
            current_hi_dpi: true,
            supports_hi_dpi: true,
            current_scale_percent: Some(150),
            recommended_scale_percent: Some(150),
            scale_options: vec![100, 125, 150, 175, 200],
        };
        let scaled_val = serde_json::to_value(&scaled_modes).unwrap();
        let scaled_rt: KrpRpcMessage = serde_json::from_value(scaled_val).unwrap();
        match scaled_rt {
            KrpRpcMessage::DisplayModes {
                current_scale_percent,
                recommended_scale_percent,
                scale_options,
                ..
            } => {
                assert_eq!(current_scale_percent, Some(150));
                assert_eq!(recommended_scale_percent, Some(150));
                assert_eq!(scale_options, vec![100, 125, 150, 175, 200]);
            }
            other => panic!("expected DisplayModes, got {other:?}"),
        }
    }

    #[test]
    fn krp_extensibility_substreams_dual_track_relay_manifests_and_poison_pill_immunity() {
        use ed25519_dalek::SigningKey;

        // 1. Dynamic substream generalized parsing + `__diag__` immunity
        assert_eq!(split_relay_substream_sid("__diag__"), ("__diag__", None));
        assert_eq!(
            split_relay_substream_sid("sess-1__media"),
            ("sess-1", Some("media:0".into()))
        );
        assert_eq!(
            split_relay_substream_sid("sess-1__media_15"),
            ("sess-1", Some("media:15".into()))
        );
        assert_eq!(
            split_relay_substream_sid("sess-1__media_20"),
            ("sess-1", Some("ext:media_20".into()))
        );
        assert_eq!(
            split_relay_substream_sid("sess-1__audio_opus"),
            ("sess-1", Some("ext:audio_opus".into()))
        );
        assert_eq!(
            split_relay_substream_sid("sess-1__quic-0"),
            ("sess-1", Some("ext:quic-0".into()))
        );

        // 2. Dual-signature & track isolation on SignedRelayUpdateManifest
        let cloud_auth_secret = [31u8; 32];
        let cloud_auth_sec_hex = hex_encode(&cloud_auth_secret);
        let cloud_auth_pub_hex =
            hex_encode(&SigningKey::from_bytes(&cloud_auth_secret).verifying_key().to_bytes());

        let offline_secret = [42u8; 32];
        let offline_sec_hex = hex_encode(&offline_secret);
        let offline_pub_hex =
            hex_encode(&SigningKey::from_bytes(&offline_secret).verifying_key().to_bytes());

        let mut contrib_manifest = SignedRelayUpdateManifest {
            version: "0.1.8.0082".into(),
            arch: "linux-x86_64".into(),
            download_url: "https://downloads.kukuvm.com/kuku-relay/kuku-relay-linux-x86_64".into(),
            sha256_hex: "b".repeat(64),
            file_size_bytes: 8_388_608,
            issued_at_ms: 1_000,
            expires_at_ms: 60_000,
            signature_hex: String::new(),
            track: RELAY_UPDATE_TRACK_CONTRIBUTED.into(),
            release_signature_hex: String::new(),
            urgent_security: false,
        };
        contrib_manifest
            .sign_release_with_offline_secret_hex(&offline_sec_hex)
            .unwrap();
        contrib_manifest
            .sign_with_secret_hex(&cloud_auth_sec_hex)
            .unwrap();

        assert!(contrib_manifest
            .verify_for_track(
                RELAY_UPDATE_TRACK_CONTRIBUTED,
                &cloud_auth_pub_hex,
                &offline_pub_hex,
                true,
                5_000,
            )
            .is_ok());
        // Cross-track replay onto official_managed MUST fail
        assert!(contrib_manifest
            .verify_for_track(
                RELAY_UPDATE_TRACK_OFFICIAL,
                &cloud_auth_pub_hex,
                &offline_pub_hex,
                true,
                5_000,
            )
            .is_err());
        // Missing or forged offline signature (compromised cloud server simulation) MUST fail
        let mut forged = contrib_manifest.clone();
        forged.sha256_hex = "c".repeat(64);
        forged.sign_with_secret_hex(&cloud_auth_sec_hex).unwrap();
        assert!(forged
            .verify_for_track(
                RELAY_UPDATE_TRACK_CONTRIBUTED,
                &cloud_auth_pub_hex,
                &offline_pub_hex,
                true,
                5_000,
            )
            .is_err());

        // 3. Unknown future node_kind, future codec, and extra nested capabilities struct round-trip
        let future_caps_json = serde_json::json!({
            "node_kind": "vision_os_spatial",
            "media": {
                "codecs": ["HevcAnnexB", "Av1AnnexB", "H264AnnexB"],
                "supports_yuv444": true,
                "supports_audio_capture": true,
                "max_refresh_rate": 120,
                "hdr_color_volume": { "bt2020": true, "max_nits": 1600 }
            },
            "input": {
                "multitouch_slots": 2,
                "hid_keyboard": true,
                "gamepad": false,
                "relative_mouse": true,
                "cursor_shape_sync": true
            },
            "transfer": {
                "clipboard_sync": true,
                "chunked_file_transfer": true
            },
            "android": null,
            "desktop": null,
            "spatial_eye_tracking": { "foveated": true, "dof": 6 }
        });
        let parsed_caps: TargetCapabilities =
            serde_json::from_value(future_caps_json).expect("future TargetCapabilities must parse");
        assert_eq!(parsed_caps.node_kind, RemoteNodeKind::Unknown);
        assert_eq!(
            parsed_caps.media.codecs,
            vec![VideoFrameCodec::HevcAnnexB, VideoFrameCodec::H264AnnexB]
        );
        assert_eq!(
            parsed_caps.media.ext.get("hdr_color_volume"),
            Some(&serde_json::json!({ "bt2020": true, "max_nits": 1600 }))
        );
        assert_eq!(
            parsed_caps.ext.get("spatial_eye_tracking"),
            Some(&serde_json::json!({ "foveated": true, "dof": 6 }))
        );
        assert_eq!(parsed_caps.port_mapping, None);

        let probe_req = KrpRpcRequest::ProbeTcpTunnel {
            target_id: "display-0".into(),
            remote_host: "127.0.0.1".into(),
            remote_port: 3306,
        };
        let probe_json = serde_json::to_string(&probe_req).unwrap();
        match serde_json::from_str::<KrpRpcRequest>(&probe_json).unwrap() {
            KrpRpcRequest::ProbeTcpTunnel {
                target_id,
                remote_host,
                remote_port,
            } => {
                assert_eq!(target_id, "display-0");
                assert_eq!(remote_host, "127.0.0.1");
                assert_eq!(remote_port, 3306);
            }
            other => panic!("expected ProbeTcpTunnel, got {other:?}"),
        }

        let probe_resp = KrpRpcMessage::TcpTunnelProbeResult {
            reachable: true,
            resolved_addr: Some("127.0.0.1:3306".into()),
            latency_ms: 4,
            error_code: None,
            error_message: None,
        };
        let probe_resp_json = serde_json::to_string(&probe_resp).unwrap();
        match serde_json::from_str::<KrpRpcMessage>(&probe_resp_json).unwrap() {
            KrpRpcMessage::TcpTunnelProbeResult {
                reachable,
                resolved_addr,
                latency_ms,
                ..
            } => {
                assert!(reachable);
                assert_eq!(resolved_addr.as_deref(), Some("127.0.0.1:3306"));
                assert_eq!(latency_ms, 4);
            }
            other => panic!("expected TcpTunnelProbeResult, got {other:?}"),
        }
    }

    #[test]
    fn direct_cipher_mode_scheme_b_and_relay_lock_rules() {
        assert_eq!(DirectCipherMode::default(), DirectCipherMode::Full);
        assert_eq!(DirectCipherMode::parse_pref(""), DirectCipherMode::Weak);
        assert_eq!(DirectCipherMode::parse_pref("weak"), DirectCipherMode::Weak);
        assert_eq!(DirectCipherMode::parse_pref("none"), DirectCipherMode::None);
        assert_eq!(DirectCipherMode::parse_pref("full"), DirectCipherMode::Full);

        assert_eq!(DirectCipherMode::parse_min_floor(""), DirectCipherMode::None);
        assert_eq!(DirectCipherMode::parse_min_floor("weak"), DirectCipherMode::Weak);
        assert_eq!(DirectCipherMode::parse_min_floor("full"), DirectCipherMode::Full);

        // Relay or proxy-tunneled routes unconditionally lock to Full regardless of preferences.
        assert_eq!(
            DirectCipherMode::resolve_effective(
                true,
                DirectCipherMode::None,
                true,
                true,
                DirectCipherMode::None,
            ),
            DirectCipherMode::Full
        );

        // Scheme B: None on LAN -> None; None on WAN P2P -> Weak unless explicitly allowed.
        assert_eq!(
            DirectCipherMode::resolve_effective(
                false,
                DirectCipherMode::None,
                true,
                false,
                DirectCipherMode::None,
            ),
            DirectCipherMode::None
        );
        assert_eq!(
            DirectCipherMode::resolve_effective(
                false,
                DirectCipherMode::None,
                false,
                false,
                DirectCipherMode::None,
            ),
            DirectCipherMode::Weak
        );
        assert_eq!(
            DirectCipherMode::resolve_effective(
                false,
                DirectCipherMode::None,
                false,
                true,
                DirectCipherMode::None,
            ),
            DirectCipherMode::None
        );

        // Host minimum direct encryption floor clamps Weak/None upward.
        assert_eq!(
            DirectCipherMode::resolve_effective(
                false,
                DirectCipherMode::None,
                true,
                true,
                DirectCipherMode::Weak,
            ),
            DirectCipherMode::Weak
        );
        assert_eq!(
            DirectCipherMode::resolve_effective(
                false,
                DirectCipherMode::Weak,
                true,
                true,
                DirectCipherMode::Full,
            ),
            DirectCipherMode::Full
        );
    }

    #[test]
    fn get_clipboard_bundle_include_files_backward_compatible() {
        let legacy: KrpRpcRequest = serde_json::from_str(
            r#"{"kind":"GetClipboardBundle","target_id":"display-0"}"#,
        )
        .or_else(|_| serde_json::from_str(r#"{"type":"GetClipboardBundle","target_id":"display-0"}"#))
        .unwrap_or_else(|_| {
            // Fall back to serializing a default request without `include_files` and re-parsing.
            let mut val = serde_json::to_value(KrpRpcRequest::GetClipboardBundle {
                target_id: "display-0".into(),
                include_files: None,
            })
            .unwrap();
            if let Some(obj) = val.as_object_mut() {
                assert!(!obj.contains_key("include_files"));
            }
            serde_json::from_value(val).unwrap()
        });
        assert!(matches!(
            legacy,
            KrpRpcRequest::GetClipboardBundle {
                ref target_id,
                include_files: None
            } if target_id == "display-0"
        ));

        let with_files = KrpRpcRequest::GetClipboardBundle {
            target_id: "display-0".into(),
            include_files: Some(true),
        };
        let encoded = serde_json::to_string(&with_files).unwrap();
        assert!(encoded.contains("\"include_files\":true"));
        let decoded: KrpRpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            KrpRpcRequest::GetClipboardBundle {
                ref target_id,
                include_files: Some(true)
            } if target_id == "display-0"
        ));
    }

    #[test]
    fn host_totp_wire_fields_backward_compatible() {
        assert_eq!(HostTotpMode::default(), HostTotpMode::Off);
        assert_eq!(serde_json::to_string(&HostTotpMode::Off).unwrap(), "\"off\"");
        assert_eq!(
            serde_json::to_string(&HostTotpMode::TotpOnly).unwrap(),
            "\"totp_only\""
        );
        assert_eq!(
            serde_json::to_string(&HostTotpMode::PasswordAndTotp).unwrap(),
            "\"password_and_totp\""
        );

        let legacy_hello = serde_json::json!({
            "method": "hello",
            "params": {
                "client_id": "ctrl-1",
                "client_name": "Mac",
                "client_platform": "macos",
                "security_pin": null,
                "account_token": null
            }
        });
        let parsed_hello: KrpRpcRequest = serde_json::from_value(legacy_hello).unwrap();
        assert!(matches!(
            parsed_hello,
            KrpRpcRequest::Hello {
                totp_channel_binding_hex: None,
                ..
            }
        ));

        let legacy_submit = serde_json::json!({
            "method": "submit_auth",
            "params": {
                "pin_channel_binding_hex": "deadbeef"
            }
        });
        let parsed_submit: KrpRpcRequest = serde_json::from_value(legacy_submit).unwrap();
        assert!(matches!(
            parsed_submit,
            KrpRpcRequest::SubmitAuth {
                totp_channel_binding_hex: None,
                ..
            }
        ));

        let legacy_pending = serde_json::json!({
            "event": "auth_pending",
            "data": {
                "host_id": "h1",
                "host_name": "Host",
                "request_id": "r1",
                "timeout_secs": 30,
                "credential_accepted": true,
                "manual_approval_active": false
            }
        });
        let parsed_pending: KrpRpcMessage = serde_json::from_value(legacy_pending).unwrap();
        assert!(matches!(
            parsed_pending,
            KrpRpcMessage::AuthPending {
                host_totp_mode: HostTotpMode::Off,
                ..
            }
        ));
    }

    #[test]
    fn hybrid_gfx_media_caps_and_rpc_backward_compat() {
        let legacy_caps = serde_json::json!({
            "codecs": ["H264AnnexB"],
            "supports_yuv444": false,
            "supports_audio_capture": false,
            "max_refresh_rate": 60
        });
        let parsed_caps: MediaCapabilities = serde_json::from_value(legacy_caps).unwrap();
        assert!(!parsed_caps.supports_hybrid_gfx_v1);
        assert!(!parsed_caps.supports_hybrid_gfx_batch_v2);
        assert!(!parsed_caps.supports_hybrid_gfx_history_cache);
        assert!(!parsed_caps.supports_pure_tile_lite);

        let desktop = TargetCapabilities::for_desktop_host(RemoteNodeKind::MacOsDesktop, 1, 120);
        assert!(desktop.media.supports_hybrid_gfx_v1);
        assert!(desktop.media.supports_hybrid_gfx_batch_v2);
        assert!(desktop.media.supports_hybrid_gfx_history_cache);
        assert!(desktop.media.supports_pure_tile_lite);

        let headless = TargetCapabilities::for_desktop_host(RemoteNodeKind::LinuxDesktop, 1, 0);
        assert!(!headless.media.supports_hybrid_gfx_v1);
        assert!(!headless.media.supports_hybrid_gfx_batch_v2);
        assert!(!headless.media.supports_hybrid_gfx_history_cache);
        assert!(!headless.media.supports_pure_tile_lite);

        // Legacy v1 request JSON omitting `accepts_tile_batch_v2` / `accepts_tile_history_cache` must default to false.
        let legacy_req_json = serde_json::json!({
            "method": "set_hybrid_gfx_mode",
            "params": {
                "target_id": "display-0",
                "enable_hybrid": true,
                "request_idr": false,
                "max_patch_kbps": 12000
            }
        });
        let legacy_req: KrpRpcRequest = serde_json::from_value(legacy_req_json).unwrap();
        assert!(matches!(
            legacy_req,
            KrpRpcRequest::SetHybridGfxMode {
                accepts_tile_batch_v2: false,
                accepts_tile_history_cache: false,
                allow_pure_tile_lite: false,
                ..
            }
        ));

        let req = KrpRpcRequest::SetHybridGfxMode {
            target_id: "display-0".into(),
            stream_slot: Some(1),
            enable_hybrid: true,
            request_idr: false,
            max_patch_kbps: 12_000,
            allow_pure_tile_lite: true,
            accepts_tile_batch_v2: true,
            accepts_tile_history_cache: true,
        };
        let req_json = serde_json::to_string(&req).unwrap();
        let req_dec: KrpRpcRequest = serde_json::from_str(&req_json).unwrap();
        assert!(matches!(
            req_dec,
            KrpRpcRequest::SetHybridGfxMode {
                stream_slot: Some(1),
                enable_hybrid: true,
                max_patch_kbps: 12_000,
                allow_pure_tile_lite: true,
                accepts_tile_batch_v2: true,
                accepts_tile_history_cache: true,
                ..
            }
        ));

        let ack = KrpRpcMessage::HybridGfxModeAck {
            target_id: "display-0".into(),
            stream_slot: 1,
            active_pipeline: HybridGfxPipelineMode::HybridGfxV1,
            fallback_reason: Some(HybridGfxFallbackReason::CpuOverload),
        };
        let ack_json = serde_json::to_string(&ack).unwrap();
        let ack_dec: KrpRpcMessage = serde_json::from_str(&ack_json).unwrap();
        assert!(matches!(
            ack_dec,
            KrpRpcMessage::HybridGfxModeAck {
                stream_slot: 1,
                active_pipeline: HybridGfxPipelineMode::HybridGfxV1,
                fallback_reason: Some(HybridGfxFallbackReason::CpuOverload),
                ..
            }
        ));
    }

    #[test]
    fn export_diagnostic_logs_rpc_roundtrips_and_sanitizes_zip_names() {
        let req_default: KrpRpcRequest =
            serde_json::from_str(r#"{"method":"export_diagnostic_logs","params":{}}"#).unwrap();
        assert!(matches!(
            req_default,
            KrpRpcRequest::ExportDiagnosticLogs {
                include_crash_reports: true
            }
        ));

        let req = KrpRpcRequest::ExportDiagnosticLogs {
            include_crash_reports: false,
        };
        let req_json = serde_json::to_string(&req).unwrap();
        let req_dec: KrpRpcRequest = serde_json::from_str(&req_json).unwrap();
        assert!(matches!(
            req_dec,
            KrpRpcRequest::ExportDiagnosticLogs {
                include_crash_reports: false
            }
        ));

        let msg = KrpRpcMessage::DiagnosticLogsBundle {
            file_name: "kuku-diag-mac.zip".into(),
            zip_base64: "UEsDBA==".into(),
            size_bytes: 4,
            entries_count: 3,
            host_version: "0.1.9.001".into(),
            host_os: "macos".into(),
            host_arch: "aarch64".into(),
            total_lines: 120,
            warn_error_count: 2,
        };
        let msg_json = serde_json::to_string(&msg).unwrap();
        let msg_dec: KrpRpcMessage = serde_json::from_str(&msg_json).unwrap();
        assert!(matches!(
            msg_dec,
            KrpRpcMessage::DiagnosticLogsBundle {
                file_name,
                zip_base64,
                size_bytes: 4,
                entries_count: 3,
                host_version,
                host_os,
                host_arch,
                total_lines: 120,
                warn_error_count: 2,
            } if file_name == "kuku-diag-mac.zip"
                && zip_base64 == "UEsDBA=="
                && host_version == "0.1.9.001"
                && host_os == "macos"
                && host_arch == "aarch64"
        ));

        assert_eq!(
            sanitize_remote_diag_zip_file_name("../../etc/passwd"),
            "passwd.zip"
        );
        assert_eq!(
            sanitize_remote_diag_zip_file_name(r"C:\logs\sub\host diag (1).ZIP"),
            "hostdiag1.zip"
        );
        assert_eq!(
            sanitize_remote_diag_zip_file_name("...hidden.zip"),
            "hidden.zip"
        );
        assert_eq!(
            sanitize_remote_diag_zip_file_name("..."),
            "kuku-remote-host-diagnostics.zip"
        );
        assert_eq!(
            sanitize_remote_diag_zip_file_name("///"),
            "kuku-remote-host-diagnostics.zip"
        );
        assert_eq!(
            sanitize_remote_diag_zip_file_name(".zip"),
            "kuku-remote-host-diagnostics.zip"
        );
        let long_name = format!("{}.zip", "a".repeat(140));
        let sanitized_long = sanitize_remote_diag_zip_file_name(&long_name);
        assert_eq!(sanitized_long.len(), 96);
        assert!(sanitized_long.ends_with(".zip"));
        assert_eq!(
            MAX_REMOTE_DIAG_ZIP_BASE64_LEN,
            MAX_REMOTE_DIAG_ZIP_BYTES.div_ceil(3) * 4
        );
    }
}
