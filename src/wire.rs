//! Binary wire codec for `KRP v1` real-time channels (`ch-input` & `ch-video`, `docs/08` §5.2–5.3).
//!
//! - `ch-input` opcodes `0x01..=0x08` avoid all JSON overhead on the hot input path; `0x01`
//!   (`MultitouchBatch`) uses the exact 16-byte Little-Endian `TouchSlotRecord` layout proven across
//!   high-refresh touch virtualization hosts, while `0x06..=0x08` carry native desktop pointer,
//!   high-res scroll, and zero-lag cursor shape sync for Windows/macOS/Linux host remote control.
//! - `ch-video` opcode `0x10` frames carry a compact 24-byte header (`source_id`, `codec`,
//!   `rotation_deg`, `width`, `height`, `seq`, `payload`) supporting H.264/HEVC Annex-B NALUs,
//!   zlib-compressed RGBA, or raw RGBA.

use kuku_core::TouchSlotCommand;
use serde::{Deserialize, Serialize};

use crate::KrpError;

pub const OP_INPUT_MULTITOUCH: u8 = 0x01;
pub const OP_INPUT_HID_KEY: u8 = 0x02;
pub const OP_INPUT_NAV_ACTION: u8 = 0x03;
pub const OP_INPUT_TEXT_COMMIT: u8 = 0x04;
pub const OP_INPUT_GAMEPAD: u8 = 0x05;

/// Standard W3C Gamepad button bitmask constants shared by `OP_INPUT_GAMEPAD` (`0x05`) across
/// Android/iOS/Desktop controllers and Windows ViGEmBus / Linux uinput / macOS hosts (`docs/31`).
pub const GAMEPAD_BTN_A: u32 = 1 << 0;
pub const GAMEPAD_BTN_B: u32 = 1 << 1;
pub const GAMEPAD_BTN_X: u32 = 1 << 2;
pub const GAMEPAD_BTN_Y: u32 = 1 << 3;
pub const GAMEPAD_BTN_LB: u32 = 1 << 4;
pub const GAMEPAD_BTN_RB: u32 = 1 << 5;
pub const GAMEPAD_BTN_LT: u32 = 1 << 6;
pub const GAMEPAD_BTN_RT: u32 = 1 << 7;
pub const GAMEPAD_BTN_BACK: u32 = 1 << 8;
pub const GAMEPAD_BTN_START: u32 = 1 << 9;
pub const GAMEPAD_BTN_L3: u32 = 1 << 10;
pub const GAMEPAD_BTN_R3: u32 = 1 << 11;
pub const GAMEPAD_BTN_DPAD_UP: u32 = 1 << 12;
pub const GAMEPAD_BTN_DPAD_DOWN: u32 = 1 << 13;
pub const GAMEPAD_BTN_DPAD_LEFT: u32 = 1 << 14;
pub const GAMEPAD_BTN_DPAD_RIGHT: u32 = 1 << 15;
pub const GAMEPAD_BTN_GUIDE: u32 = 1 << 16;
/// Reserved for future Windows/macOS/Linux host remote desktop (`docs/08` §5.3).
pub const OP_INPUT_POINTER_MOUSE: u8 = 0x06;
/// Reserved for future Windows/macOS/Linux high-resolution pixel/line scroll.
pub const OP_INPUT_WHEEL_SCROLL: u8 = 0x07;
/// Downstream cursor shape sync (reserved for desktop remote control).
pub const OP_CURSOR_SHAPE_SYNC: u8 = 0x08;
/// Downstream native input injection acknowledgement (`docs/11` §5.2 & §8.3 Layer-2 receipt).
pub const OP_INPUT_ACK: u8 = 0x09;
/// Upstream unconditional modifier & pointer button release packet (`ReleaseAllModifiers`).
pub const OP_INPUT_RELEASE_ALL: u8 = 0x0A;
/// Upstream multi-touch trackpad gesture packet (`Magnify`, `Rotate`, `SmartMagnify`, 3/4-finger workspace gestures).
pub const OP_INPUT_TRACKPAD_GESTURE: u8 = 0x0B;
/// Upstream per-window input target binding packet (`[0x0C, len, target_id_utf8...]`, `1..=128` bytes).
pub const OP_INPUT_TARGET_BIND: u8 = 0x0C;
/// Downstream video frame packet (`ch-video`).
pub const OP_VIDEO_FRAME: u8 = 0x10;
/// Upstream video frame acknowledgement & keyframe request (`ch-video` QoS feedback).
pub const OP_VIDEO_ACK: u8 = 0x11;
/// Downstream 12-byte pipeline stage latency & FEC/QoS telemetry packet (`ch-ctrl`).
pub const OP_QOS_TELEMETRY: u8 = 0x12;
/// Downstream dedicated low-latency virtual audio packet (`ch-audio` / `UDP_PKT_AUDIO_FRAME`).
pub const OP_AUDIO_FRAME: u8 = 0x13;
/// Upstream controller microphone audio packet (`docs/29`, mandatory Full AEAD `0x7F` / `b"KU"`).
pub const OP_AUDIO_UPLINK_FRAME: u8 = 0x14;
/// Bidirectional raw PTY byte stream packet (`docs/11` §5.2).
pub const OP_TERM_DATA: u8 = 0x20;
/// Upstream terminal window resize (`TIOCSWINSZ` / `ResizePseudoConsole`) packet (`docs/11` §5.2).
pub const OP_TERM_RESIZE: u8 = 0x21;
/// Bidirectional credit-based flow-control window ACK (`docs/11` §5.2).
pub const OP_TERM_ACK: u8 = 0x22;
/// Out-of-band priority terminal signal (`SIGINT`, `SIGTERM`, `SIGKILL`, `SIGTSTP`, `SIGHUP`).
pub const OP_TERM_SIGNAL: u8 = 0x23;
/// Bidirectional multiplexed E2EE TCP port-tunnel raw byte stream packet (`0x30`).
pub const OP_TUNNEL_DATA: u8 = 0x30;
/// Bidirectional per-stream sliding credit window grant packet (`0x31`).
pub const OP_TUNNEL_ACK: u8 = 0x31;
/// Bidirectional TCP port-tunnel stream half-close (`EOF`) or full reset (`RST`) packet (`0x32`).
pub const OP_TUNNEL_CLOSE: u8 = 0x32;
/// Self-describing forward-compatible binary TLV extension envelope (`0x70`:
/// `[0x70, flags: u8, ext_id: u16 LE, payload_len: u32 LE, payload...]`).
pub const OP_EXT_ENVELOPE: u8 = 0x70;
/// Flag bit in [`KrpBinaryExtPacket::flags`] indicating the receiver must reject rather than
/// silently ignore an unrecognized `ext_id`.
pub const EXT_PACKET_FLAG_MUST_UNDERSTAND: u8 = 0x01;
/// Flag bit in [`KrpBinaryExtPacket::flags`] indicating the payload is LZ4-compressed.
pub const EXT_PACKET_FLAG_LZ4: u8 = 0x02;
/// Fixed header length of [`KrpBinaryExtPacket`] (`8` bytes).
pub const EXT_ENVELOPE_HEADER_LEN: usize = 8;
/// Maximum payload bytes allowed in a single [`KrpBinaryExtPacket`] (`4 MiB`).
pub const MAX_EXT_ENVELOPE_PAYLOAD: usize = 4 * 1024 * 1024;
/// Flag bit in `TunnelClosePacket::flags` indicating graceful TCP write-half EOF (`shutdown(Write)`).
pub const TUNNEL_CLOSE_FLAG_EOF: u8 = 0x01;
/// Flag bit in `TunnelClosePacket::flags` indicating immediate bilateral stream teardown (`RST`).
pub const TUNNEL_CLOSE_FLAG_RST: u8 = 0x02;
/// Flag bit in `VideoFrameHeader` flags byte (`packet[2]`) signaling that the payload begins
/// with a compact [`HybridVideoPrefix`] carrying an atomic `R8UI`-aligned dirty tile bitmap.
pub const VIDEO_FLAG_HYBRID_MASK: u8 = 0x04;
/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for file transfer chunk frames (v1).
pub const EXT_ID_FILE_CHUNK_V1: u16 = 0x0020;
/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for KuKu-GFX v1 lossless tile patch batches.
pub const EXT_ID_GFX_TILE_PATCH_BATCH_V1: u16 = 0x0102;
/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for KuKu-GFX v1 `kuku-tile` cursor bitmaps.
pub const EXT_ID_GFX_CURSOR_BITMAP_V1: u16 = 0x0103;
/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for KuKu-GFX v2 tile patch batches
/// (horizontal dedup runs + optional outer LZ4 raw block compression across batch items).
pub const EXT_ID_GFX_TILE_PATCH_BATCH_V2: u16 = 0x0104;
/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for end-to-end E2EE keepalive ping
/// (`KeepalivePingFrame`: `[sent_mono_ms: u64 LE]`), traversing TCP relays to measure true
/// end-to-end Controller <-> Host RTT and refresh Host `last_inbound_at` (`Issue #132`).
pub const EXT_ID_KEEPALIVE_PING_V1: u16 = 0x0205;
/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for end-to-end E2EE keepalive pong
/// (`KeepalivePongFrame`: `[sent_mono_ms: u64 LE]`), echoed verbatim by the Host (`Issue #132`).
pub const EXT_ID_KEEPALIVE_PONG_V1: u16 = 0x0206;
/// Flag bit in `TilePatchBatchV2` header signaling that the batch body is LZ4 raw-block compressed.
pub const TILE_PATCH_BATCH_V2_FLAG_LZ4: u8 = 0x01;
/// Flag bit in `TilePatchBatchV2` header signaling cross-frame 1024-slot history cache refs (`0x7800..=0x7BFF`).
pub const TILE_PATCH_BATCH_V2_FLAG_HISTORY_CACHE: u8 = 0x02;
/// High tag bit in a v2 tile op indicating a 4-byte horizontal dedup run rather than a literal tile.
pub const TILE_PATCH_V2_OP_DEDUP_RUN_TAG: u16 = 0x8000;
/// Escape length tag in a v2 literal tile op followed by an explicit `u16 LE` payload length.
pub const TILE_PATCH_V2_OP_ESCAPE_LEN: u16 = 0x7FFF;
/// Base tag for a 4-byte cross-frame direct-mapped history cache reference (`slot = tag & 0x03FF`).
pub const TILE_PATCH_V2_OP_HISTORY_REF_BASE: u16 = 0x7800;
/// Inclusive end tag for a 4-byte cross-frame direct-mapped history cache reference (`1024` slots).
pub const TILE_PATCH_V2_OP_HISTORY_REF_END: u16 = 0x7BFF;
/// Maximum direct literal payload length encodable in the v2 tag without using `0x7FFF` escape.
pub const TILE_PATCH_V2_MAX_DIRECT_LITERAL_LEN: u16 = 0x77FF;
/// Number of direct-mapped slots in the synchronized cross-frame tile history cache.
pub const TILE_PATCH_HISTORY_CACHE_SLOTS: usize = 1024;
/// Fixed outer header length of a `TilePatchBatchV2` payload (`16` bytes, LE).
pub const TILE_PATCH_V2_HEADER_LEN: usize = 16;
/// Color-matrix flag bit in [`HybridVideoPrefix::color_flags`]: `1` = Full Range (`0..255`), `0` = Limited (`16..235`).
pub const HYBRID_COLOR_FLAG_FULL_RANGE: u8 = 0x01;
/// Color-space value in [`HybridVideoPrefix::color_flags`] bits `1..=2` for BT.709.
pub const HYBRID_COLOR_SPACE_BT709: u8 = 0x00;
/// Color-space value in [`HybridVideoPrefix::color_flags`] bits `1..=2` for BT.601.
pub const HYBRID_COLOR_SPACE_BT601: u8 = 0x02;
/// Color-space value in [`HybridVideoPrefix::color_flags`] bits `1..=2` for BT.2020.
pub const HYBRID_COLOR_SPACE_BT2020: u8 = 0x04;
/// Flag bit in [`HybridVideoPrefix::color_flags`] signaling that `VideoFrameHeader::seq` jumped
/// purely across lossless `TilePatchBatch` bypass frames (`0` dropped codec reference frames).
pub const HYBRID_COLOR_FLAG_BYPASS_BRIDGE: u8 = 0x08;
/// Fixed header size of [`HybridVideoPrefix`] (`[mask_len: u16 LE, color_flags: u8, grid_cols: u8]`).
pub const HYBRID_VIDEO_PREFIX_HEADER_LEN: usize = 4;
/// Maximum `MoveRectOp` records accepted inside a single [`TilePatchBatch`].
pub const MAX_TILE_MOVE_RECTS: usize = 256;
/// Maximum `TilePatchItem` records accepted inside a single [`TilePatchBatch`].
pub const MAX_TILE_PATCH_ITEMS: usize = 4096;

/// Flag bit in `VideoFrameAck::flags` requesting an immediate keyframe (IDR / full frame).
pub const VIDEO_ACK_FLAG_REQUEST_KEYFRAME: u8 = 0x01;
/// Flag bit in `VideoFrameAck::flags` signaling UDP fragment loss observed by the receiver.
pub const VIDEO_ACK_FLAG_UDP_LOSS_HINT: u8 = 0x02;
/// Flag bit in `VideoFrameAck::flags` signaling that a lost UDP fragment was recovered via parity FEC.
pub const VIDEO_ACK_FLAG_FEC_RECOVERED: u8 = 0x04;
/// Flag bit in `VideoFrameAck::flags` requesting immediate host demotion from KRP-UDP video to the reliable stream.
pub const VIDEO_ACK_FLAG_DEMOTE_UDP: u8 = 0x08;

pub const VIDEO_HEADER_LEN: usize = 24;
pub const AUDIO_HEADER_LEN: usize = 16;
pub const AUDIO_UPLINK_HEADER_LEN: usize = 16;
pub const VIDEO_ACK_LEN: usize = 8;
pub const VIDEO_ACK_EXT_LEN: usize = 12;
pub const QOS_TELEMETRY_LEN: usize = 12;
pub const CURSOR_SHAPE_LEN: usize = 7;
pub const INPUT_ACK_LEN: usize = 8;
pub const TRACKPAD_GESTURE_LEN: usize = 11;
pub const TERM_DATA_HEADER_LEN: usize = 11;
pub const TERM_RESIZE_LEN: usize = 11;
pub const TERM_ACK_LEN: usize = 15;
pub const TERM_SIGNAL_LEN: usize = 4;
pub const MAX_TERM_DATA_CHUNK: usize = 32 * 1024;
pub const DEFAULT_TERM_WINDOW_BYTES: u32 = 256 * 1024;
pub const TUNNEL_DATA_HEADER_LEN: usize = 5;
pub const TUNNEL_ACK_LEN: usize = 9;
pub const TUNNEL_CLOSE_LEN: usize = 6;
pub const MAX_TUNNEL_DATA_CHUNK: usize = 32 * 1024;
pub const DEFAULT_TUNNEL_WINDOW_BYTES: u32 = 512 * 1024;

/// Explicit session health & negotiation lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleState {
    #[default]
    Idle,
    Preflighting,
    Signaling,
    Negotiating,
    Connected,
    Degraded,
    Reconnecting,
    Closed,
}

impl SessionLifecycleState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Preflighting => "preflighting",
            Self::Signaling => "signaling",
            Self::Negotiating => "negotiating",
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Reconnecting => "reconnecting",
            Self::Closed => "closed",
        }
    }
}

/// Dirty bounding rectangle describing modified pixels between consecutive frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DirtyRect {
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

/// Standard remote desktop cursor shape identifier (`OP_CURSOR_SHAPE_SYNC = 0x08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CursorShapeKind {
    #[default]
    Default = 0,
    Pointer = 1,
    Text = 2,
    Crosshair = 3,
    Grab = 4,
    Grabbing = 5,
    EwResize = 6,
    NsResize = 7,
    NwseResize = 8,
    NeswResize = 9,
    NotAllowed = 10,
    Wait = 11,
    Hidden = 12,
    /// Host OS cursor is already composited into the video stream; controller must hide its local cursor.
    EmbeddedInVideo = 13,
    /// Arrow + small background spinner (`IDC_APPSTARTING` / CSS `progress`, non-blocking background activity).
    Progress = 14,
}

impl CursorShapeKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Default),
            1 => Some(Self::Pointer),
            2 => Some(Self::Text),
            3 => Some(Self::Crosshair),
            4 => Some(Self::Grab),
            5 => Some(Self::Grabbing),
            6 => Some(Self::EwResize),
            7 => Some(Self::NsResize),
            8 => Some(Self::NwseResize),
            9 => Some(Self::NeswResize),
            10 => Some(Self::NotAllowed),
            11 => Some(Self::Wait),
            12 => Some(Self::Hidden),
            13 => Some(Self::EmbeddedInVideo),
            14 => Some(Self::Progress),
            _ => None,
        }
    }

    pub fn as_css_cursor(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Pointer => "pointer",
            Self::Text => "text",
            Self::Crosshair => "crosshair",
            Self::Grab => "grab",
            Self::Grabbing => "grabbing",
            Self::EwResize => "ew-resize",
            Self::NsResize => "ns-resize",
            Self::NwseResize => "nwse-resize",
            Self::NeswResize => "nesw-resize",
            Self::NotAllowed => "not-allowed",
            Self::Wait => "wait",
            Self::Hidden | Self::EmbeddedInVideo => "none",
            Self::Progress => "progress",
        }
    }
}

/// High bit of [`CursorShapeSync::hot_x`] indicating the host wants the controller in
/// smart relative pointer lock mode (e.g., FPS/3D game cursor confinement or hidden motion).
pub const CURSOR_HOT_X_FLAG_RELATIVE_HINT: u16 = 0x8000;

/// Compact 7-byte downstream cursor shape sync packet (`OP_CURSOR_SHAPE_SYNC = 0x08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorShapeSync {
    pub shape: CursorShapeKind,
    pub visible: bool,
    pub hot_x: u16,
    pub hot_y: u16,
}

impl Default for CursorShapeSync {
    fn default() -> Self {
        Self {
            shape: CursorShapeKind::Default,
            visible: true,
            hot_x: 0,
            hot_y: 0,
        }
    }
}

impl CursorShapeSync {
    pub const fn with_relative_mode_hint(mut self, hint: bool) -> Self {
        if hint {
            self.hot_x |= CURSOR_HOT_X_FLAG_RELATIVE_HINT;
        } else {
            self.hot_x &= !CURSOR_HOT_X_FLAG_RELATIVE_HINT;
        }
        self
    }

    pub const fn relative_mode_hint(&self) -> bool {
        (self.hot_x & CURSOR_HOT_X_FLAG_RELATIVE_HINT) != 0
    }

    pub const fn hotspot_x(&self) -> u16 {
        self.hot_x & !CURSOR_HOT_X_FLAG_RELATIVE_HINT
    }

    pub fn encode(&self) -> [u8; CURSOR_SHAPE_LEN] {
        let mut out = [0u8; CURSOR_SHAPE_LEN];
        out[0] = OP_CURSOR_SHAPE_SYNC;
        out[1] = self.shape as u8;
        out[2] = u8::from(self.visible);
        out[3..5].copy_from_slice(&self.hot_x.to_le_bytes());
        out[5..7].copy_from_slice(&self.hot_y.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < CURSOR_SHAPE_LEN || packet[0] != OP_CURSOR_SHAPE_SYNC {
            return Err(KrpError::InvalidWirePacket(
                "invalid cursor shape sync packet".into(),
            ));
        }
        let shape = CursorShapeKind::from_u8(packet[1]).unwrap_or(CursorShapeKind::Default);
        Ok(Self {
            shape,
            visible: packet[2] != 0,
            hot_x: u16::from_le_bytes([packet[3], packet[4]]),
            hot_y: u16::from_le_bytes([packet[5], packet[6]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NavActionCode {
    Back = 1,
    Home = 2,
    Recents = 3,
    VolumeUp = 4,
    VolumeDown = 5,
    RotateScreen = 6,
    WakeScreen = 7,
    LockScreen = 8,
}

impl NavActionCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Back),
            2 => Some(Self::Home),
            3 => Some(Self::Recents),
            4 => Some(Self::VolumeUp),
            5 => Some(Self::VolumeDown),
            6 => Some(Self::RotateScreen),
            7 => Some(Self::WakeScreen),
            8 => Some(Self::LockScreen),
            _ => None,
        }
    }

    pub fn to_vm_key_name(self) -> Option<&'static str> {
        match self {
            Self::Back => Some("GoBack"),
            Self::Home => Some("GoHome"),
            Self::Recents => Some("AppSwitch"),
            Self::VolumeUp => Some("AudioVolumeUp"),
            Self::VolumeDown => Some("AudioVolumeDown"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum VideoFrameCodec {
    RawRgba = 1,
    ZlibRgba = 2,
    H264AnnexB = 3,
    HevcAnnexB = 4,
    Png = 5,
    ZlibRgb565 = 6,
    ZlibRgb565Delta = 7,
    H264Yuv444Dual = 8,
    Av1 = 9,
    Vp9 = 10,
}

impl VideoFrameCodec {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::RawRgba),
            2 => Some(Self::ZlibRgba),
            3 => Some(Self::H264AnnexB),
            4 => Some(Self::HevcAnnexB),
            5 => Some(Self::Png),
            6 => Some(Self::ZlibRgb565),
            7 => Some(Self::ZlibRgb565Delta),
            8 => Some(Self::H264Yuv444Dual),
            9 => Some(Self::Av1),
            10 => Some(Self::Vp9),
            _ => None,
        }
    }

    pub const fn is_compressed_bitstream(self) -> bool {
        matches!(
            self,
            Self::H264AnnexB
                | Self::HevcAnnexB
                | Self::H264Yuv444Dual
                | Self::Av1
                | Self::Vp9
        )
    }

    pub const fn efficiency_factor_vs_h264(self) -> f64 {
        match self {
            Self::Av1 => 0.58,
            Self::HevcAnnexB => 0.70,
            Self::Vp9 => 0.76,
            Self::H264Yuv444Dual => 1.40,
            _ => 1.0,
        }
    }
}

/// Optional 6th-byte lock-key state bitmask on `OP_INPUT_HID_KEY` (`KrpInputPacket::HidKey::lock_flags`).
/// Preserves 5-byte wire compatibility when `lock_flags == 0`.
pub const HID_LOCK_FLAG_CAPS_SYNC: u8 = 0x01;
pub const HID_LOCK_FLAG_CAPS_ON: u8 = 0x02;
pub const HID_LOCK_FLAG_NUM_SYNC: u8 = 0x04;
pub const HID_LOCK_FLAG_NUM_ON: u8 = 0x08;

/// Optional 11th-byte trackpad scroll gesture & momentum phase codes on `OP_INPUT_WHEEL_SCROLL`
/// (`KrpInputPacket::WheelScroll::phase_flags`: low nibble = finger scroll phase, high nibble = inertial momentum phase).
/// Preserves 10-byte legacy wire compatibility when `phase_flags == 0`.
pub const WHEEL_PHASE_NONE: u8 = 0;
pub const WHEEL_PHASE_BEGAN: u8 = 1;
pub const WHEEL_PHASE_CHANGED: u8 = 2;
pub const WHEEL_PHASE_ENDED: u8 = 3;
pub const WHEEL_PHASE_CANCELLED: u8 = 4;
pub const WHEEL_PHASE_MAY_BEGIN: u8 = 5;

pub const WHEEL_MOMENTUM_NONE: u8 = 0;
pub const WHEEL_MOMENTUM_BEGIN: u8 = 1;
pub const WHEEL_MOMENTUM_CONTINUE: u8 = 2;
pub const WHEEL_MOMENTUM_END: u8 = 3;

/// Packs `(scroll_phase, momentum_phase)` into the compact 1-byte `WheelScroll::phase_flags`.
#[inline]
pub const fn pack_wheel_phase_flags(scroll_phase: u8, momentum_phase: u8) -> u8 {
    (scroll_phase & 0x0F) | ((momentum_phase & 0x0F) << 4)
}

/// Unpacks `(scroll_phase, momentum_phase)` from `WheelScroll::phase_flags`.
#[inline]
pub const fn unpack_wheel_phase_flags(phase_flags: u8) -> (u8, u8) {
    (phase_flags & 0x0F, (phase_flags >> 4) & 0x0F)
}

/// Multi-touch trackpad gesture semantic kind (`OP_INPUT_TRACKPAD_GESTURE = 0x0B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum TrackpadGestureKind {
    /// Two-finger pinch zoom (`value` = incremental magnification delta, e.g. `+0.04` zoom in, `-0.04` zoom out).
    Magnify = 1,
    /// Two-finger rotate (`value` = incremental rotation angle in degrees).
    Rotate = 2,
    /// Two-finger double-tap smart zoom.
    SmartMagnify = 3,
    /// Directional app swipe navigation (`value` = `dx`, `aux_value` = `dy`).
    SwipeNav = 4,
    /// Three/four-finger swipe up (`Mission Control` on macOS, `Win+Tab` on Windows, `Recents` on Android).
    MissionControl = 5,
    /// Three/four-finger swipe down (`App Exposé` on macOS, window overview on Windows/Linux).
    AppExpose = 6,
    /// Three/four-finger swipe left/right (`value < 0`: previous Space/Desktop, `value > 0`: next Space/Desktop).
    SwitchSpace = 7,
    /// Four-finger pinch in (`Launchpad` on macOS, Start Menu on Windows, Activities on Linux).
    Launchpad = 8,
    /// Four-finger spread out (`Show Desktop` on macOS/Windows/Linux).
    ShowDesktop = 9,
    /// Force Touch deep press / three-finger tap (`Look Up` / `Quick Look` on macOS).
    LookupQuickLook = 10,
}

impl TrackpadGestureKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Magnify),
            2 => Some(Self::Rotate),
            3 => Some(Self::SmartMagnify),
            4 => Some(Self::SwipeNav),
            5 => Some(Self::MissionControl),
            6 => Some(Self::AppExpose),
            7 => Some(Self::SwitchSpace),
            8 => Some(Self::Launchpad),
            9 => Some(Self::ShowDesktop),
            10 => Some(Self::LookupQuickLook),
            _ => None,
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "magnify" | "pinch" => Some(Self::Magnify),
            "rotate" => Some(Self::Rotate),
            "smart_magnify" | "smartmagnify" => Some(Self::SmartMagnify),
            "swipe_nav" | "swipenav" | "swipe" => Some(Self::SwipeNav),
            "mission_control" | "missioncontrol" => Some(Self::MissionControl),
            "app_expose" | "appexpose" => Some(Self::AppExpose),
            "switch_space" | "switchspace" => Some(Self::SwitchSpace),
            "launchpad" => Some(Self::Launchpad),
            "show_desktop" | "showdesktop" => Some(Self::ShowDesktop),
            "lookup_quicklook" | "lookup" | "force_touch" => Some(Self::LookupQuickLook),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Magnify => "magnify",
            Self::Rotate => "rotate",
            Self::SmartMagnify => "smart_magnify",
            Self::SwipeNav => "swipe_nav",
            Self::MissionControl => "mission_control",
            Self::AppExpose => "app_expose",
            Self::SwitchSpace => "switch_space",
            Self::Launchpad => "launchpad",
            Self::ShowDesktop => "show_desktop",
            Self::LookupQuickLook => "lookup_quicklook",
        }
    }
}

/// Continuous or discrete lifecycle phase for a [`TrackpadGestureKind`] packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum TrackpadGesturePhase {
    #[default]
    None = 0,
    Began = 1,
    Changed = 2,
    Ended = 3,
    Cancelled = 4,
    MayBegin = 5,
}

impl TrackpadGesturePhase {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Began),
            2 => Some(Self::Changed),
            3 => Some(Self::Ended),
            4 => Some(Self::Cancelled),
            5 => Some(Self::MayBegin),
            _ => None,
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "instant" => Some(Self::None),
            "began" | "begin" | "start" => Some(Self::Began),
            "changed" | "change" | "move" => Some(Self::Changed),
            "ended" | "end" => Some(Self::Ended),
            "cancelled" | "canceled" | "cancel" => Some(Self::Cancelled),
            "may_begin" | "maybegin" => Some(Self::MayBegin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Began => "began",
            Self::Changed => "changed",
            Self::Ended => "ended",
            Self::Cancelled => "cancelled",
            Self::MayBegin => "may_begin",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum KrpInputPacket {
    Multitouch {
        normalized: bool,
        slots: Vec<TouchSlotCommand>,
    },
    HidKey {
        usb_hid_usage: u16,
        pressed: bool,
        modifiers: u8,
        lock_flags: u8,
    },
    NavAction(NavActionCode),
    TextCommit(String),
    Gamepad {
        buttons: u32,
        lx: i16,
        ly: i16,
        rx: i16,
        ry: i16,
        lt: u16,
        rt: u16,
    },
    /// Desktop pointer packet (`mode`: `false` = absolute, `true` = relative delta).
    PointerMouse {
        relative: bool,
        buttons: u8,
        x_or_dx: i32,
        y_or_dy: i32,
    },
    /// Desktop / trackpad scroll packet with optional 11th-byte gesture & momentum phase flags.
    WheelScroll {
        line_units: bool,
        dx: f32,
        dy: f32,
        phase_flags: u8,
    },
    /// Unconditionally releases all held keyboard modifiers (`Ctrl`/`Shift`/`Alt`/`Meta`) and mouse buttons on the host.
    ReleaseAll,
    /// Native multi-touch trackpad gesture packet (`OP_INPUT_TRACKPAD_GESTURE = 0x0B`, 11 bytes).
    TrackpadGesture {
        kind: TrackpadGestureKind,
        phase: TrackpadGesturePhase,
        value: f32,
        aux_value: f32,
    },
    /// Binds subsequent `ch-input` packets on this session to `target_id` (`OP_INPUT_TARGET_BIND = 0x0C`).
    TargetBind {
        target_id: String,
    },
}

impl KrpInputPacket {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Multitouch { normalized, slots } => {
                let mut buf = Vec::with_capacity(1 + slots.len() * 16);
                buf.push(OP_INPUT_MULTITOUCH);
                let flags = u8::from(*normalized);
                for s in slots {
                    buf.push((s.slot & 0xff) as u8);
                    buf.push(flags);
                    buf.extend_from_slice(&s.pressure.to_le_bytes());
                    buf.extend_from_slice(&s.tracking_id.to_le_bytes());
                    buf.extend_from_slice(&s.x.to_le_bytes());
                    buf.extend_from_slice(&s.y.to_le_bytes());
                }
                buf
            }
            Self::HidKey {
                usb_hid_usage,
                pressed,
                modifiers,
                lock_flags,
            } => {
                let mut buf = Vec::with_capacity(if *lock_flags != 0 { 6 } else { 5 });
                buf.push(OP_INPUT_HID_KEY);
                buf.extend_from_slice(&usb_hid_usage.to_le_bytes());
                buf.push(u8::from(*pressed));
                buf.push(*modifiers);
                if *lock_flags != 0 {
                    buf.push(*lock_flags);
                }
                buf
            }
            Self::NavAction(code) => vec![OP_INPUT_NAV_ACTION, *code as u8],
            Self::TextCommit(text) => {
                let bytes = text.as_bytes();
                let len = bytes.len().min(u16::MAX as usize);
                let mut buf = Vec::with_capacity(3 + len);
                buf.push(OP_INPUT_TEXT_COMMIT);
                buf.extend_from_slice(&(len as u16).to_le_bytes());
                buf.extend_from_slice(&bytes[..len]);
                buf
            }
            Self::Gamepad {
                buttons,
                lx,
                ly,
                rx,
                ry,
                lt,
                rt,
            } => {
                let mut buf = Vec::with_capacity(17);
                buf.push(OP_INPUT_GAMEPAD);
                buf.extend_from_slice(&buttons.to_le_bytes());
                buf.extend_from_slice(&lx.to_le_bytes());
                buf.extend_from_slice(&ly.to_le_bytes());
                buf.extend_from_slice(&rx.to_le_bytes());
                buf.extend_from_slice(&ry.to_le_bytes());
                buf.extend_from_slice(&lt.to_le_bytes());
                buf.extend_from_slice(&rt.to_le_bytes());
                buf
            }
            Self::PointerMouse {
                relative,
                buttons,
                x_or_dx,
                y_or_dy,
            } => {
                let mut buf = Vec::with_capacity(11);
                buf.push(OP_INPUT_POINTER_MOUSE);
                buf.push(u8::from(*relative));
                buf.push(*buttons);
                buf.extend_from_slice(&x_or_dx.to_le_bytes());
                buf.extend_from_slice(&y_or_dy.to_le_bytes());
                buf
            }
            Self::WheelScroll {
                line_units,
                dx,
                dy,
                phase_flags,
            } => {
                let mut buf = Vec::with_capacity(if *phase_flags != 0 { 11 } else { 10 });
                buf.push(OP_INPUT_WHEEL_SCROLL);
                buf.push(u8::from(*line_units));
                buf.extend_from_slice(&dx.to_le_bytes());
                buf.extend_from_slice(&dy.to_le_bytes());
                if *phase_flags != 0 {
                    buf.push(*phase_flags);
                }
                buf
            }
            Self::ReleaseAll => vec![OP_INPUT_RELEASE_ALL],
            Self::TrackpadGesture {
                kind,
                phase,
                value,
                aux_value,
            } => {
                let mut buf = Vec::with_capacity(TRACKPAD_GESTURE_LEN);
                buf.push(OP_INPUT_TRACKPAD_GESTURE);
                buf.push(*kind as u8);
                buf.push(*phase as u8);
                buf.extend_from_slice(&value.to_le_bytes());
                buf.extend_from_slice(&aux_value.to_le_bytes());
                buf
            }
            Self::TargetBind { target_id } => {
                let bytes = target_id.as_bytes();
                let len = bytes.len().min(u8::MAX as usize);
                let mut buf = Vec::with_capacity(2 + len);
                buf.push(OP_INPUT_TARGET_BIND);
                buf.push(len as u8);
                buf.extend_from_slice(&bytes[..len]);
                buf
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KrpError> {
        let Some((&opcode, rest)) = bytes.split_first() else {
            return Err(KrpError::InvalidWirePacket("empty input packet".into()));
        };
        match opcode {
            OP_INPUT_MULTITOUCH => {
                if rest.len() % 16 != 0 || rest.len() > 32 * 16 {
                    return Err(KrpError::InvalidWirePacket(
                        "multitouch payload length must be a multiple of 16 bytes (<= 32 slots)"
                            .into(),
                    ));
                }
                let mut normalized = false;
                let mut slots = Vec::with_capacity(rest.len() / 16);
                for rec in rest.as_chunks::<16>().0 {
                    let slot = u32::from(rec[0]);
                    if (rec[1] & 0x01) != 0 {
                        normalized = true;
                    }
                    let pressure = u16::from_le_bytes([rec[2], rec[3]]);
                    let tracking_id = i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
                    let x = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
                    let y = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]);
                    slots.push(TouchSlotCommand {
                        slot,
                        tracking_id,
                        x,
                        y,
                        pressure,
                    });
                }
                Ok(Self::Multitouch { normalized, slots })
            }
            OP_INPUT_HID_KEY => {
                if rest.len() < 4 {
                    return Err(KrpError::InvalidWirePacket("truncated HID key packet".into()));
                }
                Ok(Self::HidKey {
                    usb_hid_usage: u16::from_le_bytes([rest[0], rest[1]]),
                    pressed: rest[2] != 0,
                    modifiers: rest[3],
                    lock_flags: rest.get(4).copied().unwrap_or(0),
                })
            }
            OP_INPUT_NAV_ACTION => {
                let raw = *rest
                    .first()
                    .ok_or_else(|| KrpError::InvalidWirePacket("missing nav action code".into()))?;
                let code = NavActionCode::from_u8(raw).ok_or_else(|| {
                    KrpError::InvalidWirePacket(format!("unknown nav action code {raw}"))
                })?;
                Ok(Self::NavAction(code))
            }
            OP_INPUT_TEXT_COMMIT => {
                if rest.len() < 2 {
                    return Err(KrpError::InvalidWirePacket("truncated text commit header".into()));
                }
                let len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
                if rest.len() < 2 + len {
                    return Err(KrpError::InvalidWirePacket("truncated text commit body".into()));
                }
                let text = std::str::from_utf8(&rest[2..2 + len])
                    .map_err(|_| KrpError::InvalidWirePacket("invalid UTF-8 in text commit".into()))?
                    .to_owned();
                Ok(Self::TextCommit(text))
            }
            OP_INPUT_GAMEPAD => {
                if rest.len() < 16 {
                    return Err(KrpError::InvalidWirePacket("truncated gamepad packet".into()));
                }
                Ok(Self::Gamepad {
                    buttons: u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]),
                    lx: i16::from_le_bytes([rest[4], rest[5]]),
                    ly: i16::from_le_bytes([rest[6], rest[7]]),
                    rx: i16::from_le_bytes([rest[8], rest[9]]),
                    ry: i16::from_le_bytes([rest[10], rest[11]]),
                    lt: u16::from_le_bytes([rest[12], rest[13]]),
                    rt: u16::from_le_bytes([rest[14], rest[15]]),
                })
            }
            OP_INPUT_POINTER_MOUSE => {
                if rest.len() < 10 {
                    return Err(KrpError::InvalidWirePacket("truncated pointer packet".into()));
                }
                Ok(Self::PointerMouse {
                    relative: rest[0] != 0,
                    buttons: rest[1],
                    x_or_dx: i32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]),
                    y_or_dy: i32::from_le_bytes([rest[6], rest[7], rest[8], rest[9]]),
                })
            }
            OP_INPUT_WHEEL_SCROLL => {
                if rest.len() < 9 {
                    return Err(KrpError::InvalidWirePacket("truncated wheel packet".into()));
                }
                Ok(Self::WheelScroll {
                    line_units: rest[0] != 0,
                    dx: f32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]),
                    dy: f32::from_le_bytes([rest[5], rest[6], rest[7], rest[8]]),
                    phase_flags: rest.get(9).copied().unwrap_or(0),
                })
            }
            OP_INPUT_RELEASE_ALL => Ok(Self::ReleaseAll),
            OP_INPUT_TRACKPAD_GESTURE => {
                if rest.len() < 10 {
                    return Err(KrpError::InvalidWirePacket(
                        "truncated trackpad gesture packet".into(),
                    ));
                }
                let kind = TrackpadGestureKind::from_u8(rest[0]).ok_or_else(|| {
                    KrpError::InvalidWirePacket(format!(
                        "unknown trackpad gesture kind {}",
                        rest[0]
                    ))
                })?;
                let phase = TrackpadGesturePhase::from_u8(rest[1]).ok_or_else(|| {
                    KrpError::InvalidWirePacket(format!(
                        "unknown trackpad gesture phase {}",
                        rest[1]
                    ))
                })?;
                Ok(Self::TrackpadGesture {
                    kind,
                    phase,
                    value: f32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]),
                    aux_value: f32::from_le_bytes([rest[6], rest[7], rest[8], rest[9]]),
                })
            }
            OP_INPUT_TARGET_BIND => {
                let Some((&raw_len, body)) = rest.split_first() else {
                    return Err(KrpError::InvalidWirePacket(
                        "truncated target bind header".into(),
                    ));
                };
                let len = usize::from(raw_len);
                if len == 0 || len > 128 {
                    return Err(KrpError::InvalidWirePacket(format!(
                        "invalid target bind length {len} (must be 1..=128 bytes)"
                    )));
                }
                if body.len() < len {
                    return Err(KrpError::InvalidWirePacket(
                        "truncated target bind body".into(),
                    ));
                }
                let target_id = std::str::from_utf8(&body[..len])
                    .map_err(|_| {
                        KrpError::InvalidWirePacket("invalid UTF-8 in target bind".into())
                    })?
                    .to_owned();
                Ok(Self::TargetBind { target_id })
            }
            other => Err(KrpError::InvalidWirePacket(format!(
                "unsupported input opcode 0x{other:02x}"
            ))),
        }
    }
}

/// Atomic KuKu-GFX v1 dirty-tile prefix co-delivered inside an `OP_VIDEO_FRAME` (`0x10`) payload
/// whenever [`VIDEO_FLAG_HYBRID_MASK`] is set in `VideoFrameHeader` flags byte (`packet[2]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridVideoPrefix<'a> {
    pub color_flags: u8,
    pub grid_cols: u8,
    pub dirty_tile_bitmap: &'a [u8],
}

/// Rectangular self-copy instruction executed prior to pasting [`TilePatchItem`] tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveRectOp {
    pub src_x: u16,
    pub src_y: u16,
    pub width: u16,
    pub height: u16,
    pub dst_x: u16,
    pub dst_y: u16,
}

/// Single `kuku-tile` v1 encoded patch positioned on the `64x64` tile grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TilePatchItem {
    pub grid_x: u8,
    pub grid_y: u8,
    pub payload: Vec<u8>,
}

/// KuKu-GFX v1 lossless tile patch batch encapsulated inside [`OP_EXT_ENVELOPE`]
/// (`ext_id = EXT_ID_GFX_TILE_PATCH_BATCH_V1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TilePatchBatch {
    pub source_id: u16,
    pub ref_frame_seq: u32,
    pub canvas_w: u16,
    pub canvas_h: u16,
    pub move_rects: Vec<MoveRectOp>,
    pub patches: Vec<TilePatchItem>,
}

impl TilePatchBatch {
    pub fn encode_payload(&self) -> Result<Vec<u8>, KrpError> {
        if self.move_rects.len() > MAX_TILE_MOVE_RECTS {
            return Err(KrpError::InvalidWirePacket(
                "tile patch batch exceeds MAX_TILE_MOVE_RECTS".into(),
            ));
        }
        if self.patches.len() > MAX_TILE_PATCH_ITEMS {
            return Err(KrpError::InvalidWirePacket(
                "tile patch batch exceeds MAX_TILE_PATCH_ITEMS".into(),
            ));
        }
        let mut total = 14usize + self.move_rects.len() * 12;
        for item in &self.patches {
            if item.payload.len() > u16::MAX as usize {
                return Err(KrpError::InvalidWirePacket(
                    "tile patch payload exceeds u16::MAX bytes".into(),
                ));
            }
            total = total
                .checked_add(4 + item.payload.len())
                .ok_or_else(|| KrpError::InvalidWirePacket("tile patch batch size overflow".into()))?;
        }
        if total > MAX_EXT_ENVELOPE_PAYLOAD {
            return Err(KrpError::InvalidWirePacket(
                "tile patch batch exceeds MAX_EXT_ENVELOPE_PAYLOAD".into(),
            ));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.source_id.to_le_bytes());
        out.extend_from_slice(&self.ref_frame_seq.to_le_bytes());
        out.extend_from_slice(&self.canvas_w.to_le_bytes());
        out.extend_from_slice(&self.canvas_h.to_le_bytes());
        out.extend_from_slice(&(self.move_rects.len() as u16).to_le_bytes());
        for mv in &self.move_rects {
            out.extend_from_slice(&mv.src_x.to_le_bytes());
            out.extend_from_slice(&mv.src_y.to_le_bytes());
            out.extend_from_slice(&mv.width.to_le_bytes());
            out.extend_from_slice(&mv.height.to_le_bytes());
            out.extend_from_slice(&mv.dst_x.to_le_bytes());
            out.extend_from_slice(&mv.dst_y.to_le_bytes());
        }
        out.extend_from_slice(&(self.patches.len() as u16).to_le_bytes());
        for item in &self.patches {
            out.push(item.grid_x);
            out.push(item.grid_y);
            out.extend_from_slice(&(item.payload.len() as u16).to_le_bytes());
            out.extend_from_slice(&item.payload);
        }
        Ok(out)
    }

    pub fn encode_ext_packet(&self) -> Result<Vec<u8>, KrpError> {
        let payload = self.encode_payload()?;
        KrpBinaryExtPacket {
            flags: 0,
            ext_id: EXT_ID_GFX_TILE_PATCH_BATCH_V1,
            payload,
        }
        .encode()
    }

    pub fn decode_payload(buf: &[u8]) -> Result<Self, KrpError> {
        if buf.len() < 14 {
            return Err(KrpError::InvalidWirePacket(
                "truncated tile patch batch header".into(),
            ));
        }
        let source_id = u16::from_le_bytes([buf[0], buf[1]]);
        let ref_frame_seq = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let canvas_w = u16::from_le_bytes([buf[6], buf[7]]);
        let canvas_h = u16::from_le_bytes([buf[8], buf[9]]);
        let move_count = u16::from_le_bytes([buf[10], buf[11]]) as usize;
        if move_count > MAX_TILE_MOVE_RECTS {
            return Err(KrpError::InvalidWirePacket(
                "tile patch move_count exceeds limit".into(),
            ));
        }
        let mut pos = 12usize;
        let moves_bytes = move_count
            .checked_mul(12)
            .ok_or_else(|| KrpError::InvalidWirePacket("move_rects size overflow".into()))?;
        if buf.len() < pos + moves_bytes + 2 {
            return Err(KrpError::InvalidWirePacket(
                "truncated tile patch move_rects".into(),
            ));
        }
        let mut move_rects = Vec::with_capacity(move_count);
        for _ in 0..move_count {
            move_rects.push(MoveRectOp {
                src_x: u16::from_le_bytes([buf[pos], buf[pos + 1]]),
                src_y: u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]),
                width: u16::from_le_bytes([buf[pos + 4], buf[pos + 5]]),
                height: u16::from_le_bytes([buf[pos + 6], buf[pos + 7]]),
                dst_x: u16::from_le_bytes([buf[pos + 8], buf[pos + 9]]),
                dst_y: u16::from_le_bytes([buf[pos + 10], buf[pos + 11]]),
            });
            pos += 12;
        }
        let patch_count = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        if patch_count > MAX_TILE_PATCH_ITEMS {
            return Err(KrpError::InvalidWirePacket(
                "tile patch patch_count exceeds limit".into(),
            ));
        }
        let mut patches = Vec::with_capacity(patch_count);
        for _ in 0..patch_count {
            if buf.len() < pos + 4 {
                return Err(KrpError::InvalidWirePacket(
                    "truncated tile patch item header".into(),
                ));
            }
            let grid_x = buf[pos];
            let grid_y = buf[pos + 1];
            let payload_len = u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if buf.len() < pos + payload_len {
                return Err(KrpError::InvalidWirePacket(
                    "truncated tile patch item payload".into(),
                ));
            }
            patches.push(TilePatchItem {
                grid_x,
                grid_y,
                payload: buf[pos..pos + payload_len].to_vec(),
            });
            pos += payload_len;
        }
        Ok(Self {
            source_id,
            ref_frame_seq,
            canvas_w,
            canvas_h,
            move_rects,
            patches,
        })
    }
}

/// Custom hardware cursor RGBA bitmap compressed via `kuku-tile` v1 (`ext_id = EXT_ID_GFX_CURSOR_BITMAP_V1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GfxCursorBitmapPacket {
    pub source_id: u16,
    pub shape_hash: u64,
    /// High bit (`CURSOR_HOT_X_FLAG_RELATIVE_HINT = 0x8000`) matches [`CursorShapeSync::hot_x`].
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    pub tile_payload: Vec<u8>,
}

impl GfxCursorBitmapPacket {
    pub const fn relative_mode_hint(&self) -> bool {
        (self.hot_x & CURSOR_HOT_X_FLAG_RELATIVE_HINT) != 0
    }

    pub const fn hotspot_x(&self) -> u16 {
        self.hot_x & !CURSOR_HOT_X_FLAG_RELATIVE_HINT
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, KrpError> {
        if !(1..=256).contains(&self.width) || !(1..=256).contains(&self.height) {
            return Err(KrpError::InvalidWirePacket(
                "cursor bitmap dimensions must be 1..=256".into(),
            ));
        }
        if self.tile_payload.len() > u16::MAX as usize {
            return Err(KrpError::InvalidWirePacket(
                "cursor bitmap payload exceeds u16::MAX bytes".into(),
            ));
        }
        let mut out = Vec::with_capacity(20 + self.tile_payload.len());
        out.extend_from_slice(&self.source_id.to_le_bytes());
        out.extend_from_slice(&self.shape_hash.to_le_bytes());
        out.extend_from_slice(&self.hot_x.to_le_bytes());
        out.extend_from_slice(&self.hot_y.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&(self.tile_payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.tile_payload);
        Ok(out)
    }

    pub fn encode_ext_packet(&self) -> Result<Vec<u8>, KrpError> {
        let payload = self.encode_payload()?;
        KrpBinaryExtPacket {
            flags: 0,
            ext_id: EXT_ID_GFX_CURSOR_BITMAP_V1,
            payload,
        }
        .encode()
    }

    pub fn decode_payload(buf: &[u8]) -> Result<Self, KrpError> {
        if buf.len() < 20 {
            return Err(KrpError::InvalidWirePacket(
                "truncated cursor bitmap header".into(),
            ));
        }
        let source_id = u16::from_le_bytes([buf[0], buf[1]]);
        let shape_hash = u64::from_le_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]);
        let hot_x = u16::from_le_bytes([buf[10], buf[11]]);
        let hot_y = u16::from_le_bytes([buf[12], buf[13]]);
        let width = u16::from_le_bytes([buf[14], buf[15]]);
        let height = u16::from_le_bytes([buf[16], buf[17]]);
        if !(1..=256).contains(&width) || !(1..=256).contains(&height) {
            return Err(KrpError::InvalidWirePacket(
                "invalid cursor bitmap dimensions".into(),
            ));
        }
        let tile_len = u16::from_le_bytes([buf[18], buf[19]]) as usize;
        if buf.len() < 20 + tile_len {
            return Err(KrpError::InvalidWirePacket(
                "truncated cursor bitmap payload".into(),
            ));
        }
        Ok(Self {
            source_id,
            shape_hash,
            hot_x,
            hot_y,
            width,
            height,
            tile_payload: buf[20..20 + tile_len].to_vec(),
        })
    }
}

/// Decoded header of a `ch-video` frame (`OP_VIDEO_FRAME = 0x10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFrameHeader {
    pub codec: VideoFrameCodec,
    pub keyframe: bool,
    pub yuv444: bool,
    pub source_id: u16,
    pub rotation_deg: u16,
    pub width: u32,
    pub height: u32,
    pub seq: u32,
    pub payload_len: u32,
}

impl VideoFrameHeader {
    pub fn encode_with_payload(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(VIDEO_HEADER_LEN + payload.len());
        out.push(OP_VIDEO_FRAME);
        out.push(self.codec as u8);
        let flags = u8::from(self.keyframe) | (u8::from(self.yuv444) << 1);
        out.push(flags);
        out.push(0); // reserved
        out.extend_from_slice(&self.source_id.to_le_bytes());
        out.extend_from_slice(&self.rotation_deg.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Encodes an `OP_VIDEO_FRAME` carrying an atomic [`HybridVideoPrefix`] ahead of `bitstream`
    /// (`VIDEO_FLAG_HYBRID_MASK` set in byte 2).
    pub fn encode_with_hybrid_prefix(
        &self,
        prefix: &HybridVideoPrefix<'_>,
        bitstream: &[u8],
    ) -> Result<Vec<u8>, KrpError> {
        if prefix.dirty_tile_bitmap.len() > u16::MAX as usize {
            return Err(KrpError::InvalidWirePacket(
                "hybrid dirty_tile_bitmap exceeds u16::MAX bytes".into(),
            ));
        }
        let mask_len = prefix.dirty_tile_bitmap.len();
        let total_payload = HYBRID_VIDEO_PREFIX_HEADER_LEN
            .checked_add(mask_len)
            .and_then(|v| v.checked_add(bitstream.len()))
            .ok_or_else(|| KrpError::InvalidWirePacket("hybrid video payload overflow".into()))?;
        let total_payload_u32 = u32::try_from(total_payload)
            .map_err(|_| KrpError::InvalidWirePacket("hybrid video payload exceeds u32".into()))?;
        let mut out = Vec::with_capacity(VIDEO_HEADER_LEN + total_payload);
        out.push(OP_VIDEO_FRAME);
        out.push(self.codec as u8);
        let flags = u8::from(self.keyframe) | (u8::from(self.yuv444) << 1) | VIDEO_FLAG_HYBRID_MASK;
        out.push(flags);
        out.push(0); // reserved
        out.extend_from_slice(&self.source_id.to_le_bytes());
        out.extend_from_slice(&self.rotation_deg.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&total_payload_u32.to_le_bytes());
        out.extend_from_slice(&(mask_len as u16).to_le_bytes());
        out.push(prefix.color_flags);
        out.push(prefix.grid_cols);
        out.extend_from_slice(prefix.dirty_tile_bitmap);
        out.extend_from_slice(bitstream);
        Ok(out)
    }

    /// Decodes an `OP_VIDEO_FRAME`, optionally extracting its atomic [`HybridVideoPrefix`]
    /// when [`VIDEO_FLAG_HYBRID_MASK`] is set.
    pub fn decode_packet_with_hybrid(
        packet: &[u8],
    ) -> Result<(Self, Option<HybridVideoPrefix<'_>>, &[u8]), KrpError> {
        let (hdr, body) = Self::decode_packet(packet)?;
        if (packet[2] & VIDEO_FLAG_HYBRID_MASK) == 0 {
            return Ok((hdr, None, body));
        }
        if body.len() < HYBRID_VIDEO_PREFIX_HEADER_LEN {
            return Err(KrpError::InvalidWirePacket(
                "truncated hybrid video prefix header".into(),
            ));
        }
        let mask_len = u16::from_le_bytes([body[0], body[1]]) as usize;
        let color_flags = body[2];
        let grid_cols = body[3];
        if body.len() < HYBRID_VIDEO_PREFIX_HEADER_LEN + mask_len {
            return Err(KrpError::InvalidWirePacket(
                "truncated hybrid dirty_tile_bitmap".into(),
            ));
        }
        let bitmap = &body[HYBRID_VIDEO_PREFIX_HEADER_LEN..HYBRID_VIDEO_PREFIX_HEADER_LEN + mask_len];
        let bitstream = &body[HYBRID_VIDEO_PREFIX_HEADER_LEN + mask_len..];
        Ok((
            hdr,
            Some(HybridVideoPrefix {
                color_flags,
                grid_cols,
                dirty_tile_bitmap: bitmap,
            }),
            bitstream,
        ))
    }

    pub fn decode_packet(packet: &[u8]) -> Result<(Self, &[u8]), KrpError> {
        if packet.len() < VIDEO_HEADER_LEN || packet[0] != OP_VIDEO_FRAME {
            return Err(KrpError::InvalidWirePacket("invalid video frame header".into()));
        }
        let codec = VideoFrameCodec::from_u8(packet[1])
            .ok_or_else(|| KrpError::InvalidWirePacket(format!("unknown codec {}", packet[1])))?;
        let flags = packet[2];
        let source_id = u16::from_le_bytes([packet[4], packet[5]]);
        let rotation_deg = u16::from_le_bytes([packet[6], packet[7]]);
        let width = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let height = u32::from_le_bytes([packet[12], packet[13], packet[14], packet[15]]);
        let seq = u32::from_le_bytes([packet[16], packet[17], packet[18], packet[19]]);
        let payload_len = u32::from_le_bytes([packet[20], packet[21], packet[22], packet[23]]);
        let body = &packet[VIDEO_HEADER_LEN..];
        if body.len() < payload_len as usize {
            return Err(KrpError::InvalidWirePacket("truncated video frame payload".into()));
        }
        Ok((
            Self {
                codec,
                keyframe: (flags & 0x01) != 0,
                yuv444: (flags & 0x02) != 0,
                source_id,
                rotation_deg,
                width,
                height,
                seq,
                payload_len,
            },
            &body[..payload_len as usize],
        ))
    }
}

/// Compact 8-or-12-byte upstream video acknowledgement (`OP_VIDEO_ACK = 0x11`) inspired by RustDesk
/// `video_qos`: lets the host track exact in-flight frames, measure RTT delay baseline, receive
/// client-measured goodput (`rx_kbps`) & arrival jitter, adapt bitrate/resolution before buffers
/// bloat, and serve instant IDR keyframe requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoFrameAck {
    pub acked_seq: u32,
    pub flags: u8,
    pub render_delay_ms: u16,
    /// Optional client-measured receive throughput (`kbps / 8`, `0` = not reported).
    pub rx_kbps_div8: u16,
    /// Optional client-measured inter-frame arrival jitter in milliseconds (`0` = not reported).
    pub jitter_ms: u16,
}

impl VideoFrameAck {
    pub fn encode(&self) -> [u8; VIDEO_ACK_LEN] {
        let mut out = [0u8; VIDEO_ACK_LEN];
        out[0] = OP_VIDEO_ACK;
        out[1..5].copy_from_slice(&self.acked_seq.to_le_bytes());
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.render_delay_ms.to_le_bytes());
        out
    }

    pub fn encode_ext(&self) -> [u8; VIDEO_ACK_EXT_LEN] {
        let mut out = [0u8; VIDEO_ACK_EXT_LEN];
        out[0] = OP_VIDEO_ACK;
        out[1..5].copy_from_slice(&self.acked_seq.to_le_bytes());
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.render_delay_ms.to_le_bytes());
        out[8..10].copy_from_slice(&self.rx_kbps_div8.to_le_bytes());
        out[10..12].copy_from_slice(&self.jitter_ms.to_le_bytes());
        out
    }

    pub fn encode_auto(&self) -> Vec<u8> {
        if self.rx_kbps_div8 > 0 || self.jitter_ms > 0 {
            self.encode_ext().to_vec()
        } else {
            self.encode().to_vec()
        }
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < VIDEO_ACK_LEN || packet[0] != OP_VIDEO_ACK {
            return Err(KrpError::InvalidWirePacket("invalid video frame ack packet".into()));
        }
        let (rx_kbps_div8, jitter_ms) = if packet.len() >= VIDEO_ACK_EXT_LEN {
            (
                u16::from_le_bytes([packet[8], packet[9]]),
                u16::from_le_bytes([packet[10], packet[11]]),
            )
        } else {
            (0, 0)
        };
        Ok(Self {
            acked_seq: u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]),
            flags: packet[5],
            render_delay_ms: u16::from_le_bytes([packet[6], packet[7]]),
            rx_kbps_div8,
            jitter_ms,
        })
    }

    pub fn reported_rx_bps(self) -> Option<u32> {
        if self.rx_kbps_div8 > 0 {
            Some(u32::from(self.rx_kbps_div8).saturating_mul(8_000))
        } else {
            None
        }
    }

    pub fn requests_keyframe(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_REQUEST_KEYFRAME) != 0
    }

    pub fn has_udp_loss_hint(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_UDP_LOSS_HINT) != 0
    }

    pub fn has_fec_recovered(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_FEC_RECOVERED) != 0
    }

    pub fn requests_udp_demote(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_DEMOTE_UDP) != 0
    }
}

/// Flag bit in `QosPipelineTelemetry::flags` indicating parity FEC is currently active.
pub const QOS_TELEMETRY_FLAG_FEC_ACTIVE: u8 = 0x01;
/// Flag bit in `QosPipelineTelemetry::flags` indicating the link is operating in degraded congestion protection.
pub const QOS_TELEMETRY_FLAG_DEGRADED: u8 = 0x02;
/// Flag bit in `QosPipelineTelemetry::flags` indicating capture is idling in `still_fps` power/bandwidth save mode.
pub const QOS_TELEMETRY_FLAG_STILL_MODE: u8 = 0x04;

/// Compact 12-byte downstream telemetry packet (`OP_QOS_TELEMETRY = 0x12`) reporting per-stage
/// host pipeline latency (`0.1ms` units), active quality tier, FEC group size, and RTX budget debt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QosPipelineTelemetry {
    pub flags: u8,
    pub quality_tier: u8,
    pub fec_group_size: u8,
    pub capture_tenths_ms: u16,
    pub encode_tenths_ms: u16,
    pub pacer_tenths_ms: u16,
    pub rtx_debt_kb: u16,
}

impl QosPipelineTelemetry {
    pub fn encode(&self) -> [u8; QOS_TELEMETRY_LEN] {
        let mut out = [0u8; QOS_TELEMETRY_LEN];
        out[0] = OP_QOS_TELEMETRY;
        out[1] = self.flags;
        out[2] = self.quality_tier;
        out[3] = self.fec_group_size;
        out[4..6].copy_from_slice(&self.capture_tenths_ms.to_le_bytes());
        out[6..8].copy_from_slice(&self.encode_tenths_ms.to_le_bytes());
        out[8..10].copy_from_slice(&self.pacer_tenths_ms.to_le_bytes());
        out[10..12].copy_from_slice(&self.rtx_debt_kb.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < QOS_TELEMETRY_LEN || packet[0] != OP_QOS_TELEMETRY {
            return Err(KrpError::InvalidWirePacket(
                "invalid QoS pipeline telemetry packet".into(),
            ));
        }
        Ok(Self {
            flags: packet[1],
            quality_tier: packet[2],
            fec_group_size: packet[3],
            capture_tenths_ms: u16::from_le_bytes([packet[4], packet[5]]),
            encode_tenths_ms: u16::from_le_bytes([packet[6], packet[7]]),
            pacer_tenths_ms: u16::from_le_bytes([packet[8], packet[9]]),
            rtx_debt_kb: u16::from_le_bytes([packet[10], packet[11]]),
        })
    }

    pub fn fec_active(self) -> bool {
        (self.flags & QOS_TELEMETRY_FLAG_FEC_ACTIVE) != 0
    }

    pub fn is_degraded(self) -> bool {
        (self.flags & QOS_TELEMETRY_FLAG_DEGRADED) != 0
    }

    pub fn is_still_mode(self) -> bool {
        (self.flags & QOS_TELEMETRY_FLAG_STILL_MODE) != 0
    }
}

/// Layer-2 native input injection status code (`OP_INPUT_ACK = 0x09`, `docs/11` §5.2 & §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum InputAckStatus {
    Acked = 1,
    RejectedPaused = 2,
    RejectedPermission = 3,
    Unsupported = 4,
}

impl InputAckStatus {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Acked),
            2 => Some(Self::RejectedPaused),
            3 => Some(Self::RejectedPermission),
            4 => Some(Self::Unsupported),
            _ => None,
        }
    }
}

/// Compact 8-byte downstream native input injection receipt (`OP_INPUT_ACK = 0x09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputAckPacket {
    pub action_seq: u32,
    pub status: InputAckStatus,
    pub native_tenths_ms: u16,
}

impl InputAckPacket {
    pub fn encode(&self) -> [u8; INPUT_ACK_LEN] {
        let mut out = [0u8; INPUT_ACK_LEN];
        out[0] = OP_INPUT_ACK;
        out[1..5].copy_from_slice(&self.action_seq.to_le_bytes());
        out[5] = self.status as u8;
        out[6..8].copy_from_slice(&self.native_tenths_ms.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < INPUT_ACK_LEN || packet[0] != OP_INPUT_ACK {
            return Err(KrpError::InvalidWirePacket(
                "invalid input ack packet".into(),
            ));
        }
        let status = InputAckStatus::from_u8(packet[5]).ok_or_else(|| {
            KrpError::InvalidWirePacket(format!("unknown input ack status {}", packet[5]))
        })?;
        Ok(Self {
            action_seq: u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]),
            status,
            native_tenths_ms: u16::from_le_bytes([packet[6], packet[7]]),
        })
    }
}

/// Encodes an `OP_TERM_DATA` (`0x20`) raw byte frame:
/// `[0x20, term_num_u16_le(2B), stream_offset_u64_le(8B), raw_bytes...]`.
pub fn encode_term_data(term_num: u16, stream_offset: u64, raw_bytes: &[u8]) -> Vec<u8> {
    let capped = &raw_bytes[..raw_bytes.len().min(MAX_TERM_DATA_CHUNK)];
    let mut out = Vec::with_capacity(TERM_DATA_HEADER_LEN + capped.len());
    out.push(OP_TERM_DATA);
    out.extend_from_slice(&term_num.to_le_bytes());
    out.extend_from_slice(&stream_offset.to_le_bytes());
    out.extend_from_slice(capped);
    out
}

/// Decodes `(term_num, stream_offset, raw_bytes)` from an `OP_TERM_DATA` (`0x20`) frame without copying.
pub fn decode_term_data(packet: &[u8]) -> Result<(u16, u64, &[u8]), KrpError> {
    if packet.len() < TERM_DATA_HEADER_LEN || packet[0] != OP_TERM_DATA {
        return Err(KrpError::InvalidWirePacket(
            "invalid terminal data frame".into(),
        ));
    }
    let term_num = u16::from_le_bytes([packet[1], packet[2]]);
    let stream_offset = u64::from_le_bytes([
        packet[3], packet[4], packet[5], packet[6], packet[7], packet[8], packet[9], packet[10],
    ]);
    let body = &packet[TERM_DATA_HEADER_LEN..];
    if body.len() > MAX_TERM_DATA_CHUNK {
        return Err(KrpError::InvalidWirePacket(
            "terminal data chunk exceeds 32 KiB limit".into(),
        ));
    }
    Ok((term_num, stream_offset, body))
}

/// 11-byte upstream terminal window resize frame (`OP_TERM_RESIZE = 0x21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermResizePacket {
    pub term_num: u16,
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

impl TermResizePacket {
    pub fn encode(&self) -> [u8; TERM_RESIZE_LEN] {
        let mut out = [0u8; TERM_RESIZE_LEN];
        out[0] = OP_TERM_RESIZE;
        out[1..3].copy_from_slice(&self.term_num.to_le_bytes());
        out[3..5].copy_from_slice(&self.cols.to_le_bytes());
        out[5..7].copy_from_slice(&self.rows.to_le_bytes());
        out[7..9].copy_from_slice(&self.pixel_width.to_le_bytes());
        out[9..11].copy_from_slice(&self.pixel_height.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < TERM_RESIZE_LEN || packet[0] != OP_TERM_RESIZE {
            return Err(KrpError::InvalidWirePacket(
                "invalid terminal resize packet".into(),
            ));
        }
        Ok(Self {
            term_num: u16::from_le_bytes([packet[1], packet[2]]),
            cols: u16::from_le_bytes([packet[3], packet[4]]),
            rows: u16::from_le_bytes([packet[5], packet[6]]),
            pixel_width: u16::from_le_bytes([packet[7], packet[8]]),
            pixel_height: u16::from_le_bytes([packet[9], packet[10]]),
        })
    }
}

/// 15-byte bidirectional credit-based terminal flow-control ACK (`OP_TERM_ACK = 0x22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermAckPacket {
    pub term_num: u16,
    pub consumed_offset: u64,
    pub window_bytes: u32,
}

impl TermAckPacket {
    pub fn encode(&self) -> [u8; TERM_ACK_LEN] {
        let mut out = [0u8; TERM_ACK_LEN];
        out[0] = OP_TERM_ACK;
        out[1..3].copy_from_slice(&self.term_num.to_le_bytes());
        out[3..11].copy_from_slice(&self.consumed_offset.to_le_bytes());
        out[11..15].copy_from_slice(&self.window_bytes.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < TERM_ACK_LEN || packet[0] != OP_TERM_ACK {
            return Err(KrpError::InvalidWirePacket(
                "invalid terminal flow-control ack packet".into(),
            ));
        }
        Ok(Self {
            term_num: u16::from_le_bytes([packet[1], packet[2]]),
            consumed_offset: u64::from_le_bytes([
                packet[3], packet[4], packet[5], packet[6], packet[7], packet[8], packet[9],
                packet[10],
            ]),
            window_bytes: u32::from_le_bytes([packet[11], packet[12], packet[13], packet[14]]),
        })
    }
}

/// Out-of-band terminal foreground process signal code (`OP_TERM_SIGNAL = 0x23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum TermSignalCode {
    SigInt = 1,
    SigTerm = 2,
    SigKill = 3,
    SigTstp = 4,
    SigHup = 5,
}

impl TermSignalCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SigInt),
            2 => Some(Self::SigTerm),
            3 => Some(Self::SigKill),
            4 => Some(Self::SigTstp),
            5 => Some(Self::SigHup),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "SIGINT" | "INT" | "CTRL_C" => Some(Self::SigInt),
            "SIGTERM" | "TERM" => Some(Self::SigTerm),
            "SIGKILL" | "KILL" => Some(Self::SigKill),
            "SIGTSTP" | "TSTP" | "CTRL_Z" => Some(Self::SigTstp),
            "SIGHUP" | "HUP" => Some(Self::SigHup),
            _ => None,
        }
    }
}

/// 4-byte out-of-band priority terminal signal packet (`OP_TERM_SIGNAL = 0x23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermSignalPacket {
    pub term_num: u16,
    pub signal: TermSignalCode,
}

impl TermSignalPacket {
    pub fn encode(&self) -> [u8; TERM_SIGNAL_LEN] {
        let mut out = [0u8; TERM_SIGNAL_LEN];
        out[0] = OP_TERM_SIGNAL;
        out[1..3].copy_from_slice(&self.term_num.to_le_bytes());
        out[3] = self.signal as u8;
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < TERM_SIGNAL_LEN || packet[0] != OP_TERM_SIGNAL {
            return Err(KrpError::InvalidWirePacket(
                "invalid terminal signal packet".into(),
            ));
        }
        let signal = TermSignalCode::from_u8(packet[3]).ok_or_else(|| {
            KrpError::InvalidWirePacket(format!("unknown terminal signal code {}", packet[3]))
        })?;
        Ok(Self {
            term_num: u16::from_le_bytes([packet[1], packet[2]]),
            signal,
        })
    }
}

/// Encodes an `OP_TUNNEL_DATA` (`0x30`) multiplexed TCP stream frame:
/// `[0x30, stream_id_u32_le(4B), raw_bytes...]`.
pub fn encode_tunnel_data(stream_id: u32, raw_bytes: &[u8]) -> Vec<u8> {
    let capped = &raw_bytes[..raw_bytes.len().min(MAX_TUNNEL_DATA_CHUNK)];
    let mut out = Vec::with_capacity(TUNNEL_DATA_HEADER_LEN + capped.len());
    out.push(OP_TUNNEL_DATA);
    out.extend_from_slice(&stream_id.to_le_bytes());
    out.extend_from_slice(capped);
    out
}

/// Decodes `(stream_id, raw_bytes)` from an `OP_TUNNEL_DATA` (`0x30`) frame without copying.
pub fn decode_tunnel_data(packet: &[u8]) -> Result<(u32, &[u8]), KrpError> {
    if packet.len() < TUNNEL_DATA_HEADER_LEN || packet[0] != OP_TUNNEL_DATA {
        return Err(KrpError::InvalidWirePacket(
            "invalid tcp tunnel data frame".into(),
        ));
    }
    let stream_id = u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let body = &packet[TUNNEL_DATA_HEADER_LEN..];
    if body.len() > MAX_TUNNEL_DATA_CHUNK {
        return Err(KrpError::InvalidWirePacket(
            "tcp tunnel data chunk exceeds 32 KiB limit".into(),
        ));
    }
    Ok((stream_id, body))
}

/// 9-byte bidirectional credit grant packet for multiplexed TCP port forwarding (`OP_TUNNEL_ACK = 0x31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelAckPacket {
    pub stream_id: u32,
    /// Incremental byte credit granted to the peer after local TCP socket flush (`> 0`).
    pub credit_bytes: u32,
}

impl TunnelAckPacket {
    pub fn encode(&self) -> [u8; TUNNEL_ACK_LEN] {
        let mut out = [0u8; TUNNEL_ACK_LEN];
        out[0] = OP_TUNNEL_ACK;
        out[1..5].copy_from_slice(&self.stream_id.to_le_bytes());
        out[5..9].copy_from_slice(&self.credit_bytes.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < TUNNEL_ACK_LEN || packet[0] != OP_TUNNEL_ACK {
            return Err(KrpError::InvalidWirePacket(
                "invalid tcp tunnel credit ack packet".into(),
            ));
        }
        Ok(Self {
            stream_id: u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]),
            credit_bytes: u32::from_le_bytes([packet[5], packet[6], packet[7], packet[8]]),
        })
    }
}

/// 6-byte TCP stream close / half-close packet (`OP_TUNNEL_CLOSE = 0x32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelClosePacket {
    pub stream_id: u32,
    pub flags: u8,
}

impl TunnelClosePacket {
    pub fn eof(stream_id: u32) -> Self {
        Self {
            stream_id,
            flags: TUNNEL_CLOSE_FLAG_EOF,
        }
    }

    pub fn reset(stream_id: u32) -> Self {
        Self {
            stream_id,
            flags: TUNNEL_CLOSE_FLAG_RST,
        }
    }

    pub fn is_eof(&self) -> bool {
        (self.flags & TUNNEL_CLOSE_FLAG_EOF) != 0
    }

    pub fn is_reset(&self) -> bool {
        (self.flags & TUNNEL_CLOSE_FLAG_RST) != 0
    }

    pub fn encode(&self) -> [u8; TUNNEL_CLOSE_LEN] {
        let mut out = [0u8; TUNNEL_CLOSE_LEN];
        out[0] = OP_TUNNEL_CLOSE;
        out[1..5].copy_from_slice(&self.stream_id.to_le_bytes());
        out[5] = self.flags;
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < TUNNEL_CLOSE_LEN || packet[0] != OP_TUNNEL_CLOSE {
            return Err(KrpError::InvalidWirePacket(
                "invalid tcp tunnel close packet".into(),
            ));
        }
        let flags = packet[5];
        let known_flags = TUNNEL_CLOSE_FLAG_EOF | TUNNEL_CLOSE_FLAG_RST;
        // Forward-compatible bitmask: ignore unknown future extension bits as long as at least one
        // known close action bit (`EOF` or `RST`) is present.
        if (flags & known_flags) == 0 {
            return Err(KrpError::InvalidWirePacket(
                "invalid tcp tunnel close flags".into(),
            ));
        }
        Ok(Self {
            stream_id: u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]),
            flags,
        })
    }
}

/// Self-describing binary TLV extension envelope (`OP_EXT_ENVELOPE = 0x70`) allowing future KRP
/// binary sub-protocols to traverse E2EE tunnels with explicit length framing and negotiation flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KrpBinaryExtPacket {
    pub flags: u8,
    pub ext_id: u16,
    pub payload: Vec<u8>,
}

impl KrpBinaryExtPacket {
    #[inline]
    pub fn must_understand(&self) -> bool {
        (self.flags & EXT_PACKET_FLAG_MUST_UNDERSTAND) != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, KrpError> {
        if self.payload.len() > MAX_EXT_ENVELOPE_PAYLOAD {
            return Err(KrpError::InvalidWirePacket(format!(
                "binary extension payload exceeds {MAX_EXT_ENVELOPE_PAYLOAD} bytes"
            )));
        }
        let len_u32 = self.payload.len() as u32;
        let mut out = Vec::with_capacity(EXT_ENVELOPE_HEADER_LEN + self.payload.len());
        out.push(OP_EXT_ENVELOPE);
        out.push(self.flags);
        out.extend_from_slice(&self.ext_id.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < EXT_ENVELOPE_HEADER_LEN || packet[0] != OP_EXT_ENVELOPE {
            return Err(KrpError::InvalidWirePacket(
                "invalid KRP binary extension envelope header".into(),
            ));
        }
        let flags = packet[1];
        let ext_id = u16::from_le_bytes([packet[2], packet[3]]);
        let payload_len =
            u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]) as usize;
        if payload_len > MAX_EXT_ENVELOPE_PAYLOAD {
            return Err(KrpError::InvalidWirePacket(format!(
                "KRP binary extension payload ({payload_len} B) exceeds cap"
            )));
        }
        let body = &packet[EXT_ENVELOPE_HEADER_LEN..];
        if body.len() < payload_len {
            return Err(KrpError::InvalidWirePacket(
                "truncated KRP binary extension payload".into(),
            ));
        }
        Ok(Self {
            flags,
            ext_id,
            payload: body[..payload_len].to_vec(),
        })
    }
}

/// Compact 8-byte end-to-end E2EE keepalive ping payload (`ext_id = EXT_ID_KEEPALIVE_PING_V1`).
/// Uses `flags = 0` (optional extension) so older hosts (`<= 0.1.9.057`) safely ignore it while
/// still refreshing their inbound liveness timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepalivePingFrame {
    pub sent_mono_ms: u64,
}

impl KeepalivePingFrame {
    pub fn encode_ext_packet(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EXT_ENVELOPE_HEADER_LEN + 8);
        out.push(OP_EXT_ENVELOPE);
        out.push(0);
        out.extend_from_slice(&EXT_ID_KEEPALIVE_PING_V1.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&self.sent_mono_ms.to_le_bytes());
        out
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, KrpError> {
        let raw: [u8; 8] = payload
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                KrpError::InvalidWirePacket("truncated KeepalivePingFrame payload".into())
            })?;
        Ok(Self {
            sent_mono_ms: u64::from_le_bytes(raw),
        })
    }
}

/// Compact 8-byte end-to-end E2EE keepalive pong payload (`ext_id = EXT_ID_KEEPALIVE_PONG_V1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepalivePongFrame {
    pub sent_mono_ms: u64,
}

impl KeepalivePongFrame {
    pub fn encode_ext_packet(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EXT_ENVELOPE_HEADER_LEN + 8);
        out.push(OP_EXT_ENVELOPE);
        out.push(0);
        out.extend_from_slice(&EXT_ID_KEEPALIVE_PONG_V1.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&self.sent_mono_ms.to_le_bytes());
        out
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, KrpError> {
        let raw: [u8; 8] = payload
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                KrpError::InvalidWirePacket("truncated KeepalivePongFrame payload".into())
            })?;
        Ok(Self {
            sent_mono_ms: u64::from_le_bytes(raw),
        })
    }
}

pub const AUDIO_CODEC_PCM16_LE: u8 = 0;
pub const AUDIO_CODEC_IMA_ADPCM_STEREO: u8 = 1;
/// Opus mono voice frame (48 kHz / 16 kHz, 20 ms, DTX + in-band FEC, `docs/29` §3.3).
pub const AUDIO_CODEC_OPUS_MONO: u8 = 2;
/// Pure-Rust mono IMA-ADPCM fallback voice codec (zero C/cmake dependency).
pub const AUDIO_CODEC_IMA_ADPCM_MONO: u8 = 3;

/// Flag bit in [`AudioUplinkHeader::flags`] marking a DTX / comfort-silence frame.
pub const AUDIO_UPLINK_FLAG_DTX: u8 = 0x01;
/// Flag bit in [`AudioUplinkHeader::flags`] indicating push-to-talk is actively held.
pub const AUDIO_UPLINK_FLAG_PTT: u8 = 0x02;

/// Compact 16-byte header for upstream controller microphone packets (`OP_AUDIO_UPLINK_FRAME = 0x14`).
/// Matches [`AudioFrameHeader`] byte layout so audio paths share uniform framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioUplinkHeader {
    pub codec: u8,
    pub channels: u8,
    pub flags: u8,
    pub sample_rate_hz: u32,
    pub seq: u32,
    pub samples_per_channel: u16,
    pub payload_len: u16,
}

impl AudioUplinkHeader {
    pub fn encode(&self) -> [u8; AUDIO_UPLINK_HEADER_LEN] {
        let mut out = [0u8; AUDIO_UPLINK_HEADER_LEN];
        out[0] = OP_AUDIO_UPLINK_FRAME;
        out[1] = self.codec;
        out[2] = self.channels;
        out[3] = self.flags;
        out[4..8].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..14].copy_from_slice(&self.samples_per_channel.to_le_bytes());
        out[14..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, KrpError> {
        if buf.len() < AUDIO_UPLINK_HEADER_LEN || buf[0] != OP_AUDIO_UPLINK_FRAME {
            return Err(KrpError::InvalidWirePacket(
                "invalid OP_AUDIO_UPLINK_FRAME header".into(),
            ));
        }
        let channels = buf[2];
        if channels != 1 {
            return Err(KrpError::InvalidWirePacket(format!(
                "OP_AUDIO_UPLINK_FRAME requires mono (channels=1), got {channels}"
            )));
        }
        let samples_per_channel = u16::from_le_bytes([buf[12], buf[13]]);
        if !(1..=2880).contains(&samples_per_channel) {
            return Err(KrpError::InvalidWirePacket(format!(
                "OP_AUDIO_UPLINK_FRAME invalid samples_per_channel={samples_per_channel} (expected 1..=2880)"
            )));
        }
        let sample_rate_hz = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if !matches!(sample_rate_hz, 8_000 | 12_000 | 16_000 | 24_000 | 48_000) {
            return Err(KrpError::InvalidWirePacket(format!(
                "OP_AUDIO_UPLINK_FRAME unsupported sample_rate_hz={sample_rate_hz}"
            )));
        }
        let payload_len = u16::from_le_bytes([buf[14], buf[15]]);
        if usize::from(payload_len) > 4096 {
            return Err(KrpError::InvalidWirePacket(format!(
                "OP_AUDIO_UPLINK_FRAME payload_len={payload_len} exceeds 4096"
            )));
        }
        if buf.len() < AUDIO_UPLINK_HEADER_LEN + usize::from(payload_len) {
            return Err(KrpError::InvalidWirePacket(
                "truncated OP_AUDIO_UPLINK_FRAME payload".into(),
            ));
        }
        Ok(Self {
            codec: buf[1],
            channels,
            flags: buf[3],
            sample_rate_hz,
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            samples_per_channel,
            payload_len,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFrameHeader {
    pub codec: u8,
    pub channels: u8,
    pub flags: u8,
    pub sample_rate_hz: u32,
    pub seq: u32,
    pub samples_per_channel: u16,
    pub payload_len: u16,
}

impl AudioFrameHeader {
    pub fn encode(&self) -> [u8; AUDIO_HEADER_LEN] {
        let mut out = [0u8; AUDIO_HEADER_LEN];
        out[0] = OP_AUDIO_FRAME;
        out[1] = self.codec;
        out[2] = self.channels;
        out[3] = self.flags;
        out[4..8].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..14].copy_from_slice(&self.samples_per_channel.to_le_bytes());
        out[14..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, KrpError> {
        if buf.len() < AUDIO_HEADER_LEN || buf[0] != OP_AUDIO_FRAME {
            return Err(KrpError::InvalidWirePacket("invalid OP_AUDIO_FRAME header".into()));
        }
        let payload_len = u16::from_le_bytes([buf[14], buf[15]]);
        if buf.len() < AUDIO_HEADER_LEN + usize::from(payload_len) {
            return Err(KrpError::InvalidWirePacket("truncated OP_AUDIO_FRAME payload".into()));
        }
        Ok(Self {
            codec: buf[1],
            channels: buf[2],
            flags: buf[3],
            sample_rate_hz: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            samples_per_channel: u16::from_le_bytes([buf[12], buf[13]]),
            payload_len,
        })
    }
}

const IMA_INDEX_TABLE: [i8; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

const IMA_STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[inline]
fn ima_encode_nibble(sample: i16, pred: &mut i32, step_idx: &mut i32) -> u8 {
    let step = IMA_STEP_TABLE[*step_idx as usize];
    let mut diff = i32::from(sample) - *pred;
    let mut nib: u8 = 0;
    if diff < 0 {
        nib = 8;
        diff = -diff;
    }
    let mut vpdiff = step >> 3;
    if diff >= step {
        nib |= 4;
        diff -= step;
        vpdiff += step;
    }
    if diff >= (step >> 1) {
        nib |= 2;
        diff -= step >> 1;
        vpdiff += step >> 1;
    }
    if diff >= (step >> 2) {
        nib |= 1;
        vpdiff += step >> 2;
    }
    if (nib & 8) != 0 {
        *pred -= vpdiff;
    } else {
        *pred += vpdiff;
    }
    *pred = (*pred).clamp(-32768, 32767);
    *step_idx = (*step_idx + i32::from(IMA_INDEX_TABLE[nib as usize])).clamp(0, 88);
    nib
}

#[inline]
fn ima_decode_nibble(nib: u8, pred: &mut i32, step_idx: &mut i32) -> i16 {
    let step = IMA_STEP_TABLE[*step_idx as usize];
    let mut vpdiff = step >> 3;
    if (nib & 4) != 0 {
        vpdiff += step;
    }
    if (nib & 2) != 0 {
        vpdiff += step >> 1;
    }
    if (nib & 1) != 0 {
        vpdiff += step >> 2;
    }
    if (nib & 8) != 0 {
        *pred -= vpdiff;
    } else {
        *pred += vpdiff;
    }
    *pred = (*pred).clamp(-32768, 32767);
    *step_idx = (*step_idx + i32::from(IMA_INDEX_TABLE[(nib & 0x0f) as usize])).clamp(0, 88);
    *pred as i16
}

/// Stateful low-overhead Stereo IMA-ADPCM packetizer with automatic 0-KB/s digital silence gate.
/// Each 20ms frame @ 24kHz (`480` stereo samples) encodes to `504 bytes` (`~201 kbps`), fitting
/// inside a single unfragmented UDP datagram with self-healing per-packet predictor headers.
#[derive(Debug, Clone)]
pub struct ImaAdpcmStereoEncoder {
    sample_rate_hz: u32,
    seq: u32,
    pred_l: i32,
    idx_l: i32,
    pred_r: i32,
    idx_r: i32,
    hangover_frames: u8,
}

impl ImaAdpcmStereoEncoder {
    pub fn new(sample_rate_hz: u32) -> Self {
        Self {
            sample_rate_hz: sample_rate_hz.clamp(8_000, 48_000),
            seq: 0,
            pred_l: 0,
            idx_l: 0,
            pred_r: 0,
            idx_r: 0,
            hangover_frames: 0,
        }
    }

    pub fn encode_frame(&mut self, interleaved_stereo: &[i16]) -> Option<Vec<u8>> {
        let frames = interleaved_stereo.len() / 2;
        if frames == 0 || frames > 4096 {
            return None;
        }
        let samples = &interleaved_stereo[..frames * 2];
        let mut peak = 0i32;
        let mut sum_abs = 0u64;
        for &s in samples {
            let a = i32::from(s).abs();
            if a > peak {
                peak = a;
            }
            sum_abs += a as u64;
        }
        let total_samples = samples.len() as u64;
        let is_silent = peak <= 24 && (sum_abs / total_samples) <= 6;
        if is_silent {
            if self.hangover_frames == 0 {
                self.pred_l = 0;
                self.idx_l = 0;
                self.pred_r = 0;
                self.idx_r = 0;
                return None;
            }
            self.hangover_frames -= 1;
        } else {
            self.hangover_frames = 8;
        }

        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        let payload_len = (8 + frames) as u16;
        let hdr = AudioFrameHeader {
            codec: AUDIO_CODEC_IMA_ADPCM_STEREO,
            channels: 2,
            flags: 0,
            sample_rate_hz: self.sample_rate_hz,
            seq: self.seq,
            samples_per_channel: frames as u16,
            payload_len,
        };
        let mut out = Vec::with_capacity(AUDIO_HEADER_LEN + 8 + frames);
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&(self.pred_l as i16).to_le_bytes());
        out.push(self.idx_l as u8);
        out.push(0);
        out.extend_from_slice(&(self.pred_r as i16).to_le_bytes());
        out.push(self.idx_r as u8);
        out.push(0);

        for pair in interleaved_stereo.as_chunks::<2>().0 {
            let nl = ima_encode_nibble(pair[0], &mut self.pred_l, &mut self.idx_l);
            let nr = ima_encode_nibble(pair[1], &mut self.pred_r, &mut self.idx_r);
            out.push((nl & 0x0f) | ((nr & 0x0f) << 4));
        }
        Some(out)
    }
}

pub fn decode_audio_frame_to_interleaved_i16(
    buf: &[u8],
) -> Result<(AudioFrameHeader, Vec<i16>), KrpError> {
    let hdr = AudioFrameHeader::decode(buf)?;
    let frames = usize::from(hdr.samples_per_channel);
    let payload = &buf[AUDIO_HEADER_LEN..AUDIO_HEADER_LEN + usize::from(hdr.payload_len)];
    match hdr.codec {
        AUDIO_CODEC_IMA_ADPCM_STEREO => {
            if payload.len() < 8 + frames {
                return Err(KrpError::InvalidWirePacket("short IMA-ADPCM payload".into()));
            }
            let mut pred_l = i32::from(i16::from_le_bytes([payload[0], payload[1]]));
            let mut idx_l = i32::from(payload[2]).clamp(0, 88);
            let mut pred_r = i32::from(i16::from_le_bytes([payload[4], payload[5]]));
            let mut idx_r = i32::from(payload[6]).clamp(0, 88);
            let mut out = Vec::with_capacity(frames * 2);
            for &b in &payload[8..8 + frames] {
                out.push(ima_decode_nibble(b & 0x0f, &mut pred_l, &mut idx_l));
                out.push(ima_decode_nibble((b >> 4) & 0x0f, &mut pred_r, &mut idx_r));
            }
            Ok((hdr, out))
        }
        AUDIO_CODEC_PCM16_LE => {
            let ch = usize::from(hdr.channels.max(1));
            let need = frames * ch * 2;
            if payload.len() < need {
                return Err(KrpError::InvalidWirePacket("short PCM16 payload".into()));
            }
            let mut out = Vec::with_capacity(frames * ch);
            for &pair in payload[..need].as_chunks::<2>().0 {
                out.push(i16::from_le_bytes([pair[0], pair[1]]));
            }
            Ok((hdr, out))
        }
        other => Err(KrpError::InvalidWirePacket(format!(
            "unsupported audio codec {other}"
        ))),
    }
}

/// Pure-Rust mono IMA-ADPCM encoder with digital silence gate (DTX) for controller microphone uplink.
///
/// Each 20ms frame at 16kHz (320 samples) encodes to `16 + 4 + 160 = 180` bytes (~72 kbps),
/// and at 48kHz (960 samples) encodes to `16 + 4 + 480 = 500` bytes (~200 kbps), with self-healing
/// per-packet predictor headers so lost packets never cause permanent DC offset drift.
/// Pure digital silence returns `None` after 2 trailing comfort frames (0 KB/s idle uplink).
#[derive(Debug, Clone)]
pub struct ImaAdpcmMonoEncoder {
    sample_rate_hz: u32,
    seq: u32,
    pred: i32,
    idx: i32,
    silent_tail_left: u8,
    silence_peak_threshold: i32,
}

impl ImaAdpcmMonoEncoder {
    pub fn new(sample_rate_hz: u32) -> Self {
        Self {
            sample_rate_hz: sample_rate_hz.clamp(8_000, 48_000),
            seq: 0,
            pred: 0,
            idx: 0,
            silent_tail_left: 2,
            silence_peak_threshold: 48,
        }
    }

    pub fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Resets predictor & silence-gate state (call immediately upon mute or PTT release).
    pub fn reset(&mut self) {
        self.pred = 0;
        self.idx = 0;
        self.silent_tail_left = 2;
    }

    /// Encodes a mono `i16` PCM frame (`1..=4096` samples) into an `OP_AUDIO_UPLINK_FRAME` packet.
    /// Returns `None` when muted by the digital silence gate (DTX).
    pub fn encode_frame(&mut self, mono_pcm: &[i16]) -> Option<Vec<u8>> {
        self.encode_frame_with_flags(mono_pcm, 0)
    }

    /// Same as [`Self::encode_frame`], attaching caller flags (e.g. [`AUDIO_UPLINK_FLAG_PTT`]).
    pub fn encode_frame_with_flags(&mut self, mono_pcm: &[i16], extra_flags: u8) -> Option<Vec<u8>> {
        let frames = mono_pcm.len();
        if frames == 0 || frames > 4096 {
            return None;
        }
        let peak = mono_pcm
            .iter()
            .fold(0i32, |acc, &s| acc.max(i32::from(s).abs()));
        let is_silent = peak <= self.silence_peak_threshold;
        let mut flags = extra_flags & !AUDIO_UPLINK_FLAG_DTX;
        if is_silent {
            if self.silent_tail_left == 0 {
                self.pred = 0;
                self.idx = 0;
                return None;
            }
            self.silent_tail_left -= 1;
            flags |= AUDIO_UPLINK_FLAG_DTX;
        } else {
            self.silent_tail_left = 2;
        }

        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        let nibble_bytes = frames.div_ceil(2);
        let payload_len = (4 + nibble_bytes) as u16;
        let hdr = AudioUplinkHeader {
            codec: AUDIO_CODEC_IMA_ADPCM_MONO,
            channels: 1,
            flags,
            sample_rate_hz: self.sample_rate_hz,
            seq: self.seq,
            samples_per_channel: frames as u16,
            payload_len,
        };
        let mut out = Vec::with_capacity(AUDIO_UPLINK_HEADER_LEN + 4 + nibble_bytes);
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&(self.pred as i16).to_le_bytes());
        out.push(self.idx as u8);
        out.push(0);

        let mut i = 0usize;
        while i < frames {
            let n0 = ima_encode_nibble(mono_pcm[i], &mut self.pred, &mut self.idx);
            let n1 = if i + 1 < frames {
                ima_encode_nibble(mono_pcm[i + 1], &mut self.pred, &mut self.idx)
            } else {
                0
            };
            out.push((n0 & 0x0f) | ((n1 & 0x0f) << 4));
            i += 2;
        }
        Some(out)
    }
}

/// Decodes a pure-Rust `OP_AUDIO_UPLINK_FRAME` (`AUDIO_CODEC_IMA_ADPCM_MONO` or `AUDIO_CODEC_PCM16_LE`)
/// into mono `i16` PCM samples. Returns `Err` for `AUDIO_CODEC_OPUS_MONO` (handled by host `libopus`).
pub fn decode_audio_uplink_frame_to_mono_i16(
    buf: &[u8],
) -> Result<(AudioUplinkHeader, Vec<i16>), KrpError> {
    let hdr = AudioUplinkHeader::decode(buf)?;
    let frames = usize::from(hdr.samples_per_channel);
    let payload = &buf[AUDIO_UPLINK_HEADER_LEN..AUDIO_UPLINK_HEADER_LEN + usize::from(hdr.payload_len)];
    match hdr.codec {
        AUDIO_CODEC_IMA_ADPCM_MONO => {
            let nibble_bytes = frames.div_ceil(2);
            if payload.len() < 4 + nibble_bytes {
                return Err(KrpError::InvalidWirePacket(
                    "short mono IMA-ADPCM uplink payload".into(),
                ));
            }
            let mut pred = i32::from(i16::from_le_bytes([payload[0], payload[1]]));
            let mut idx = i32::from(payload[2]).clamp(0, 88);
            let mut out = Vec::with_capacity(frames);
            for &b in &payload[4..4 + nibble_bytes] {
                if out.len() < frames {
                    out.push(ima_decode_nibble(b & 0x0f, &mut pred, &mut idx));
                }
                if out.len() < frames {
                    out.push(ima_decode_nibble((b >> 4) & 0x0f, &mut pred, &mut idx));
                }
            }
            Ok((hdr, out))
        }
        AUDIO_CODEC_PCM16_LE => {
            let need = frames * 2;
            if payload.len() < need {
                return Err(KrpError::InvalidWirePacket(
                    "short mono PCM16 uplink payload".into(),
                ));
            }
            let mut out = Vec::with_capacity(frames);
            for &pair in payload[..need].as_chunks::<2>().0 {
                out.push(i16::from_le_bytes([pair[0], pair[1]]));
            }
            Ok((hdr, out))
        }
        other => Err(KrpError::InvalidWirePacket(format!(
            "unsupported mono uplink audio codec {other}"
        ))),
    }
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;

    #[test]
    fn qos_pipeline_telemetry_and_ack_flags_roundtrip() {
        let telem = QosPipelineTelemetry {
            flags: QOS_TELEMETRY_FLAG_FEC_ACTIVE | QOS_TELEMETRY_FLAG_STILL_MODE,
            quality_tier: 2,
            fec_group_size: 4,
            capture_tenths_ms: 18,
            encode_tenths_ms: 42,
            pacer_tenths_ms: 9,
            rtx_debt_kb: 16,
        };
        let bytes = telem.encode();
        let decoded = QosPipelineTelemetry::decode(&bytes).expect("decode telemetry");
        assert_eq!(decoded, telem);
        assert!(decoded.fec_active());
        assert!(!decoded.is_degraded());
        assert!(decoded.is_still_mode());

        let ack = VideoFrameAck {
            acked_seq: 99,
            flags: VIDEO_ACK_FLAG_UDP_LOSS_HINT
                | VIDEO_ACK_FLAG_FEC_RECOVERED
                | VIDEO_ACK_FLAG_DEMOTE_UDP,
            render_delay_ms: 5,
            rx_kbps_div8: 500,
            jitter_ms: 11,
        };
        let ack_dec = VideoFrameAck::decode(&ack.encode_auto()).expect("decode ack");
        assert!(!ack_dec.requests_keyframe());
        assert!(ack_dec.has_udp_loss_hint());
        assert!(ack_dec.has_fec_recovered());
        assert!(ack_dec.requests_udp_demote());

        let ack_short = VideoFrameAck {
            acked_seq: 100,
            flags: VIDEO_ACK_FLAG_REQUEST_KEYFRAME
                | VIDEO_ACK_FLAG_UDP_LOSS_HINT
                | VIDEO_ACK_FLAG_DEMOTE_UDP,
            render_delay_ms: 0,
            ..Default::default()
        };
        let ack_short_dec =
            VideoFrameAck::decode(&ack_short.encode()).expect("decode 8-byte ack");
        assert!(ack_short_dec.requests_keyframe());
        assert!(ack_short_dec.has_udp_loss_hint());
        assert!(ack_short_dec.requests_udp_demote());
    }

    #[test]
    fn terminal_and_input_ack_wire_frames_roundtrip_exact_bytes() {
        let in_ack = InputAckPacket {
            action_seq: 1042,
            status: InputAckStatus::Acked,
            native_tenths_ms: 15,
        };
        assert_eq!(InputAckPacket::decode(&in_ack.encode()).unwrap(), in_ack);

        // Partial multi-byte UTF-8 sequence (2 of 3 bytes of '远') must pass untouched!
        let partial_utf8 = &[0x1b, b'[', b'3', b'2', b'm', 0xE8, 0xBF];
        let data_frame = encode_term_data(7, 128_000, partial_utf8);
        let (tnum, off, raw) = decode_term_data(&data_frame).unwrap();
        assert_eq!(tnum, 7);
        assert_eq!(off, 128_000);
        assert_eq!(raw, partial_utf8);

        let rsz = TermResizePacket {
            term_num: 7,
            cols: 132,
            rows: 42,
            pixel_width: 1056,
            pixel_height: 756,
        };
        assert_eq!(TermResizePacket::decode(&rsz.encode()).unwrap(), rsz);

        let tack = TermAckPacket {
            term_num: 7,
            consumed_offset: 262_144,
            window_bytes: DEFAULT_TERM_WINDOW_BYTES,
        };
        assert_eq!(TermAckPacket::decode(&tack.encode()).unwrap(), tack);

        let tsig = TermSignalPacket {
            term_num: 7,
            signal: TermSignalCode::from_name("SIGINT").unwrap(),
        };
        assert_eq!(TermSignalPacket::decode(&tsig.encode()).unwrap(), tsig);
    }

    #[test]
    fn tcp_tunnel_wire_frames_roundtrip_exact_bytes() {
        let payload = b"SSH-2.0-OpenSSH_9.6\r\n";
        let frame = encode_tunnel_data(42_001, payload);
        let (sid, body) = decode_tunnel_data(&frame).unwrap();
        assert_eq!(sid, 42_001);
        assert_eq!(body, payload);

        let ack = TunnelAckPacket {
            stream_id: 42_001,
            credit_bytes: DEFAULT_TUNNEL_WINDOW_BYTES,
        };
        assert_eq!(TunnelAckPacket::decode(&ack.encode()).unwrap(), ack);

        let eof_pkt = TunnelClosePacket::eof(42_001);
        let dec_eof = TunnelClosePacket::decode(&eof_pkt.encode()).unwrap();
        assert_eq!(dec_eof, eof_pkt);
        assert!(dec_eof.is_eof());
        assert!(!dec_eof.is_reset());

        let rst_pkt = TunnelClosePacket::reset(42_001);
        let dec_rst = TunnelClosePacket::decode(&rst_pkt.encode()).unwrap();
        assert_eq!(dec_rst, rst_pkt);
        assert!(dec_rst.is_reset());
    }

    #[test]
    fn ima_adpcm_stereo_audio_frame_roundtrip_and_silence_gate() {
        let mut enc = ImaAdpcmStereoEncoder::new(24_000);
        // Pure digital silence before any active audio returns None immediately (0 bps idle).
        let silence = vec![0i16; 480 * 2];
        assert!(enc.encode_frame(&silence).is_none());

        // 440Hz + 880Hz stereo test wave
        let mut pcm = Vec::with_capacity(480 * 2);
        for i in 0..480 {
            let t = i as f32 / 24_000.0;
            let l = ((t * 440.0 * core::f32::consts::TAU).sin() * 14_000.0) as i16;
            let r = ((t * 880.0 * core::f32::consts::TAU).cos() * 12_000.0) as i16;
            pcm.push(l);
            pcm.push(r);
        }
        let pkt = enc.encode_frame(&pcm).expect("non-silent frame must encode");
        assert_eq!(pkt[0], OP_AUDIO_FRAME);
        assert_eq!(pkt.len(), AUDIO_HEADER_LEN + 8 + 480);

        let (hdr, decoded) = decode_audio_frame_to_interleaved_i16(&pkt).expect("decode audio");
        assert_eq!(hdr.sample_rate_hz, 24_000);
        assert_eq!(hdr.channels, 2);
        assert_eq!(hdr.samples_per_channel, 480);
        assert_eq!(decoded.len(), pcm.len());

        let mse: f64 = pcm
            .iter()
            .zip(decoded.iter())
            .map(|(&a, &b)| {
                let d = f64::from(a) - f64::from(b);
                d * d
            })
            .sum::<f64>()
            / (pcm.len() as f64);
        assert!(mse.sqrt() < 950.0, "IMA-ADPCM stereo RMSE too high: {}", mse.sqrt());

        // OS mixer float-to-s16 dither (±12 LSB peak, avg <= 6) suppresses to None after 8 hangover frames (160ms).
        let dither: Vec<i16> = (0..(480 * 2))
            .map(|i| match i % 4 {
                0 => 12,
                1 => -12,
                _ => 0,
            })
            .collect();
        for _ in 0..8 {
            assert!(
                enc.encode_frame(&dither).is_some(),
                "hangover frame should encode smooth decay"
            );
        }
        assert!(
            enc.encode_frame(&dither).is_none(),
            "±12 LSB dither must gate to 0 bps after hangover"
        );
        assert!(
            enc.encode_frame(&silence).is_none(),
            "sustained silence stays gated at 0 bps"
        );

        // Quiet -45 dBFS speech (peak ~185) must open the gate and encode without clipping.
        let mut quiet_speech = Vec::with_capacity(480 * 2);
        for i in 0..480 {
            let t = i as f32 / 24_000.0;
            let s = ((t * 300.0 * core::f32::consts::TAU).sin() * 185.0) as i16;
            quiet_speech.push(s);
            quiet_speech.push(s);
        }
        let quiet_pkt = enc
            .encode_frame(&quiet_speech)
            .expect("quiet -45 dBFS speech must pass noise gate");
        let (_, quiet_dec) =
            decode_audio_frame_to_interleaved_i16(&quiet_pkt).expect("decode quiet speech");
        assert!(quiet_dec.iter().any(|&s| s.abs() > 0));
    }

    #[test]
    fn ima_adpcm_mono_uplink_roundtrip_dtx_and_header_validation() {
        let mut enc = ImaAdpcmMonoEncoder::new(16_000);
        let silence = vec![0i16; 320];
        let c1 = enc.encode_frame(&silence).expect("first comfort frame");
        let h1 = AudioUplinkHeader::decode(&c1).expect("decode comfort hdr");
        assert_ne!(h1.flags & AUDIO_UPLINK_FLAG_DTX, 0);
        assert!(enc.encode_frame(&silence).is_some());
        assert!(enc.encode_frame(&silence).is_none(), "DTX must suppress sustained silence");

        // Low-level noise below silence threshold also stays gated
        let noise = vec![12i16; 320];
        assert!(enc.encode_frame(&noise).is_none());

        // 440Hz mono speech test wave (20ms @ 16kHz = 320 samples).
        // Warm up 1 frame so the ADPCM step adapts from cold start (idx=0).
        let mut pcm = Vec::with_capacity(320);
        for i in 0..320 {
            let t = i as f32 / 16_000.0;
            pcm.push(((t * 440.0 * core::f32::consts::TAU).sin() * 14_000.0) as i16);
        }
        let _warmup = enc
            .encode_frame_with_flags(&pcm, AUDIO_UPLINK_FLAG_PTT)
            .expect("warmup voiced frame must encode");
        let pkt = enc
            .encode_frame_with_flags(&pcm, AUDIO_UPLINK_FLAG_PTT)
            .expect("voiced frame must encode");
        assert_eq!(pkt[0], OP_AUDIO_UPLINK_FRAME);
        assert_eq!(pkt.len(), AUDIO_UPLINK_HEADER_LEN + 4 + 160);

        let (hdr, decoded) =
            decode_audio_uplink_frame_to_mono_i16(&pkt).expect("decode mono uplink");
        assert_eq!(hdr.codec, AUDIO_CODEC_IMA_ADPCM_MONO);
        assert_eq!(hdr.channels, 1);
        assert_eq!(hdr.sample_rate_hz, 16_000);
        assert_eq!(hdr.samples_per_channel, 320);
        assert_ne!(hdr.flags & AUDIO_UPLINK_FLAG_PTT, 0);
        assert_eq!(hdr.flags & AUDIO_UPLINK_FLAG_DTX, 0);
        assert_eq!(decoded.len(), pcm.len());

        let mse: f64 = pcm
            .iter()
            .zip(decoded.iter())
            .map(|(&a, &b)| {
                let d = f64::from(a) - f64::from(b);
                d * d
            })
            .sum::<f64>()
            / (pcm.len() as f64);
        assert!(mse.sqrt() < 950.0, "IMA-ADPCM mono RMSE too high: {}", mse.sqrt());

        // Stereo channel count must be rejected for uplink frames
        let mut bad = pkt.clone();
        bad[2] = 2;
        assert!(AudioUplinkHeader::decode(&bad).is_err());
    }
}

#[cfg(test)]
mod wire_lock_flag_tests {
    use super::*;

    #[test]
    fn hid_key_preserves_5_byte_legacy_layout_and_roundtrips_6_byte_lock_flags() {
        let plain = KrpInputPacket::HidKey {
            usb_hid_usage: 0x04,
            pressed: true,
            modifiers: 0x02,
            lock_flags: 0,
        };
        let enc5 = plain.encode();
        assert_eq!(enc5.len(), 5, "zero lock_flags must stay 5 bytes");
        assert_eq!(KrpInputPacket::decode(&enc5).unwrap(), plain);

        let with_locks = KrpInputPacket::HidKey {
            usb_hid_usage: 0x04,
            pressed: true,
            modifiers: 0,
            lock_flags: HID_LOCK_FLAG_CAPS_SYNC | HID_LOCK_FLAG_CAPS_ON | HID_LOCK_FLAG_NUM_SYNC,
        };
        let enc6 = with_locks.encode();
        assert_eq!(enc6.len(), 6, "non-zero lock_flags must emit 6th byte");
        assert_eq!(KrpInputPacket::decode(&enc6).unwrap(), with_locks);
    }

    #[test]
    fn cursor_shape_sync_defaults_to_visible_default_arrow() {
        let def = CursorShapeSync::default();
        assert_eq!(def.shape, CursorShapeKind::Default);
        assert!(
            def.visible,
            "CursorShapeSync::default() must be visible so initial controller sync never hides the cursor"
        );
        assert_eq!((def.hot_x, def.hot_y), (0, 0));
        assert_eq!(def.shape.as_css_cursor(), "default");
        let raw = def.encode();
        assert_eq!(CursorShapeSync::decode(&raw).unwrap(), def);

        let prog = CursorShapeSync {
            shape: CursorShapeKind::Progress,
            visible: true,
            hot_x: 4,
            hot_y: 4,
        };
        assert_eq!(prog.shape as u8, 14);
        assert_eq!(prog.shape.as_css_cursor(), "progress");
        let prog_raw = prog.encode();
        assert_eq!(prog_raw[1], 14);
        assert_eq!(CursorShapeSync::decode(&prog_raw).unwrap(), prog);
    }

    #[test]
    fn cursor_shape_sync_relative_mode_hint_bit_roundtrips_within_7_bytes() {
        let base = CursorShapeSync {
            shape: CursorShapeKind::Crosshair,
            visible: false,
            hot_x: 16,
            hot_y: 12,
        };
        assert!(!base.relative_mode_hint());
        assert_eq!(base.hotspot_x(), 16);

        let hinted = base.with_relative_mode_hint(true);
        assert!(hinted.relative_mode_hint());
        assert_eq!(hinted.hotspot_x(), 16);
        assert_eq!(hinted.shape, CursorShapeKind::Crosshair);
        assert!(!hinted.visible);
        assert_eq!(hinted.hot_y, 12);

        let encoded = hinted.encode();
        assert_eq!(encoded.len(), CURSOR_SHAPE_LEN);
        assert_eq!(encoded.len(), 7);
        assert_ne!(encoded[4] & 0x80, 0);

        let decoded = CursorShapeSync::decode(&encoded).unwrap();
        assert_eq!(decoded, hinted);
        assert!(decoded.relative_mode_hint());
        assert_eq!(decoded.shape, CursorShapeKind::Crosshair);
        assert!(!decoded.visible);
        assert_eq!(decoded.hotspot_x(), 16);
        assert_eq!(decoded.hot_y, 12);

        let cleared = decoded.with_relative_mode_hint(false);
        assert!(!cleared.relative_mode_hint());
        assert_eq!(cleared.hotspot_x(), 16);
        assert_eq!(cleared, base);
    }

    #[test]
    fn wheel_scroll_preserves_10_byte_legacy_layout_and_roundtrips_11_byte_phase_flags() {
        let legacy = KrpInputPacket::WheelScroll {
            line_units: false,
            dx: 12.25,
            dy: -48.5,
            phase_flags: 0,
        };
        let enc10 = legacy.encode();
        assert_eq!(enc10.len(), 10, "zero phase_flags must stay 10 bytes");
        assert_eq!(KrpInputPacket::decode(&enc10).unwrap(), legacy);

        let flags = pack_wheel_phase_flags(WHEEL_PHASE_CHANGED, WHEEL_MOMENTUM_CONTINUE);
        assert_eq!(
            unpack_wheel_phase_flags(flags),
            (WHEEL_PHASE_CHANGED, WHEEL_MOMENTUM_CONTINUE)
        );
        let phased = KrpInputPacket::WheelScroll {
            line_units: false,
            dx: 0.0,
            dy: -6.5,
            phase_flags: flags,
        };
        let enc11 = phased.encode();
        assert_eq!(enc11.len(), 11, "non-zero phase_flags must emit 11th byte");
        assert_eq!(KrpInputPacket::decode(&enc11).unwrap(), phased);
    }

    #[test]
    fn trackpad_gesture_packet_roundtrips_all_kinds_and_phases() {
        let pinch = KrpInputPacket::TrackpadGesture {
            kind: TrackpadGestureKind::Magnify,
            phase: TrackpadGesturePhase::Changed,
            value: 0.085,
            aux_value: 0.0,
        };
        let enc = pinch.encode();
        assert_eq!(enc.len(), TRACKPAD_GESTURE_LEN);
        assert_eq!(KrpInputPacket::decode(&enc).unwrap(), pinch);

        let space = KrpInputPacket::TrackpadGesture {
            kind: TrackpadGestureKind::SwitchSpace,
            phase: TrackpadGesturePhase::None,
            value: -1.0,
            aux_value: 0.0,
        };
        assert_eq!(KrpInputPacket::decode(&space.encode()).unwrap(), space);
        assert_eq!(
            TrackpadGestureKind::from_str_name("mission_control"),
            Some(TrackpadGestureKind::MissionControl)
        );
        assert_eq!(
            TrackpadGesturePhase::from_str_name("began"),
            Some(TrackpadGesturePhase::Began)
        );
    }

    #[test]
    fn target_bind_packet_roundtrips_and_rejects_empty_oversized_or_invalid_utf8() {
        let bind = KrpInputPacket::TargetBind {
            target_id: "display-1".into(),
        };
        let enc = bind.encode();
        assert_eq!(enc[0], OP_INPUT_TARGET_BIND);
        assert_eq!(enc[1] as usize, "display-1".len());
        assert_eq!(&enc[2..], b"display-1");
        assert_eq!(KrpInputPacket::decode(&enc).unwrap(), bind);

        let max_bind = KrpInputPacket::TargetBind {
            target_id: "d".repeat(128),
        };
        assert_eq!(
            KrpInputPacket::decode(&max_bind.encode()).unwrap(),
            max_bind
        );

        // Empty (0 bytes), missing length header, >128 bytes, truncated body, and invalid UTF-8 must fail cleanly
        assert!(matches!(
            KrpInputPacket::decode(&[OP_INPUT_TARGET_BIND]),
            Err(KrpError::InvalidWirePacket(_))
        ));
        assert!(matches!(
            KrpInputPacket::decode(&[OP_INPUT_TARGET_BIND, 0]),
            Err(KrpError::InvalidWirePacket(_))
        ));
        let over_128 = KrpInputPacket::TargetBind {
            target_id: "x".repeat(129),
        };
        assert!(matches!(
            KrpInputPacket::decode(&over_128.encode()),
            Err(KrpError::InvalidWirePacket(_))
        ));
        assert!(matches!(
            KrpInputPacket::decode(&[OP_INPUT_TARGET_BIND, 5, b'a', b'b']),
            Err(KrpError::InvalidWirePacket(_))
        ));
        assert!(matches!(
            KrpInputPacket::decode(&[OP_INPUT_TARGET_BIND, 2, 0xff, 0xfe]),
            Err(KrpError::InvalidWirePacket(_))
        ));
    }

    #[test]
    fn binary_ext_envelope_and_forward_compat_tunnel_close_flags_roundtrip() {
        let ext_pkt = KrpBinaryExtPacket {
            flags: EXT_PACKET_FLAG_MUST_UNDERSTAND,
            ext_id: 0x0402,
            payload: vec![1, 2, 3, 4, 5],
        };
        let mut wire = ext_pkt.encode().expect("encode binary ext");
        // Trailing extension bytes beyond `payload_len` are safely ignored.
        wire.extend_from_slice(&[0xAA, 0xBB]);
        let decoded = KrpBinaryExtPacket::decode(&wire).expect("decode binary ext");
        assert_eq!(decoded, ext_pkt);
        assert!(decoded.must_understand());

        // TunnelClosePacket accepts future high flag bits when EOF or RST is set.
        let mut close_raw = TunnelClosePacket {
            stream_id: 77,
            flags: TUNNEL_CLOSE_FLAG_EOF,
        }
        .encode();
        close_raw[5] |= 0x80;
        let close_dec = TunnelClosePacket::decode(&close_raw).expect("forward-compat close flags");
        assert!(close_dec.is_eof());
        assert!(!close_dec.is_reset());
    }

    #[test]
    fn hybrid_video_prefix_tile_batch_and_cursor_bitmap_roundtrip() {
        let hdr = VideoFrameHeader {
            codec: VideoFrameCodec::H264AnnexB,
            keyframe: false,
            yuv444: false,
            source_id: 2,
            rotation_deg: 0,
            width: 1920,
            height: 1080,
            seq: 104,
            payload_len: 0,
        };
        let mask = [0xAAu8, 0x55, 0x0F, 0xF0];
        let prefix = HybridVideoPrefix {
            color_flags: HYBRID_COLOR_SPACE_BT709 | HYBRID_COLOR_FLAG_FULL_RANGE,
            grid_cols: 30,
            dirty_tile_bitmap: &mask,
        };
        let bitstream = [0x00, 0x00, 0x00, 0x01, 0x61, 0x88];
        let wire = hdr
            .encode_with_hybrid_prefix(&prefix, &bitstream)
            .expect("encode hybrid video frame");
        let (dec_hdr, dec_prefix, dec_bs) =
            VideoFrameHeader::decode_packet_with_hybrid(&wire).expect("decode hybrid video frame");
        assert_eq!(dec_hdr.seq, 104);
        assert_eq!(dec_hdr.source_id, 2);
        assert_eq!(dec_prefix, Some(prefix));
        assert_eq!(dec_bs, bitstream.as_slice());

        // Classic frame without VIDEO_FLAG_HYBRID_MASK decodes with None prefix.
        let classic = hdr.encode_with_payload(&bitstream);
        let (_, classic_prefix, classic_bs) =
            VideoFrameHeader::decode_packet_with_hybrid(&classic).expect("decode classic");
        assert!(classic_prefix.is_none());
        assert_eq!(classic_bs, bitstream.as_slice());

        // Truncated hybrid prefix fails cleanly.
        let mut trunc = wire[..VIDEO_HEADER_LEN + 2].to_vec();
        let trunc_len = (trunc.len() - VIDEO_HEADER_LEN) as u32;
        trunc[20..24].copy_from_slice(&trunc_len.to_le_bytes());
        assert!(VideoFrameHeader::decode_packet_with_hybrid(&trunc).is_err());

        // TilePatchBatch roundtrip through OP_EXT_ENVELOPE.
        let batch = TilePatchBatch {
            source_id: 2,
            ref_frame_seq: 104,
            canvas_w: 1920,
            canvas_h: 1080,
            move_rects: vec![MoveRectOp {
                src_x: 0,
                src_y: 64,
                width: 1920,
                height: 960,
                dst_x: 0,
                dst_y: 0,
            }],
            patches: vec![
                TilePatchItem {
                    grid_x: 3,
                    grid_y: 5,
                    payload: vec![0x01, 0x1E, 0x1E, 0x1E],
                },
                TilePatchItem {
                    grid_x: 29,
                    grid_y: 16,
                    payload: vec![0x00, 63, 55, 0xFF, 0x00, 0xAA],
                },
            ],
        };
        let ext_wire = batch.encode_ext_packet().expect("encode tile patch batch");
        let ext = KrpBinaryExtPacket::decode(&ext_wire).expect("decode ext envelope");
        assert_eq!(ext.ext_id, EXT_ID_GFX_TILE_PATCH_BATCH_V1);
        assert!(!ext.must_understand());
        assert_eq!(
            TilePatchBatch::decode_payload(&ext.payload).expect("decode tile batch"),
            batch
        );
        assert!(TilePatchBatch::decode_payload(&ext.payload[..10]).is_err());

        // GfxCursorBitmapPacket roundtrip + relative mode hint flag.
        let cur = GfxCursorBitmapPacket {
            source_id: 1,
            shape_hash: 0x0102_0304_0506_0708,
            hot_x: 12 | CURSOR_HOT_X_FLAG_RELATIVE_HINT,
            hot_y: 7,
            width: 32,
            height: 32,
            tile_payload: vec![0x04, 31, 31, 0, 0, 0, 0],
        };
        assert!(cur.relative_mode_hint());
        assert_eq!(cur.hotspot_x(), 12);
        let cur_wire = cur.encode_ext_packet().expect("encode cursor bitmap");
        let cur_ext = KrpBinaryExtPacket::decode(&cur_wire).expect("decode cursor ext");
        assert_eq!(cur_ext.ext_id, EXT_ID_GFX_CURSOR_BITMAP_V1);
        assert_eq!(
            GfxCursorBitmapPacket::decode_payload(&cur_ext.payload).expect("decode cursor"),
            cur
        );
        assert!(GfxCursorBitmapPacket::decode_payload(&cur_ext.payload[..8]).is_err());
    }

    #[test]
    fn keepalive_ping_pong_ext_envelope_roundtrip_and_optional_flag() {
        let ping = KeepalivePingFrame {
            sent_mono_ms: 0x0123_4567_89AB_CDEF,
        };
        let ping_wire = ping.encode_ext_packet();
        let ping_ext = KrpBinaryExtPacket::decode(&ping_wire).expect("decode ping ext");
        assert_eq!(ping_ext.ext_id, EXT_ID_KEEPALIVE_PING_V1);
        assert!(
            !ping_ext.must_understand(),
            "KeepalivePingFrame must be optional so legacy hosts safely ignore it"
        );
        assert_eq!(
            KeepalivePingFrame::decode_payload(&ping_ext.payload).expect("decode ping payload"),
            ping
        );
        assert!(KeepalivePingFrame::decode_payload(&ping_ext.payload[..7]).is_err());

        let pong = KeepalivePongFrame {
            sent_mono_ms: ping.sent_mono_ms,
        };
        let pong_wire = pong.encode_ext_packet();
        let pong_ext = KrpBinaryExtPacket::decode(&pong_wire).expect("decode pong ext");
        assert_eq!(pong_ext.ext_id, EXT_ID_KEEPALIVE_PONG_V1);
        assert!(!pong_ext.must_understand());
        assert_eq!(
            KeepalivePongFrame::decode_payload(&pong_ext.payload).expect("decode pong payload"),
            pong
        );
        assert!(KeepalivePongFrame::decode_payload(&pong_ext.payload[..4]).is_err());
    }
}
