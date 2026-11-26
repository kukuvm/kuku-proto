//! Shared wire contracts for `KuKu Cloud` (Account, 7-day `DeviceMeshLease`, WSS Signaling,
//! Rate-Limited Relay, Release Catalog, and Release Catalog).
//!
//! Shared identically between `crates/kuku-remote`, `apps/kuku-remote`, `apps/kukuvm`, and
//! `services/KuKu Cloud` (`docs/08` §8 & `docs/09`).

use serde::{Deserialize, Serialize};

use crate::{AndroidApkFlavor, EntitlementPolicy, RemoteNodeKind, RemoteTargetSummary};

pub const CLOUD_DEFAULT_HTTP_PORT: u16 = 17680;
pub const CLOUD_LEASE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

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
    /// Returns true if the lease has not expired at `now_ms`.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms >= self.issued_at_ms && now_ms < self.expires_at_ms && !self.signature_hex.is_empty()
    }

    /// Canonical deterministic signing payload verified by `KuKu Cloud` and mesh peers.
    pub fn canonical_signing_payload(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}",
            self.lease_id,
            self.user_id,
            self.device_id,
            self.public_key_hex,
            self.policy.plan_id,
            self.issued_at_ms,
            self.expires_at_ms
        )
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
pub struct CloudLoginResponse {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub access_token: String,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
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
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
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
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySessionRequest {
    pub target_device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySessionTicket {
    pub session_id: String,
    pub target_device_id: String,
    pub relay_ws_url: String,
    pub controller_token: String,
    pub host_token: String,
    pub policy: EntitlementPolicy,
    pub created_at_ms: u64,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudPolicyRefreshResponse {
    pub user_id: String,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
}

/// Persistent WebSocket envelope on `KuKu Cloud` `/v1/signal` (`docs/08` §3 & `docs/09` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum SignalEnvelope {
    RegisterDevice {
        access_token: String,
        registration: MeshDeviceRegistration,
    },
    Registered {
        device_id: String,
        policy: EntitlementPolicy,
        nodes: Vec<MeshNodeSummary>,
    },
    Heartbeat {
        device_id: String,
        targets: Vec<RemoteTargetSummary>,
    },
    DirectorySnapshot {
        nodes: Vec<MeshNodeSummary>,
    },
    RelayOpen {
        session_id: String,
        host_device_id: String,
        relay_ws_url: String,
        host_token: String,
        policy: EntitlementPolicy,
    },
    PolicyUpdated {
        policy: EntitlementPolicy,
    },
    Error {
        code: String,
        message: String,
    },
}
