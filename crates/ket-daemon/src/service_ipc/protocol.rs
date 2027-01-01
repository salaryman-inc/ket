//! Typed protocol version range and capability negotiation for per-user service IPC.

use crate::{WorkspaceError, WorkspaceResult};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt;

/// Current canonical per-user service IPC protocol version.
pub const SERVICE_IPC_PROTOCOL_V1: u32 = 1;

/// Minimum protocol version supported by this build.
pub const SERVICE_IPC_MIN_VERSION: u32 = SERVICE_IPC_PROTOCOL_V1;

/// Maximum protocol version supported by this build.
pub const SERVICE_IPC_MAX_VERSION: u32 = SERVICE_IPC_PROTOCOL_V1;

/// Inclusive `[min, max]` protocol version range advertised during handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolVersionRange {
    /// Lowest protocol version supported by this peer (`>= 1`).
    pub min: u32,
    /// Highest protocol version supported by this peer (`>= min`).
    pub max: u32,
}

impl ProtocolVersionRange {
    /// Construct a validated inclusive protocol version range.
    pub fn new(min: u32, max: u32) -> WorkspaceResult<Self> {
        let range = Self { min, max };
        range.validate()?;
        Ok(range)
    }

    /// Default version range supported by this Ket build.
    pub const fn current() -> Self {
        Self {
            min: SERVICE_IPC_MIN_VERSION,
            max: SERVICE_IPC_MAX_VERSION,
        }
    }

    /// Verify that the range is non-empty and positive.
    pub fn validate(self) -> WorkspaceResult<()> {
        if self.min == 0 || self.min > self.max {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Invalid IPC protocol version range [{}..={}]",
                self.min, self.max
            ))
            .with_details(json!({
                "kind": "invalid_protocol_range",
                "min": self.min,
                "max": self.max,
            })));
        }
        Ok(())
    }

    /// Return `true` when `version` lies within `[self.min, self.max]`.
    pub const fn contains(self, version: u32) -> bool {
        version >= self.min && version <= self.max
    }

    /// Compute the highest mutually supported protocol version, if the ranges overlap.
    pub const fn intersect_highest(self, other: Self) -> Option<u32> {
        let low = if self.min > other.min {
            self.min
        } else {
            other.min
        };
        let high = if self.max < other.max {
            self.max
        } else {
            other.max
        };
        if low <= high && low > 0 {
            Some(high)
        } else {
            None
        }
    }
}

impl fmt::Display for ProtocolVersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min == self.max {
            write!(f, "v{}", self.min)
        } else {
            write!(f, "v{}..=v{}", self.min, self.max)
        }
    }
}

/// Typed capability identifiers negotiated between local clients and the per-user service.
///
/// Unknown future capability names round-trip via [`ServiceCapability::Custom`] so rolling
/// `#409` upgrades can negotiate optional features gracefully while failing closed on
/// unsupported required capabilities.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceCapability {
    /// Single per-user loopback endpoint multiplexing multiple canonical stores.
    StoreMultiplexing,
    /// Mutual HMAC-SHA256 + ML-DSA-87 handshake and per-request session authentication.
    MutualAuth,
    /// Independent per-agent short-lived certificate and proof-of-possession checks.
    AgentCertPop,
    /// Durable request IDs and commit-journal-backed reconciliation receipts.
    DurableReceipts,
    /// Store-, epoch-, and actor-bound resumable subscription cursors.
    CursorSubscriptions,
    /// Monotonic epoch fencing across enable, disable, restart, and upgrade handoffs.
    HandoffFencing,
    /// Strict preservation of client-side private keys and signing boundaries.
    ClientSideSigning,
    /// Graceful drain signaling and bounded reconnect coordination during `#409` upgrades.
    UpgradeDrain,
    /// Authenticated bounded blocking delivery on `POST /v1/subscriptions/resume` (`#521`).
    BlockingSubscriptionDelivery,
    /// Forward-compatible custom or future capability tag.
    Custom(String),
}

impl ServiceCapability {
    /// Return the canonical wire identifier for this capability.
    pub const fn as_str(&self) -> &str {
        match self {
            Self::StoreMultiplexing => "store_multiplexing",
            Self::MutualAuth => "mutual_auth",
            Self::AgentCertPop => "agent_cert_pop",
            Self::DurableReceipts => "durable_receipts",
            Self::CursorSubscriptions => "cursor_subscriptions",
            Self::HandoffFencing => "handoff_fencing",
            Self::ClientSideSigning => "client_side_signing",
            Self::UpgradeDrain => "upgrade_drain",
            Self::BlockingSubscriptionDelivery => "blocking_subscription_delivery",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// Parse a wire capability identifier into a [`ServiceCapability`].
    pub fn parse(raw: &str) -> WorkspaceResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Invalid IPC capability identifier '{raw}'"
            )));
        }
        Ok(match trimmed {
            "store_multiplexing" => Self::StoreMultiplexing,
            "mutual_auth" => Self::MutualAuth,
            "agent_cert_pop" => Self::AgentCertPop,
            "durable_receipts" => Self::DurableReceipts,
            "cursor_subscriptions" => Self::CursorSubscriptions,
            "handoff_fencing" => Self::HandoffFencing,
            "client_side_signing" => Self::ClientSideSigning,
            "upgrade_drain" => Self::UpgradeDrain,
            "blocking_subscription_delivery" => Self::BlockingSubscriptionDelivery,
            other => Self::Custom(other.to_owned()),
        })
    }

    /// Default core capabilities required by every v1 per-user service session.
    pub fn core_v1_set() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::StoreMultiplexing,
            Self::MutualAuth,
            Self::AgentCertPop,
            Self::DurableReceipts,
            Self::CursorSubscriptions,
            Self::HandoffFencing,
            Self::ClientSideSigning,
        ])
    }

    /// Full capability set advertised by this build.
    pub fn all_supported_v1() -> BTreeSet<Self> {
        let mut caps = Self::core_v1_set();
        caps.insert(Self::UpgradeDrain);
        caps.insert(Self::BlockingSubscriptionDelivery);
        caps
    }
}

impl fmt::Display for ServiceCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ServiceCapability {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ServiceCapability {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Version range and capability advertisement sent by a client or service during handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NegotiationOffer {
    /// Supported inclusive protocol version range.
    pub protocol_range: ProtocolVersionRange,
    /// Capabilities that MUST be supported by the peer for negotiation to succeed.
    #[serde(default)]
    pub required_capabilities: BTreeSet<ServiceCapability>,
    /// Optional capabilities enabled when supported by both peers.
    #[serde(default)]
    pub optional_capabilities: BTreeSet<ServiceCapability>,
    /// Human-readable Ket distribution version string (for example `"0.2.0"`).
    pub software_version: String,
}

impl NegotiationOffer {
    /// Construct the default v1 offer for the current Ket package version.
    pub fn default_v1() -> Self {
        Self {
            protocol_range: ProtocolVersionRange::current(),
            required_capabilities: ServiceCapability::core_v1_set(),
            optional_capabilities: BTreeSet::from([
                ServiceCapability::UpgradeDrain,
                ServiceCapability::BlockingSubscriptionDelivery,
            ]),
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    /// Return the union of required and optional capabilities offered by this peer.
    pub fn all_capabilities(&self) -> BTreeSet<ServiceCapability> {
        self.required_capabilities
            .union(&self.optional_capabilities)
            .cloned()
            .collect()
    }

    /// Validate structural invariants on the offer.
    pub fn validate(&self) -> WorkspaceResult<()> {
        self.protocol_range.validate()?;
        let version = self.software_version.trim();
        if version.is_empty() || version.len() > 64 || version.chars().any(char::is_control) {
            return Err(WorkspaceError::invalid_invocation(
                "Negotiation offer softwareVersion must be 1..=64 printable characters",
            ));
        }
        Ok(())
    }
}

/// Mutually agreed protocol version and capability set produced by a successful handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NegotiatedContract {
    /// Highest mutually supported protocol version selected for the session.
    pub protocol_version: u32,
    /// Intersection of capabilities supported by both peers.
    pub capabilities: BTreeSet<ServiceCapability>,
    /// Software version reported by the client.
    pub client_software_version: String,
    /// Software version reported by the service.
    pub service_software_version: String,
}

impl NegotiatedContract {
    /// Return `true` when `capability` was negotiated for this session.
    pub fn supports(&self, capability: &ServiceCapability) -> bool {
        self.capabilities.contains(capability)
    }

    /// Verify that a service-returned [`NegotiatedContract`] honors the client's original offer.
    pub fn verify_against_client_offer(&self, client: &NegotiationOffer) -> WorkspaceResult<()> {
        client.validate()?;
        if !client.protocol_range.contains(self.protocol_version) {
            return Err(WorkspaceError::service_unavailable(format!(
                "Service returned out-of-range protocol version v{} (client supports {})",
                self.protocol_version, client.protocol_range
            ))
            .with_next_step(
                "Ensure the `ket` CLI and `ket-daemon` come from the same Ket installation.",
            )
            .with_details(json!({
                "kind": "protocol_version_mismatch",
                "negotiatedVersion": self.protocol_version,
                "clientRange": client.protocol_range,
                "serviceSoftwareVersion": self.service_software_version,
            })));
        }
        let missing: Vec<String> = client
            .required_capabilities
            .iter()
            .filter(|cap| !self.capabilities.contains(*cap))
            .map(ToString::to_string)
            .collect();
        if !missing.is_empty() {
            return Err(WorkspaceError::service_unavailable(format!(
                "Service omitted required IPC capabilities: {}",
                missing.join(", ")
            ))
            .with_next_step(
                "Restart or upgrade `ket-daemon` (`ket service restart`), or disable the service (`ket service disable`).",
            )
            .with_details(json!({
                "kind": "capability_mismatch",
                "missingCapabilities": missing,
                "serviceSoftwareVersion": self.service_software_version,
            })));
        }
        Ok(())
    }
}

/// Structured mismatch produced when protocol version or capability negotiation fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NegotiationMismatch {
    /// Client and service protocol version ranges do not overlap.
    IncompatibleVersionRange {
        #[serde(rename = "clientRange")]
        client_range: ProtocolVersionRange,
        #[serde(rename = "serviceRange")]
        service_range: ProtocolVersionRange,
        #[serde(rename = "clientSoftwareVersion")]
        client_software_version: String,
        #[serde(rename = "serviceSoftwareVersion")]
        service_software_version: String,
    },
    /// One or both peers lacked capabilities marked required by the other.
    MissingRequiredCapabilities {
        #[serde(rename = "missingOnService")]
        missing_on_service: Vec<ServiceCapability>,
        #[serde(rename = "missingOnClient")]
        missing_on_client: Vec<ServiceCapability>,
        #[serde(rename = "clientSoftwareVersion")]
        client_software_version: String,
        #[serde(rename = "serviceSoftwareVersion")]
        service_software_version: String,
    },
}

impl NegotiationMismatch {
    /// Convert this explicit mismatch into an actionable typed [`WorkspaceError`].
    pub fn into_workspace_error(self) -> WorkspaceError {
        match &self {
            Self::IncompatibleVersionRange {
                client_range,
                service_range,
                client_software_version,
                service_software_version,
            } => WorkspaceError::service_unavailable(format!(
                "Incompatible service IPC protocol versions: client {client_software_version} supports {client_range}, service {service_software_version} supports {service_range}"
            ))
            .with_next_step("Run `ket service restart` after upgrading Ket so client and service versions match.")
            .with_next_step("Run `ket service status` to inspect installed versions, or `ket service disable` to return to standalone mode.")
            .with_details(serde_json::to_value(&self).unwrap_or_else(|_| json!({}))),
            Self::MissingRequiredCapabilities {
                missing_on_service,
                missing_on_client,
                client_software_version,
                service_software_version,
            } => {
                let mut parts = Vec::new();
                if !missing_on_service.is_empty() {
                    let list: Vec<&str> = missing_on_service.iter().map(ServiceCapability::as_str).collect();
                    parts.push(format!(
                        "service {service_software_version} lacks required capabilities [{}]",
                        list.join(", ")
                    ));
                }
                if !missing_on_client.is_empty() {
                    let list: Vec<&str> = missing_on_client.iter().map(ServiceCapability::as_str).collect();
                    parts.push(format!(
                        "client {client_software_version} lacks required capabilities [{}]",
                        list.join(", ")
                    ));
                }
                WorkspaceError::service_unavailable(format!(
                    "Incompatible service IPC capabilities: {}",
                    parts.join("; ")
                ))
                .with_next_step("Align `ket` CLI and `ket-daemon` versions and run `ket service restart`.")
                .with_next_step("Run `ket service disable` to return to standalone execution without falling back silently.")
                .with_details(serde_json::to_value(&self).unwrap_or_else(|_| json!({})))
            }
        }
    }
}

/// Negotiate the highest common protocol version and capability intersection between a client and service.
pub fn negotiate_contract(
    client: &NegotiationOffer,
    service: &NegotiationOffer,
) -> WorkspaceResult<NegotiatedContract> {
    client.validate()?;
    service.validate()?;

    let Some(protocol_version) = client
        .protocol_range
        .intersect_highest(service.protocol_range)
    else {
        return Err(NegotiationMismatch::IncompatibleVersionRange {
            client_range: client.protocol_range,
            service_range: service.protocol_range,
            client_software_version: client.software_version.clone(),
            service_software_version: service.software_version.clone(),
        }
        .into_workspace_error());
    };

    let client_all = client.all_capabilities();
    let service_all = service.all_capabilities();

    let missing_on_service: Vec<ServiceCapability> = client
        .required_capabilities
        .difference(&service_all)
        .cloned()
        .collect();
    let missing_on_client: Vec<ServiceCapability> = service
        .required_capabilities
        .difference(&client_all)
        .cloned()
        .collect();

    if !missing_on_service.is_empty() || !missing_on_client.is_empty() {
        return Err(NegotiationMismatch::MissingRequiredCapabilities {
            missing_on_service,
            missing_on_client,
            client_software_version: client.software_version.clone(),
            service_software_version: service.software_version.clone(),
        }
        .into_workspace_error());
    }

    let capabilities = client_all.intersection(&service_all).cloned().collect();
    Ok(NegotiatedContract {
        protocol_version,
        capabilities,
        client_software_version: client.software_version.clone(),
        service_software_version: service.software_version.clone(),
    })
}
