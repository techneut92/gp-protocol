// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::de::value::{Error, StringDeserializer};
use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer, Serialize};

use crate::auth::TunnelEngine;
use crate::session::SessionInfo;
use crate::state::Gateway;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedInfo {
  pub portal: String,
  pub gateway: Gateway,
  pub gateways: Vec<Gateway>,
  /// Unix milliseconds of the first establishment, kept through reconnects.
  pub established_at: u64,
  pub session: Option<SessionInfo>,
  pub tunnel: TunnelConfiguration,
  pub transport: TunnelTransport,
  pub skipped: Vec<SkippedGateway>,
  pub sign_in: SignInUse,
  /// Set by the backend: the engine that carries the tunnel. `None`: a backend
  /// from before gp-protocol 1.8.0, which does not say, or an engine that this
  /// version does not know.
  #[serde(default, deserialize_with = "known_engine")]
  pub engine: Option<TunnelEngine>,
  /// Set by the backend: the engine it advises to choose instead of `engine`,
  /// which it is going to drop. `None`: no advice, also where a choice of the
  /// client would change nothing, or an engine that this version does not know.
  #[serde(default, deserialize_with = "known_engine")]
  pub advised_engine: Option<TunnelEngine>,
}

/// The name of an engine from a later version is `None`, so that the state
/// around it stays readable.
fn known_engine<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<TunnelEngine>, D::Error> {
  let name = Option::<String>::deserialize(deserializer)?;
  Ok(name.and_then(|name| {
    let name: StringDeserializer<Error> = name.into_deserializer();
    TunnelEngine::deserialize(name).ok()
  }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelTransport {
  Negotiating,
  Esp,
  Tls,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelAddress {
  pub address: String,
  pub prefix_length: u8,
}

/// The tunnel as configured. At most [`TunnelConfiguration::MAX_JSON_LEN`]
/// bytes serialized: route lists are cut first and `truncated` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelConfiguration {
  pub interface: String,
  pub ipv4: Option<TunnelAddress>,
  pub ipv6: Option<TunnelAddress>,
  /// The gateway address actually used, or the proxy's if there is one.
  pub gateway_ip: String,
  pub dns: Vec<String>,
  pub search_domains: Vec<String>,
  /// The scoped DNS domains applied.
  pub split_dns: Vec<String>,
  /// CIDR.
  pub included_routes: Vec<String>,
  pub excluded_routes: Vec<String>,
  pub mtu: u32,
  pub truncated: bool,
}

impl TunnelConfiguration {
  pub const MAX_JSON_LEN: usize = 16 * 1024;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedGateway {
  pub gateway: Gateway,
  pub reason: SkipReason,
  /// Set by the backend, with `TunnelFailed`, when the native engine cannot
  /// serve this gateway: why, as in [`Failure::unsupported`]. `None`: the
  /// gateway was skipped for another reason, or the backend is from before
  /// gp-protocol 1.8.0.
  ///
  /// [`Failure::unsupported`]: crate::Failure::unsupported
  #[serde(default)]
  pub unsupported: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SkipReason {
  Rejected,
  Unreachable,
  TunnelFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignInUse {
  Interactive,
  Saved,
  /// `TakeIssuedSignIn` holds the portal cookies of this sign-in.
  Issued,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatistics {
  pub rx_bytes: u64,
  pub tx_bytes: u64,
  pub rx_packets: u64,
  pub tx_packets: u64,
  pub age_ms: u64,
}
