// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The VPN state machine as seen over the wire.

use serde::{Deserialize, Serialize};
use specta::Type;

use crate::gateway::Gateway;
use crate::session::SessionInfo;

/// The backend's connection state, broadcast to clients on every change.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub enum VpnState {
  /// No tunnel. Carries *why* the last session ended so the GUI can explain an
  /// abnormal drop instead of silently returning to idle (GPS-2). A clean or
  /// user-initiated stop uses [`DisconnectReason::User`]. Wire-protocol v5
  /// changed this from a unit variant to a payload-carrying one.
  Disconnected(DisconnectReason),
  Connecting(Box<ConnectInfo>),
  Connected(Box<ConnectedInfo>),
  /// The tunnel dropped (resume from sleep, network change, DPD failure) and
  /// openconnect is re-establishing it with the existing cookie. Carries the
  /// last `ConnectedInfo` so the UI keeps showing the gateway/session details.
  /// Wire-protocol v2 addition.
  Reconnecting(Box<ConnectedInfo>),
  /// The gateway issued an interactive MFA / one-time-code challenge mid-connect
  /// (RSA SecurID, TOTP, SMS). The GUI prompts for the code and answers via the
  /// transport's `submit_mfa` method; the backend then resubmits the gateway
  /// login and continues. Wire-protocol v4 addition.
  MfaChallenge(Box<MfaChallengeInfo>),
  /// Portal mode returned more than one gateway and the client should choose.
  /// Same shape as `Connecting`: `gateway` is the region-preferred pick (the
  /// GUI pre-selects it), `gateways` the full portal list. The GUI answers via
  /// the transport's `select_gateway` method with the chosen gateway's address;
  /// the backend then logs into that gateway and continues. Wire-protocol v4
  /// addition.
  GatewaySelect(Box<ConnectInfo>),
  Disconnecting,
}

impl VpnState {
  /// The idle state after a clean or user-initiated stop.
  pub fn disconnected() -> Self {
    VpnState::Disconnected(DisconnectReason::User)
  }

  /// Short human label for the current state (used by the GUI tray/status).
  pub fn label(&self) -> &'static str {
    match self {
      VpnState::Disconnected(_) => "Disconnected",
      VpnState::Connecting(_) => "Connecting…",
      VpnState::Connected(_) => "Connected",
      VpnState::Reconnecting(_) => "Reconnecting…",
      VpnState::MfaChallenge(_) => "Verification required…",
      VpnState::GatewaySelect(_) => "Choose a gateway…",
      VpnState::Disconnecting => "Disconnecting…",
    }
  }
}

/// Why the tunnel is in [`VpnState::Disconnected`]. Lets the GUI explain an
/// abnormal drop instead of silently returning to idle (GPS-2). Wire-protocol
/// v5 addition; serialized as a lower-camelCase string (e.g. `"user"`,
/// `"smartCardUnavailable"`).
#[derive(Debug, Serialize, Deserialize, Type, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum DisconnectReason {
  /// A clean, user-initiated, or otherwise unclassified stop — the default and
  /// the overwhelmingly common case. The GUI shows no error for this.
  #[default]
  User,
  /// The smart card / PKCS#11 token was removed or became unreadable while the
  /// tunnel was up, so the session could not be maintained (typically the
  /// portal logs the session out at the next hourly HIP recheck, which fails
  /// the client-certificate lookup). The GUI prompts the user to re-insert the
  /// card and reconnect. GPS-2.
  SmartCardUnavailable,
}

/// An interactive MFA/token challenge the gateway issued mid-connect. Only the
/// prompt is sent to the GUI; the backend keeps the internal challenge token it
/// needs to resubmit the login.
#[derive(Debug, Deserialize, Serialize, Type, Clone)]
pub struct MfaChallengeInfo {
  /// The gateway/IdP prompt, e.g. "Enter your RSA passcode".
  message: String,
}

impl MfaChallengeInfo {
  pub fn new(message: impl Into<String>) -> Self {
    Self { message: message.into() }
  }

  pub fn message(&self) -> &str {
    &self.message
  }
}

/// What a connection attempt is aimed at: the portal, the selected gateway,
/// and the alternatives the portal offered.
#[derive(Debug, Deserialize, Serialize, Type, Clone)]
pub struct ConnectInfo {
  portal: String,
  gateway: Gateway,
  gateways: Vec<Gateway>,
}

impl ConnectInfo {
  pub fn new(portal: String, gateway: Gateway, gateways: Vec<Gateway>) -> Self {
    Self {
      portal,
      gateway,
      gateways,
    }
  }

  pub fn portal(&self) -> &str {
    &self.portal
  }

  pub fn gateway(&self) -> &Gateway {
    &self.gateway
  }

  /// Every gateway the portal offered (empty in direct-gateway mode).
  pub fn gateways(&self) -> &[Gateway] {
    &self.gateways
  }
}

/// Everything known about an established tunnel: what we connected to, the
/// session's lifetime metadata, and the tunnel facts openconnect reported.
#[derive(Debug, Deserialize, Serialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedInfo {
  info: Box<ConnectInfo>,
  session_info: Option<SessionInfo>,
  /// Tunnel interface name (e.g. `tun0`), reported by openconnect once the tun
  /// device is up.
  #[serde(skip_serializing_if = "Option::is_none", default)]
  tun_iface: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none", default)]
  ipv4: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none", default)]
  ipv6: Option<String>,
}

impl ConnectedInfo {
  pub fn new(info: ConnectInfo, session_info: Option<SessionInfo>) -> Self {
    Self {
      info: Box::new(info),
      session_info,
      tun_iface: None,
      ipv4: None,
      ipv6: None,
    }
  }

  /// Attach the tunnel facts captured from openconnect.
  pub fn with_tunnel(mut self, tun_iface: Option<String>, ipv4: Option<String>, ipv6: Option<String>) -> Self {
    self.tun_iface = tun_iface;
    self.ipv4 = ipv4;
    self.ipv6 = ipv6;
    self
  }

  pub fn info(&self) -> &ConnectInfo {
    &self.info
  }

  pub fn session_info(&self) -> Option<&SessionInfo> {
    self.session_info.as_ref()
  }

  pub fn tun_iface(&self) -> Option<&str> {
    self.tun_iface.as_deref()
  }

  pub fn ipv4(&self) -> Option<&str> {
    self.ipv4.as_deref()
  }

  pub fn ipv6(&self) -> Option<&str> {
    self.ipv6.as_deref()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn connected_state_serializes_session_info() {
    let gateway = Gateway::new("vpn".to_string(), "vpn.example.com".to_string());
    let connect_info = ConnectInfo::new("portal.example.com".to_string(), gateway.clone(), vec![gateway]);
    let session_info = SessionInfo {
      lifetime_secs: Some(43_200),
      allow_extend_session: true,
      ..Default::default()
    };

    let value = serde_json::to_value(VpnState::Connected(Box::new(ConnectedInfo::new(
      connect_info,
      Some(session_info),
    ))))
    .unwrap();

    assert_eq!(value["connected"]["sessionInfo"]["lifetimeSecs"], 43_200);
    assert_eq!(value["connected"]["sessionInfo"]["allowExtendSession"], true);
  }

  #[test]
  fn disconnected_serializes_reason_as_camelcase_payload() {
    // v5 wire shape: an externally-tagged payload, not the old bare "disconnected".
    let user = serde_json::to_value(VpnState::disconnected()).unwrap();
    assert_eq!(user, serde_json::json!({ "disconnected": "user" }));

    let card = serde_json::to_value(VpnState::Disconnected(DisconnectReason::SmartCardUnavailable)).unwrap();
    assert_eq!(card, serde_json::json!({ "disconnected": "smartCardUnavailable" }));
  }

  #[test]
  fn disconnect_reason_round_trips() {
    for reason in [DisconnectReason::User, DisconnectReason::SmartCardUnavailable] {
      let state = VpnState::Disconnected(reason);
      let json = serde_json::to_string(&state).unwrap();
      let back: VpnState = serde_json::from_str(&json).unwrap();
      assert!(matches!(back, VpnState::Disconnected(r) if r == reason));
    }
  }

  #[test]
  fn disconnect_reason_defaults_to_user() {
    assert_eq!(DisconnectReason::default(), DisconnectReason::User);
  }
}
