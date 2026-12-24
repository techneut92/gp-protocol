// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

use crate::failure::Failure;
use crate::secret::Secret;
use crate::state::Gateway;
use crate::target::{SamlMethod, Target};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRequest {
  pub target: Target,
}

/// A sign-in prompt in full. Unicast only, in `ProbeReply` and the
/// `PromptDetails` reply: the SAML request can name the user, so it never
/// enters a broadcast state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AuthPrompt {
  Saml {
    saml_request: String,
    saml_method: SamlMethod,
    supports_browser: bool,
  },
  Password {
    username_label: String,
    password_label: String,
  },
}

impl AuthPrompt {
  pub fn kind(&self) -> AuthPromptKind {
    match self {
      Self::Saml { .. } => AuthPromptKind::Saml,
      Self::Password { .. } => AuthPromptKind::Password,
    }
  }
}

/// What the broadcast `AuthRequired` state says about its prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuthPromptKind {
  Saml,
  Password,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ProbeReply {
  Prompt { prompt: AuthPrompt },
  Error { failure: Failure },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AuthCredential {
  Password {
    username: String,
    password: Secret,
  },
  Saml {
    username: String,
    prelogin_cookie: Option<Secret>,
    portal_userauthcookie: Option<Secret>,
    token: Option<Secret>,
  },
  SavedSignIn {
    sign_in: SavedSignIn,
  },
}

/// Portal cookies kept to sign in again without a prompt, bound to `host_id`
/// and `username`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSignIn {
  pub server: String,
  pub username: String,
  pub host_id: String,
  pub last_gateway: Gateway,
  pub user_auth_cookie: Secret,
  pub prelogon_user_auth_cookie: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum GatewayMode {
  Ask,
  Auto,
  Fixed { address: String },
}

/// The address family the tunnel engine uses to reach the gateway, or the proxy
/// if there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IpPreference {
  Auto,
  Ipv4,
  Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelEngine {
  /// Backends up to 1.8.0 have it. A later one runs its own engine for this too
  /// and says so in [`ConnectedInfo::advised_engine`](crate::ConnectedInfo::advised_engine).
  Openconnect,
  /// The backend's own engine.
  Native,
}

/// When the backend's own engine fetches new keys while the tunnel runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelRekey {
  /// At the interval the gateway gives: its `<timeout>` minus 60 seconds.
  Gateway,
  /// The gateway's `<lifetime>` minus 60 seconds.
  Lifetime,
  /// No timed rekey.
  Off,
  /// A fixed interval, whatever the gateway says. The backend takes 60 to
  /// 86400, and uses `Gateway` for any other value.
  Seconds(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelOptions {
  /// 0: the tunnel engine's default.
  pub mtu: u32,
  /// The tunnel engine's reconnect timeout; 0: its default.
  pub reconnect_timeout_secs: u32,
  /// 0: off.
  pub force_dpd_secs: u32,
  pub disable_ipv6: bool,
  pub no_dtls: bool,
  pub no_xmlpost: bool,
  pub local_hostname: Option<String>,
  /// Absolute path; must be in the backend's script allowlist.
  pub vpnc_script: Option<String>,
  pub dns_domains: Vec<String>,
  pub hip: bool,
  pub gateway_ip: IpPreference,
  pub auto_extend_session: bool,
  /// Set by the GUI when the user chose an engine, for a backend up to 1.8.0. A
  /// later one has only its own. `None`: the backend decides.
  #[serde(default)]
  pub engine: Option<TunnelEngine>,
  /// Set by the GUI when the user chose a policy. `None`: the one in the
  /// backend's configuration file, or else its default. Since 1.8.0 that is new
  /// keys only after ESP was lost.
  #[serde(default)]
  pub rekey: Option<TunnelRekey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectAuthRequest {
  pub target: Target,
  pub credential: AuthCredential,
  pub gateway: GatewayMode,
  pub remember_sign_in: bool,
  pub tunnel: TunnelOptions,
}

/// The answer to the prompt of the current state, named by its prompt id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PromptAnswer {
  /// Free text; empty is allowed.
  Mfa {
    response: Secret,
  },
  Gateway {
    address: String,
  },
  GatewayAuto,
  /// `Saml` or `Password`, for `AuthRequired`.
  Credential {
    credential: AuthCredential,
  },
  /// For `AuthRequired`: run the gateway prelogin again.
  RefreshPrelogin,
}
