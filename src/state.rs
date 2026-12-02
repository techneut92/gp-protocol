// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

use crate::auth::AuthPromptKind;
use crate::connected::ConnectedInfo;
use crate::failure::Failure;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
  pub name: String,
  pub address: String,
}

/// The backend's state, broadcast on every change. Holds no secret and no
/// SAML request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceState {
  /// 0: no attempt since the service started.
  pub attempt: u64,
  pub state: VpnState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum VpnState {
  Disconnected {
    reason: DisconnectReason,
  },
  Authenticating {
    portal: String,
    step: AuthStep,
    gateway: Option<Gateway>,
    trying: Option<GatewayTry>,
  },
  MfaChallenge {
    prompt_id: u64,
    portal: String,
    gateway: Option<Gateway>,
    message: String,
  },
  GatewaySelect {
    prompt_id: u64,
    portal: String,
    preferred: String,
    gateways: Vec<Gateway>,
  },
  /// The prompt itself is read with `PromptDetails(prompt_id)`.
  AuthRequired {
    prompt_id: u64,
    portal: String,
    gateway: Gateway,
    prompt_kind: AuthPromptKind,
    rejected: bool,
  },
  Connecting {
    portal: String,
    gateway: Gateway,
    trying: Option<GatewayTry>,
  },
  Connected {
    info: Box<ConnectedInfo>,
  },
  Reconnecting {
    info: Box<ConnectedInfo>,
    retry: u32,
    /// Unix seconds.
    gives_up_at: u64,
  },
  /// `cancelling`: the attempt never reached `Connected`.
  Disconnecting {
    cancelling: bool,
  },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuthStep {
  Prelogin,
  PortalConfig,
  GatewayLogin,
  SavedSignIn,
}

/// The gateway being tried in automatic mode, 1-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayTry {
  pub index: u32,
  pub total: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum DisconnectReason {
  /// No attempt since the service started.
  Idle,
  /// `Disconnect` from the controller, a cancel included.
  User,
  /// `Disconnect` from another authorized caller.
  ExternalRequest,
  /// The controller left the bus.
  ControllerLost,
  /// The attempt never reached `Connected`.
  Failed {
    failure: Failure,
  },
  /// The tunnel was up and the reconnect budget is spent.
  Dropped {
    retries: u32,
    failure: Option<Failure>,
  },
  /// The gateway ended the session.
  SessionEnded {
    message: Option<String>,
  },
  SmartCardRemoved,
}
