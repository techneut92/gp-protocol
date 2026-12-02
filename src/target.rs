// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

use crate::secret::{Secret, SecretBytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ClientOs {
  Linux,
  Windows,
  Mac,
}

/// Where the SAML sign-in runs: prelogin `default-browser` -10 (portal) or 0
/// (gateway) for `Embedded`, 4 for `External`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SsoMode {
  Embedded,
  External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SamlMethod {
  Redirect,
  Post,
}

/// The client certificate, sent as data: the backend never opens a caller's path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ClientCertificate {
  /// `uri` carries no `pin-*` or `module-*` attribute; the PIN travels in `pin`.
  Pkcs11 { uri: String, pin: Option<Secret> },
  File {
    certificate: SecretBytes,
    key: Option<SecretBytes>,
    key_password: Option<Secret>,
  },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientProfile {
  pub os: ClientOs,
  /// `None`: the per-OS default.
  pub os_version: Option<String>,
  /// `None`: "PAN GlobalProtect".
  pub user_agent: Option<String>,
  pub client_version: Option<String>,
}

/// The server and how to reach it, shared by `ProbeRequest` and
/// `ConnectAuthRequest` so the probe and the connect cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
  pub server: String,
  pub as_gateway: bool,
  pub client_certificate: Option<ClientCertificate>,
  pub ignore_tls_errors: bool,
  pub profile: ClientProfile,
  pub sso: SsoMode,
}
