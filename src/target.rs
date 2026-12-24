// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;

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
  /// One whose key is on a smart card, as Windows lists it. For a backend on Windows.
  SmartCard {
    /// The name of the key at the provider of Windows for smart cards.
    container: String,
    /// In DER: the certificate, then those that lead towards the root, which is
    /// left out.
    chain: Vec<SecretBytes>,
    pin: Option<Secret>,
  },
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

/// A proxy for the sign-in and the tunnel of an attempt. Only the native engine
/// connects through one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyOptions {
  /// `http://host:port` or `socks5://host:port`. Never holds a user name or
  /// password: they travel in the fields below, and the backend refuses a URL
  /// that has them.
  pub url: String,
  /// Set by the GUI for a proxy that asks for a sign-in. `None`: it asks for none.
  pub username: Option<String>,
  /// Set by the GUI together with `username`. `None`: there is no password.
  pub password: Option<Secret>,
}

/// Leaves out the user name, also one that ended up in `url` with its password.
impl fmt::Debug for ProxyOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let url = match self.url.rsplit_once('@') {
      Some((_, host)) => format!("<redacted>@{host}"),
      None => self.url.clone(),
    };
    f.debug_struct("ProxyOptions")
      .field("url", &url)
      .field("username", &self.username.as_ref().map(|_| "<redacted>"))
      .field("password", &self.password)
      .finish()
  }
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
  /// Set by the GUI when the user gave a proxy. `None`: the one in the
  /// backend's configuration file, if any.
  #[serde(default)]
  pub proxy: Option<ProxyOptions>,
}
