// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

/// One failure vocabulary for the backend, the GUI core and the SSO helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
  pub kind: FailureKind,
  /// English and redacted; for logs and diagnostics, not for the user.
  pub detail: String,
  /// The `host[:port]` the failure relates to.
  pub server: Option<String>,
  /// Set by the backend, with `TunnelFailed` or `AllGatewaysFailed`, when the
  /// native engine cannot serve a gateway: why, in English, for the GUI to show
  /// with its advice to choose openconnect. `None`: any other failure, or a
  /// backend from before gp-protocol 1.8.0.
  #[serde(default)]
  pub unsupported: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum FailureKind {
  ServerCertificate {
    reason: CertificateReason,
  },
  TlsHandshake,
  ClientCertificateRequired,
  ClientCertificateRejected,
  PinIncorrect,
  PinLocked,
  PinRejected,
  TokenRemoved,
  TokenError,
  Network,
  PortalRejected,
  GatewayRejected,
  SamlRejected {
    status: String,
  },
  MfaRejected,
  SavedSignInRejected,
  NoGateways,
  GatewayNotOffered {
    address: String,
  },
  AllGatewaysFailed {
    count: u32,
  },
  NonTunnelGateway,
  /// An unusable answer: an unknown SAML binding, bad XML.
  Protocol,
  /// The tunnel engine ended before the first `Connected`.
  TunnelFailed,
  RequestRejected {
    field: RejectedField,
  },
  Internal,
  // Produced by the GUI core or the SSO helper; gpservice never sends these.
  FileUnreadable {
    field: FileField,
  },
  SignInLoadFailed,
  SignInCrashed,
  SignInTimedOut,
  BackendStopped,
  NotAuthorized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CertificateReason {
  Untrusted,
  Expired,
  NotYetValid,
  HostnameMismatch,
  Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RejectedField {
  VpncScript,
  Pkcs11Uri,
  Certificate,
  Key,
}

/// A file the GUI core reads to send as data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileField {
  Certificate,
  Key,
}
