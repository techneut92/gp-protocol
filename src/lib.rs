// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `gp-protocol`: the versioned wire contract between the GP Client GUI and its
//! privileged backend (`gpservice`).
//!
//! The crate root holds wire protocol 6. [`v5`] holds protocol 5, the
//! gp-protocol 1.6.0 types, frozen, so one backend can serve both. [`pipe`]
//! holds the envelope of protocol 6 where a named pipe takes the place of D-Bus.
//!
//! ## Wire versioning
//! Each side advertises the range of protocol versions it speaks and calls
//! [`negotiate`] with the peer's range: the result is the highest common
//! version, or which side needs an update. The protocol version is independent
//! of any package release version.

/// Oldest protocol version the crate root's types speak.
pub const PROTOCOL_MIN: u32 = 6;

/// Newest protocol version the crate root's types speak.
pub const PROTOCOL_MAX: u32 = 6;

/// The outcome of [`negotiate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
  /// Both speak this version, the highest they share.
  Ok(u32),
  PeerTooOld,
  PeerTooNew,
}

/// The one negotiation rule: the highest version within both
/// `PROTOCOL_MIN..=PROTOCOL_MAX` and `peer_min..=peer_max`.
pub fn negotiate(peer_min: u32, peer_max: u32) -> Compat {
  let (lo, hi) = (PROTOCOL_MIN.max(peer_min), PROTOCOL_MAX.min(peer_max));
  if lo <= hi {
    Compat::Ok(hi)
  } else if peer_max < PROTOCOL_MIN {
    Compat::PeerTooOld
  } else {
    Compat::PeerTooNew
  }
}

mod auth;
mod connected;
mod failure;
pub mod features;
pub mod pipe;
mod secret;
mod session;
mod state;
mod target;

#[rustfmt::skip]
pub mod v5;

pub use auth::{
  AuthCredential, AuthPrompt, AuthPromptKind, ConnectAuthRequest, GatewayMode, IpPreference, ProbeReply, ProbeRequest,
  PromptAnswer, SavedSignIn, TunnelEngine, TunnelOptions, TunnelRekey,
};
pub use connected::{
  ConnectedInfo, SignInUse, SkipReason, SkippedGateway, TunnelAddress, TunnelConfiguration, TunnelStatistics,
  TunnelTransport,
};
pub use failure::{CertificateReason, Failure, FailureKind, FileField, RejectedField};
pub use secret::{Secret, SecretBytes, SecretTooLarge};
pub use session::{Extension, SessionInfo, SessionWarning};
pub use state::{AuthStep, DisconnectReason, Gateway, GatewayTry, ServiceState, VpnState};
pub use target::{ClientCertificate, ClientOs, ClientProfile, ProxyOptions, SamlMethod, SsoMode, Target};

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn feature_names_are_wire_format() {
    assert_eq!([features::TUNNEL_ENGINE, features::PROXY], ["tunnelEngine", "proxy"]);
  }

  #[test]
  fn negotiate_table() {
    let table = [
      ((5, 5), Compat::PeerTooOld),
      ((6, 6), Compat::Ok(6)),
      ((5, 6), Compat::Ok(6)),
      ((5, 7), Compat::Ok(6)),
      ((7, 8), Compat::PeerTooNew),
    ];
    for ((peer_min, peer_max), expected) in table {
      assert_eq!(negotiate(peer_min, peer_max), expected, "peer {peer_min}..={peer_max}");
    }
  }
}
