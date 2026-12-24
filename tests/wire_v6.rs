//! Protocol 6 wire guard. `wire_v6.snapshot` holds one value per type and
//! variant. An intentional change regenerates it:
//! `UPDATE_WIRE_SNAPSHOT=1 cargo test --test wire_v6`.

use std::collections::HashSet;
use std::fmt::Debug;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use gp_protocol::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

const PIN: &str = "S3cr3t-PIN-4711";
const PASSWORD: &str = "hunter2-pw";
const COOKIE: &str = "cookie-ABCDEF";
const PROXY_PASSWORD: &str = "pr0xy-pw-0815";
const CERTIFICATE: &[u8] = b"certificate:cookie-ABCDEF";
const KEY: &[u8] = b"key:S3cr3t-PIN-4711";
const SAML_REQUEST: &str = "SAMLRequest=SAML-REQUEST-SENTINEL";
const PORTAL: &str = "vpn.example.com";
const UNSUPPORTED: &str = "no common TLS version";

/// The samples of an enum, checked to hold every variant: the `match` stops
/// compiling when a variant is added, and a pattern without a sample fails.
macro_rules! every_variant {
  ($ty:ty, [$($pat:pat),+ $(,)?], $values:expr) => {{
    let values: Vec<$ty> = $values;
    for value in &values {
      let ($($pat)|+) = value;
    }
    $(assert!(
      values.iter().any(|value| matches!(value, $pat)),
      "no {} sample for {}",
      stringify!($ty),
      stringify!($pat)
    );)+
    values
  }};
}

struct Sample {
  name: String,
  json: String,
  debug: String,
  round_trips: bool,
}

fn sample<T: Serialize + DeserializeOwned + Debug + PartialEq>(name: impl Into<String>, value: &T) -> Sample {
  let json = serde_json::to_string_pretty(value).expect("serialize");
  let round_trips = serde_json::from_str::<T>(&json).is_ok_and(|back| back == *value);
  Sample {
    name: name.into(),
    json,
    debug: format!("{value:?}"),
    round_trips,
  }
}

fn variant_name<T: Debug>(value: &T) -> String {
  let debug = format!("{value:?}");
  debug
    .split(|c: char| !c.is_alphanumeric())
    .next()
    .unwrap_or_default()
    .to_string()
}

fn variants<T: Serialize + DeserializeOwned + Debug + PartialEq>(ty: &str, values: Vec<T>) -> Vec<Sample> {
  values
    .iter()
    .map(|value| sample(format!("{ty}::{}", variant_name(value)), value))
    .collect()
}

fn gateway(index: u32) -> Gateway {
  let name = ["EU-West", "US-East"][(index as usize - 1) % 2];
  Gateway {
    name: name.to_string(),
    address: format!("gw{index}.example.com"),
  }
}

fn failure(kind: FailureKind, detail: &str) -> Failure {
  Failure {
    kind,
    detail: detail.to_string(),
    server: Some(PORTAL.to_string()),
    unsupported: None,
  }
}

fn pkcs11() -> ClientCertificate {
  ClientCertificate::Pkcs11 {
    uri: "pkcs11:token=PIV%20Card;id=%03".to_string(),
    pin: Some(Secret::new(PIN)),
  }
}

fn smart_card() -> ClientCertificate {
  ClientCertificate::SmartCard {
    container: "card-key-1".to_string(),
    chain: vec![SecretBytes::new(CERTIFICATE.to_vec()).unwrap()],
    pin: Some(Secret::new(PIN)),
  }
}

fn certificate_file() -> ClientCertificate {
  ClientCertificate::File {
    certificate: SecretBytes::new(CERTIFICATE.to_vec()).unwrap(),
    key: Some(SecretBytes::new(KEY.to_vec()).unwrap()),
    key_password: Some(Secret::new(PASSWORD)),
  }
}

fn target(client_certificate: Option<ClientCertificate>) -> Target {
  Target {
    server: PORTAL.to_string(),
    as_gateway: false,
    client_certificate,
    ignore_tls_errors: false,
    profile: ClientProfile {
      os: ClientOs::Linux,
      os_version: Some("Fedora 44".to_string()),
      user_agent: Some("PAN GlobalProtect".to_string()),
      client_version: None,
    },
    sso: SsoMode::Embedded,
    proxy: Some(proxy_options()),
  }
}

fn saml_prompt() -> AuthPrompt {
  AuthPrompt::Saml {
    saml_request: SAML_REQUEST.to_string(),
    saml_method: SamlMethod::Redirect,
    supports_browser: true,
  }
}

fn saved_sign_in() -> SavedSignIn {
  SavedSignIn {
    server: PORTAL.to_string(),
    username: "alice".to_string(),
    host_id: "6f1e3c2a-host".to_string(),
    last_gateway: gateway(1),
    user_auth_cookie: Secret::new(COOKIE),
    prelogon_user_auth_cookie: Some(Secret::new(COOKIE)),
  }
}

fn credentials() -> Vec<AuthCredential> {
  every_variant!(
    AuthCredential,
    [
      AuthCredential::Password { .. },
      AuthCredential::Saml { .. },
      AuthCredential::SavedSignIn { .. },
    ],
    vec![
      AuthCredential::Password {
        username: "alice".to_string(),
        password: Secret::new(PASSWORD),
      },
      AuthCredential::Saml {
        username: "alice".to_string(),
        prelogin_cookie: Some(Secret::new(COOKIE)),
        portal_userauthcookie: Some(Secret::new(COOKIE)),
        token: Some(Secret::new(COOKIE)),
      },
      AuthCredential::SavedSignIn {
        sign_in: saved_sign_in(),
      },
    ]
  )
}

fn proxy_options() -> ProxyOptions {
  ProxyOptions {
    url: "http://proxy.example.com:3128".to_string(),
    username: Some("proxy-user".to_string()),
    password: Some(Secret::new(PROXY_PASSWORD)),
  }
}

fn tunnel_options() -> TunnelOptions {
  TunnelOptions {
    mtu: 1400,
    reconnect_timeout_secs: 300,
    force_dpd_secs: 30,
    disable_ipv6: true,
    no_dtls: false,
    no_xmlpost: false,
    local_hostname: Some("workstation".to_string()),
    vpnc_script: Some("/usr/share/vpnc-scripts/vpnc-script".to_string()),
    dns_domains: vec!["corp.example.com".to_string()],
    hip: true,
    gateway_ip: IpPreference::Ipv4,
    auto_extend_session: true,
    engine: Some(TunnelEngine::Native),
    rekey: Some(TunnelRekey::Seconds(3600)),
  }
}

fn connect_request() -> ConnectAuthRequest {
  ConnectAuthRequest {
    target: target(Some(certificate_file())),
    credential: credentials().remove(0),
    gateway: GatewayMode::Auto,
    remember_sign_in: true,
    tunnel: tunnel_options(),
  }
}

fn session_info(extension: Extension) -> SessionInfo {
  SessionInfo {
    expires_at: Some(1_900_043_200),
    lifetime_warning: Some(SessionWarning {
      prior_secs: 600,
      message: String::new(),
    }),
    inactivity_warning: Some(SessionWarning {
      prior_secs: 300,
      message: "You will be signed out when idle".to_string(),
    }),
    admin_logout_message: None,
    can_extend: true,
    extension,
  }
}

fn extensions() -> Vec<Extension> {
  every_variant!(
    Extension,
    [
      Extension::None,
      Extension::InProgress,
      Extension::Extended { .. },
      Extension::Failed { .. },
    ],
    vec![
      Extension::None,
      Extension::InProgress,
      Extension::Extended { at: 1_900_001_000 },
      Extension::Failed {
        at: 1_900_001_000,
        failure: failure(FailureKind::GatewayRejected, "extension refused"),
      },
    ]
  )
}

fn tunnel_configuration() -> TunnelConfiguration {
  TunnelConfiguration {
    interface: "tun0".to_string(),
    ipv4: Some(TunnelAddress {
      address: "10.8.0.2".to_string(),
      prefix_length: 32,
    }),
    ipv6: Some(TunnelAddress {
      address: "fd00::2".to_string(),
      prefix_length: 128,
    }),
    gateway_ip: "203.0.113.10".to_string(),
    dns: vec!["10.8.0.53".to_string()],
    search_domains: vec!["corp.example.com".to_string()],
    split_dns: vec!["corp.example.com".to_string()],
    included_routes: vec!["10.0.0.0/8".to_string()],
    excluded_routes: vec!["10.99.0.0/16".to_string()],
    mtu: 1400,
    truncated: false,
  }
}

fn connected_info(extension: Extension) -> ConnectedInfo {
  ConnectedInfo {
    portal: PORTAL.to_string(),
    gateway: gateway(2),
    gateways: vec![gateway(1), gateway(2)],
    established_at: 1_900_000_000_000,
    session: Some(session_info(extension)),
    tunnel: tunnel_configuration(),
    transport: TunnelTransport::Esp,
    skipped: vec![SkippedGateway {
      gateway: gateway(1),
      reason: SkipReason::Unreachable,
      unsupported: None,
    }],
    sign_in: SignInUse::Issued,
    engine: Some(TunnelEngine::Native),
    advised_engine: None,
  }
}

fn disconnect_reasons() -> Vec<DisconnectReason> {
  every_variant!(
    DisconnectReason,
    [
      DisconnectReason::Idle,
      DisconnectReason::User,
      DisconnectReason::ExternalRequest,
      DisconnectReason::ControllerLost,
      DisconnectReason::Failed { .. },
      DisconnectReason::Dropped { .. },
      DisconnectReason::SessionEnded { .. },
      DisconnectReason::SmartCardRemoved,
    ],
    vec![
      DisconnectReason::Idle,
      DisconnectReason::User,
      DisconnectReason::ExternalRequest,
      DisconnectReason::ControllerLost,
      DisconnectReason::Failed {
        failure: failure(
          FailureKind::ServerCertificate {
            reason: CertificateReason::Expired,
          },
          "invalid peer certificate: Expired",
        ),
      },
      DisconnectReason::Dropped {
        retries: 9,
        failure: Some(failure(FailureKind::Network, "connection timed out")),
      },
      DisconnectReason::SessionEnded {
        message: Some("Logged out by admin".to_string()),
      },
      DisconnectReason::SmartCardRemoved,
    ]
  )
}

/// One state per `VpnState` variant, derived from a request and a prompt that
/// carry the sentinel secrets and SAML request, as the backend derives them.
fn states(request: &ConnectAuthRequest, prompt: &AuthPrompt) -> Vec<ServiceState> {
  let portal = request.target.server.clone();
  let preferred = gateway(1);
  let state = |state| ServiceState { attempt: 7, state };
  let mut states = every_variant!(
    VpnState,
    [
      VpnState::Disconnected { .. },
      VpnState::Authenticating { .. },
      VpnState::MfaChallenge { .. },
      VpnState::GatewaySelect { .. },
      VpnState::AuthRequired { .. },
      VpnState::Connecting { .. },
      VpnState::Connected { .. },
      VpnState::Reconnecting { .. },
      VpnState::Disconnecting { .. },
    ],
    vec![
      VpnState::Disconnected {
        reason: DisconnectReason::Idle,
      },
      VpnState::Authenticating {
        portal: portal.clone(),
        step: AuthStep::GatewayLogin,
        gateway: Some(preferred.clone()),
        trying: Some(GatewayTry { index: 2, total: 3 }),
      },
      VpnState::MfaChallenge {
        prompt_id: 41,
        portal: portal.clone(),
        gateway: None,
        message: "Enter the code from your token".to_string(),
      },
      VpnState::GatewaySelect {
        prompt_id: 43,
        portal: portal.clone(),
        preferred: preferred.address.clone(),
        gateways: vec![gateway(1), gateway(2)],
      },
      VpnState::AuthRequired {
        prompt_id: 42,
        portal: portal.clone(),
        gateway: preferred.clone(),
        prompt_kind: prompt.kind(),
        rejected: false,
      },
      VpnState::Connecting {
        portal: portal.clone(),
        gateway: gateway(2),
        trying: None,
      },
      VpnState::Connected {
        info: Box::new(connected_info(Extension::None)),
      },
      VpnState::Reconnecting {
        info: Box::new(connected_info(Extension::None)),
        retry: 2,
        gives_up_at: 1_900_000_600,
      },
      VpnState::Disconnecting { cancelling: true },
    ]
  )
  .into_iter()
  .map(state)
  .collect::<Vec<_>>();
  states[0].attempt = 0;
  states
}

/// Every state the protocol can express from the sentinel request: each
/// variant, each disconnect reason and each extension.
fn all_states() -> Vec<ServiceState> {
  let mut all = states(&connect_request(), &saml_prompt());
  for reason in disconnect_reasons() {
    all.push(ServiceState {
      attempt: 7,
      state: VpnState::Disconnected { reason },
    });
  }
  for extension in extensions() {
    all.push(ServiceState {
      attempt: 7,
      state: VpnState::Connected {
        info: Box::new(connected_info(extension)),
      },
    });
  }
  all
}

fn samples() -> Vec<Sample> {
  let mut all = vec![
    sample("Secret", &Secret::new(PASSWORD)),
    sample("SecretBytes", &SecretBytes::new(CERTIFICATE.to_vec()).unwrap()),
  ];
  all.extend(variants(
    "ClientOs",
    every_variant!(
      ClientOs,
      [ClientOs::Linux, ClientOs::Windows, ClientOs::Mac],
      vec![ClientOs::Linux, ClientOs::Windows, ClientOs::Mac]
    ),
  ));
  all.extend(variants(
    "SsoMode",
    every_variant!(
      SsoMode,
      [SsoMode::Embedded, SsoMode::External],
      vec![SsoMode::Embedded, SsoMode::External]
    ),
  ));
  all.extend(variants(
    "SamlMethod",
    every_variant!(
      SamlMethod,
      [SamlMethod::Redirect, SamlMethod::Post],
      vec![SamlMethod::Redirect, SamlMethod::Post]
    ),
  ));
  all.extend(variants(
    "ClientCertificate",
    every_variant!(
      ClientCertificate,
      [
        ClientCertificate::Pkcs11 { .. },
        ClientCertificate::SmartCard { .. },
        ClientCertificate::File { .. },
      ],
      vec![pkcs11(), smart_card(), certificate_file()]
    ),
  ));
  all.push(sample("ClientProfile", &target(None).profile));
  all.push(sample("Target", &target(Some(pkcs11()))));
  all.push(sample(
    "Target(no proxy)",
    &Target {
      proxy: None,
      ..target(Some(pkcs11()))
    },
  ));
  all.push(sample(
    "ProbeRequest",
    &ProbeRequest {
      target: target(Some(pkcs11())),
    },
  ));
  all.extend(variants(
    "AuthPrompt",
    every_variant!(
      AuthPrompt,
      [AuthPrompt::Saml { .. }, AuthPrompt::Password { .. }],
      vec![
        saml_prompt(),
        AuthPrompt::Password {
          username_label: "Username".to_string(),
          password_label: "Password".to_string(),
        },
      ]
    ),
  ));
  all.extend(variants(
    "AuthPromptKind",
    every_variant!(
      AuthPromptKind,
      [AuthPromptKind::Saml, AuthPromptKind::Password],
      vec![AuthPromptKind::Saml, AuthPromptKind::Password]
    ),
  ));
  all.extend(variants(
    "ProbeReply",
    every_variant!(
      ProbeReply,
      [ProbeReply::Prompt { .. }, ProbeReply::Error { .. }],
      vec![
        ProbeReply::Prompt { prompt: saml_prompt() },
        ProbeReply::Error {
          failure: failure(
            FailureKind::ClientCertificateRequired,
            "received fatal alert: CertificateRequired",
          ),
        },
      ]
    ),
  ));
  all.extend(variants("AuthCredential", credentials()));
  all.push(sample("SavedSignIn", &saved_sign_in()));
  all.extend(variants(
    "GatewayMode",
    every_variant!(
      GatewayMode,
      [GatewayMode::Ask, GatewayMode::Auto, GatewayMode::Fixed { .. }],
      vec![
        GatewayMode::Ask,
        GatewayMode::Auto,
        GatewayMode::Fixed {
          address: gateway(2).address,
        },
      ]
    ),
  ));
  all.extend(variants(
    "IpPreference",
    every_variant!(
      IpPreference,
      [IpPreference::Auto, IpPreference::Ipv4, IpPreference::Ipv6],
      vec![IpPreference::Auto, IpPreference::Ipv4, IpPreference::Ipv6]
    ),
  ));
  all.extend(variants(
    "TunnelEngine",
    every_variant!(
      TunnelEngine,
      [TunnelEngine::Openconnect, TunnelEngine::Native],
      vec![TunnelEngine::Openconnect, TunnelEngine::Native]
    ),
  ));
  all.extend(variants(
    "TunnelRekey",
    every_variant!(
      TunnelRekey,
      [
        TunnelRekey::Gateway,
        TunnelRekey::Lifetime,
        TunnelRekey::Off,
        TunnelRekey::Seconds(_),
      ],
      vec![
        TunnelRekey::Gateway,
        TunnelRekey::Lifetime,
        TunnelRekey::Off,
        TunnelRekey::Seconds(3600),
      ]
    ),
  ));
  all.push(sample("ProxyOptions", &proxy_options()));
  all.push(sample(
    "ProxyOptions(no sign-in)",
    &ProxyOptions {
      url: "socks5://proxy.example.com:1080".to_string(),
      username: None,
      password: None,
    },
  ));
  all.push(sample("TunnelOptions", &tunnel_options()));
  all.push(sample(
    "TunnelOptions(no engine or rekey)",
    &TunnelOptions {
      engine: None,
      rekey: None,
      ..tunnel_options()
    },
  ));
  all.push(sample("ConnectAuthRequest", &connect_request()));
  all.extend(variants(
    "PromptAnswer",
    every_variant!(
      PromptAnswer,
      [
        PromptAnswer::Mfa { .. },
        PromptAnswer::Gateway { .. },
        PromptAnswer::GatewayAuto,
        PromptAnswer::Credential { .. },
        PromptAnswer::RefreshPrelogin,
      ],
      vec![
        PromptAnswer::Mfa {
          response: Secret::new(PIN),
        },
        PromptAnswer::Gateway {
          address: gateway(2).address,
        },
        PromptAnswer::GatewayAuto,
        PromptAnswer::Credential {
          credential: credentials().remove(0),
        },
        PromptAnswer::RefreshPrelogin,
      ]
    ),
  ));
  all.push(sample("Gateway", &gateway(1)));
  for state in states(&connect_request(), &saml_prompt()) {
    all.push(sample(format!("ServiceState({})", variant_name(&state.state)), &state));
  }
  all.extend(variants(
    "AuthStep",
    every_variant!(
      AuthStep,
      [
        AuthStep::Prelogin,
        AuthStep::PortalConfig,
        AuthStep::GatewayLogin,
        AuthStep::SavedSignIn,
      ],
      vec![
        AuthStep::Prelogin,
        AuthStep::PortalConfig,
        AuthStep::GatewayLogin,
        AuthStep::SavedSignIn,
      ]
    ),
  ));
  all.push(sample("GatewayTry", &GatewayTry { index: 1, total: 3 }));
  all.extend(variants("DisconnectReason", disconnect_reasons()));
  all.push(sample(
    "Failure",
    &failure(FailureKind::TlsHandshake, "received fatal alert: HandshakeFailure"),
  ));
  all.push(sample(
    "Failure(unsupported)",
    &Failure {
      unsupported: Some(UNSUPPORTED.to_string()),
      ..failure(
        FailureKind::TunnelFailed,
        "The native tunnel engine cannot serve this gateway",
      )
    },
  ));
  all.extend(variants(
    "FailureKind",
    every_variant!(
      FailureKind,
      [
        FailureKind::ServerCertificate { .. },
        FailureKind::TlsHandshake,
        FailureKind::ClientCertificateRequired,
        FailureKind::ClientCertificateRejected,
        FailureKind::PinIncorrect,
        FailureKind::PinLocked,
        FailureKind::PinRejected,
        FailureKind::TokenRemoved,
        FailureKind::TokenError,
        FailureKind::Network,
        FailureKind::PortalRejected,
        FailureKind::GatewayRejected,
        FailureKind::SamlRejected { .. },
        FailureKind::MfaRejected,
        FailureKind::SavedSignInRejected,
        FailureKind::NoGateways,
        FailureKind::GatewayNotOffered { .. },
        FailureKind::AllGatewaysFailed { .. },
        FailureKind::NonTunnelGateway,
        FailureKind::Protocol,
        FailureKind::TunnelFailed,
        FailureKind::RequestRejected { .. },
        FailureKind::Internal,
        FailureKind::FileUnreadable { .. },
        FailureKind::SignInLoadFailed,
        FailureKind::SignInCrashed,
        FailureKind::SignInTimedOut,
        FailureKind::BackendStopped,
        FailureKind::NotAuthorized,
      ],
      vec![
        FailureKind::ServerCertificate {
          reason: CertificateReason::Untrusted,
        },
        FailureKind::TlsHandshake,
        FailureKind::ClientCertificateRequired,
        FailureKind::ClientCertificateRejected,
        FailureKind::PinIncorrect,
        FailureKind::PinLocked,
        FailureKind::PinRejected,
        FailureKind::TokenRemoved,
        FailureKind::TokenError,
        FailureKind::Network,
        FailureKind::PortalRejected,
        FailureKind::GatewayRejected,
        FailureKind::SamlRejected {
          status: "-1".to_string(),
        },
        FailureKind::MfaRejected,
        FailureKind::SavedSignInRejected,
        FailureKind::NoGateways,
        FailureKind::GatewayNotOffered {
          address: "gw9.example.com".to_string(),
        },
        FailureKind::AllGatewaysFailed { count: 3 },
        FailureKind::NonTunnelGateway,
        FailureKind::Protocol,
        FailureKind::TunnelFailed,
        FailureKind::RequestRejected {
          field: RejectedField::VpncScript,
        },
        FailureKind::Internal,
        FailureKind::FileUnreadable {
          field: FileField::Certificate,
        },
        FailureKind::SignInLoadFailed,
        FailureKind::SignInCrashed,
        FailureKind::SignInTimedOut,
        FailureKind::BackendStopped,
        FailureKind::NotAuthorized,
      ]
    ),
  ));
  all.extend(variants(
    "CertificateReason",
    every_variant!(
      CertificateReason,
      [
        CertificateReason::Untrusted,
        CertificateReason::Expired,
        CertificateReason::NotYetValid,
        CertificateReason::HostnameMismatch,
        CertificateReason::Invalid,
      ],
      vec![
        CertificateReason::Untrusted,
        CertificateReason::Expired,
        CertificateReason::NotYetValid,
        CertificateReason::HostnameMismatch,
        CertificateReason::Invalid,
      ]
    ),
  ));
  all.extend(variants(
    "RejectedField",
    every_variant!(
      RejectedField,
      [
        RejectedField::VpncScript,
        RejectedField::Pkcs11Uri,
        RejectedField::Certificate,
        RejectedField::Key,
      ],
      vec![
        RejectedField::VpncScript,
        RejectedField::Pkcs11Uri,
        RejectedField::Certificate,
        RejectedField::Key,
      ]
    ),
  ));
  all.extend(variants(
    "FileField",
    every_variant!(
      FileField,
      [FileField::Certificate, FileField::Key],
      vec![FileField::Certificate, FileField::Key]
    ),
  ));
  all.push(sample("ConnectedInfo", &connected_info(Extension::InProgress)));
  all.push(sample(
    "ConnectedInfo(no engine)",
    &ConnectedInfo {
      engine: None,
      ..connected_info(Extension::InProgress)
    },
  ));
  all.push(sample(
    "ConnectedInfo(another engine advised)",
    &ConnectedInfo {
      engine: Some(TunnelEngine::Openconnect),
      advised_engine: Some(TunnelEngine::Native),
      ..connected_info(Extension::InProgress)
    },
  ));
  all.extend(variants(
    "TunnelTransport",
    every_variant!(
      TunnelTransport,
      [TunnelTransport::Negotiating, TunnelTransport::Esp, TunnelTransport::Tls],
      vec![TunnelTransport::Negotiating, TunnelTransport::Esp, TunnelTransport::Tls]
    ),
  ));
  all.push(sample("TunnelConfiguration", &tunnel_configuration()));
  all.push(sample(
    "TunnelAddress",
    &TunnelAddress {
      address: "10.8.0.2".to_string(),
      prefix_length: 32,
    },
  ));
  all.push(sample(
    "SkippedGateway",
    &SkippedGateway {
      gateway: gateway(1),
      reason: SkipReason::Rejected,
      unsupported: None,
    },
  ));
  all.push(sample(
    "SkippedGateway(unsupported)",
    &SkippedGateway {
      gateway: gateway(1),
      reason: SkipReason::TunnelFailed,
      unsupported: Some(UNSUPPORTED.to_string()),
    },
  ));
  all.extend(variants(
    "SkipReason",
    every_variant!(
      SkipReason,
      [SkipReason::Rejected, SkipReason::Unreachable, SkipReason::TunnelFailed],
      vec![SkipReason::Rejected, SkipReason::Unreachable, SkipReason::TunnelFailed]
    ),
  ));
  all.extend(variants(
    "SignInUse",
    every_variant!(
      SignInUse,
      [SignInUse::Interactive, SignInUse::Saved, SignInUse::Issued],
      vec![SignInUse::Interactive, SignInUse::Saved, SignInUse::Issued]
    ),
  ));
  all.push(sample(
    "TunnelStatistics",
    &TunnelStatistics {
      rx_bytes: 1_048_576,
      tx_bytes: 262_144,
      rx_packets: 900,
      tx_packets: 450,
      age_ms: 1_200,
    },
  ));
  all.push(sample("SessionInfo", &session_info(Extension::None)));
  all.push(sample(
    "SessionWarning",
    &SessionWarning {
      prior_secs: 600,
      message: String::new(),
    },
  ));
  all.extend(variants("Extension", extensions()));
  all
}

fn render(samples: &[Sample]) -> String {
  let mut out = format!(
    "# gp-protocol wire format, protocol {PROTOCOL_MIN}..={PROTOCOL_MAX}\n\
     # Generated: UPDATE_WIRE_SNAPSHOT=1 cargo test --test wire_v6\n"
  );
  for sample in samples {
    out.push_str(&format!("\n## {}\n{}\n", sample.name, sample.json));
  }
  out
}

#[test]
fn wire_format_is_unchanged() {
  let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/wire_v6.snapshot");
  let actual = render(&samples());
  if std::env::var_os("UPDATE_WIRE_SNAPSHOT").is_some() {
    std::fs::write(path, &actual).expect("write snapshot");
    return;
  }
  let expected = std::fs::read_to_string(path).expect("tests/wire_v6.snapshot; create it with UPDATE_WIRE_SNAPSHOT=1");
  assert!(
    actual == expected,
    "The protocol 6 wire format changed. If that is intended, regenerate the snapshot with \
     UPDATE_WIRE_SNAPSHOT=1 cargo test --test wire_v6; within protocol 6 a new field needs #[serde(default)]."
  );
}

#[test]
fn every_sample_round_trips_under_a_unique_name() {
  let mut names = HashSet::new();
  for sample in samples() {
    assert!(sample.round_trips, "{} does not decode to itself", sample.name);
    assert!(names.insert(sample.name.clone()), "duplicate sample {}", sample.name);
  }
}

fn assert_camel_case_keys(value: &Value, sample: &str) {
  match value {
    Value::Object(map) => {
      for (key, value) in map {
        let mut chars = key.chars();
        let valid = chars.next().is_some_and(|c| c.is_ascii_lowercase()) && chars.all(|c| c.is_ascii_alphanumeric());
        assert!(valid, "{sample}: key {key:?} is not camelCase");
        assert_camel_case_keys(value, sample);
      }
    }
    Value::Array(items) => items.iter().for_each(|item| assert_camel_case_keys(item, sample)),
    _ => {}
  }
}

#[test]
fn every_object_key_is_camel_case() {
  for sample in samples() {
    let value: Value = serde_json::from_str(&sample.json).expect("json");
    assert_camel_case_keys(&value, &sample.name);
  }
}

fn secret_forms() -> Vec<String> {
  let mut forms: Vec<String> = [PIN, PASSWORD, COOKIE, PROXY_PASSWORD].map(String::from).into();
  for bytes in [CERTIFICATE, KEY] {
    forms.push(STANDARD.encode(bytes));
    forms.push(format!("{:?}", &bytes[..6]).trim_matches(['[', ']']).to_string());
  }
  forms
}

#[test]
fn debug_prints_no_secret() {
  let forms = secret_forms();
  for sample in samples() {
    for form in &forms {
      assert!(
        !sample.debug.contains(form),
        "{}: Debug prints {form:?}: {}",
        sample.name,
        sample.debug
      );
    }
  }
}

#[test]
fn debug_leaves_out_the_sign_in_of_a_proxy() {
  let proxy = ProxyOptions {
    url: format!("http://proxy-user:p@{PROXY_PASSWORD}@proxy.example.com:3128"),
    username: Some("proxy-user".to_string()),
    password: Some(Secret::new(PROXY_PASSWORD)),
  };
  let debug = format!("{proxy:?}");
  assert!(debug.contains("<redacted>@proxy.example.com:3128"), "{debug}");
  for part in ["proxy-user", "p@", PROXY_PASSWORD] {
    assert!(!debug.contains(part), "Debug prints {part:?}: {debug}");
  }
}

#[test]
fn no_secret_in_state() {
  let mut forbidden = secret_forms();
  forbidden.push(SAML_REQUEST.to_string());
  for state in all_states() {
    let json = serde_json::to_string(&state).expect("serialize");
    for form in &forbidden {
      assert!(!json.contains(form), "state carries {form:?}: {json}");
    }
  }
}

fn assert_wire<T: Serialize + DeserializeOwned + Debug + PartialEq>(value: T, wire: &str) {
  assert_eq!(serde_json::to_string(&value).expect("serialize"), wire);
  assert_eq!(serde_json::from_str::<T>(wire).expect("decode"), value);
}

#[test]
fn design_wire_examples() {
  let all = states(&connect_request(), &saml_prompt());
  let state = |kind: &str| {
    all
      .iter()
      .find(|s| variant_name(&s.state) == kind)
      .cloned()
      .expect(kind)
  };
  assert_wire(
    state("Authenticating"),
    r#"{"attempt":7,"state":{"kind":"authenticating","portal":"vpn.example.com","step":"gatewayLogin","gateway":{"name":"EU-West","address":"gw1.example.com"},"trying":{"index":2,"total":3}}}"#,
  );
  assert_wire(
    state("MfaChallenge"),
    r#"{"attempt":7,"state":{"kind":"mfaChallenge","promptId":41,"portal":"vpn.example.com","gateway":null,"message":"Enter the code from your token"}}"#,
  );
  assert_wire(
    state("AuthRequired"),
    r#"{"attempt":7,"state":{"kind":"authRequired","promptId":42,"portal":"vpn.example.com","gateway":{"name":"EU-West","address":"gw1.example.com"},"promptKind":"saml","rejected":false}}"#,
  );
  assert_wire(
    ServiceState {
      attempt: 7,
      state: VpnState::Disconnected {
        reason: disconnect_reasons().remove(4),
      },
    },
    r#"{"attempt":7,"state":{"kind":"disconnected","reason":{"kind":"failed","failure":{"kind":{"code":"serverCertificate","reason":"expired"},"detail":"invalid peer certificate: Expired","server":"vpn.example.com","unsupported":null}}}}"#,
  );
  assert_wire(
    ProbeReply::Error {
      failure: failure(
        FailureKind::ClientCertificateRequired,
        "received fatal alert: CertificateRequired",
      ),
    },
    r#"{"kind":"error","failure":{"kind":{"code":"clientCertificateRequired"},"detail":"received fatal alert: CertificateRequired","server":"vpn.example.com","unsupported":null}}"#,
  );
  assert_wire(
    PromptAnswer::Gateway {
      address: "gw2.example.com".to_string(),
    },
    r#"{"kind":"gateway","address":"gw2.example.com"}"#,
  );
}

#[test]
fn unknown_fields_are_ignored() {
  let wire = r#"{"attempt":7,"later":1,"state":{"kind":"disconnecting","cancelling":false,"later":{"a":1}}}"#;
  let state: ServiceState = serde_json::from_str(wire).expect("decode");
  assert_eq!(
    state,
    ServiceState {
      attempt: 7,
      state: VpnState::Disconnecting { cancelling: false },
    }
  );
}

#[test]
fn an_engine_of_a_later_version_leaves_the_state_readable() {
  let read = |engine: &str, advised: &str| {
    let mut json = serde_json::to_value(connected_info(Extension::None)).unwrap();
    json["engine"] = serde_json::from_str(engine).unwrap();
    json["advisedEngine"] = serde_json::from_str(advised).unwrap();
    serde_json::from_value::<ConnectedInfo>(json)
  };
  let (native, openconnect) = (Some(TunnelEngine::Native), Some(TunnelEngine::Openconnect));
  for (engine, advised, expected) in [
    (r#""openconnect""#, r#""native""#, (openconnect, native)),
    (r#""openconnect""#, r#""later""#, (openconnect, None)),
    (r#""later""#, r#""native""#, (None, native)),
    ("null", "null", (None, None)),
  ] {
    let info = read(engine, advised).unwrap();
    assert_eq!((info.engine, info.advised_engine), expected, "{engine} {advised}");
    let rest = ConnectedInfo {
      engine: None,
      advised_engine: None,
      ..connected_info(Extension::None)
    };
    assert_eq!(
      ConnectedInfo {
        engine: None,
        advised_engine: None,
        ..info
      },
      rest
    );
  }
  assert!(read("3", "null").is_err(), "no name at all");
}

#[test]
fn a_request_for_an_unknown_engine_is_refused() {
  let mut json = serde_json::to_value(tunnel_options()).unwrap();
  json["engine"] = "later".into();
  assert!(serde_json::from_value::<TunnelOptions>(json).is_err());
}
