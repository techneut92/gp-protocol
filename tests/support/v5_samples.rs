// Protocol 5 samples, compiled against `gp_protocol::v5` by `tests/wire_v5.rs`
// and once against gp-protocol 1.6.0 itself, which wrote
// `tests/wire_v5_variants.snapshot`. Type names come from the including file.

const VARIANTS_HEADER: &str = "# gp-protocol 1.6.0 wire format: the protocol 5 values wire_v5.snapshot leaves out\n\
                               # Written by gp-protocol 1.6.0 from tests/support/v5_samples.rs; never regenerated\n";

fn snapshot_header() -> String {
  format!(
    "# gp-protocol wire format \u{2014} protocol {PROTOCOL_MIN}..={PROTOCOL_MAX}\n\
     # Generated: UPDATE_WIRE_SNAPSHOT=1 cargo test -p gp-protocol --test wire_format\n"
  )
}

fn render(header: &str, samples: &[(&str, String)]) -> String {
  let mut out = header.to_string();
  for (name, body) in samples {
    out.push_str(&format!("\n## {name}\n{body}\n"));
  }
  out
}

fn json<T: serde::Serialize>(value: &T) -> String {
  serde_json::to_string_pretty(value).expect("serialize")
}

fn sample_gateway() -> Gateway {
  Gateway {
    name: "Gateway-1".to_string(),
    address: "vpn.example.com".to_string(),
    priority: 5,
    priority_rules: vec![PriorityRule {
      name: "rule".to_string(),
      priority: 1,
    }],
  }
}

fn sample_connect_info() -> ConnectInfo {
  ConnectInfo::new(
    "portal.example.com".to_string(),
    sample_gateway(),
    vec![sample_gateway()],
  )
}

fn sample_session_info() -> SessionInfo {
  SessionInfo {
    lifetime_secs: Some(43_200),
    user_expires: Some(1_900_000_000),
    expires_in_human: Some("12h".to_string()),
    lifetime_warning: Some(SessionWarning {
      prior_secs: 1_800,
      message: "Session expires soon".to_string(),
    }),
    inactivity_warning: Some(SessionWarning {
      prior_secs: 600,
      message: "Idle".to_string(),
    }),
    admin_logout_message: Some("Logged out by admin".to_string()),
    allow_extend_session: true,
  }
}

fn sample_connected_info() -> ConnectedInfo {
  ConnectedInfo::new(sample_connect_info(), Some(sample_session_info())).with_tunnel(
    Some("tun0".to_string()),
    Some("10.0.0.2".to_string()),
    Some("fd00::2".to_string()),
  )
}

fn sample_connect_request() -> ConnectRequest {
  ConnectRequest::new(sample_connect_info(), "authcookie=AUTH".to_string())
    .with_vpnc_script("/etc/vpnc-script".to_string())
    .with_hip(true)
    .with_csd_uid(1000)
    .with_csd_wrapper("/usr/bin/hipreport.sh".to_string())
    .with_user_agent("PAN GlobalProtect".to_string())
    .with_os(ClientOs::Linux)
    .with_os_version("Linux 6.0".to_string())
    .with_client_version("6.0.0")
    .with_certificate("/path/cert.pem".to_string())
    .with_sslkey("/path/key.pem".to_string())
    .with_key_password("secret".to_string())
    .with_reconnect_timeout(300)
    .with_mtu(1400)
    .with_disable_ipv6(true)
    .with_no_dtls(true)
    .with_local_hostname("host".to_string())
    .with_force_dpd(30)
    .with_no_xmlpost(true)
    .with_allow_extend_session(true)
    .with_dns_domains(vec!["corp.acme.example".to_string(), "acme.example".to_string()])
}

fn sample_vpn_env() -> VpnEnv {
  VpnEnv {
    protocol_min: PROTOCOL_MIN,
    protocol_max: PROTOCOL_MAX,
    vpn_state: VpnState::Connected(Box::new(sample_connected_info())),
    vpnc_script: Some("/etc/vpnc-script".to_string()),
    csd_wrapper: Some("/usr/bin/hipreport.sh".to_string()),
    auth_executable: "/usr/bin/gpauth".to_string(),
  }
}

fn sample_probe_request() -> ProbeRequest {
  ProbeRequest {
    server: "vpn.example.com".to_string(),
    as_gateway: true,
    certificate: Some("pkcs11:id=%03".to_string()),
    sslkey: None,
    key_password: None,
    ignore_tls_errors: false,
    os: Some(ClientOs::Linux),
    os_version: Some("Linux".to_string()),
    user_agent: Some("PAN GlobalProtect".to_string()),
  }
}

fn sample_connect_auth_request() -> ConnectAuthRequest {
  ConnectAuthRequest {
    server: "vpn.example.com".to_string(),
    credential: AuthCredential::CertOnly,
    as_gateway: false,
    certificate: Some("pkcs11:id=%03".to_string()),
    sslkey: None,
    key_password: None,
    ignore_tls_errors: false,
    os: Some(ClientOs::Linux),
    os_version: Some("Linux".to_string()),
    user_agent: Some("PAN GlobalProtect".to_string()),
    args: sample_connect_request().args().clone(),
  }
}

/// The samples of the 1.6.0 snapshot, in its order.
fn snapshot_samples() -> Vec<(&'static str, String)> {
  vec![
    (
      "WsRequest::Connect",
      json(&WsRequest::Connect(Box::new(sample_connect_request()))),
    ),
    ("WsRequest::Disconnect", json(&WsRequest::Disconnect(DisconnectRequest))),
    (
      "WsRequest::UpdateLogLevel",
      json(&WsRequest::UpdateLogLevel(UpdateLogLevelRequest("debug".to_string()))),
    ),
    ("WsEvent::VpnEnv", json(&WsEvent::VpnEnv(sample_vpn_env()))),
    (
      "WsEvent::VpnState(Connecting)",
      json(&WsEvent::VpnState(VpnState::Connecting(
        Box::new(sample_connect_info()),
      ))),
    ),
    (
      "WsEvent::VpnState(Reconnecting)",
      json(&WsEvent::VpnState(VpnState::Reconnecting(Box::new(
        sample_connected_info(),
      )))),
    ),
    (
      "WsEvent::VpnState(Disconnected/User)",
      json(&WsEvent::VpnState(VpnState::disconnected())),
    ),
    (
      "WsEvent::VpnState(Disconnected/SmartCardUnavailable)",
      json(&WsEvent::VpnState(VpnState::Disconnected(
        DisconnectReason::SmartCardUnavailable,
      ))),
    ),
    ("WsEvent::ActiveGui", json(&WsEvent::ActiveGui)),
    ("WsEvent::ResumeConnection", json(&WsEvent::ResumeConnection)),
    (
      "WsRequest::Probe",
      json(&WsRequest::Probe(Box::new(sample_probe_request()))),
    ),
    (
      "WsRequest::ConnectAuth",
      json(&WsRequest::ConnectAuth(Box::new(sample_connect_auth_request()))),
    ),
    (
      "WsEvent::ProbeResult(Saml)",
      json(&WsEvent::ProbeResult(ProbeReply::Saml {
        saml_request: "<saml>request</saml>".to_string(),
        supports_browser: true,
      })),
    ),
    (
      "WsEvent::ProbeResult(Standard)",
      json(&WsEvent::ProbeResult(ProbeReply::Standard {
        username_label: "Username".to_string(),
        password_label: "Password".to_string(),
      })),
    ),
    (
      "WsEvent::ProbeResult(Error)",
      json(&WsEvent::ProbeResult(ProbeReply::Error {
        message: "prelogin failed".to_string(),
        cert_needed: true,
      })),
    ),
  ]
}

fn minimal_connect_info() -> ConnectInfo {
  ConnectInfo::new(
    "portal.example.com".to_string(),
    Gateway::new("GW-1".to_string(), "gw1.example.com".to_string()),
    Vec::new(),
  )
}

fn auth_request(credential: AuthCredential, os: ClientOs) -> ConnectAuthRequest {
  ConnectAuthRequest {
    server: "portal.example.com".to_string(),
    credential,
    as_gateway: false,
    certificate: None,
    sslkey: None,
    key_password: None,
    ignore_tls_errors: true,
    os: Some(os),
    os_version: None,
    user_agent: None,
    args: ConnectRequest::new(minimal_connect_info(), String::new())
      .args()
      .clone(),
  }
}

fn decoded<T: serde::de::DeserializeOwned>(legacy: &str) -> T {
  serde_json::from_str(legacy).expect("decode")
}

/// Every protocol 5 value the 1.6.0 snapshot leaves out: the remaining variants,
/// the defaults, and what older peers send without the later fields.
fn variant_samples() -> Vec<(&'static str, String)> {
  vec![
    (
      "WsRequest::Connect(defaults)",
      json(&WsRequest::Connect(Box::new(ConnectRequest::new(
        minimal_connect_info(),
        "authcookie=AUTH".to_string(),
      )))),
    ),
    (
      "WsRequest::Probe(portal, Windows)",
      json(&WsRequest::Probe(Box::new(ProbeRequest {
        server: "portal.example.com".to_string(),
        as_gateway: false,
        certificate: None,
        sslkey: Some("/path/key.pem".to_string()),
        key_password: Some("secret".to_string()),
        ignore_tls_errors: true,
        os: Some(ClientOs::Windows),
        os_version: None,
        user_agent: None,
      }))),
    ),
    (
      "WsRequest::ConnectAuth(Password, Mac)",
      json(&WsRequest::ConnectAuth(Box::new(auth_request(
        AuthCredential::Password {
          username: "alice".to_string(),
          password: "hunter2-pw".to_string(),
        },
        ClientOs::Mac,
      )))),
    ),
    (
      "WsRequest::ConnectAuth(Saml)",
      json(&WsRequest::ConnectAuth(Box::new(auth_request(
        AuthCredential::Saml {
          username: "alice".to_string(),
          prelogin_cookie: Some("cookie-ABCDEF".to_string()),
          portal_userauthcookie: None,
        },
        ClientOs::Linux,
      )))),
    ),
    (
      "WsEvent::VpnState(Connected)",
      json(&WsEvent::VpnState(VpnState::Connected(Box::new(
        sample_connected_info(),
      )))),
    ),
    (
      "WsEvent::VpnState(Connected/no session, no tunnel facts)",
      json(&WsEvent::VpnState(VpnState::Connected(Box::new(ConnectedInfo::new(
        minimal_connect_info(),
        None,
      ))))),
    ),
    (
      "WsEvent::VpnState(Connected/empty session)",
      json(&WsEvent::VpnState(VpnState::Connected(Box::new(ConnectedInfo::new(
        minimal_connect_info(),
        Some(SessionInfo::default()),
      ))))),
    ),
    (
      "WsEvent::VpnState(MfaChallenge)",
      json(&WsEvent::VpnState(VpnState::MfaChallenge(Box::new(
        MfaChallengeInfo::new("Enter the code from your token"),
      )))),
    ),
    (
      "WsEvent::VpnState(GatewaySelect)",
      json(&WsEvent::VpnState(VpnState::GatewaySelect(Box::new(ConnectInfo::new(
        "portal.example.com".to_string(),
        Gateway::new("GW-1".to_string(), "gw1.example.com".to_string()),
        vec![
          Gateway::new("GW-1".to_string(), "gw1.example.com".to_string()),
          sample_gateway(),
        ],
      ))))),
    ),
    (
      "WsEvent::VpnState(Disconnecting)",
      json(&WsEvent::VpnState(VpnState::Disconnecting)),
    ),
    (
      "WsEvent::VpnEnv(idle, no scripts)",
      json(&WsEvent::VpnEnv(VpnEnv {
        protocol_min: PROTOCOL_MIN,
        protocol_max: PROTOCOL_MAX,
        vpn_state: VpnState::disconnected(),
        vpnc_script: None,
        csd_wrapper: None,
        auth_executable: "/usr/bin/gpauth".to_string(),
      })),
    ),
    (
      "WsEvent::VpnEnv(decoded without the handshake fields)",
      json(&decoded::<WsEvent>(
        r#"{"VpnEnv":{"vpn_state":{"disconnected":"user"},"vpnc_script":null,"csd_wrapper":null,"auth_executable":"/usr/bin/gpauth"}}"#,
      )),
    ),
    (
      "WsRequest::Probe(decoded without asGateway)",
      json(&decoded::<WsRequest>(
        r#"{"Probe":{"server":"vpn.example.com","certificate":null,"sslkey":null,"keyPassword":null,"ignoreTlsErrors":false,"os":"Linux","osVersion":null,"userAgent":null}}"#,
      )),
    ),
    (
      "WsRequest::ConnectAuth(decoded without asGateway and dns_domains)",
      json(&decoded::<WsRequest>(
        r#"{"ConnectAuth":{"server":"vpn.example.com","credential":{"kind":"password","username":"alice","password":"hunter2-pw"},"certificate":null,"sslkey":null,"keyPassword":null,"ignoreTlsErrors":false,"os":"Linux","osVersion":null,"userAgent":null,"args":{"cookie":"","vpnc_script":null,"user_agent":null,"os":null,"os_version":null,"client_version":null,"certificate":null,"sslkey":null,"key_password":null,"hip":false,"csd_uid":0,"csd_wrapper":null,"reconnect_timeout":300,"mtu":0,"disable_ipv6":false,"no_dtls":false,"local_hostname":null,"force_dpd":0,"no_xmlpost":false,"allowExtendSession":false}}}"#,
      )),
    ),
  ]
}
