//! gp-protocol 1.7.0 and this version read each other's protocol 6 values.
//!
//! `wire_v6_1_7_0.snapshot` is a byte copy of the 1.7.0 `tests/wire_v6.snapshot`
//! and is never regenerated. `wire_v6.snapshot` holds what this version writes.
//! The 1.7.0 side is the published crate, a dev-dependency.

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

const WRITTEN_BY_1_7_0: &str = include_str!("wire_v6_1_7_0.snapshot");
const WRITTEN_BY_THIS_VERSION: &str = include_str!("wire_v6.snapshot");

/// The fields 1.7.0 does not have, by their names on the wire.
const NEW_FIELDS: [&str; 5] = ["advisedEngine", "engine", "proxy", "rekey", "unsupported"];

/// The types 1.7.0 does not have. They travel in the new fields only.
const NEW_TYPES: [&str; 3] = ["ProxyOptions", "TunnelEngine", "TunnelRekey"];

/// A kind of certificate that 1.7.0 refuses. No backend of that time ran on Windows.
const NEW_KIND: &str = "ClientCertificate::SmartCard";

fn reencode<T: Serialize + DeserializeOwned>(json: &str) -> Result<String, serde_json::Error> {
  serde_json::to_string_pretty(&serde_json::from_str::<T>(json)?)
}

macro_rules! types_of_1_7_0 {
  ($($ty:ident),+ $(,)?) => {
    /// Decodes `json` with 1.7.0 and encodes it again; `None` for a type 1.7.0 does not have.
    fn through_1_7_0(ty: &str, json: &str) -> Option<Result<String, serde_json::Error>> {
      match ty {
        $(stringify!($ty) => Some(reencode::<gp_protocol_1_7::$ty>(json)),)+
        _ => None,
      }
    }

    /// Decodes `json` with this version and encodes it again.
    fn through_this_version(ty: &str, json: &str) -> Option<Result<String, serde_json::Error>> {
      match ty {
        $(stringify!($ty) => Some(reencode::<gp_protocol::$ty>(json)),)+
        _ => None,
      }
    }
  };
}

types_of_1_7_0!(
  AuthCredential,
  AuthPrompt,
  AuthPromptKind,
  AuthStep,
  CertificateReason,
  ClientCertificate,
  ClientOs,
  ClientProfile,
  ConnectAuthRequest,
  ConnectedInfo,
  DisconnectReason,
  Extension,
  Failure,
  FailureKind,
  FileField,
  Gateway,
  GatewayMode,
  GatewayTry,
  IpPreference,
  ProbeReply,
  ProbeRequest,
  PromptAnswer,
  RejectedField,
  SamlMethod,
  SavedSignIn,
  Secret,
  SecretBytes,
  ServiceState,
  SessionInfo,
  SessionWarning,
  SignInUse,
  SkipReason,
  SkippedGateway,
  SsoMode,
  Target,
  TunnelAddress,
  TunnelConfiguration,
  TunnelOptions,
  TunnelStatistics,
  TunnelTransport,
);

struct Section<'a> {
  name: &'a str,
  json: &'a str,
}

impl Section<'_> {
  /// `ServiceState(Connected)` and `AuthStep::Prelogin` are named after their type.
  fn ty(&self) -> &str {
    self.name.split([':', '(']).next().unwrap_or_default()
  }
}

fn sections(snapshot: &str) -> Vec<Section<'_>> {
  let sections: Vec<_> = snapshot
    .split("\n## ")
    .skip(1)
    .map(|section| {
      let (name, body) = section.split_once('\n').expect("section name");
      Section {
        name,
        json: body.strip_suffix('\n').expect("section end"),
      }
    })
    .collect();
  assert!(!sections.is_empty(), "no sections");
  sections
}

fn value(json: &str) -> Value {
  serde_json::from_str(json).expect("json")
}

/// Takes the new fields out of `value`, at every depth.
fn take_new_fields(value: &mut Value) -> Vec<(&'static str, Value)> {
  match value {
    Value::Object(map) => {
      let mut taken: Vec<_> = NEW_FIELDS
        .into_iter()
        .filter_map(|field| Some((field, map.remove(field)?)))
        .collect();
      taken.extend(map.values_mut().flat_map(take_new_fields));
      taken
    }
    Value::Array(items) => items.iter_mut().flat_map(take_new_fields).collect(),
    _ => Vec::new(),
  }
}

#[test]
fn the_frozen_values_are_what_1_7_0_writes() {
  for section in sections(WRITTEN_BY_1_7_0) {
    let written = through_1_7_0(section.ty(), section.json)
      .expect(section.name)
      .expect(section.name);
    assert_eq!(written, section.json, "{}", section.name);
  }
}

#[test]
fn this_version_reads_every_1_7_0_value() {
  let mut read_as_none = BTreeSet::new();
  for section in sections(WRITTEN_BY_1_7_0) {
    let read = through_this_version(section.ty(), section.json)
      .expect(section.name)
      .expect(section.name);
    let mut read = value(&read);
    for (field, taken) in take_new_fields(&mut read) {
      assert_eq!(taken, Value::Null, "{}: {field}", section.name);
      read_as_none.insert(field);
    }
    assert_eq!(read, value(section.json), "{}", section.name);
  }
  assert_eq!(read_as_none, BTreeSet::from(NEW_FIELDS));
}

#[test]
fn the_new_fields_of_a_1_7_0_value_are_none() {
  fn read<T: DeserializeOwned>(name: &str) -> T {
    let section = sections(WRITTEN_BY_1_7_0)
      .into_iter()
      .find(|section| section.name == name)
      .expect(name);
    serde_json::from_str(section.json).expect(name)
  }

  let options: gp_protocol::TunnelOptions = read("TunnelOptions");
  assert_eq!((options.engine, options.rekey), (None, None));
  let target: gp_protocol::Target = read("Target");
  assert_eq!(target.proxy, None);
  let info: gp_protocol::ConnectedInfo = read("ConnectedInfo");
  assert_eq!((info.engine, info.advised_engine), (None, None));
  let failure: gp_protocol::Failure = read("Failure");
  assert_eq!(failure.unsupported, None);
  let skipped: gp_protocol::SkippedGateway = read("SkippedGateway");
  assert_eq!(skipped.unsupported, None);
}

#[test]
fn gp_protocol_1_7_0_reads_every_value_of_this_version() {
  let (mut ignored_set, mut ignored_none) = (BTreeSet::new(), BTreeSet::new());
  for section in sections(WRITTEN_BY_THIS_VERSION) {
    let Some(read) = through_1_7_0(section.ty(), section.json) else {
      assert!(
        NEW_TYPES.contains(&section.ty()),
        "no 1.7.0 reader for {}",
        section.name
      );
      continue;
    };
    if section.name == NEW_KIND {
      assert!(read.is_err(), "{NEW_KIND}");
      continue;
    }
    let mut written = value(section.json);
    for (field, taken) in take_new_fields(&mut written) {
      if taken.is_null() {
        ignored_none.insert(field);
      } else {
        ignored_set.insert(field);
      }
    }
    assert_eq!(value(&read.expect(section.name)), written, "{}", section.name);
  }
  assert_eq!(ignored_set, BTreeSet::from(NEW_FIELDS));
  assert_eq!(ignored_none, BTreeSet::from(NEW_FIELDS));
}
