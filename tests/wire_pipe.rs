//! Wire guard of the envelope on a pipe. `wire_pipe.snapshot` holds the request
//! and the reply of every method, every error code and the event. An intentional
//! change regenerates it: `UPDATE_WIRE_SNAPSHOT=1 cargo test --test wire_pipe`,
//! after that of `wire_v6`, which holds the values inside.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use gp_protocol::pipe::{
  Answer, Error, ErrorCode, Event, EventKind, Hello, HelloReply, Method, Reply, Request, ServiceMessage, RANGE,
};
use gp_protocol::{
  features, AuthPrompt, ConnectAuthRequest, Failure, ProbeReply, ProbeRequest, PromptAnswer, SavedSignIn, ServiceState,
  TunnelStatistics, PROTOCOL_MAX, PROTOCOL_MIN,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::value::RawValue;

const WIRE_V6: &str = include_str!("wire_v6.snapshot");

const METHODS: [Method; 11] = [
  Method::Hello,
  Method::Probe,
  Method::ConnectAuth,
  Method::Disconnect,
  Method::Answer,
  Method::ExtendSession,
  Method::TakeIssuedSignIn,
  Method::PromptDetails,
  Method::State,
  Method::Statistics,
  Method::VpncScripts,
];

const CODES: [ErrorCode; 9] = [
  ErrorCode::NotAuthorized,
  ErrorCode::Busy,
  ErrorCode::NotController,
  ErrorCode::StalePrompt,
  ErrorCode::InvalidRequest,
  ErrorCode::Rejected,
  ErrorCode::NotConnected,
  ErrorCode::NotAllowed,
  ErrorCode::Internal,
];

struct Sample {
  name: String,
  json: String,
  debug: String,
}

/// A value of the protocol 6 snapshot.
fn v6<T: DeserializeOwned>(name: &str) -> T {
  let value = WIRE_V6
    .split("\n## ")
    .find_map(|section| section.strip_prefix(name)?.strip_prefix('\n'))
    .expect(name);
  serde_json::from_str(value).expect(name)
}

fn json(value: &impl Serialize) -> String {
  serde_json::to_string_pretty(value).expect("serialize")
}

fn parse<T: DeserializeOwned>(raw: &RawValue) -> T {
  serde_json::from_str(raw.get()).expect("the content")
}

/// Encodes a request and reads it back in two steps, as the service does.
fn request<P: Serialize + DeserializeOwned + PartialEq>(method: Method, params: P) -> Sample {
  let sent = Request { id: 7, method, params };
  let json = json(&sent);
  let raw: Request<&RawValue> = serde_json::from_str(&json).expect("a request");
  let debug = format!("{sent:?} {raw:?}");
  let read = Request {
    id: raw.id,
    method: raw.method,
    params: parse(raw.params),
  };
  assert!(read == sent, "{method:?} does not decode to itself");
  Sample {
    name: format!("Request::{method:?}"),
    json,
    debug,
  }
}

/// Encodes a reply and reads it back in two steps, as the client does.
fn reply<R: Serialize + DeserializeOwned + PartialEq>(name: String, outcome: Result<R, Error>) -> Sample {
  let sent = Reply { id: 7, outcome };
  let json = json(&sent);
  let message: ServiceMessage<&RawValue> = serde_json::from_str(&json).expect("a message");
  let debug = format!("{sent:?} {message:?}");
  let ServiceMessage::Reply(raw) = message else {
    panic!("{name} is not a reply");
  };
  let read = Reply {
    id: raw.id,
    outcome: raw.outcome.map(parse),
  };
  assert!(read == sent, "{name} does not decode to itself");
  Sample { name, json, debug }
}

fn exchange<P, R>(method: Method, params: P, result: R) -> [Sample; 2]
where
  P: Serialize + DeserializeOwned + PartialEq,
  R: Serialize + DeserializeOwned + PartialEq,
{
  [request(method, params), reply(format!("Reply::{method:?}"), Ok(result))]
}

/// The `match` stops compiling when a method is added: it goes in `METHODS` too.
fn call(method: Method) -> [Sample; 2] {
  match method {
    Method::Hello => exchange(
      method,
      Hello { range: RANGE },
      HelloReply {
        range: RANGE,
        version: "1.8.0 (abc1234)".to_string(),
        features: vec![features::TUNNEL_ENGINE.to_string(), features::PROXY.to_string()],
      },
    ),
    Method::Probe => exchange(
      method,
      v6::<ProbeRequest>("ProbeRequest"),
      v6::<ProbeReply>("ProbeReply::Prompt"),
    ),
    Method::ConnectAuth => exchange(method, v6::<ConnectAuthRequest>("ConnectAuthRequest"), 3_u64),
    Method::Disconnect => exchange(method, (), ()),
    Method::Answer => exchange(
      method,
      Answer {
        prompt_id: 41,
        answer: v6::<PromptAnswer>("PromptAnswer::Credential"),
      },
      (),
    ),
    Method::ExtendSession => exchange(method, (), ()),
    Method::TakeIssuedSignIn => exchange(method, 3_u64, Some(v6::<SavedSignIn>("SavedSignIn"))),
    Method::PromptDetails => exchange(method, 41_u64, v6::<AuthPrompt>("AuthPrompt::Saml")),
    Method::State => exchange(method, (), v6::<ServiceState>("ServiceState(AuthRequired)")),
    Method::Statistics => exchange(method, (), Some(v6::<TunnelStatistics>("TunnelStatistics"))),
    Method::VpncScripts => exchange(method, (), vec!["/usr/share/vpnc-scripts/vpnc-script".to_string()]),
    Method::Unknown => panic!("nobody sends it"),
  }
}

/// The `match` stops compiling when a code is added: it goes in `CODES` too.
fn refusal(code: ErrorCode) -> Sample {
  let message = match code {
    ErrorCode::NotAuthorized => "Not authorised to manage the VPN".to_string(),
    ErrorCode::Busy => "An attempt is running".to_string(),
    ErrorCode::NotController => "Only the caller that started the attempt may do this".to_string(),
    ErrorCode::StalePrompt => "Prompt 40 is not the current one".to_string(),
    ErrorCode::InvalidRequest => "invalid ProbeRequest: Data at line 1 column 20".to_string(),
    ErrorCode::Rejected => serde_json::to_string(&v6::<Failure>("Failure")).expect("serialize"),
    ErrorCode::NotConnected => "No tunnel is up".to_string(),
    ErrorCode::NotAllowed => "The portal does not allow extending this session".to_string(),
    ErrorCode::Internal => "request check failed".to_string(),
  };
  reply::<()>(format!("Reply(error {code:?})"), Err(Error { code, message }))
}

fn state_changed() -> Sample {
  let sent = Event {
    event: EventKind::StateChanged,
    data: v6::<ServiceState>("ServiceState(AuthRequired)"),
  };
  let json = json(&sent);
  let message: ServiceMessage<&RawValue> = serde_json::from_str(&json).expect("a message");
  let debug = format!("{sent:?} {message:?}");
  let ServiceMessage::Event(raw) = message else {
    panic!("not an event");
  };
  assert_eq!((raw.event, parse(raw.data)), (sent.event, sent.data));
  Sample {
    name: "Event::StateChanged".to_string(),
    json,
    debug,
  }
}

fn samples() -> Vec<Sample> {
  let mut all: Vec<Sample> = METHODS.into_iter().flat_map(call).collect();
  all.push(reply(
    "Reply::Statistics(none)".to_string(),
    Ok(None::<TunnelStatistics>),
  ));
  all.extend(CODES.map(refusal));
  all.push(state_changed());
  all
}

#[test]
fn wire_format_is_unchanged() {
  let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/wire_pipe.snapshot");
  let mut actual = format!(
    "# gp-protocol envelope on a pipe, protocol {PROTOCOL_MIN}..={PROTOCOL_MAX}\n\
     # Generated: UPDATE_WIRE_SNAPSHOT=1 cargo test --test wire_pipe\n"
  );
  for sample in samples() {
    actual.push_str(&format!("\n## {}\n{}\n", sample.name, sample.json));
  }
  if std::env::var_os("UPDATE_WIRE_SNAPSHOT").is_some() {
    std::fs::write(path, &actual).expect("write snapshot");
    return;
  }
  let expected =
    std::fs::read_to_string(path).expect("tests/wire_pipe.snapshot; create it with UPDATE_WIRE_SNAPSHOT=1");
  assert!(
    actual == expected,
    "The envelope on a pipe changed. If that is intended, regenerate the snapshot with \
     UPDATE_WIRE_SNAPSHOT=1 cargo test --test wire_pipe."
  );
}

/// Not in the snapshot only, which can be regenerated: these two never change.
#[test]
fn the_hello_of_every_version() {
  let read: Request<Hello> = serde_json::from_str(r#"{"id":1,"method":"Hello","params":{"range":[7,9]}}"#).unwrap();
  assert_eq!((read.id, read.method, read.params.range), (1, Method::Hello, (7, 9)));

  let wire = r#"{"id":1,"result":{"range":[7,9],"version":"3.0.0","features":["later"]}}"#;
  let sent = Reply {
    id: 1,
    outcome: Ok(HelloReply {
      range: (7, 9),
      version: "3.0.0".to_string(),
      features: vec!["later".to_string()],
    }),
  };
  assert_eq!(serde_json::to_string(&sent).unwrap(), wire);
  assert_eq!(
    serde_json::from_str::<ServiceMessage<HelloReply>>(wire).unwrap(),
    ServiceMessage::Reply(sent)
  );
}

#[test]
fn debug_prints_no_content() {
  let samples = samples();
  let mut content = [
    "S3cr3t-PIN-4711",
    "hunter2-pw",
    "cookie-ABCDEF",
    "pr0xy-pw-0815",
    "SAML-REQUEST-SENTINEL",
    "alice",
  ]
  .map(String::from)
  .to_vec();
  content.extend(["certificate:cookie-ABCDEF", "key:S3cr3t-PIN-4711"].map(|bytes| STANDARD.encode(bytes)));
  for text in content {
    assert!(samples.iter().any(|sample| sample.json.contains(&text)), "no {text:?}");
    for sample in &samples {
      assert!(!sample.debug.contains(&text), "{}: {}", sample.name, sample.debug);
    }
  }
}

#[test]
fn an_error_decides_and_null_is_a_result() {
  let outcome = |wire: &str| match serde_json::from_str::<ServiceMessage<Option<u32>>>(wire).unwrap() {
    ServiceMessage::Reply(reply) => reply.outcome.map_err(|error| error.code),
    ServiceMessage::Event(_) => panic!("{wire} is an event"),
  };
  assert_eq!(outcome(r#"{"id":1,"result":null}"#), Ok(None));
  assert_eq!(outcome(r#"{"id":1,"result":null,"error":null}"#), Ok(None));
  assert_eq!(outcome(r#"{"id":1,"result":5}"#), Ok(Some(5)));
  let busy = r#""error":{"code":"Busy","message":""}"#;
  assert_eq!(outcome(&format!(r#"{{"id":1,{busy}}}"#)), Err(ErrorCode::Busy));
  assert_eq!(
    outcome(&format!(r#"{{"id":1,"result":null,{busy}}}"#)),
    Err(ErrorCode::Busy)
  );
}

#[test]
fn what_is_neither_a_reply_nor_an_event_is_refused() {
  for wire in [
    "{}",
    r#"{"id":1}"#,
    r#"{"result":1}"#,
    r#"{"event":"StateChanged"}"#,
    r#"{"id":1,"result":1,"event":"StateChanged","data":1}"#,
    r#"{"id":1,"id":2,"result":1}"#,
  ] {
    assert!(serde_json::from_str::<ServiceMessage<u32>>(wire).is_err(), "{wire}");
  }
}

#[test]
fn names_of_a_later_version_are_read_and_never_sent() {
  let wire = r#"{"id":9,"later":true,"method":"Later","params":[{"a":1}]}"#;
  let request: Request<&RawValue> = serde_json::from_str(wire).unwrap();
  assert_eq!((request.id, request.method), (9, Method::Unknown));

  let wire = r#"{"id":9,"error":{"code":"Later","message":"","later":1}}"#;
  let ServiceMessage::Reply(reply) = serde_json::from_str::<ServiceMessage<&RawValue>>(wire).unwrap() else {
    panic!("not a reply");
  };
  assert_eq!(reply.outcome.unwrap_err().code, ErrorCode::Internal);

  let wire = r#"{"event":"Later","data":{"a":1}}"#;
  let ServiceMessage::Event(event) = serde_json::from_str::<ServiceMessage<&RawValue>>(wire).unwrap() else {
    panic!("not an event");
  };
  assert_eq!(event.event, EventKind::Unknown);

  assert!(serde_json::to_string(&Method::Unknown).is_err());
  assert!(serde_json::to_string(&EventKind::Unknown).is_err());
}

/// So the secrets in it are in the frame only, which its reader wipes.
#[test]
fn a_raw_content_stays_in_the_frame() {
  let inside = |frame: &[u8], raw: &RawValue| frame.as_ptr_range().contains(&raw.get().as_ptr());

  let [request, _] = call(Method::ConnectAuth);
  let frame = request.json.as_bytes();
  let read: Request<&RawValue> = serde_json::from_slice(frame).unwrap();
  assert!(inside(frame, read.params));

  let [_, reply] = call(Method::TakeIssuedSignIn);
  let frame = reply.json.as_bytes();
  let ServiceMessage::Reply(read) = serde_json::from_slice::<ServiceMessage<&RawValue>>(frame).unwrap() else {
    panic!("not a reply");
  };
  assert!(inside(frame, read.outcome.unwrap()));
}
