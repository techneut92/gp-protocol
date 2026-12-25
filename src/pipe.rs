// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The envelope of protocol 6 on a named pipe, where nothing gives what D-Bus
//! has by itself: the names of methods and errors, the call that a reply
//! belongs to, and the properties of the interface. Types only; the transport
//! is with its two users.
//!
//! A frame is the length of its JSON, a little endian `u32` of at most
//! [`MAX_FRAME_LEN`], and then the JSON. The client sends [`Request`]s, first
//! [`Method::Hello`]. The service sends nothing before that one, then
//! [`Reply`]s, in any order, and [`Event`]s; the client reads both as
//! [`ServiceMessage`]. A frame that is longer or holds anything else ends the
//! connection.
//!
//! Params and results can hold secrets. Read a frame in two steps, first with
//! serde_json's `&RawValue` as the content and then that as its own type: the
//! first step copies nothing, and a request that is refused for its method or
//! params still has an id to answer. `Debug` leaves the content out, since a
//! raw one would print its secrets.

use std::fmt;

use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{PROTOCOL_MAX, PROTOCOL_MIN};

/// The most bytes of JSON in one frame. The largest message is a
/// `ConnectAuthRequest`, whose certificate and key take 175 KiB together.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// The range that both sides give in their hello. Protocol 5 is for D-Bus only.
pub const RANGE: (u32, u32) = (PROTOCOL_MIN, PROTOCOL_MAX);

/// The members of the D-Bus interface under their own names, with the types of
/// their params and result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Method {
  /// [`Hello`], [`HelloReply`]. In place of the properties.
  Hello,
  /// [`ProbeRequest`](crate::ProbeRequest), [`ProbeReply`](crate::ProbeReply).
  Probe,
  /// [`ConnectAuthRequest`](crate::ConnectAuthRequest), the attempt id as `u64`.
  ConnectAuth,
  /// `()`, `()`.
  Disconnect,
  /// [`Answer`], `()`.
  Answer,
  /// `()`, `()`.
  ExtendSession,
  /// The attempt id as `u64`, `Option<`[`SavedSignIn`](crate::SavedSignIn)`>`.
  TakeIssuedSignIn,
  /// The prompt id as `u64`, [`AuthPrompt`](crate::AuthPrompt).
  PromptDetails,
  /// `()`, [`ServiceState`](crate::ServiceState).
  State,
  /// `()`, `Option<`[`TunnelStatistics`](crate::TunnelStatistics)`>`.
  Statistics,
  /// `()`, `Vec<String>`.
  VpncScripts,
  /// A method that this version does not know: refused with
  /// [`ErrorCode::InvalidRequest`].
  #[serde(other, skip_serializing)]
  Unknown,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request<P> {
  /// Chosen by the client, and not that of another call that still waits.
  pub id: u64,
  pub method: Method,
  pub params: P,
}

impl<P> fmt::Debug for Request<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Request")
      .field("id", &self.id)
      .field("method", &self.method)
      .finish_non_exhaustive()
  }
}

/// The params of [`Method::Hello`]. Its shape and that of [`HelloReply`] stay
/// the same in every protocol version: this is where the two sides find out
/// whether they share one, with [`negotiate`](crate::negotiate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
  /// The oldest and the newest protocol version of the client.
  pub range: (u32, u32),
}

/// The result of [`Method::Hello`]. The service gives it also when the ranges
/// do not meet, and only then closes: the client shows which side is too old.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReply {
  /// The oldest and the newest protocol version of the service.
  pub range: (u32, u32),
  pub version: String,
  /// Names of [`features`](crate::features).
  pub features: Vec<String>,
}

/// The params of [`Method::Answer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
  pub prompt_id: u64,
  pub answer: crate::PromptAnswer,
}

/// The reply to the request with this id: `result` or `error` on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct Reply<R> {
  pub id: u64,
  pub outcome: Result<R, Error>,
}

impl<R> fmt::Debug for Reply<R> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Reply")
      .field("id", &self.id)
      .field("error", &self.outcome.as_ref().err())
      .finish_non_exhaustive()
  }
}

impl<R: Serialize> Serialize for Reply<R> {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let mut reply = serializer.serialize_struct("Reply", 2)?;
    reply.serialize_field("id", &self.id)?;
    match &self.outcome {
      Ok(result) => reply.serialize_field("result", result)?,
      Err(error) => reply.serialize_field("error", error)?,
    }
    reply.end()
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
  pub code: ErrorCode,
  /// English, for the log. With [`ErrorCode::Rejected`] the JSON of a
  /// [`Failure`](crate::Failure).
  pub message: String,
}

/// The errors of the D-Bus interface, under their own names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
  NotAuthorized,
  /// An attempt, a probe or an extension runs already.
  Busy,
  /// Only the connection that started the attempt may do this.
  NotController,
  /// The prompt id is not that of the current prompt.
  StalePrompt,
  InvalidRequest,
  Rejected,
  /// No tunnel is up.
  NotConnected,
  /// The portal does not allow it.
  NotAllowed,
  /// The service failed, or gave a code that this version does not know.
  #[serde(other)]
  Internal,
}

/// What the service sends without a request.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Event<S> {
  pub event: EventKind,
  pub data: S,
}

impl<S> fmt::Debug for Event<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Event")
      .field("event", &self.event)
      .finish_non_exhaustive()
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventKind {
  /// [`ServiceState`](crate::ServiceState).
  StateChanged,
  /// An event that this version does not know: ignored.
  #[serde(other, skip_serializing)]
  Unknown,
}

/// A frame from the service, as the client reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Fields<T>", bound(deserialize = "T: Deserialize<'de>"))]
pub enum ServiceMessage<T> {
  Reply(Reply<T>),
  Event(Event<T>),
}

/// Every key of a reply and an event. An untagged or flattened enum would copy
/// the secrets of a result, and cannot hold a `RawValue`.
#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct Fields<T> {
  id: Option<u64>,
  #[serde(default, deserialize_with = "present")]
  result: Option<T>,
  error: Option<Error>,
  event: Option<EventKind>,
  #[serde(default, deserialize_with = "present")]
  data: Option<T>,
}

/// `Some` also for `null`, which is the result of a call without one.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<Option<T>, D::Error> {
  T::deserialize(deserializer).map(Some)
}

impl<T> TryFrom<Fields<T>> for ServiceMessage<T> {
  type Error = &'static str;

  fn try_from(fields: Fields<T>) -> Result<Self, Self::Error> {
    match (fields.id, fields.event) {
      (Some(id), None) => {
        let outcome = match fields.error {
          Some(error) => Err(error),
          None => Ok(fields.result.ok_or("a reply without result and error")?),
        };
        Ok(Self::Reply(Reply { id, outcome }))
      }
      (None, Some(event)) => {
        let data = fields.data.ok_or("an event without data")?;
        Ok(Self::Event(Event { event, data }))
      }
      _ => Err("neither a reply nor an event"),
    }
  }
}
