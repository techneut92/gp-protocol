// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a backend can do within its protocol version: the names in the
//! `Features` property of its D-Bus interface, or in its hello on a pipe
//! ([`HelloReply`](crate::pipe::HelloReply)). A backend without the property
//! has none of them, and a reader ignores a name it does not know.

/// `TunnelOptions.engine` and `TunnelOptions.rekey`.
pub const TUNNEL_ENGINE: &str = "tunnelEngine";

/// `Target.proxy`. Without it a backend connects past the proxy.
pub const PROXY: &str = "proxy";
