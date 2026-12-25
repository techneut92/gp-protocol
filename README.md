# gp-protocol

The versioned wire protocol between the [GP Client](https://github.com/techneut92/gp-client)
GUI and its privileged backend, [`gpservice`](https://github.com/techneut92/GlobalProtect-Service),
for GlobalProtect-compatible VPN setups.

This crate is the single source of truth for every message the two sides
exchange over the backend's D-Bus system service or a named pipe. Both ends
depend on it, so the wire format cannot drift silently: snapshot tests pin the
serialized shape of every type, and a negotiated protocol version turns a real
incompatibility into a clear "update the GUI" or "update the backend" message.

It is deliberately dependency-light (serde, zeroize and base64, plus jiff for
the protocol 5 helpers) so a GUI can depend on it without
inheriting the backend's HTTP/TLS/PKCS#11 stack.

This crate is primarily useful to the GP Client project itself; it is published
so the protocol contract is public, versioned, and reusable.

## Protocol versions

- **Protocol 6**, at the crate root: `ServiceState` and `VpnState` (the broadcast
  state, with attempt and prompt ids), `ProbeRequest` and `ProbeReply`,
  `ConnectAuthRequest` (`Target`, `AuthCredential`, `GatewayMode`,
  `TunnelOptions`), `PromptAnswer`, `Failure` and `FailureKind`,
  `ConnectedInfo` and `TunnelStatistics`, `SessionInfo`, `SavedSignIn`.
- **`gp_protocol::pipe`**, the envelope of protocol 6 on a named pipe, for a backend
  on Windows: requests with an id, replies, events, error codes, and a hello in
  place of the D-Bus properties. Types only: the transport is with its users.
- **Protocol 5**, frozen in `gp_protocol::v5`: the gp-protocol 1.6.0 types,
  byte-identical on the wire, so a backend can keep serving GP Client 1.6.1.

`PROTOCOL_MIN..=PROTOCOL_MAX` is the range the crate root speaks (6..=6), and
`v5::PROTOCOL_MIN..=v5::PROTOCOL_MAX` the range of `v5` (5..=5). A backend that
serves both advertises 5..=6. `negotiate(peer_min, peer_max)` returns the
highest version both sides speak, or whether the peer is too old or too new.
The protocol version is independent of the crate version.

Code written against 1.6 imports `gp_protocol::v5` instead of the crate root.

## Secrets

Secrets travel as `Secret` (text) or `SecretBytes` (binary: base64 on the wire,
at most 64 KiB). Both are zeroized on drop and print only their length in
`Debug`. No `ServiceState` holds a secret or a SAML request. Client
certificates and keys travel as data, never as paths the backend would open.

## Provenance & license

Authored by Dylan Westra. Wire field names and value vocabularies are protocol
facts (the observed GlobalProtect service behavior and the GP Client IPC
contract); the code expressing them here was written for this crate.

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Copyright © 2026 Dylan Westra.
