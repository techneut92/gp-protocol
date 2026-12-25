# Changelog

All notable changes to this crate are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.9.0] - 2026-12-25

The messages of protocol 6 on a named pipe and the smart card of Windows, for a gpservice and a GP Client on Windows. The wire protocol stays 6.

### Added

- `ClientCertificate::SmartCard`: a certificate whose key is on a smart card, as Windows lists it, with the name of the key, the chain and the PIN. Only a backend on Windows takes it, and 1.8.0 and older refuse a request with it.
- `pipe`: the envelope of protocol 6 on a named pipe, for a backend on Windows. `Request`, `Reply`, `Event` and `Error` carry the names of the D-Bus interface, `Hello` takes the place of its properties, and `MAX_FRAME_LEN` is the limit of a frame. Types only, without a transport. `Debug` leaves out what they hold.
- The `wire_pipe` snapshot with the request and the reply of every method, every error code and the event, and tests that the hello keeps its shape, that names of a later version are read, and that reading copies no secret out of the frame.

### Changed

- The documentation of `TunnelEngine`, `TunnelOptions.engine`, `TunnelOptions.rekey`, `ConnectedInfo.advised_engine` and `unsupported` says what a backend after 1.8.0 does, which has only its own engine. The types stay the same.

## [1.8.0] - 2026-12-24

A tunnel engine of its own in gpservice, for GP Client 2.1.0 and gpservice 1.8.0. The wire protocol stays 6.

### Added

- `TunnelOptions.engine` with `TunnelEngine`: the tunnel engine a connection asks for, openconnect or the backend's native one.
- `TunnelOptions.rekey` with `TunnelRekey`: when the native engine fetches new keys, at the gateway's interval, by the session's lifetime, at a fixed interval or never.
- `Target.proxy` with `ProxyOptions`: an HTTP or SOCKS5 proxy for the probe, the sign-in and the tunnel. The password is a `Secret`; the URL never holds a user name or password. `Debug` shows neither of them, also when the URL has them.
- `ConnectedInfo.engine`: the engine that carries the tunnel.
- `ConnectedInfo.advised_engine`: the engine a backend advises to choose instead, when it is going to drop the one that runs. In both fields the name of an engine that this version does not know reads as `None`.
- `Failure.unsupported` and `SkippedGateway.unsupported`: why the native engine cannot serve a gateway, for the GUI to show.
- `features`: the names a backend lists in its `Features` property, so that a GUI knows which of these options it reads.
- The `wire_v6_1_7_0` tests: gp-protocol 1.7.0 and this version read each other's protocol 6 values. They use the published 1.7.0 crate as a dev-dependency and a frozen copy of its snapshot.

### Changed

- Every new field is optional and the wire protocol stays 6: in a value from gp-protocol 1.7.0 they read as `None`, and 1.7.0 ignores them. Code that builds `Target`, `TunnelOptions`, `ConnectedInfo`, `Failure` or `SkippedGateway` with a struct literal has to add them.

### Fixed

- The README names the current dependencies; chrono and humantime went in 1.7.0.
- The README links to the GP Client and gpservice repositories; the GP Client link went to the backend, under its old name.

## [1.7.0] - 2026-12-11

Wire protocol 6, for GP Client 2.0 and gpservice 1.7.0.

### Added

- Wire protocol 6 at the crate root, with `PROTOCOL_MIN = PROTOCOL_MAX = 6`.
- `negotiate()` and `Compat`: the one rule for choosing a protocol version from the peer's range.
- `ServiceState` with an attempt id, and a `VpnState` with `Authenticating`, `AuthRequired`, a prompt id on every prompt, reconnect progress and `Disconnecting { cancelling }`.
- `PromptAnswer` to answer the current prompt: an MFA response, a gateway choice, a gateway sign-in or a fresh prelogin.
- Typed failures: `Failure` and `FailureKind`, with the reason a server certificate was refused, shared by the backend, the GUI core and the SSO helper.
- `DisconnectReason` for every ending: user, external request, controller lost, failed, dropped, session ended and smart card removed.
- `Target`, `ClientProfile` and `SsoMode`, shared by `ProbeRequest` and `ConnectAuthRequest`; `AuthPrompt` with the SAML method.
- Remembered sign-in: `SavedSignIn`, `AuthCredential::SavedSignIn`, `ConnectAuthRequest.rememberSignIn` and `SignInUse`.
- Gateway modes with automatic fallback (`GatewayMode`, `GatewayTry`, `SkippedGateway`) and the gateway IP family (`IpPreference`).
- Connection details: `TunnelConfiguration`, `TunnelTransport` and `TunnelStatistics`.
- Session expiry and extension: `SessionInfo.expiresAt`, `canExtend` and `extension`, and `TunnelOptions.autoExtendSession`.
- Client certificates sent as data: `ClientCertificate` holds a PKCS#11 URI with a separate PIN, or the certificate and key bytes.
- `Secret` and `SecretBytes`, zeroized on drop, whose `Debug` prints only the length. `SecretBytes` is base64 on the wire, holds at most 64 KiB and leaves no decoded copy in freed memory, also when decoding fails.
- The `wire_v6` snapshot with one value per protocol 6 type and variant, and tests for camelCase keys, `Debug` without secrets, decoded `SecretBytes` never freed in clear, states without secrets, the design's wire examples and the negotiation table.
- The `wire_v5` tests: the 1.6.0 snapshot byte for byte, every other protocol 5 value as gp-protocol 1.6.0 writes it, and decoding of all of them. CI also compares the protocol 5 snapshot with the published 1.6.0 crate.

### Changed

- `serde_json` is a dev-dependency only; the crate itself does not use it.
- The 1.6.0 types moved, unchanged on the wire, to `gp_protocol::v5`, with `v5::PROTOCOL_MIN = v5::PROTOCOL_MAX = 5`. Code that used them imports `gp_protocol::v5` instead of the crate root.
- CI runs clippy with warnings denied and fails on unformatted code.
- Every dependency at its latest version, serde_json at least 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659). The unmaintained chrono and humantime are gone: `v5::format_duration_secs` and the local time in `v5::SessionInfo::log_summary` print the same text as before, now through jiff and the crate's own formatter.

### Removed

- The specta dependency and its `Type` derives.
- From the crate root, kept in `v5` only: `PROTOCOL_VERSION`, `WsRequest`, `WsEvent`, `VpnEnv`, `ConnectRequest`, `ConnectArgs` (its fields moved into `Target` and `TunnelOptions`), `AuthCredential::CertOnly`, `ProbeReply::Error.cert_needed` (now `FailureKind::ClientCertificateRequired`), `SessionInfo.expires_in_human`, the gateway priorities, `csd_uid`, `csd_wrapper`, `VpnState::label()` and `format_duration_secs`.
