// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

use crate::failure::Failure;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
  /// Unix seconds, computed once by the backend.
  pub expires_at: Option<u64>,
  /// The warning in effect: the portal's lifetime warning, else
  /// `{priorSecs: 600, message: ""}` whenever `expires_at` is known. Drives the
  /// notification and the automatic extension.
  pub lifetime_warning: Option<SessionWarning>,
  pub inactivity_warning: Option<SessionWarning>,
  pub admin_logout_message: Option<String>,
  /// The portal's `allow-extend-session`.
  pub can_extend: bool,
  pub extension: Extension,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionWarning {
  pub prior_secs: u32,
  pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Extension {
  None,
  InProgress,
  Extended { at: u64 },
  Failed { at: u64, failure: Failure },
}
