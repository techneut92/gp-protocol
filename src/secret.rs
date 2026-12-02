// Copyright (c) 2026 Dylan Westra
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A secret string. Zeroized on drop; `Debug` prints only its length.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
  pub fn new(value: impl Into<String>) -> Self {
    Self(value.into())
  }

  pub fn expose(&self) -> &str {
    &self.0
  }
}

impl From<String> for Secret {
  fn from(value: String) -> Self {
    Self(value)
  }
}

impl From<&str> for Secret {
  fn from(value: &str) -> Self {
    Self(value.to_owned())
  }
}

impl fmt::Debug for Secret {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Secret({})", self.0.len())
  }
}

/// Secret binary data, such as a client certificate or key. Base64 on the wire
/// (standard alphabet, padded; unpadded input is accepted), at most
/// [`SecretBytes::MAX_LEN`] bytes. Zeroized on drop; `Debug` prints only its length.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretBytes(#[serde(with = "crate::secret::b64")] Vec<u8>);

impl SecretBytes {
  pub const MAX_LEN: usize = 64 * 1024;

  pub fn new(bytes: Vec<u8>) -> Result<Self, SecretTooLarge> {
    within_cap(bytes).map(Self)
  }

  pub fn expose(&self) -> &[u8] {
    &self.0
  }
}

impl TryFrom<Vec<u8>> for SecretBytes {
  type Error = SecretTooLarge;

  fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
    Self::new(bytes)
  }
}

impl fmt::Debug for SecretBytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "SecretBytes({})", self.0.len())
  }
}

/// The data exceeds [`SecretBytes::MAX_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretTooLarge;

impl fmt::Display for SecretTooLarge {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "secret data exceeds {} bytes", SecretBytes::MAX_LEN)
  }
}

impl std::error::Error for SecretTooLarge {}

fn within_cap(mut bytes: Vec<u8>) -> Result<Vec<u8>, SecretTooLarge> {
  if bytes.len() > SecretBytes::MAX_LEN {
    bytes.zeroize();
    return Err(SecretTooLarge);
  }
  Ok(bytes)
}

mod b64 {
  use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT as ENGINE;
  use base64::Engine;
  use serde::de::Error;
  use serde::{Deserialize, Deserializer, Serializer};
  use zeroize::Zeroizing;

  use super::{within_cap, SecretBytes, SecretTooLarge};

  const MAX_ENCODED_LEN: usize = SecretBytes::MAX_LEN.div_ceil(3) * 4;

  pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&Zeroizing::new(ENGINE.encode(bytes)))
  }

  pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let encoded = Zeroizing::new(String::deserialize(deserializer)?);
    if encoded.len() > MAX_ENCODED_LEN {
      return Err(D::Error::custom(SecretTooLarge));
    }
    let mut bytes = Zeroizing::new(vec![0; base64::decoded_len_estimate(encoded.len())]);
    let len = ENGINE
      .decode_slice(encoded.as_bytes(), &mut bytes)
      .map_err(D::Error::custom)?;
    bytes.truncate(len);
    within_cap(std::mem::take(&mut *bytes)).map_err(D::Error::custom)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn debug_prints_only_the_length() {
    assert_eq!(format!("{:?}", Secret::new("hunter2-pw")), "Secret(10)");
    assert_eq!(
      format!("{:?}", SecretBytes::new(b"cookie-ABCDEF".to_vec()).unwrap()),
      "SecretBytes(13)"
    );
  }

  #[test]
  fn secret_is_a_plain_string_on_the_wire() {
    let secret: Secret = serde_json::from_str(r#""hunter2-pw""#).unwrap();
    assert_eq!(secret.expose(), "hunter2-pw");
    assert_eq!(serde_json::to_string(&secret).unwrap(), r#""hunter2-pw""#);
  }

  #[test]
  fn secret_bytes_encode_padded_and_decode_either_way() {
    let bytes = SecretBytes::new(b"ab".to_vec()).unwrap();
    assert_eq!(serde_json::to_string(&bytes).unwrap(), r#""YWI=""#);
    for encoded in [r#""YWI=""#, r#""YWI""#] {
      let decoded: SecretBytes = serde_json::from_str(encoded).unwrap();
      assert_eq!(decoded.expose(), b"ab");
    }
  }

  #[test]
  fn secret_bytes_reject_invalid_base64() {
    assert!(serde_json::from_str::<SecretBytes>(r#""not base64!""#).is_err());
    assert!(serde_json::from_str::<SecretBytes>(r#""YWJj-_""#).is_err());
  }

  #[test]
  fn secret_bytes_accept_64_kib_and_reject_more() {
    let encode = |len: usize| serde_json::to_string(&b64_string(&vec![7u8; len])).unwrap();

    let at_cap: SecretBytes = serde_json::from_str(&encode(SecretBytes::MAX_LEN)).unwrap();
    assert_eq!(at_cap.expose().len(), SecretBytes::MAX_LEN);
    assert!(serde_json::from_str::<SecretBytes>(&encode(SecretBytes::MAX_LEN + 1)).is_err());
    assert!(serde_json::from_str::<SecretBytes>(&encode(SecretBytes::MAX_LEN + 2)).is_err());
    assert!(serde_json::from_str::<SecretBytes>(&encode(4 * SecretBytes::MAX_LEN)).is_err());

    assert!(SecretBytes::new(vec![0; SecretBytes::MAX_LEN]).is_ok());
    assert_eq!(SecretBytes::new(vec![0; SecretBytes::MAX_LEN + 1]), Err(SecretTooLarge));
  }

  fn b64_string(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
  }
}
