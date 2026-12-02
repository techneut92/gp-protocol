//! Protocol 5 is frozen: `gp_protocol::v5` encodes and decodes exactly as
//! gp-protocol 1.6.0 does.
//!
//! `wire_v5.snapshot` is a byte copy of the 1.6.0 `tests/wire_format.snapshot`
//! (CI also compares it with the published crate). `wire_v5_variants.snapshot`
//! was written by gp-protocol 1.6.0 itself: a binary depending on
//! `gp-protocol = "=1.6.0"` that includes `support/v5_samples.rs` after
//! `use gp_protocol::*;`. Neither file is ever regenerated.

use gp_protocol::v5::request::UpdateLogLevelRequest;
use gp_protocol::v5::*;

include!("support/v5_samples.rs");

fn read(name: &str) -> String {
  std::fs::read_to_string(format!("{}/tests/{name}", env!("CARGO_MANIFEST_DIR"))).expect(name)
}

fn sections(snapshot: &str) -> Vec<(&str, &str)> {
  snapshot
    .split("\n## ")
    .skip(1)
    .map(|section| {
      let (name, body) = section.split_once('\n').expect("section name");
      (name, body.strip_suffix('\n').expect("section end"))
    })
    .collect()
}

#[test]
fn encodes_the_1_6_0_snapshot_byte_for_byte() {
  assert_eq!(
    render(&snapshot_header(), &snapshot_samples()),
    read("wire_v5.snapshot")
  );
}

#[test]
fn encodes_every_other_value_as_1_6_0_does() {
  assert_eq!(
    render(VARIANTS_HEADER, &variant_samples()),
    read("wire_v5_variants.snapshot")
  );
}

#[test]
fn decodes_every_1_6_0_value_and_encodes_it_back() {
  for file in ["wire_v5.snapshot", "wire_v5_variants.snapshot"] {
    let snapshot = read(file);
    let sections = sections(&snapshot);
    assert!(!sections.is_empty(), "{file} has no sections");
    for (name, body) in sections {
      let reencoded = if name.starts_with("WsRequest::") {
        json(&serde_json::from_str::<WsRequest>(body).expect(name))
      } else {
        json(&serde_json::from_str::<WsEvent>(body).expect(name))
      };
      assert_eq!(reencoded, body, "{file}: {name}");
    }
  }
}
