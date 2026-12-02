//! Decoded `SecretBytes` never reach freed heap memory in clear, whether
//! decoding succeeds or fails. The allocator scans every freed block for the
//! plaintext while a decode runs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use gp_protocol::SecretBytes;
use zeroize::Zeroizing;

const MARKER: &[u8] = b"PLAINTEXT-KEY-42";

static SCANNING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicBool = AtomicBool::new(false);

struct ScanOnFree;

unsafe impl GlobalAlloc for ScanOnFree {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    System.alloc(layout)
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    if SCANNING.load(SeqCst)
      && std::slice::from_raw_parts(ptr, layout.size())
        .windows(MARKER.len())
        .any(|window| window == MARKER)
    {
      FOUND.store(true, SeqCst);
    }
    System.dealloc(ptr, layout);
  }
}

#[global_allocator]
static ALLOCATOR: ScanOnFree = ScanOnFree;

fn encoded(len: usize) -> String {
  let mut plaintext = Zeroizing::new(MARKER.repeat(len.div_ceil(MARKER.len())));
  plaintext.truncate(len);
  STANDARD.encode(&*plaintext)
}

#[test]
fn decoded_bytes_are_zeroized_before_they_are_freed() {
  let key = encoded(3 * MARKER.len());
  let cases = [
    ("valid", format!("{key}AA=="), true),
    ("over the cap", encoded(SecretBytes::MAX_LEN + 1), false),
    ("padded with a trailing CRLF", format!("{key}AA==\r\n"), false),
    ("unpadded with a trailing newline", format!("{key}AA\n"), false),
    ("non-canonical last symbol", format!("{key}AB=="), false),
  ];

  let mut freed_in_clear = Vec::new();
  for (case, encoded, valid) in cases {
    let json = serde_json::to_string(&encoded).unwrap();
    FOUND.store(false, SeqCst);
    SCANNING.store(true, SeqCst);
    let decoded = serde_json::from_str::<SecretBytes>(&json).map(|bytes| bytes.expose().starts_with(MARKER));
    SCANNING.store(false, SeqCst);
    assert_eq!(decoded.as_ref().ok(), valid.then_some(&true), "{case}: {decoded:?}");
    if FOUND.load(SeqCst) {
      freed_in_clear.push(case);
    }
  }
  assert!(
    freed_in_clear.is_empty(),
    "decoded key bytes freed in clear: {freed_in_clear:?}"
  );
}
