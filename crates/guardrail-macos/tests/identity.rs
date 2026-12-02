#![cfg(target_os = "macos")]

use guardrail_core::Backend;
use guardrail_macos::MacosBackend;

mod common;

#[test]
fn concurrent_spawns_get_distinct_denial_ids() {
    let backend = MacosBackend::new(common::base()).expect("backend");
    let first = backend
        .spawn(common::probe(&["noop"]))
        .expect("first spawn");
    let second = backend
        .spawn(common::probe(&["noop"]))
        .expect("second spawn");

    let first_id = first.denial_id().to_owned();
    let second_id = second.denial_id().to_owned();
    assert_eq!(first_id.len(), 32);
    assert_eq!(second_id.len(), 32);
    assert!(first_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(second_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_ne!(first_id, second_id);

    first.wait_with_output().expect("first wait");
    second.wait_with_output().expect("second wait");
}
