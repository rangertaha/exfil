//! Ctrl-C during a rendered crawl ends it: no fallback browser is started
//! after the user asked to stop. A separate test binary, because the
//! interrupt is process-wide and would stop the library's other crawl tests.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use exfil_remote::browser::{crawl_with_fallback, interrupt, Chosen};

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_crawl_does_not_fall_back_to_another_browser() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("chrome");
    std::fs::write(&fake, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let chosen = Chosen::Chrome {
        path: fake,
        version: "test".into(),
        downloaded: false,
        note: None,
    };

    interrupt();
    let err = crawl_with_fallback(chosen, "http://127.0.0.1:9/", 1, 0)
        .await
        .err()
        .expect("an interrupted crawl fails");
    let msg = format!("{err:#}");
    assert!(msg.contains("interrupted"), "{msg}");
    assert!(!msg.contains("could not start"), "{msg}");
}
