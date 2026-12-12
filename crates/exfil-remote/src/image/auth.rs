//! Registry credentials, from the files Docker and Podman already keep:
//! `auths` entries, or the credential helper the user's Docker config names
//! (`docker-credential-<name>`, which is how ECR, GCR and ACR logins work).

use std::path::PathBuf;

use anyhow::Result;
use serde_json::Value;

/// A username and password (or token) for a registry.
pub type Credentials = (String, String);

/// Credentials for `registry`, and the name of the helper that produced
/// them, if one ran. No credentials is not an error.
pub fn credentials_for(registry: &str) -> Result<(Option<Credentials>, Option<String>)> {
    let keys = lookup_keys(registry);
    for file in config_files() {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let Ok(cfg) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        // A helper named for this registry wins over stored entries, as in
        // Docker itself.
        if let Some(helper) = keys
            .iter()
            .find_map(|k| cfg.get("credHelpers")?.get(k)?.as_str())
        {
            return Ok((run_helper(helper, &keys[0]), Some(helper.to_string())));
        }
        if let Some(creds) = keys.iter().find_map(|k| {
            let auth = cfg.get("auths")?.get(k)?.get("auth")?.as_str()?;
            decode_auth(auth)
        }) {
            return Ok((Some(creds), None));
        }
        if let Some(store) = cfg.get("credsStore").and_then(Value::as_str) {
            if let Some(creds) = run_helper(store, &keys[0]) {
                return Ok((Some(creds), Some(store.to_string())));
            }
        }
    }
    Ok((None, None))
}

/// The keys a registry may be stored under; the first is what helpers are
/// asked for.
fn lookup_keys(registry: &str) -> Vec<String> {
    if registry == "docker.io" {
        return [
            "https://index.docker.io/v1/",
            "index.docker.io",
            "docker.io",
            "registry-1.docker.io",
        ]
        .map(String::from)
        .to_vec();
    }
    vec![registry.to_string(), format!("https://{registry}")]
}

/// Docker's config (`$DOCKER_CONFIG/config.json`, else `~/.docker/`), then
/// Podman's (`$XDG_RUNTIME_DIR/containers/auth.json`).
fn config_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    match std::env::var_os("DOCKER_CONFIG") {
        Some(dir) => out.push(PathBuf::from(dir).join("config.json")),
        None => {
            if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            {
                out.push(PathBuf::from(home).join(".docker").join("config.json"));
            }
        }
    }
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") {
        out.push(PathBuf::from(run).join("containers").join("auth.json"));
    }
    out
}

/// `base64(user:pass)` -> `(user, pass)`.
fn decode_auth(auth: &str) -> Option<Credentials> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(auth.trim())
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

/// Ask `docker-credential-<name> get` for `server`'s login. Any failure (no
/// such program, not logged in) means no credentials, not an error.
fn run_helper(name: &str, server: &str) -> Option<Credentials> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(format!("docker-credential-{name}"))
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child
        .stdin
        .take()?
        .write_all(format!("{server}\n").as_bytes())
        .ok()?;
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    let user = v.get("Username")?.as_str()?.to_string();
    let secret = v.get("Secret")?.as_str()?.to_string();
    (!secret.is_empty()).then_some((user, secret))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Environment variables are process-wide; tests that set them run one
    /// at a time.
    static ENV: Mutex<()> = Mutex::new(());

    fn with_env<T>(vars: &[(&str, &std::path::Path)], f: impl FnOnce() -> T) -> T {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<_> = vars
            .iter()
            .map(|(k, _)| (*k, std::env::var_os(k)))
            .collect();
        for (k, v) in vars {
            // SAFETY-free: set_var is safe in edition 2021; serialised by ENV.
            std::env::set_var(k, v);
        }
        let out = f();
        for (k, v) in saved {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        out
    }

    #[test]
    fn auths_entries_are_used() {
        let dir = tempfile::tempdir().unwrap();
        // base64("user:pass") = dXNlcjpwYXNz
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"auths":{"ghcr.io":{"auth":"dXNlcjpwYXNz"},"https://index.docker.io/v1/":{"auth":"aHViOmh1Yg=="}}}"#,
        )
        .unwrap();
        let empty = tempfile::tempdir().unwrap();
        with_env(
            &[
                ("DOCKER_CONFIG", dir.path()),
                ("XDG_RUNTIME_DIR", empty.path()),
            ],
            || {
                assert_eq!(
                    credentials_for("ghcr.io").unwrap(),
                    (Some(("user".into(), "pass".into())), None)
                );
                assert_eq!(
                    credentials_for("docker.io").unwrap().0,
                    Some(("hub".into(), "hub".into()))
                );
                assert_eq!(credentials_for("quay.io").unwrap(), (None, None));
            },
        );
    }

    #[test]
    fn a_credential_helper_is_run() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"credHelpers":{"123.dkr.ecr.us-east-1.amazonaws.com":"test"}}"#,
        )
        .unwrap();
        let bin = dir.path().join("docker-credential-test");
        std::fs::write(
            &bin,
            "#!/bin/sh\nread server\necho \"{\\\"ServerURL\\\":\\\"$server\\\",\\\"Username\\\":\\\"AWS\\\",\\\"Secret\\\":\\\"s3cret\\\"}\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let path = std::path::PathBuf::from(path);
        with_env(&[("DOCKER_CONFIG", dir.path()), ("PATH", &path)], || {
            assert_eq!(
                credentials_for("123.dkr.ecr.us-east-1.amazonaws.com").unwrap(),
                (Some(("AWS".into(), "s3cret".into())), Some("test".into()))
            );
        });
    }
}
