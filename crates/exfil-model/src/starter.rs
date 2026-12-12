//! A path model for a fresh install, so `--ranked` and `--budget` rank by
//! something before `exfil train` has scans to learn from.
//!
//! It's fitted from a fixed list of places secrets and keys tend to live
//! (`.env`, `.aws/credentials`, `id_rsa`, `wp-config.php`, …) against
//! ordinary source, docs and assets, under a spread of parent directories.
//! The fit is deterministic. A model trained on your own scans knows your
//! trees and replaces it.

use crate::model::TrainConfig;
use crate::stored::{ScorerKind, StoredScorer};

/// Where files usually sit, from shallow to deep.
const PREFIXES: &[&str] = &[
    "",
    "app/",
    "src/",
    "api/",
    "backend/",
    "deploy/",
    "infra/",
    "home/user/",
    "home/user/projects/web/",
    "root/",
    "srv/www/",
    "opt/service/",
    "var/www/html/",
    "services/billing/",
];

/// Files that often hold a secret, a key or a credential.
const RISKY: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    "config/secrets.yml",
    "config/database.yml",
    "config/master.key",
    "settings.py",
    "local_settings.py",
    "wp-config.php",
    "config.php",
    "appsettings.json",
    "appsettings.Production.json",
    "application.properties",
    "application.yml",
    "web.config",
    ".aws/credentials",
    ".aws/config",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    "id_rsa",
    "server.key",
    "private.pem",
    "certs/tls.key",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".docker/config.json",
    ".kube/config",
    "kubeconfig",
    "terraform.tfvars",
    "secrets.auto.tfvars",
    "docker-compose.yml",
    "credentials.json",
    "service-account.json",
    ".htpasswd",
    "backup.sql",
    "dump.sql",
    "users.csv",
    "keys.txt",
    ".bash_history",
    "id_dsa",
];

/// Files that rarely do.
const ORDINARY: &[&str] = &[
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    ".gitignore",
    "Makefile",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "src/main.rs",
    "src/lib.rs",
    "src/index.ts",
    "src/components/Button.tsx",
    "src/utils/format.js",
    "lib/helpers.rb",
    "pkg/server/handler.go",
    "app/models/user.py",
    "tests/test_api.py",
    "test/unit/parser.test.js",
    "docs/index.md",
    "docs/guide/install.md",
    "assets/logo.png",
    "static/css/site.css",
    "static/js/app.min.js",
    "public/favicon.ico",
    "images/banner.jpg",
    "fonts/inter.woff2",
    "templates/index.html",
    "migrations/0001_initial.py",
    "node_modules/lodash/lodash.js",
    "node_modules/react/index.js",
    "vendor/autoload.php",
    "build/output.js",
    "dist/bundle.js",
    "target/release/app.d",
    "locales/en.json",
    "scripts/lint.sh",
    "examples/hello.py",
    "include/util.h",
    "src/parser.c",
    "styles/theme.scss",
    "data/countries.json",
    ".github/workflows/ci.yml",
    "Dockerfile",
    "requirements.txt",
];

/// The labelled paths the starter model is fitted to.
pub fn samples() -> Vec<(String, bool)> {
    let mut out = Vec::with_capacity(PREFIXES.len() * (RISKY.len() + ORDINARY.len()));
    for prefix in PREFIXES {
        for f in RISKY {
            out.push((format!("{prefix}{f}"), true));
        }
        for f in ORDINARY {
            out.push((format!("{prefix}{f}"), false));
        }
    }
    out
}

/// The starter model.
pub fn scorer() -> StoredScorer {
    let cfg = TrainConfig {
        states: 4,
        iterations: 15,
        ..TrainConfig::default()
    };
    StoredScorer::fit(ScorerKind::PathHmm, &samples(), &cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_ranks_likely_secrets_first_in_trees_it_never_saw() {
        let s = scorer();
        let m = s.as_scorer();
        let risky = [
            "customer-portal/.env",
            "x/y/.aws/credentials",
            "svc/config/database.yml",
            "deploy/k8s/kubeconfig",
        ];
        let ordinary = [
            "customer-portal/README.md",
            "x/y/src/widget.ts",
            "svc/static/css/main.css",
            "deploy/docs/notes.md",
        ];
        for (r, o) in risky.iter().zip(ordinary) {
            assert!(m.score(r) > m.score(o), "{r} vs {o}");
        }
    }

    #[test]
    fn it_fits_the_same_every_time() {
        let a = serde_json::to_string(&scorer()).unwrap();
        let b = serde_json::to_string(&scorer()).unwrap();
        assert_eq!(a, b);
    }
}
