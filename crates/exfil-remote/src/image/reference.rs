//! Image references (`nginx`, `ghcr.io/org/app:1.4`, `host:5000/a@sha256:…`)
//! and platforms (`linux/arm64`), normalised the way Docker does.

use anyhow::{bail, Result};

/// A normalised image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Registry host (and port): `docker.io`, `ghcr.io`, `localhost:5000`.
    pub registry: String,
    /// Repository path: `library/nginx`, `org/app`.
    pub repository: String,
    /// Tag, when one was given (or `latest` when neither tag nor digest was).
    pub tag: Option<String>,
    /// Manifest digest, when one was given.
    pub digest: Option<String>,
}

impl Reference {
    /// Parse a user-typed reference.
    pub fn parse(s: &str) -> Result<Reference> {
        let s = s.trim();
        if s.is_empty() {
            bail!("empty image reference");
        }
        let (name, digest) = match s.split_once('@') {
            Some((n, d)) => {
                let hex = d.strip_prefix("sha256:").unwrap_or("");
                if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!("bad image digest {d:?} (expected sha256:<64 hex>)");
                }
                (n, Some(d.to_ascii_lowercase()))
            }
            None => (s, None),
        };
        // A tag is a `:` after the last `/` (a `:` before it is a port).
        let last_slash = name.rfind('/').map_or(0, |i| i + 1);
        let (name, tag) = match name[last_slash..].rfind(':') {
            Some(i) => (
                &name[..last_slash + i],
                Some(name[last_slash + i + 1..].to_string()),
            ),
            None => (name, None),
        };
        // The first component is a registry when it looks like a host.
        let (registry, repository) = match name.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), rest.to_string())
            }
            _ => ("docker.io".to_string(), name.to_string()),
        };
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        if repository.is_empty() || tag.as_deref() == Some("") {
            bail!("bad image reference {s:?}");
        }
        let tag = match (&tag, &digest) {
            (None, None) => Some("latest".to_string()),
            _ => tag,
        };
        Ok(Reference {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// `registry/repository[:tag]` (the digest is shown separately).
    pub fn display(&self) -> String {
        match &self.tag {
            Some(t) => format!("{}/{}:{t}", self.registry, self.repository),
            None => format!("{}/{}", self.registry, self.repository),
        }
    }

    /// The host the registry API answers on (`registry-1.docker.io` for
    /// Docker Hub).
    pub fn api_host(&self) -> &str {
        if self.registry == "docker.io" {
            "registry-1.docker.io"
        } else {
            &self.registry
        }
    }

    /// `http` for a registry on this machine, `https` everywhere else.
    pub fn scheme(&self) -> &'static str {
        let host = self
            .registry
            .rsplit_once(':')
            .map_or(self.registry.as_str(), |(h, _)| h);
        if host == "localhost" || host == "127.0.0.1" || host == "[::1]" {
            "http"
        } else {
            "https"
        }
    }
}

/// An image platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// `linux`.
    pub os: String,
    /// `amd64`, `arm64`, …
    pub arch: String,
    /// `v8`, `v7`, … when given.
    pub variant: Option<String>,
}

impl Platform {
    /// The platform this machine runs (`linux/<arch>`).
    pub fn host() -> Platform {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "x86" => "386",
            "powerpc64" => "ppc64le",
            other => other,
        };
        Platform {
            os: "linux".into(),
            arch: arch.into(),
            variant: None,
        }
    }

    /// Parse `os/arch[/variant]`.
    pub fn parse(s: &str) -> Result<Platform> {
        let parts: Vec<&str> = s.trim().split('/').collect();
        match parts.as_slice() {
            [os, arch] if !os.is_empty() && !arch.is_empty() => Ok(Platform {
                os: os.to_string(),
                arch: arch.to_string(),
                variant: None,
            }),
            [os, arch, v] if !os.is_empty() && !arch.is_empty() && !v.is_empty() => Ok(Platform {
                os: os.to_string(),
                arch: arch.to_string(),
                variant: Some(v.to_string()),
            }),
            _ => bail!("bad platform {s:?} (expected os/arch[/variant], e.g. linux/arm64)"),
        }
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.arch)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_hub_shorthand_normalises() {
        let r = Reference::parse("nginx").unwrap();
        assert_eq!(r.display(), "docker.io/library/nginx:latest");
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(r.scheme(), "https");
        let r = Reference::parse("bitnami/redis:7").unwrap();
        assert_eq!(r.display(), "docker.io/bitnami/redis:7");
    }

    #[test]
    fn other_registries_digests_and_ports() {
        let r = Reference::parse("ghcr.io/o/a:1.4").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str(), r.tag.as_deref()),
            ("ghcr.io", "o/a", Some("1.4"))
        );
        let d = format!("sha256:{}", "a".repeat(64));
        let r = Reference::parse(&format!("localhost:5000/a@{d}")).unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.digest.as_deref(), Some(d.as_str()));
        assert_eq!(r.tag, None);
        assert_eq!(r.display(), "localhost:5000/a");
        assert_eq!(r.scheme(), "http");
        assert_eq!(
            Reference::parse("127.0.0.1:9/x/y:2").unwrap().scheme(),
            "http"
        );
        assert!(Reference::parse("").is_err());
        assert!(Reference::parse("a@sha256:short").is_err());
    }

    #[test]
    fn platforms_parse_and_default_to_the_host() {
        let p = Platform::parse("linux/arm64/v8").unwrap();
        assert_eq!(
            (p.os.as_str(), p.arch.as_str(), p.variant.as_deref()),
            ("linux", "arm64", Some("v8"))
        );
        assert!(Platform::parse("linux").is_err());
        let h = Platform::host();
        assert_eq!(h.os, "linux");
        assert!(!h.arch.is_empty() && h.arch != "x86_64");
    }
}
