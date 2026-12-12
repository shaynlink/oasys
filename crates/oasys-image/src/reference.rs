use crate::error::{ImageError, Result};

/// Registre implicite des noms courts (`nginx` → `docker.io/library/nginx:latest`).
pub const DEFAULT_REGISTRY: &str = "docker.io";
/// Registres servis par le cache pull-through zot (`oasys cache`), sous `<miroir>/<registre>/…`.
pub const MIRRORED_REGISTRIES: [&str; 4] = ["docker.io", "ghcr.io", "quay.io", "registry.k8s.io"];

/// Référence d'image normalisée, au format attendu par le kubelet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

fn invalid(reference: &str, reason: &'static str) -> ImageError {
    ImageError::InvalidReference {
        reference: reference.into(),
        reason,
    }
}

impl ImageReference {
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(invalid(input, "vide"));
        }
        let (name, digest) = match trimmed.split_once('@') {
            Some((name, digest)) => (name, Some(digest.to_string())),
            None => (trimmed, None),
        };
        if let Some(digest) = &digest {
            let valid = digest.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            });
            if !valid {
                return Err(invalid(input, "digest attendu: sha256:<64 hex minuscules>"));
            }
        }
        let last_slash = name.rfind('/').map_or(0, |i| i + 1);
        let (path, tag) = match name[last_slash..].rfind(':') {
            Some(i) => (
                &name[..last_slash + i],
                Some(name[last_slash + i + 1..].to_string()),
            ),
            None => (name, None),
        };
        if let Some(tag) = &tag {
            let valid = !tag.is_empty()
                && tag.len() <= 128
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && !tag.starts_with(['.', '-']);
            if !valid {
                return Err(invalid(input, "tag invalide"));
            }
        }
        let (registry, repository) = match path.split_once('/') {
            Some((first, rest)) if first.contains(['.', ':']) || first == "localhost" => {
                (first.to_string(), rest.to_string())
            }
            _ => (DEFAULT_REGISTRY.to_string(), path.to_string()),
        };
        let registry = if registry == "index.docker.io" || registry == "registry-1.docker.io" {
            DEFAULT_REGISTRY.to_string()
        } else {
            registry
        };
        let repository = if registry == DEFAULT_REGISTRY && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        let valid_repo = !repository.is_empty()
            && repository.split('/').all(|part| {
                !part.is_empty()
                    && part.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                    })
            });
        if !valid_repo {
            return Err(invalid(
                input,
                "dépôt invalide (minuscules, chiffres, . _ - /)",
            ));
        }
        let tag = if tag.is_none() && digest.is_none() {
            Some("latest".to_string())
        } else {
            tag
        };
        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// `registry/repository`
    pub fn name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    /// Forme canonique `registry/repo[:tag][@digest]`.
    pub fn canonical(&self) -> String {
        let mut out = self.name();
        if let Some(tag) = &self.tag {
            out.push(':');
            out.push_str(tag);
        }
        if let Some(digest) = &self.digest {
            out.push('@');
            out.push_str(digest);
        }
        out
    }

    /// `registry/repo:tag` (vide si la référence n'a qu'un digest).
    pub fn repo_tag(&self) -> Option<String> {
        self.tag
            .as_ref()
            .map(|tag| format!("{}:{tag}", self.name()))
    }

    pub fn repo_digest(&self, digest: &str) -> String {
        format!("{}@{digest}", self.name())
    }

    /// Même image servie par le miroir zot, si le registre y est mis en cache.
    pub fn via_mirror(&self, mirror: &str) -> Option<Self> {
        MIRRORED_REGISTRIES
            .contains(&self.registry.as_str())
            .then(|| Self {
                registry: mirror.to_string(),
                repository: format!("{}/{}", self.registry, self.repository),
                tag: self.tag.clone(),
                digest: self.digest.clone(),
            })
    }

    pub(crate) fn to_oci(&self) -> oci_client::Reference {
        match (&self.tag, &self.digest) {
            (Some(tag), Some(digest)) => oci_client::Reference::with_tag_and_digest(
                self.registry.clone(),
                self.repository.clone(),
                tag.clone(),
                digest.clone(),
            ),
            (_, Some(digest)) => oci_client::Reference::with_digest(
                self.registry.clone(),
                self.repository.clone(),
                digest.clone(),
            ),
            (Some(tag), None) => oci_client::Reference::with_tag(
                self.registry.clone(),
                self.repository.clone(),
                tag.clone(),
            ),
            (None, None) => oci_client::Reference::with_tag(
                self.registry.clone(),
                self.repository.clone(),
                "latest".into(),
            ),
        }
    }
}

impl std::fmt::Display for ImageReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.canonical())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_get_registry_library_and_latest() {
        let r = ImageReference::parse("nginx").expect("parse");
        assert_eq!(r.canonical(), "docker.io/library/nginx:latest");
        let r = ImageReference::parse("bitnami/redis:7.4").expect("parse");
        assert_eq!(r.canonical(), "docker.io/bitnami/redis:7.4");
        let r = ImageReference::parse("index.docker.io/library/busybox:1.37").expect("parse");
        assert_eq!(r.canonical(), "docker.io/library/busybox:1.37");
    }

    #[test]
    fn explicit_registries_ports_and_digests() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let r =
            ImageReference::parse(&format!("localhost:5050/team/app:v1@{digest}")).expect("parse");
        assert_eq!(r.registry, "localhost:5050");
        assert_eq!(r.repository, "team/app");
        assert_eq!(r.tag.as_deref(), Some("v1"));
        assert_eq!(r.digest.as_deref(), Some(digest.as_str()));
        let r = ImageReference::parse(&format!("ghcr.io/org/tool@{digest}")).expect("parse");
        assert_eq!(r.tag, None);
        assert_eq!(r.repo_tag(), None);
        assert_eq!(r.repo_digest(&digest), format!("ghcr.io/org/tool@{digest}"));
    }

    #[test]
    fn invalid_references_are_rejected() {
        for bad in [
            "",
            "Nginx",
            "nginx:",
            "nginx@sha256:abc",
            "a//b",
            "nginx:-bad",
        ] {
            assert!(
                ImageReference::parse(bad).is_err(),
                "{bad} devrait être refusé"
            );
        }
    }

    #[test]
    fn mirrored_registries_are_rewritten_under_the_cache() {
        let r = ImageReference::parse("registry.k8s.io/pause:3.10").expect("parse");
        let m = r.via_mirror("127.0.0.1:5050").expect("mirrored");
        assert_eq!(m.canonical(), "127.0.0.1:5050/registry.k8s.io/pause:3.10");
        let local = ImageReference::parse("localhost:5050/app:dev").expect("parse");
        assert!(local.via_mirror("127.0.0.1:5050").is_none());
    }
}
