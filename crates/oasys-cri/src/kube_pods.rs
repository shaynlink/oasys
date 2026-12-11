use crate::error::Result;
use crate::plan::{EmptyDir, PlannedContainer, empty_dirs_from_pod, plan_from_pod};
use base64::Engine;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod, Secret};
use kube::{Api, Client};
use oasys_image::RegistryAuth;

/// Pod lu dans l'API au moment de `RunPodSandbox` (ADR-003 : disques connus au démarrage).
pub struct PodInfo {
    pub planned: Vec<PlannedContainer>,
    pub auths: Vec<(String, RegistryAuth)>,
    /// Dossiers des emptyDir dans le disque scratch.
    pub empty_dirs: Vec<EmptyDir>,
}

/// Normalise une clé de `.dockerconfigjson` (`https://index.docker.io/v1/` → `docker.io`).
pub fn registry_host(key: &str) -> String {
    let without_scheme = key.split_once("://").map_or(key, |(_, rest)| rest);
    let host = without_scheme.split('/').next().unwrap_or_default();
    match host {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".into(),
        other => other.into(),
    }
}

/// Identifiants par registre d'un secret `kubernetes.io/dockerconfigjson`.
pub fn docker_config_auths(raw: &[u8]) -> Vec<(String, RegistryAuth)> {
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return vec![];
    };
    let Some(auths) = parsed.get("auths").and_then(|a| a.as_object()) else {
        return vec![];
    };
    auths
        .iter()
        .filter_map(|(registry, entry)| {
            let field = |name: &str| {
                entry
                    .get(name)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let (user, password) = match field("auth") {
                encoded if !encoded.is_empty() => {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .ok()?;
                    let text = String::from_utf8(decoded).ok()?;
                    let (u, p) = text.split_once(':')?;
                    (u.to_string(), p.to_string())
                }
                _ => (field("username"), field("password")),
            };
            (!user.is_empty())
                .then(|| (registry_host(registry), RegistryAuth::Basic(user, password)))
        })
        .collect()
}

/// Identifiants applicables à `registry`, anonymes sinon.
pub fn auth_for(auths: &[(String, RegistryAuth)], registry: &str) -> RegistryAuth {
    auths
        .iter()
        .find(|(host, _)| host == registry)
        .map(|(_, auth)| auth.clone())
        .unwrap_or(RegistryAuth::Anonymous)
}

/// Le Pod `namespace/name` s'il existe avec cet UID.
pub async fn get_pod(
    client: &Client,
    namespace: &str,
    name: &str,
    uid: &str,
) -> Result<Option<Pod>> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    Ok(pods
        .get_opt(name)
        .await?
        .filter(|pod| pod.metadata.uid.as_deref() == Some(uid)))
}

/// Volume (PV) lié à la claim, `None` tant qu'elle n'est pas liée.
pub async fn claim_volume(client: &Client, namespace: &str, claim: &str) -> Result<Option<String>> {
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);
    Ok(claims
        .get_opt(claim)
        .await?
        .and_then(|pvc| pvc.spec)
        .and_then(|spec| spec.volume_name)
        .filter(|name| !name.is_empty()))
}

/// Lit le Pod (vérifie l'UID) et ses `imagePullSecrets`. `None` si le Pod n'existe pas dans l'API.
pub async fn fetch_pod(
    client: &Client,
    namespace: &str,
    name: &str,
    uid: &str,
) -> Result<Option<PodInfo>> {
    let Some(pod) = get_pod(client, namespace, name, uid).await? else {
        return Ok(None);
    };
    let secrets: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let mut auths = Vec::new();
    for reference in pod
        .spec
        .iter()
        .flat_map(|s| s.image_pull_secrets.iter().flatten())
    {
        if let Some(secret) = secrets.get_opt(&reference.name).await?
            && let Some(raw) = secret
                .data
                .as_ref()
                .and_then(|d| d.get(".dockerconfigjson"))
        {
            auths.extend(docker_config_auths(&raw.0));
        }
    }
    Ok(Some(PodInfo {
        planned: plan_from_pod(&pod),
        auths,
        empty_dirs: empty_dirs_from_pod(&pod),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_config_json_is_parsed() {
        let auth = base64::engine::general_purpose::STANDARD.encode("bob:s3cret");
        let raw = serde_json::json!({"auths": {
            "https://index.docker.io/v1/": {"auth": auth},
            "ghcr.io": {"username": "alice", "password": "pat"},
            "empty.example": {}
        }})
        .to_string();
        let auths = docker_config_auths(raw.as_bytes());
        assert_eq!(auths.len(), 2);
        assert!(
            matches!(auth_for(&auths, "docker.io"), RegistryAuth::Basic(u, p) if u == "bob" && p == "s3cret")
        );
        assert!(matches!(auth_for(&auths, "ghcr.io"), RegistryAuth::Basic(u, _) if u == "alice"));
        assert!(matches!(
            auth_for(&auths, "quay.io"),
            RegistryAuth::Anonymous
        ));
        assert!(docker_config_auths(b"not json").is_empty());
    }
}
