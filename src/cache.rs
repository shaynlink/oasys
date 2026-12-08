use crate::state::{write_file_ensuring_parent, OasysPaths};
use anyhow::Result;
use std::path::Path;

/// Initializes `~/.oasys/cache` and writes unified OCI + polyglot cache manifests (`oasys-cache`).
pub fn init_cache_manifests(paths: &OasysPaths, out_override: Option<&Path>) -> Result<std::path::PathBuf> {
    paths.ensure_layout()?;
    let target_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir("oasys-cache"));

    let zot_config = r#"{
  "storage": {
    "rootDirectory": "/var/lib/registry",
    "dedupe": true,
    "gc": true
  },
  "http": {
    "address": "0.0.0.0",
    "port": "5050"
  },
  "extensions": {
    "sync": {
      "enable": true,
      "registries": [
        {
          "urls": ["https://registry-1.docker.io"],
          "onDemand": true,
          "tlsVerify": true,
          "content": [{"prefix": "**", "destination": "/docker.io"}]
        },
        {
          "urls": ["https://ghcr.io"],
          "onDemand": true,
          "tlsVerify": true,
          "content": [{"prefix": "**", "destination": "/ghcr.io"}]
        }
      ]
    }
  }
}
"#;

    let k8s_yaml = r#"apiVersion: v1
kind: Namespace
metadata:
  name: oasys-cache
  labels:
    kubernetes.io/metadata.name: oasys-cache
    oasys.dev/managed: "true"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-zot-config
  namespace: oasys-cache
data:
  config.json: |
    {
      "storage": {
        "rootDirectory": "/var/lib/registry",
        "dedupe": true,
        "gc": true
      },
      "http": {
        "address": "0.0.0.0",
        "port": "5050"
      },
      "extensions": {
        "sync": {
          "enable": true,
          "registries": [
            {
              "urls": ["https://registry-1.docker.io"],
              "onDemand": true,
              "tlsVerify": true,
              "content": [{"prefix": "**", "destination": "/docker.io"}]
            },
            {
              "urls": ["https://ghcr.io"],
              "onDemand": true,
              "tlsVerify": true,
              "content": [{"prefix": "**", "destination": "/ghcr.io"}]
            }
          ]
        }
      }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oasys-oci-cache
  namespace: oasys-cache
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oasys-oci-cache
  template:
    metadata:
      labels:
        app: oasys-oci-cache
    spec:
      containers:
        - name: zot
          image: ghcr.io/project-zot/zot-linux-arm64:latest
          ports:
            - containerPort: 5050
          volumeMounts:
            - name: zot-config
              mountPath: /etc/zot
      volumes:
        - name: zot-config
          configMap:
            name: oasys-zot-config
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-oci-cache
  namespace: oasys-cache
spec:
  selector:
    app: oasys-oci-cache
  ports:
    - port: 5050
      targetPort: 5050
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oasys-npm-cache
  namespace: oasys-cache
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oasys-npm-cache
  template:
    metadata:
      labels:
        app: oasys-npm-cache
    spec:
      containers:
        - name: verdaccio
          image: verdaccio/verdaccio:6
          ports:
            - containerPort: 4873
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-npm-cache
  namespace: oasys-cache
spec:
  selector:
    app: oasys-npm-cache
  ports:
    - port: 4873
      targetPort: 4873
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oasys-python-cache
  namespace: oasys-cache
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oasys-python-cache
  template:
    metadata:
      labels:
        app: oasys-python-cache
    spec:
      containers:
        - name: devpi
          image: scrapinghub/devpi:latest
          ports:
            - containerPort: 3141
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-python-cache
  namespace: oasys-cache
spec:
  selector:
    app: oasys-python-cache
  ports:
    - port: 3141
      targetPort: 3141
"#;

    write_file_ensuring_parent(&target_dir.join("zot-config.json"), zot_config)?;
    write_file_ensuring_parent(&target_dir.join("oasys-cache.yaml"), k8s_yaml)?;
    Ok(target_dir)
}

/// Prints shell environment exports that unify package caches on the macOS host using APFS.
pub fn render_cache_shell_exports(paths: &OasysPaths) -> String {
    let cache = paths.cache_dir();
    format!(
        r#"# Oasys unified polyglot cache (APFS)
export OASYS_CACHE_DIR="{0}"
export NPM_CONFIG_CACHE="{0}/node/npm"
export PNPM_HOME="{0}/node/pnpm"
export BUN_INSTALL_CACHE_DIR="{0}/node/bun"
export UV_CACHE_DIR="{0}/python/uv"
export PIP_CACHE_DIR="{0}/python/pip"
export GOMODCACHE="{0}/go/mod"
export GOCACHE="{0}/go/build"
export CARGO_HOME="{0}/rust/cargo"
"#,
        cache.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn generates_valid_cache_manifests_with_zot_configmap() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-cache-{nanos}")),
        };
        let out = init_cache_manifests(&paths, None).unwrap();
        let raw = fs::read_to_string(out.join("oasys-cache.yaml")).unwrap();
        assert!(raw.contains("name: oasys-zot-config"));
        for doc in serde_yaml_ng::Deserializer::from_str(&raw) {
            let val = serde_yaml_ng::Value::deserialize(doc).unwrap();
            assert!(val.is_mapping());
        }
        let _ = fs::remove_dir_all(&paths.root);
    }
}
