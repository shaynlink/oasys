//! Per-module Helm values and Oasys-native manifests, all wired to the shared backends
//! (`platform_shared`): no module gets its own database, cache, registry, issuer or IdP.

use crate::pki::{ensure_domain_cert, init_root_ca};
use crate::platform::{PLATFORM_NAMESPACE, PlatformComponent, PlatformContext};
use crate::platform_shared::{
    AUTH_NAMESPACE, CA_BUNDLE_CONFIGMAP, CA_BUNDLE_DIR, DEX_ADMIN_EMAIL, DEX_HOST, DEX_HTTPS_PORT,
    DEX_TLS_SECRET, LOKI_URL, OAUTH2_PROXY_COOKIE, OBSERVABILITY_NAMESPACE, OIDC_CLIENTS,
    OTLP_GRPC_ENDPOINT, OidcClient, POSTGRES_HOST, POSTGRES_PORT, PROMETHEUS_PORT,
    PROMETHEUS_SERVICE, PROMETHEUS_URL, PlatformSecrets, REGISTRY_ENDPOINT, VALKEY_HOST,
    VALKEY_PORT, oidc_client, oidc_issuer, postgres_consumer, postgres_uri, public_url,
    render_ca_issuer_manifests, render_postgres_database, render_postgres_manifests,
    render_valkey_manifests, render_zot_manifests, sso_protected_hosts, trusts_oasys_ca,
    valkey_consumer,
};
use crate::render::{indent_block, render_ca_configmap, render_tls_secret};
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::fs;

pub const NATS_IMAGE_TAG: &str = "2.12.12-alpine";
pub const MICROCKS_IMAGE: &str = "quay.io/microcks/microcks-uber:1.16.0-native";

/// When a manifest must be applied relative to the module's Helm chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyPhase {
    /// Namespaces, Secrets, ConfigMaps and backend objects the chart's pods need at start.
    BeforeChart,
    /// Custom resources whose CRDs/webhooks are installed by the chart.
    AfterChart,
}

#[derive(Debug, Clone)]
pub struct ManifestDoc {
    pub file: &'static str,
    pub yaml: String,
    pub sensitive: bool,
    pub phase: ApplyPhase,
}

fn resources(request_mib: u32, limit_mib: u32) -> Value {
    json!({
        "requests": {"cpu": "10m", "memory": format!("{request_mib}Mi")},
        "limits": {"memory": format!("{limit_mib}Mi")}
    })
}

/// Root CA Oasys pour un programme Go : `SSL_CERT_DIR` ajoute le répertoire monté aux racines
/// système (le bundle par défaut reste chargé). Renvoie (volume, montage, variable).
fn oasys_ca_trust() -> (Value, Value, Value) {
    (
        json!({"name": "oasys-ca", "configMap": {"name": CA_BUNDLE_CONFIGMAP}}),
        json!({"name": "oasys-ca", "mountPath": CA_BUNDLE_DIR, "readOnly": true}),
        json!({"name": "SSL_CERT_DIR", "value": format!("/etc/ssl/certs:{CA_BUNDLE_DIR}")}),
    )
}

fn root_ca_pem(ctx: &PlatformContext<'_>) -> Result<String> {
    if !ctx.paths.root_ca_cert().exists() || !ctx.paths.root_ca_key().exists() {
        init_root_ca(ctx.paths, false)?;
    }
    let path = ctx.paths.root_ca_cert();
    fs::read_to_string(&path).with_context(|| format!("Lecture {} impossible", path.display()))
}

fn scrape(port: u16, path: &str) -> Value {
    json!({
        "prometheus.io/scrape": "true",
        "prometheus.io/port": port.to_string(),
        "prometheus.io/path": path
    })
}

/// Helm values of a module, or `None` for native (non-Helm) modules.
pub fn helm_values(
    component: PlatformComponent,
    ctx: &PlatformContext<'_>,
) -> Result<Option<Value>> {
    let tld = ctx.tld;
    let secrets = ctx.secrets;
    let values = match component {
        PlatformComponent::Storage => json!({
            "storageClass": {"name": "oasys-local-path", "defaultClass": true},
            "resources": resources(16, 64)
        }),
        PlatformComponent::CertManager => json!({
            "crds": {"enabled": true},
            "resources": resources(32, 128),
            "podAnnotations": scrape(9402, "/metrics"),
            "prometheus": {"enabled": true, "servicemonitor": {"enabled": false}},
            "webhook": {"resources": resources(16, 64)},
            "cainjector": {"resources": resources(32, 128)}
        }),
        PlatformComponent::Postgres => json!({
            "replicaCount": 1,
            "resources": resources(32, 192),
            "monitoring": {
                "podMonitorEnabled": false,
                "grafanaDashboard": {"create": false}
            }
        }),
        PlatformComponent::Strimzi => json!({
            "watchAnyNamespace": true,
            "resources": resources(160, 384)
        }),
        PlatformComponent::Dapr => json!({
            "global": {
                "ha": {"enabled": false},
                "prometheus": {"enabled": true},
                "scheduler": {"placement": {"enabled": true}}
            },
            "dapr_scheduler": {
                "cluster": {"storageClassName": ctx.storage_class, "storageSize": "1Gi"}
            }
        }),
        PlatformComponent::OpenFeature => json!({}),
        PlatformComponent::EnvoyGateway => json!({
            "deployment": {"envoyGateway": {"resources": resources(64, 256)}}
        }),
        PlatformComponent::Keda => json!({
            "resources": {
                "operator": resources(64, 256),
                "metricServer": resources(48, 192),
                "webhooks": resources(24, 96)
            },
            "prometheus": {"operator": {"enabled": true}, "metricServer": {"enabled": true}},
            "podAnnotations": {"keda": scrape(8080, "/metrics")}
        }),
        PlatformComponent::ExternalSecrets => json!({
            "installCRDs": true,
            "resources": resources(32, 128),
            "webhook": {"resources": resources(16, 64)},
            "certController": {"resources": resources(16, 64)}
        }),
        PlatformComponent::Kyverno => json!({
            "admissionController": {"replicas": 1, "podAnnotations": scrape(8000, "/metrics")},
            "backgroundController": {"enabled": true, "replicas": 1},
            "reportsController": {"enabled": true, "replicas": 1},
            "cleanupController": {"enabled": false}
        }),
        PlatformComponent::Falco => json!({
            "driver": {"kind": "modern_ebpf"},
            "tty": true,
            "collectors": {"kubernetes": {"enabled": false}},
            "metrics": {"enabled": true},
            "podAnnotations": scrape(8765, "/metrics"),
            "resources": resources(96, 512),
            "falco": {"json_output": true},
            "falcosidekick": {
                "enabled": true,
                "replicaCount": 1,
                "webui": {"enabled": false},
                "config": {"loki": {"hostport": LOKI_URL}}
            }
        }),
        PlatformComponent::Spire => {
            let consumer = postgres_consumer(PlatformComponent::Spire)
                .context("SPIRE doit être consommateur Postgres")?;
            json!({
                "global": {"spire": {"trustDomain": "oasys.internal", "clusterName": "oasys"}},
                "spire-server": {
                    "dataStore": {"sql": {
                        "databaseType": "postgres",
                        "databaseName": consumer.name,
                        "host": POSTGRES_HOST,
                        "port": POSTGRES_PORT,
                        "username": consumer.name,
                        "password": secrets.postgres_role_password(consumer.name)?,
                        "options": [{"sslmode": "require"}]
                    }}
                },
                "spiffe-oidc-discovery-provider": {"enabled": false}
            })
        }
        PlatformComponent::InspektorGadget => json!({}),
        PlatformComponent::Dex => dex_values(ctx)?,
        PlatformComponent::OAuth2Proxy => {
            let client = oidc_client(component).context("OAuth2 Proxy doit être client OIDC")?;
            let valkey =
                valkey_consumer(component).context("OAuth2 Proxy doit être client Valkey")?;
            let (ca_volume, ca_mount, ca_env) = oasys_ca_trust();
            json!({
                "config": {
                    "clientID": client.id,
                    "clientSecret": secrets.oidc_client_secret(client.id)?,
                    "cookieSecret": secrets.oauth2_cookie_secret,
                    "cookieName": OAUTH2_PROXY_COOKIE
                },
                "extraArgs": {
                    "provider": "oidc",
                    "oidc-issuer-url": oidc_issuer(tld),
                    // Pas de redirect-url ni de cookie-domain : le gateway sert /oauth2/* sur
                    // chaque hôte protégé et oauth2-proxy en déduit le callback (X-Forwarded-Host).
                    "whitelist-domain": format!(".{tld}"),
                    "email-domain": "*",
                    "reverse-proxy": true,
                    "set-xauthrequest": true,
                    "skip-provider-button": true,
                    // Défaut « force » : Dex redemanderait l'approbation à chaque site.
                    "approval-prompt": "auto",
                    "code-challenge-method": "S256"
                },
                "sessionStorage": {
                    "type": "redis",
                    "redis": {
                        "clientType": "standalone",
                        "password": secrets.valkey_user_password(valkey.user)?,
                        "standalone": {
                            "connectionUrl": format!("redis://{}@{VALKEY_HOST}:{VALKEY_PORT}", valkey.user)
                        }
                    }
                },
                "redis": {"enabled": false},
                "extraVolumes": [ca_volume],
                "extraVolumeMounts": [ca_mount],
                "extraEnv": [ca_env],
                // Utilisateur `nonroot` de l'image distroless, propriétaire de son WORKDIR
                // (/home/nonroot) : vmexec entre dans le WORKDIR après avoir changé d'utilisateur.
                "securityContext": {"runAsUser": 65532, "runAsGroup": 65532},
                "metrics": {"enabled": true},
                "podAnnotations": scrape(44180, "/metrics"),
                "resources": resources(24, 96)
            })
        }
        PlatformComponent::OpenFga => {
            let consumer =
                postgres_consumer(component).context("OpenFGA doit être consommateur Postgres")?;
            json!({
                "replicaCount": 1,
                "datastore": {
                    "engine": "postgres",
                    "uri": postgres_uri(secrets, consumer)?,
                    "applyMigrations": true
                },
                "postgresql": {"enabled": false},
                "mysql": {"enabled": false},
                "playground": {"enabled": false},
                "podAnnotations": scrape(2112, "/metrics"),
                "resources": resources(32, 128)
            })
        }
        PlatformComponent::Headlamp => {
            let client = oidc_client(component).context("Headlamp doit être client OIDC")?;
            let (ca_volume, ca_mount, ca_env) = oasys_ca_trust();
            json!({
                "replicaCount": 1,
                "volumes": [ca_volume],
                "volumeMounts": [ca_mount],
                "env": [ca_env],
                "config": {
                    "oidc": {
                        "clientID": client.id,
                        "clientSecret": secrets.oidc_client_secret(client.id)?,
                        "issuerURL": oidc_issuer(tld),
                        "scopes": "openid,profile,email,groups",
                        "callbackURL": format!("{}{}", public_url(client.host, tld), client.callback_path)
                    }
                },
                "resources": resources(32, 128)
            })
        }
        PlatformComponent::Perses => json!({
            "replicas": 1,
            "volumes": [{"name": "oasys-provisioning", "configMap": {"name": "oasys-perses-provisioning"}}],
            "volumeMounts": [{"name": "oasys-provisioning", "mountPath": "/etc/perses/provisioning", "readOnly": true}],
            "resources": resources(32, 128)
        }),
        PlatformComponent::Kepler => json!({
            "podAnnotations": scrape(9102, "/metrics"),
            "resources": resources(64, 256)
        }),
        PlatformComponent::OpenCost => json!({
            "podAnnotations": scrape(9003, "/metrics"),
            "opencost": {
                "prometheus": {
                    "internal": {
                        "enabled": true,
                        "serviceName": PROMETHEUS_SERVICE,
                        "namespaceName": OBSERVABILITY_NAMESPACE,
                        "port": PROMETHEUS_PORT
                    }
                },
                "exporter": {"resources": resources(96, 384)},
                "ui": {"enabled": true, "resources": resources(16, 64)},
                "metrics": {"serviceMonitor": {"enabled": false}}
            }
        }),
        PlatformComponent::ArgoCd => argocd_values(ctx)?,
        PlatformComponent::Flux => json!({
            "imageAutomationController": {"create": false},
            "imageReflectionController": {"create": false},
            "prometheus": {"podMonitor": {"create": false}}
        }),
        PlatformComponent::SpinKube => json!({}),
        PlatformComponent::ActionsRunnerController => json!({
            "replicaCount": 1,
            "resources": resources(32, 128),
            "flags": {"logLevel": "info", "logFormat": "json"}
        }),
        PlatformComponent::Valkey
        | PlatformComponent::PocketId
        | PlatformComponent::Nats
        | PlatformComponent::Zot
        | PlatformComponent::Shipwright
        | PlatformComponent::Microcks => return Ok(None),
    };
    Ok(Some(values))
}

fn dex_values(ctx: &PlatformContext<'_>) -> Result<Value> {
    let secrets = ctx.secrets;
    let clients = OIDC_CLIENTS
        .iter()
        .map(|client| {
            let mut hosts = vec![client.host];
            // oauth2-proxy sert sa session sur chaque hôte protégé (cookie propre à l'hôte).
            if client.component == PlatformComponent::OAuth2Proxy {
                hosts.extend(sso_protected_hosts());
            }
            let redirects: Vec<String> = hosts
                .iter()
                .map(|host| format!("{}{}", public_url(host, ctx.tld), client.callback_path))
                .collect();
            dex_client(secrets, client, &redirects)
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        // Client public de la CLI (`oasys login`, kubectl) : flux device code seulement, sans
        // secret. Dex y revient par le chemin de son issuer, à déclarer dès qu'il n'est pas `/`.
        .chain([json!({
            "id": crate::login::CLI_CLIENT_ID,
            "name": "Oasys CLI",
            "public": true,
            "redirectURIs": ["/dex/device/callback"]
        })])
        .collect::<Vec<_>>();
    let (ca_volume, ca_mount, ca_env) = oasys_ca_trust();
    Ok(json!({
        "replicaCount": 1,
        "https": {"enabled": true},
        "service": {"ports": {"https": {"port": DEX_HTTPS_PORT}}},
        "volumes": [
            {"name": "tls", "secret": {"secretName": DEX_TLS_SECRET}},
            ca_volume
        ],
        "volumeMounts": [
            {"name": "tls", "mountPath": "/etc/dex-tls", "readOnly": true},
            ca_mount
        ],
        "envVars": [ca_env, {"name": "DEX_SESSIONS_ENABLED", "value": "true"}],
        "podAnnotations": scrape(5558, "/metrics"),
        "resources": resources(24, 96),
        "config": dex_config(
            ctx.paths,
            secrets,
            &DexSite {
                issuer: &oidc_issuer(ctx.tld),
                pocket_id: &crate::pocket_id::issuer(ctx.tld),
                web: json!({
                    "http": "0.0.0.0:5556",
                    "https": "0.0.0.0:5554",
                    "tlsCert": "/etc/dex-tls/tls.crt",
                    "tlsKey": "/etc/dex-tls/tls.key"
                }),
            },
            clients,
        )?
    }))
}

/// Adresses propres à un déploiement de Dex.
pub struct DexSite<'a> {
    pub issuer: &'a str,
    pub pocket_id: &'a str,
    pub web: Value,
}

/// Client OIDC confidentiel de Dex.
pub fn dex_client(
    secrets: &PlatformSecrets,
    client: &OidcClient,
    redirects: &[String],
) -> Result<Value> {
    Ok(json!({
        "id": client.id,
        "name": client.name,
        "secret": secrets.oidc_client_secret(client.id)?,
        "redirectURIs": redirects
    }))
}

/// Configuration de Dex, la même sur les deux moteurs.
pub fn dex_config(
    paths: &OasysPaths,
    secrets: &PlatformSecrets,
    site: &DexSite<'_>,
    clients: Vec<Value>,
) -> Result<Value> {
    let consumer =
        postgres_consumer(PlatformComponent::Dex).context("Dex doit être consommateur Postgres")?;
    Ok(json!({
        "issuer": site.issuer,
        "storage": {
            "type": "postgres",
            "config": {
                "host": POSTGRES_HOST,
                "port": POSTGRES_PORT,
                "database": consumer.name,
                "user": consumer.name,
                "password": secrets.postgres_role_password(consumer.name)?,
                "ssl": {"mode": "require"}
            }
        },
        "web": site.web,
        "telemetry": {"http": "0.0.0.0:5558"},
        "oauth2": {"skipApprovalScreen": true},
        // Une seule connexion pour tous les sites : le cookie de session de Dex évite de repasser
        // par la passkey ou le certificat à chaque nouvel hôte.
        "sessions": {
            "absoluteLifetime": "24h",
            "validIfNotUsedFor": "8h",
            "ssoSharedWithDefault": "all"
        },
        "connectors": [
            crate::pocket_id::dex_connector(secrets, site.pocket_id, site.issuer)?,
            crate::device::dex_connector(paths)?
        ],
        // Compte admin de secours (mot de passe), à côté des passkeys.
        "enablePasswordDB": true,
        "staticPasswords": [{
            "email": DEX_ADMIN_EMAIL,
            "hash": secrets.dex_admin_hash,
            "username": "admin",
            "userID": "oasys-admin"
        }],
        "staticClients": clients
    }))
}

fn argocd_values(ctx: &PlatformContext<'_>) -> Result<Value> {
    let secrets = ctx.secrets;
    let client = oidc_client(PlatformComponent::ArgoCd).context("Argo CD doit être client OIDC")?;
    let valkey =
        valkey_consumer(PlatformComponent::ArgoCd).context("Argo CD doit être client Valkey")?;
    let oidc_config = format!(
        "name: Oasys\nissuer: {}\nclientID: {}\nclientSecret: $oidc.dex.clientSecret\nrequestedScopes: [\"openid\", \"profile\", \"email\"]\nrootCA: |\n{}\n",
        oidc_issuer(ctx.tld),
        client.id,
        indent_block(root_ca_pem(ctx)?.trim_end(), 2)
    );
    Ok(json!({
        "dex": {"enabled": false},
        "redis": {"enabled": false},
        "redis-ha": {"enabled": false},
        "redisSecretInit": {"enabled": false},
        "externalRedis": {
            "host": VALKEY_HOST,
            "port": VALKEY_PORT,
            "username": valkey.user,
            "password": secrets.valkey_user_password(valkey.user)?
        },
        "notifications": {"enabled": false},
        "configs": {
            "params": {"server.insecure": true},
            "cm": {
                "url": public_url(client.host, ctx.tld),
                "oidc.config": oidc_config,
                "admin.enabled": true
            },
            "secret": {"extra": {"oidc.dex.clientSecret": secrets.oidc_client_secret(client.id)?}},
            "rbac": {
                "policy.default": "role:readonly",
                "policy.csv": format!("g, {DEX_ADMIN_EMAIL}, role:admin\n"),
                "scopes": "[email, groups]"
            }
        },
        "controller": {"resources": resources(192, 768)},
        "server": {"resources": resources(48, 192)},
        "repoServer": {"resources": resources(64, 384)},
        "applicationSet": {"resources": resources(32, 128)}
    }))
}

/// Oasys-native manifests of a module (shared-backend objects, CRs, native workloads).
pub fn component_manifests(
    component: PlatformComponent,
    ctx: &PlatformContext<'_>,
) -> Result<Vec<ManifestDoc>> {
    let mut docs = Vec::new();
    if let Some(consumer) = postgres_consumer(component) {
        docs.push(ManifestDoc {
            file: "05-postgres-database.yaml",
            yaml: render_postgres_database(consumer),
            sensitive: false,
            phase: ApplyPhase::BeforeChart,
        });
    }

    if trusts_oasys_ca(component) {
        docs.push(ManifestDoc {
            file: "06-oasys-ca.yaml",
            yaml: render_ca_configmap(
                crate::platform_catalog::platform_spec(component).instance_namespace,
                &root_ca_pem(ctx)?,
            ),
            sensitive: false,
            phase: ApplyPhase::BeforeChart,
        });
    }

    match component {
        PlatformComponent::Dex => {
            let (fullchain, key) =
                ensure_domain_cert(ctx.paths, &format!("{DEX_HOST}.{}", ctx.tld), &[])?;
            docs.push(ManifestDoc {
                file: "07-dex-tls.yaml",
                yaml: render_tls_secret(AUTH_NAMESPACE, DEX_TLS_SECRET, &fullchain, &key),
                sensitive: true,
                phase: ApplyPhase::BeforeChart,
            });
        }
        PlatformComponent::PocketId => docs.push(ManifestDoc {
            file: "10-pocket-id.yaml",
            yaml: crate::pocket_id::render_manifests(ctx)?,
            sensitive: true,
            phase: ApplyPhase::BeforeChart,
        }),
        PlatformComponent::CertManager => docs.push(ManifestDoc {
            file: "10-ca-issuer.yaml",
            yaml: render_ca_issuer_manifests(ctx.paths)?,
            sensitive: true,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Postgres => docs.push(ManifestDoc {
            file: "10-postgres-cluster.yaml",
            yaml: render_postgres_manifests(ctx.secrets, ctx.storage_class)?,
            sensitive: true,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Valkey => docs.push(ManifestDoc {
            file: "10-valkey.yaml",
            yaml: render_valkey_manifests(ctx.secrets, ctx.storage_class)?,
            sensitive: true,
            phase: ApplyPhase::BeforeChart,
        }),
        PlatformComponent::Nats => docs.push(ManifestDoc {
            file: "10-nats-jetstream.yaml",
            yaml: render_nats_manifests(ctx.storage_class),
            sensitive: false,
            phase: ApplyPhase::BeforeChart,
        }),
        PlatformComponent::Strimzi => docs.push(ManifestDoc {
            file: "10-strimzi-kafka.yaml",
            yaml: render_strimzi_manifests(ctx.storage_class),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Dapr => docs.push(ManifestDoc {
            file: "10-dapr-components.yaml",
            yaml: render_dapr_components(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::OpenFeature => docs.push(ManifestDoc {
            file: "10-openfeature-flags.yaml",
            yaml: render_openfeature_manifests(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Zot => docs.push(ManifestDoc {
            file: "10-zot-registry.yaml",
            yaml: render_zot_manifests(ctx.storage_class),
            sensitive: false,
            phase: ApplyPhase::BeforeChart,
        }),
        PlatformComponent::EnvoyGateway => docs.push(ManifestDoc {
            file: "10-envoy-gateway.yaml",
            yaml: render_envoy_gateway_manifests(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::ExternalSecrets => docs.push(ManifestDoc {
            file: "10-cluster-secret-store.yaml",
            yaml: render_external_secrets_manifests(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Kyverno => docs.push(ManifestDoc {
            file: "10-kyverno-policies.yaml",
            yaml: render_kyverno_manifests(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Perses => docs.push(ManifestDoc {
            file: "05-perses-provisioning.yaml",
            yaml: render_perses_provisioning(),
            sensitive: false,
            phase: ApplyPhase::BeforeChart,
        }),
        PlatformComponent::Shipwright => docs.push(ManifestDoc {
            file: "10-shipwright-registry.yaml",
            yaml: render_shipwright_registry_config(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Microcks => docs.push(ManifestDoc {
            file: "10-microcks-uber.yaml",
            yaml: render_microcks_manifests(),
            sensitive: false,
            phase: ApplyPhase::BeforeChart,
        }),
        PlatformComponent::SpinKube => docs.push(ManifestDoc {
            file: "10-spinkube-runtime.yaml",
            yaml: render_spinkube_manifests(),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        }),
        PlatformComponent::Storage
        | PlatformComponent::Keda
        | PlatformComponent::Falco
        | PlatformComponent::Spire
        | PlatformComponent::InspektorGadget
        | PlatformComponent::OAuth2Proxy
        | PlatformComponent::OpenFga
        | PlatformComponent::Headlamp
        | PlatformComponent::Kepler
        | PlatformComponent::OpenCost
        | PlatformComponent::ArgoCd
        | PlatformComponent::Flux
        | PlatformComponent::ActionsRunnerController => {}
    }
    Ok(docs)
}

fn render_nats_manifests(storage_class: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-nats-config
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
data:
  nats.conf: |
    port: 4222
    http: 8222
    server_name: oasys-nats
    jetstream {{
      store_dir: "/data/jetstream"
      max_mem_store: 268435456
      max_file_store: 2147483648
    }}
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: oasys-nats
  namespace: {PLATFORM_NAMESPACE}
  labels:
    app.kubernetes.io/name: nats
    oasys.dev/managed: "true"
spec:
  serviceName: oasys-nats
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: nats
  template:
    metadata:
      labels:
        app.kubernetes.io/name: nats
        oasys.dev/managed: "true"
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
      containers:
        - name: nats
          image: nats:{NATS_IMAGE_TAG}
          imagePullPolicy: IfNotPresent
          args: ["-c", "/etc/nats/nats.conf"]
          ports:
            - name: client
              containerPort: 4222
            - name: monitor
              containerPort: 8222
            - name: cluster
              containerPort: 6222
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8222
            initialDelaySeconds: 3
            periodSeconds: 5
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8222
            initialDelaySeconds: 10
            periodSeconds: 10
          resources:
            requests:
              cpu: 25m
              memory: 32Mi
            limits:
              memory: 512Mi
          volumeMounts:
            - name: config
              mountPath: /etc/nats
              readOnly: true
            - name: data
              mountPath: /data
      volumes:
        - name: config
          configMap:
            name: oasys-nats-config
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: {storage_class}
        resources:
          requests:
            storage: 2Gi
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-nats
  namespace: {PLATFORM_NAMESPACE}
  labels:
    app.kubernetes.io/name: nats
    oasys.dev/managed: "true"
spec:
  selector:
    app.kubernetes.io/name: nats
  ports:
    - name: client
      port: 4222
      targetPort: client
    - name: monitor
      port: 8222
      targetPort: monitor
    - name: cluster
      port: 6222
      targetPort: cluster
"#
    )
}

fn render_strimzi_manifests(storage_class: &str) -> String {
    format!(
        r#"apiVersion: kafka.strimzi.io/v1
kind: KafkaNodePool
metadata:
  name: oasys-kafka
  namespace: {PLATFORM_NAMESPACE}
  labels:
    strimzi.io/cluster: oasys-kafka
    oasys.dev/managed: "true"
spec:
  replicas: 1
  roles:
    - controller
    - broker
  storage:
    type: jbod
    volumes:
      - id: 0
        type: persistent-claim
        class: {storage_class}
        size: 2Gi
        deleteClaim: false
  jvmOptions:
    -Xms: 256m
    -Xmx: 384m
  resources:
    requests:
      cpu: 100m
      memory: 512Mi
    limits:
      memory: 768Mi
---
apiVersion: kafka.strimzi.io/v1
kind: Kafka
metadata:
  name: oasys-kafka
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
  annotations:
    strimzi.io/node-pools: enabled
    strimzi.io/kraft: enabled
spec:
  kafka:
    version: "4.3.2"
    metadataVersion: "4.3-IV0"
    listeners:
      - name: internal
        port: 9092
        type: internal
        tls: false
    config:
      offsets.topic.replication.factor: 1
      transaction.state.log.replication.factor: 1
      transaction.state.log.min.isr: 1
      default.replication.factor: 1
      min.insync.replicas: 1
  entityOperator:
    topicOperator:
      jvmOptions:
        -Xms: 64m
        -Xmx: 128m
      resources:
        requests:
          cpu: 25m
          memory: 192Mi
        limits:
          memory: 256Mi
"#
    )
}

fn render_dapr_components() -> String {
    format!(
        r#"apiVersion: dapr.io/v1alpha1
kind: Component
metadata:
  name: oasys-jetstream
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  type: pubsub.jetstream
  version: v1
  metadata:
    - name: natsURL
      value: "nats://oasys-nats.{PLATFORM_NAMESPACE}.svc.cluster.local:4222"
    - name: name
      value: "oasys-platform"
    - name: streamName
      value: "OASYS_EVENTS"
    - name: durableName
      value: "oasys-platform"
    - name: ackWait
      value: "30s"
    - name: maxDeliver
      value: "10"
---
apiVersion: dapr.io/v1alpha1
kind: Component
metadata:
  name: oasys-jetstream-kv
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  type: state.jetstream
  version: v1
  metadata:
    - name: natsURL
      value: "nats://oasys-nats.{PLATFORM_NAMESPACE}.svc.cluster.local:4222"
    - name: bucket
      value: "oasys-platform-kv"
"#
    )
}

fn render_openfeature_manifests() -> String {
    format!(
        r#"apiVersion: core.openfeature.dev/v1beta1
kind: FeatureFlag
metadata:
  name: oasys-flags
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  flagSpec:
    flags:
      oasys.sample:
        state: ENABLED
        variants:
          "on": true
          "off": false
        defaultVariant: "off"
        targeting: {{}}
---
apiVersion: core.openfeature.dev/v1beta1
kind: FeatureFlagSource
metadata:
  name: oasys-flags
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  sources:
    - source: {PLATFORM_NAMESPACE}/oasys-flags
      provider: kubernetes
  port: 8013
---
apiVersion: core.openfeature.dev/v1beta1
kind: Flagd
metadata:
  name: oasys-flagd
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  replicas: 1
  serviceType: ClusterIP
  serviceAccountName: default
  featureFlagSource: oasys-flags
"#
    )
}

/// GatewayClass bound to an EnvoyProxy (single small proxy, traces to the shared OTLP collector).
fn render_envoy_gateway_manifests() -> String {
    let (otlp_host, otlp_port) = OTLP_GRPC_ENDPOINT
        .rsplit_once(':')
        .unwrap_or((OTLP_GRPC_ENDPOINT, "4317"));
    format!(
        r#"apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: oasys-envoy-proxy
  namespace: envoy-gateway-system
  labels:
    oasys.dev/managed: "true"
spec:
  provider:
    type: Kubernetes
    kubernetes:
      envoyDeployment:
        replicas: 1
        container:
          resources:
            requests:
              cpu: 10m
              memory: 48Mi
            limits:
              memory: 256Mi
  telemetry:
    tracing:
      samplingRate: 100
      provider:
        type: OpenTelemetry
        host: {otlp_host}
        port: {otlp_port}
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: oasys-envoy
  labels:
    oasys.dev/managed: "true"
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
  parametersRef:
    group: gateway.envoyproxy.io
    kind: EnvoyProxy
    name: oasys-envoy-proxy
    namespace: envoy-gateway-system
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: oasys-gateway
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  gatewayClassName: oasys-envoy
  listeners:
    - name: http
      protocol: HTTP
      port: 80
      allowedRoutes:
        namespaces:
          from: All
"#
    )
}

fn render_external_secrets_manifests() -> String {
    format!(
        r#"apiVersion: v1
kind: ServiceAccount
metadata:
  name: oasys-secret-reader
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: oasys-secret-reader
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["authorization.k8s.io"]
    resources: ["selfsubjectrulesreviews"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: oasys-secret-reader
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: oasys-secret-reader
subjects:
  - kind: ServiceAccount
    name: oasys-secret-reader
    namespace: {PLATFORM_NAMESPACE}
---
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata:
  name: oasys-platform-secrets
  labels:
    oasys.dev/managed: "true"
spec:
  provider:
    kubernetes:
      remoteNamespace: {PLATFORM_NAMESPACE}
      server:
        caProvider:
          type: ConfigMap
          name: kube-root-ca.crt
          key: ca.crt
          namespace: {PLATFORM_NAMESPACE}
      auth:
        serviceAccount:
          name: oasys-secret-reader
          namespace: {PLATFORM_NAMESPACE}
"#
    )
}

fn render_kyverno_manifests() -> String {
    r#"apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: oasys-audit-latest-tag
  labels:
    oasys.dev/managed: "true"
spec:
  validationFailureAction: Audit
  background: true
  rules:
    - name: check-image-tag
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "Oasys recommande un tag d'image explicite plutôt que :latest."
        pattern:
          spec:
            containers:
              - image: "!*:latest"
"#
    .to_string()
}

/// Global Perses datasource on the shared Prometheus, loaded by Perses file provisioning.
fn render_perses_provisioning() -> String {
    format!(
        r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-perses-provisioning
  namespace: {OBSERVABILITY_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
data:
  oasys-prometheus.yaml: |
    kind: GlobalDatasource
    metadata:
      name: oasys-prometheus
    spec:
      default: true
      display:
        name: Oasys Prometheus
      plugin:
        kind: PrometheusDatasource
        spec:
          proxy:
            kind: HTTPProxy
            spec:
              url: {PROMETHEUS_URL}
"#
    )
}

/// Points Shipwright users at the shared zot registry (pushes over plain HTTP inside the cluster).
fn render_shipwright_registry_config() -> String {
    format!(
        r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-build-registry
  namespace: shipwright-build
  labels:
    oasys.dev/managed: "true"
data:
  registry: {REGISTRY_ENDPOINT}
  insecure: "true"
  example-output-image: {REGISTRY_ENDPOINT}/oasys/sample-app:dev
"#
    )
}

/// Microcks "uber" native image: one GraalVM process with an embedded in-memory store,
/// no MongoDB, no Keycloak, no Kafka.
fn render_microcks_manifests() -> String {
    format!(
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: microcks
  namespace: microcks
  labels:
    app.kubernetes.io/name: microcks
    oasys.dev/managed: "true"
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: microcks
  template:
    metadata:
      labels:
        app.kubernetes.io/name: microcks
        oasys.dev/managed: "true"
    spec:
      containers:
        - name: microcks
          image: {MICROCKS_IMAGE}
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: 8080
            - name: grpc
              containerPort: 9090
          readinessProbe:
            httpGet:
              path: /api/health
              port: http
            initialDelaySeconds: 5
            periodSeconds: 10
          resources:
            requests:
              cpu: 25m
              memory: 96Mi
            limits:
              memory: 384Mi
---
apiVersion: v1
kind: Service
metadata:
  name: microcks
  namespace: microcks
  labels:
    app.kubernetes.io/name: microcks
    oasys.dev/managed: "true"
spec:
  selector:
    app.kubernetes.io/name: microcks
  ports:
    - name: http
      port: 8080
      targetPort: http
    - name: grpc
      port: 9090
      targetPort: grpc
"#
    )
}

fn render_spinkube_manifests() -> String {
    r#"apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: wasmtime-spin-v2
  labels:
    oasys.dev/managed: "true"
handler: spin
---
apiVersion: core.spinkube.dev/v1alpha1
kind: SpinAppExecutor
metadata:
  name: containerd-shim-spin
  namespace: spin-operator
  labels:
    oasys.dev/managed: "true"
spec:
  createDeployment: true
  deploymentConfig:
    runtimeClassName: wasmtime-spin-v2
    installDefaultCACerts: true
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform_catalog::{ALL_PLATFORM_COMPONENTS, platform_spec};
    use crate::platform_shared::{
        POSTGRES_CONSUMERS, PlatformSecrets, VALKEY_CONSUMERS, ensure_platform_secrets,
    };
    use crate::state::OasysPaths;
    use serde::Deserialize as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn with_ctx<T>(test: impl FnOnce(&PlatformContext<'_>) -> T) -> T {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-values-{nanos}")),
        };
        let secrets: PlatformSecrets = ensure_platform_secrets(&paths).unwrap();
        let ctx = PlatformContext {
            paths: &paths,
            tld: "oasys",
            secrets: &secrets,
            storage_class: crate::platform::LOCAL_PATH_STORAGE_CLASS,
        };
        let out = test(&ctx);
        let _ = std::fs::remove_dir_all(&paths.root);
        out
    }

    #[test]
    fn dex_serves_tls_and_its_clients_trust_the_oasys_ca() {
        with_ctx(|ctx| {
            let dex = helm_values(PlatformComponent::Dex, ctx).unwrap().unwrap();
            assert_eq!(dex["https"]["enabled"], true);
            assert_eq!(dex["service"]["ports"]["https"]["port"], 443);
            assert_eq!(dex["config"]["web"]["tlsCert"], "/etc/dex-tls/tls.crt");
            let docs = component_manifests(PlatformComponent::Dex, ctx).unwrap();
            let tls = docs.iter().find(|d| d.file == "07-dex-tls.yaml").unwrap();
            assert!(tls.sensitive && tls.yaml.contains("name: dex-tls"));
            assert!(docs.iter().any(|d| d.file == "06-oasys-ca.yaml"));

            for component in [PlatformComponent::OAuth2Proxy, PlatformComponent::Headlamp] {
                let raw = serde_json::to_string(&helm_values(component, ctx).unwrap()).unwrap();
                assert!(raw.contains("SSL_CERT_DIR"), "{component:?}");
                let docs = component_manifests(component, ctx).unwrap();
                assert!(
                    docs.iter()
                        .any(|d| d.yaml.contains("name: oasys-ca-bundle")),
                    "{component:?}"
                );
            }
            let proxy_client = dex["config"]["staticClients"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == "oauth2-proxy")
                .unwrap();
            let cli_client = dex["config"]["staticClients"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == crate::login::CLI_CLIENT_ID)
                .unwrap();
            assert_eq!(cli_client["public"], true);
            assert!(
                format!("{}/device/callback", oidc_issuer("oasys"))
                    .ends_with(cli_client["redirectURIs"][0].as_str().unwrap())
            );
            let redirects = proxy_client["redirectURIs"].to_string();
            for host in ["auth", "grafana", "prometheus", "loki", "perses"] {
                assert!(
                    redirects.contains(&format!("https://{host}.oasys/oauth2/callback")),
                    "{host}"
                );
            }
            assert!(!redirects.contains("otel.oasys") && !redirects.contains("faro.oasys"));
            let oauth2 = helm_values(PlatformComponent::OAuth2Proxy, ctx)
                .unwrap()
                .unwrap();
            assert!(oauth2["extraArgs"].get("cookie-domain").is_none());
            assert!(oauth2["extraArgs"].get("redirect-url").is_none());
            // Une connexion pour tous les sites, sans écran d'approbation.
            assert_eq!(oauth2["extraArgs"]["approval-prompt"], "auto");
            assert_eq!(dex["config"]["sessions"]["ssoSharedWithDefault"], "all");
            assert!(
                dex["envVars"]
                    .as_array()
                    .unwrap()
                    .contains(&json!({"name": "DEX_SESSIONS_ENABLED", "value": "true"}))
            );
            assert_eq!(dex["config"]["connectors"][0]["id"], "passkey");
            let device = &dex["config"]["connectors"][1];
            assert_eq!(device["type"], "authproxy");
            assert!(
                device["config"]["userHeader"]
                    .as_str()
                    .unwrap()
                    .starts_with("x-oasys-device-")
            );
            assert_eq!(
                platform_spec(PlatformComponent::Dex).depends_on,
                &[PlatformComponent::PocketId]
            );
            let pocket = component_manifests(PlatformComponent::PocketId, ctx).unwrap();
            let yaml = &pocket
                .iter()
                .find(|d| d.file == "10-pocket-id.yaml")
                .unwrap()
                .yaml;
            assert!(yaml.contains("scheme: HTTPS") && yaml.contains("TLS_CERT_FILE"));
            assert!(yaml.contains("value: \"https://id.oasys\""));
            assert!(yaml.contains("DB_CONNECTION_STRING: postgres://pocketid:"));
            assert!(yaml.contains("kind: CronJob"));
            assert!(yaml.contains("name: oasys-identity-mail-sync"));
            assert!(yaml.contains("oasys_identity_mailboxes"));
            assert!(yaml.contains("emailVerified: true"));
            assert!(
                pocket
                    .iter()
                    .any(|d| d.yaml.contains("name: oasys-db-pocketid"))
            );

            let argocd = helm_values(PlatformComponent::ArgoCd, ctx)
                .unwrap()
                .unwrap();
            let oidc = argocd["configs"]["cm"]["oidc.config"].as_str().unwrap();
            assert!(oidc.contains("rootCA: |\n  -----BEGIN CERTIFICATE-----"));
        });
    }

    #[test]
    fn helm_modules_have_values_and_native_modules_have_manifests() {
        with_ctx(|ctx| {
            for &component in ALL_PLATFORM_COMPONENTS {
                let spec = platform_spec(component);
                let values = helm_values(component, ctx).unwrap();
                assert_eq!(values.is_some(), spec.helm.is_some(), "{}", spec.id);
                for doc in component_manifests(component, ctx).unwrap() {
                    for value in serde_yaml_ng::Deserializer::from_str(&doc.yaml) {
                        let value = serde_yaml_ng::Value::deserialize(value).unwrap();
                        assert!(value.get("kind").is_some(), "{} / {}", spec.id, doc.file);
                    }
                }
            }
        });
    }

    #[test]
    fn no_module_spawns_its_own_redis_database_or_idp() {
        with_ctx(|ctx| {
            let argocd = helm_values(PlatformComponent::ArgoCd, ctx)
                .unwrap()
                .unwrap();
            assert_eq!(argocd["redis"]["enabled"], false);
            assert_eq!(argocd["redis-ha"]["enabled"], false);
            assert_eq!(argocd["dex"]["enabled"], false);
            assert_eq!(argocd["externalRedis"]["host"], VALKEY_HOST);

            let oauth2 = helm_values(PlatformComponent::OAuth2Proxy, ctx)
                .unwrap()
                .unwrap();
            assert_eq!(oauth2["redis"]["enabled"], false);
            assert_eq!(oauth2["sessionStorage"]["type"], "redis");
            assert_eq!(
                oauth2["extraArgs"]["oidc-issuer-url"],
                "https://dex.oasys/dex"
            );

            let openfga = helm_values(PlatformComponent::OpenFga, ctx)
                .unwrap()
                .unwrap();
            assert_eq!(openfga["postgresql"]["enabled"], false);
            assert_eq!(openfga["datastore"]["engine"], "postgres");

            let dex = helm_values(PlatformComponent::Dex, ctx).unwrap().unwrap();
            assert_eq!(dex["config"]["storage"]["type"], "postgres");
            assert_eq!(
                dex["config"]["staticClients"].as_array().unwrap().len(),
                OIDC_CLIENTS.len() + 1
            );

            let falco = helm_values(PlatformComponent::Falco, ctx).unwrap().unwrap();
            assert_eq!(falco["falcosidekick"]["webui"]["enabled"], false);
            assert_eq!(
                falco["falcosidekick"]["config"]["loki"]["hostport"],
                LOKI_URL
            );
        });
    }

    #[test]
    fn every_postgres_consumer_gets_its_database_and_every_valkey_consumer_its_user() {
        with_ctx(|ctx| {
            for consumer in POSTGRES_CONSUMERS {
                let docs = component_manifests(consumer.component, ctx).unwrap();
                assert!(
                    docs.iter()
                        .any(|d| d.yaml.contains(&format!("owner: {}", consumer.name)))
                );
            }
            for consumer in VALKEY_CONSUMERS {
                let raw =
                    serde_json::to_string(&helm_values(consumer.component, ctx).unwrap().unwrap())
                        .unwrap();
                assert!(raw.contains(consumer.user));
                assert!(raw.contains(ctx.secrets.valkey_users[consumer.user].as_str()));
            }
        });
    }

    #[test]
    fn microcks_and_zot_stay_native_and_pinned() {
        with_ctx(|ctx| {
            let microcks = component_manifests(PlatformComponent::Microcks, ctx).unwrap();
            assert!(microcks[0].yaml.contains(MICROCKS_IMAGE));
            assert!(!microcks[0].yaml.to_lowercase().contains("mongo"));
            let zot = component_manifests(PlatformComponent::Zot, ctx).unwrap();
            assert!(!zot[0].yaml.contains(":latest"));
        });
    }
}
