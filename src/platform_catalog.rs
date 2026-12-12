//! Static catalogue of the Oasys platform modules: open-source only, single replica, lightest
//! upstream variant (native images, no bundled databases/caches), wired to the shared backends.

use crate::gateway::{
    AUTH_ANNOTATION, AUTH_ENDPOINT_ANNOTATION, BACKEND_PROTOCOL_ANNOTATION,
    DEVICE_IDENTITY_ANNOTATION,
};
use crate::platform::{
    HelmChartSpec, InstallProbe, PLATFORM_NAMESPACE, PlatformComponent, PlatformComponentSpec,
    PlatformPort, UiRoute,
};
use crate::platform_shared::{
    AUTH_NAMESPACE, DEX_HTTPS_PORT, OBSERVABILITY_NAMESPACE, REGISTRY_NAMESPACE, REGISTRY_PORT,
    REGISTRY_SERVICE, SharedBackend,
};
use crate::pocket_id::{
    POCKET_ID_HOST, POCKET_ID_HTTPS_PORT, POCKET_ID_SERVICE, POCKET_ID_VERSION,
};
use clap::ValueEnum;

/// Curated profiles so a 12 GiB Apple Silicon VM only runs the subsystems it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
pub enum PlatformProfile {
    /// Socle partagé: storage, cert-manager, Postgres (CNPG), Valkey, NATS, Dapr, OpenFeature
    #[value(name = "core")]
    Core,
    /// Kafka via Strimzi (KRaft mono-nœud) pour les projets qui en ont besoin
    #[value(name = "messaging")]
    Messaging,
    /// Gateway API in-cluster (Envoy Gateway) et autoscaling événementiel (KEDA)
    #[value(name = "networking")]
    Networking,
    /// Secrets, politiques, détection runtime, identités SPIFFE et eBPF
    #[value(name = "security")]
    Security,
    /// OIDC (Dex), proxy d'authentification et autorisation ReBAC (OpenFGA)
    #[value(name = "auth")]
    Auth,
    /// UI Kubernetes et dashboards Perses branchés sur Prometheus
    #[value(name = "observability")]
    Observability,
    /// Coûts (OpenCost) et énergie (Kepler) branchés sur Prometheus
    #[value(name = "finops")]
    FinOps,
    /// Réconciliation GitOps (Argo CD, Flux)
    #[value(name = "gitops")]
    GitOps,
    /// Registre OCI unique et builds in-cluster (Shipwright: ko, Buildpacks)
    #[value(name = "build")]
    Build,
    /// Mocking & contract testing (Microcks natif)
    #[value(name = "testing")]
    Testing,
    /// WebAssembly Spin / SpinKube
    #[value(name = "wasm")]
    Wasm,
    /// Tout le catalogue (dépasse le budget d'une VM 12 GiB avec la stack observabilité)
    #[value(name = "all")]
    All,
}

impl PlatformProfile {
    pub fn id(self) -> &'static str {
        match self {
            PlatformProfile::Core => "core",
            PlatformProfile::Messaging => "messaging",
            PlatformProfile::Networking => "networking",
            PlatformProfile::Security => "security",
            PlatformProfile::Auth => "auth",
            PlatformProfile::Observability => "observability",
            PlatformProfile::FinOps => "finops",
            PlatformProfile::GitOps => "gitops",
            PlatformProfile::Build => "build",
            PlatformProfile::Testing => "testing",
            PlatformProfile::Wasm => "wasm",
            PlatformProfile::All => "all",
        }
    }
}

/// Every module, in canonical install order (foundations first).
pub const ALL_PLATFORM_COMPONENTS: &[PlatformComponent] = &[
    PlatformComponent::Storage,
    PlatformComponent::CertManager,
    PlatformComponent::Postgres,
    PlatformComponent::Valkey,
    PlatformComponent::Nats,
    PlatformComponent::Strimzi,
    PlatformComponent::Dapr,
    PlatformComponent::OpenFeature,
    PlatformComponent::Zot,
    PlatformComponent::EnvoyGateway,
    PlatformComponent::Keda,
    PlatformComponent::ExternalSecrets,
    PlatformComponent::Kyverno,
    PlatformComponent::Falco,
    PlatformComponent::Spire,
    PlatformComponent::InspektorGadget,
    PlatformComponent::PocketId,
    PlatformComponent::Dex,
    PlatformComponent::OAuth2Proxy,
    PlatformComponent::OpenFga,
    PlatformComponent::Headlamp,
    PlatformComponent::Perses,
    PlatformComponent::Kepler,
    PlatformComponent::OpenCost,
    PlatformComponent::ArgoCd,
    PlatformComponent::Flux,
    PlatformComponent::Shipwright,
    PlatformComponent::ActionsRunnerController,
    PlatformComponent::Microcks,
    PlatformComponent::SpinKube,
];

/// Modules of a curated profile (dependencies are added by the install planner).
pub fn profile_components(profile: PlatformProfile) -> Vec<PlatformComponent> {
    if profile == PlatformProfile::All {
        return ALL_PLATFORM_COMPONENTS.to_vec();
    }
    ALL_PLATFORM_COMPONENTS
        .iter()
        .copied()
        .filter(|c| platform_spec(*c).profile == profile)
        .collect()
}

/// Companion CLI/spec tools used alongside the cluster modules (checked by `oasys platform tools`).
#[derive(Debug, Clone, Copy)]
pub struct LocalToolSpec {
    pub id: &'static str,
    pub binary: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub install_hint: &'static str,
    pub docs_url: &'static str,
}

pub const PLATFORM_LOCAL_TOOLS: &[LocalToolSpec] = &[
    LocalToolSpec {
        id: "helm",
        binary: "helm",
        category: "packaging",
        description: "Gestionnaire de charts Kubernetes (Helm v4, Server-Side Apply)",
        install_hint: "brew install helm",
        docs_url: "https://helm.sh",
    },
    LocalToolSpec {
        id: "ko",
        binary: "ko",
        category: "build",
        description: "Images OCI Go sans daemon, poussées vers le zot Oasys",
        install_hint: "brew install ko",
        docs_url: "https://ko.build",
    },
    LocalToolSpec {
        id: "pack",
        binary: "pack",
        category: "build",
        description: "Cloud Native Buildpacks CLI (images OCI depuis les sources)",
        install_hint: "brew install buildpacks/tap/pack",
        docs_url: "https://buildpacks.io",
    },
    LocalToolSpec {
        id: "devspace",
        binary: "devspace",
        category: "dev-loop",
        description: "Boucle de dev K8s (sync de fichiers, port-forward, hot reload)",
        install_hint: "brew install devspace",
        docs_url: "https://www.devspace.sh",
    },
    LocalToolSpec {
        id: "sops",
        binary: "sops",
        category: "security",
        description: "Chiffrement YAML/JSON GitOps avec age (complément d'External Secrets)",
        install_hint: "brew install sops age",
        docs_url: "https://getsops.io",
    },
    LocalToolSpec {
        id: "score-k8s",
        binary: "score-k8s",
        category: "spec",
        description: "Spec applicative portable Score (score.yaml -> manifestes Kubernetes)",
        install_hint: "brew install score-spec/tap/score-k8s",
        docs_url: "https://score.dev",
    },
    LocalToolSpec {
        id: "kcl",
        binary: "kcl",
        category: "spec",
        description: "Langage de configuration typé KCL pour manifestes Kubernetes",
        install_hint: "brew install kcl-lang/tap/kcl",
        docs_url: "https://www.kcl-lang.io",
    },
    LocalToolSpec {
        id: "spin",
        binary: "spin",
        category: "wasm",
        description: "CLI Spin pour applications WebAssembly déployées sur SpinKube",
        install_hint: "brew install spinframework/tap/spin",
        docs_url: "https://spinframework.dev",
    },
];

const POSTGRES_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "postgres",
    port: 5432,
    protocol: "TCP",
}];

const VALKEY_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "valkey",
    port: 6379,
    protocol: "TCP",
}];

const NATS_PORTS: &[PlatformPort] = &[
    PlatformPort {
        name: "client",
        port: 4222,
        protocol: "TCP",
    },
    PlatformPort {
        name: "monitor",
        port: 8222,
        protocol: "TCP",
    },
];

const STRIMZI_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "kafka",
    port: 9092,
    protocol: "TCP",
}];

const DAPR_PORTS: &[PlatformPort] = &[
    PlatformPort {
        name: "http",
        port: 3500,
        protocol: "TCP",
    },
    PlatformPort {
        name: "grpc",
        port: 50001,
        protocol: "TCP",
    },
];

const OPENFEATURE_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "flagd",
    port: 8013,
    protocol: "TCP",
}];

const ZOT_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "registry",
    port: REGISTRY_PORT,
    protocol: "TCP",
}];

const ENVOY_GATEWAY_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "http",
    port: 80,
    protocol: "TCP",
}];

const POCKET_ID_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "https",
    port: POCKET_ID_HTTPS_PORT,
    protocol: "TCP",
}];

const DEX_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "https",
    port: DEX_HTTPS_PORT,
    protocol: "TCP",
}];

const OAUTH2_PROXY_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "http",
    port: 80,
    protocol: "TCP",
}];

const OPENFGA_PORTS: &[PlatformPort] = &[
    PlatformPort {
        name: "http",
        port: 8080,
        protocol: "TCP",
    },
    PlatformPort {
        name: "grpc",
        port: 8081,
        protocol: "TCP",
    },
];

const HEADLAMP_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "http",
    port: 80,
    protocol: "TCP",
}];

const PERSES_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "http",
    port: 8080,
    protocol: "TCP",
}];

const KEPLER_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "metrics",
    port: 9102,
    protocol: "TCP",
}];

const OPENCOST_PORTS: &[PlatformPort] = &[
    PlatformPort {
        name: "api",
        port: 9003,
        protocol: "TCP",
    },
    PlatformPort {
        name: "ui",
        port: 9090,
        protocol: "TCP",
    },
];

const ARGOCD_PORTS: &[PlatformPort] = &[PlatformPort {
    name: "http",
    port: 80,
    protocol: "TCP",
}];

const MICROCKS_PORTS: &[PlatformPort] = &[
    PlatformPort {
        name: "http",
        port: 8080,
        protocol: "TCP",
    },
    PlatformPort {
        name: "grpc",
        port: 9090,
        protocol: "TCP",
    },
];

const SHIPWRIGHT_URLS: &[&str] = &[
    "https://github.com/shipwright-io/build/releases/download/v0.22.0/release.yaml",
    "https://github.com/shipwright-io/build/releases/download/v0.22.0/sample-strategies.yaml",
];

const SPINKUBE_URLS: &[&str] = &[
    "https://github.com/spinframework/spin-operator/releases/download/v0.4.0/spin-operator.crds.yaml",
];

const STORAGE_ONLY: &[PlatformComponent] = &[PlatformComponent::Storage];
const CERT_MANAGER_ONLY: &[PlatformComponent] = &[PlatformComponent::CertManager];

/// Returns the static descriptor of a module.
pub fn platform_spec(component: PlatformComponent) -> PlatformComponentSpec {
    match component {
        PlatformComponent::Storage => PlatformComponentSpec {
            id: "storage",
            display_name: "local-path-provisioner",
            profile: PlatformProfile::Core,
            description: "StorageClass oasys-local-path par défaut (provisioner unique des PVC locales)",
            default_version: "0.0.38",
            instance_namespace: "local-path-storage",
            docs_url: "https://github.com/rancher/local-path-provisioner",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "local-path",
                repo_url: "oci://ghcr.io/rancher/local-path-provisioner/charts",
                chart: "local-path-provisioner",
                release: "local-path-provisioner",
                namespace: "local-path-storage",
                version: "0.0.38",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[],
            memory_mib: 20,
            ui: None,
            probe: None,
        },
        PlatformComponent::CertManager => PlatformComponentSpec {
            id: "cert-manager",
            display_name: "cert-manager",
            profile: PlatformProfile::Core,
            description: "Certificats TLS in-cluster signés par la Root CA Oasys (ClusterIssuer oasys-ca-issuer)",
            default_version: "1.21.3",
            instance_namespace: "cert-manager",
            docs_url: "https://cert-manager.io",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "cert-manager",
                repo_url: "oci://quay.io/jetstack/charts",
                chart: "cert-manager",
                release: "cert-manager",
                namespace: "cert-manager",
                version: "1.21.3",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[],
            memory_mib: 110,
            ui: None,
            probe: None,
        },
        PlatformComponent::Postgres => PlatformComponentSpec {
            id: "postgres",
            display_name: "PostgreSQL partagé (CloudNativePG)",
            profile: PlatformProfile::Core,
            description: "Cluster oasys-postgres unique: un rôle + une base par module (Dex, OpenFGA, SPIRE) et par projet",
            default_version: "0.29.2",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://cloudnative-pg.io",
            ports: POSTGRES_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "cnpg",
                repo_url: "https://cloudnative-pg.github.io/charts",
                chart: "cloudnative-pg",
                release: "cnpg",
                namespace: "cnpg-system",
                version: "0.29.2",
            }),
            manifest_urls: &[],
            depends_on: STORAGE_ONLY,
            backends: &[],
            memory_mib: 150,
            ui: None,
            probe: Some(InstallProbe {
                api_version: "postgresql.cnpg.io/v1",
                kind: "Cluster",
                name: "oasys-postgres",
            }),
        },
        PlatformComponent::Valkey => PlatformComponentSpec {
            id: "valkey",
            display_name: "Valkey partagé",
            profile: PlatformProfile::Core,
            description: "Instance Valkey unique (ACL par module: Argo CD, OAuth2 Proxy, et par projet)",
            default_version: "9.2.1",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://valkey.io",
            ports: VALKEY_PORTS,
            helm: None,
            manifest_urls: &[],
            depends_on: STORAGE_ONLY,
            backends: &[],
            memory_mib: 32,
            ui: None,
            probe: Some(InstallProbe {
                api_version: "apps/v1",
                kind: "StatefulSet",
                name: "oasys-valkey",
            }),
        },
        PlatformComponent::Nats => PlatformComponentSpec {
            id: "nats",
            display_name: "NATS JetStream",
            profile: PlatformProfile::Core,
            description: "Bus d'événements + KV JetStream (1 nœud, 256 MiB mémoire JetStream), backend de Dapr",
            default_version: "2.12.12-alpine",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://docs.nats.io",
            ports: NATS_PORTS,
            helm: None,
            manifest_urls: &[],
            depends_on: STORAGE_ONLY,
            backends: &[],
            memory_mib: 32,
            ui: None,
            probe: Some(InstallProbe {
                api_version: "apps/v1",
                kind: "StatefulSet",
                name: "oasys-nats",
            }),
        },
        PlatformComponent::Strimzi => PlatformComponentSpec {
            id: "strimzi",
            display_name: "Strimzi (Apache Kafka)",
            profile: PlatformProfile::Messaging,
            description: "Kafka KRaft mono-nœud oasys-kafka (heap 384 MiB, topic operator seul)",
            default_version: "1.3.1",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://strimzi.io",
            ports: STRIMZI_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "strimzi",
                repo_url: "https://strimzi.io/charts/",
                chart: "strimzi-kafka-operator",
                release: "strimzi",
                namespace: "strimzi-system",
                version: "1.3.1",
            }),
            manifest_urls: &[],
            depends_on: STORAGE_ONLY,
            backends: &[],
            memory_mib: 900,
            ui: None,
            probe: Some(InstallProbe {
                api_version: "kafka.strimzi.io/v1",
                kind: "Kafka",
                name: "oasys-kafka",
            }),
        },
        PlatformComponent::Dapr => PlatformComponentSpec {
            id: "dapr",
            display_name: "Dapr",
            profile: PlatformProfile::Core,
            description: "Runtime distribué: pub/sub et state store sur le NATS JetStream partagé, placement servi par le scheduler",
            default_version: "1.19.2",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://docs.dapr.io",
            ports: DAPR_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "dapr",
                repo_url: "https://dapr.github.io/helm-charts/",
                chart: "dapr",
                release: "dapr",
                namespace: "dapr-system",
                version: "1.19.2",
            }),
            manifest_urls: &[],
            depends_on: STORAGE_ONLY,
            backends: &[SharedBackend::Nats],
            memory_mib: 220,
            ui: None,
            probe: None,
        },
        PlatformComponent::OpenFeature => PlatformComponentSpec {
            id: "openfeature",
            display_name: "OpenFeature + flagd",
            profile: PlatformProfile::Core,
            description: "Opérateur OpenFeature et flagd central (port 8013)",
            default_version: "0.9.4",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://openfeature.dev",
            ports: OPENFEATURE_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "openfeature",
                repo_url: "https://open-feature.github.io/open-feature-operator/",
                chart: "open-feature-operator",
                release: "open-feature-operator",
                namespace: "open-feature-operator-system",
                version: "0.9.4",
            }),
            manifest_urls: &[],
            depends_on: CERT_MANAGER_ONLY,
            backends: &[],
            memory_mib: 40,
            ui: None,
            probe: Some(InstallProbe {
                api_version: "core.openfeature.dev/v1beta1",
                kind: "Flagd",
                name: "oasys-flagd",
            }),
        },
        PlatformComponent::Zot => PlatformComponentSpec {
            id: "zot",
            display_name: "zot (registre OCI unique)",
            profile: PlatformProfile::Build,
            description: "Registre OCI unique: cache pull-through (docker.io, ghcr.io, quay.io, registry.k8s.io) + push local",
            default_version: "v2.1.24",
            instance_namespace: REGISTRY_NAMESPACE,
            docs_url: "https://zotregistry.dev",
            ports: ZOT_PORTS,
            helm: None,
            manifest_urls: &[],
            depends_on: STORAGE_ONLY,
            backends: &[SharedBackend::Prometheus],
            memory_mib: 64,
            ui: Some(UiRoute {
                host: "registry",
                service: REGISTRY_SERVICE,
                port: REGISTRY_PORT,
                annotations: &[],
            }),
            probe: Some(InstallProbe {
                api_version: "apps/v1",
                kind: "Deployment",
                name: REGISTRY_SERVICE,
            }),
        },
        PlatformComponent::EnvoyGateway => PlatformComponentSpec {
            id: "envoy-gateway",
            display_name: "Envoy Gateway",
            profile: PlatformProfile::Networking,
            description: "Gateway API in-cluster (GatewayClass oasys-envoy, Gateway oasys-gateway, traces OTLP)",
            default_version: "1.10.0",
            instance_namespace: PLATFORM_NAMESPACE,
            docs_url: "https://gateway.envoyproxy.io",
            ports: ENVOY_GATEWAY_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "envoyproxy",
                repo_url: "oci://docker.io/envoyproxy",
                chart: "gateway-helm",
                release: "eg",
                namespace: "envoy-gateway-system",
                version: "1.10.0",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Otlp],
            memory_mib: 160,
            ui: None,
            probe: None,
        },
        PlatformComponent::Keda => PlatformComponentSpec {
            id: "keda",
            display_name: "KEDA",
            profile: PlatformProfile::Networking,
            description: "Autoscaling événementiel (scalers NATS JetStream, Kafka, Prometheus partagés)",
            default_version: "2.21.1",
            instance_namespace: "keda",
            docs_url: "https://keda.sh",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "keda",
                repo_url: "https://kedacore.github.io/charts",
                chart: "keda",
                release: "keda",
                namespace: "keda",
                version: "2.21.1",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Prometheus],
            memory_mib: 150,
            ui: None,
            probe: None,
        },
        PlatformComponent::ExternalSecrets => PlatformComponentSpec {
            id: "external-secrets",
            display_name: "External Secrets Operator (+ SOPS)",
            profile: PlatformProfile::Security,
            description: "Synchronisation de secrets (ClusterSecretStore oasys-platform) + chiffrement GitOps SOPS/age",
            default_version: "2.15.0",
            instance_namespace: "external-secrets",
            docs_url: "https://external-secrets.io",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "external-secrets",
                repo_url: "https://charts.external-secrets.io",
                chart: "external-secrets",
                release: "external-secrets",
                namespace: "external-secrets",
                version: "2.15.0",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[],
            memory_mib: 120,
            ui: None,
            probe: None,
        },
        PlatformComponent::Kyverno => PlatformComponentSpec {
            id: "kyverno",
            display_name: "Kyverno",
            profile: PlatformProfile::Security,
            description: "Policy engine (admission + background + reports, ClusterPolicy baseline en Audit)",
            default_version: "3.10.0",
            instance_namespace: "kyverno",
            docs_url: "https://kyverno.io",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "kyverno",
                repo_url: "https://kyverno.github.io/kyverno/",
                chart: "kyverno",
                release: "kyverno",
                namespace: "kyverno",
                version: "3.10.0",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Prometheus],
            memory_mib: 280,
            ui: None,
            probe: None,
        },
        PlatformComponent::Falco => PlatformComponentSpec {
            id: "falco",
            display_name: "Falco",
            profile: PlatformProfile::Security,
            description: "Détection runtime eBPF (modern_ebpf, sans module noyau); alertes vers Loki via Falcosidekick",
            default_version: "9.2.2",
            instance_namespace: "falco",
            docs_url: "https://falco.org",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "falcosecurity",
                repo_url: "https://falcosecurity.github.io/charts",
                chart: "falco",
                release: "falco",
                namespace: "falco",
                version: "9.2.2",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Loki, SharedBackend::Prometheus],
            memory_mib: 160,
            ui: None,
            probe: None,
        },
        PlatformComponent::Spire => PlatformComponentSpec {
            id: "spire",
            display_name: "SPIFFE + SPIRE",
            profile: PlatformProfile::Security,
            description: "Identités workload SPIFFE (trustDomain oasys.internal), datastore sur le Postgres partagé",
            default_version: "0.31.1",
            instance_namespace: "spire-system",
            docs_url: "https://spiffe.io",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "spire",
                repo_url: "https://spiffe.github.io/helm-charts-hardened/",
                chart: "spire",
                release: "spire",
                namespace: "spire-system",
                version: "0.31.1",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Postgres],
            memory_mib: 180,
            ui: None,
            probe: None,
        },
        PlatformComponent::InspektorGadget => PlatformComponentSpec {
            id: "inspektor-gadget",
            display_name: "Inspektor Gadget",
            profile: PlatformProfile::Security,
            description: "Introspection et debugging eBPF temps réel (kubectl gadget / ig)",
            default_version: "0.58.1",
            instance_namespace: "gadget",
            docs_url: "https://inspektor-gadget.io",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "gadget",
                repo_url: "https://inspektor-gadget.github.io/charts",
                chart: "gadget",
                release: "gadget",
                namespace: "gadget",
                version: "0.58.1",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[],
            memory_mib: 100,
            ui: None,
            probe: None,
        },
        PlatformComponent::PocketId => PlatformComponentSpec {
            id: "pocket-id",
            display_name: "Pocket ID (passkeys)",
            profile: PlatformProfile::Auth,
            description: "Connexion par passkey (Touch ID, clé de sécurité) sur https://id.<tld>, en amont de Dex, stockage Postgres",
            default_version: POCKET_ID_VERSION,
            instance_namespace: AUTH_NAMESPACE,
            docs_url: "https://pocket-id.org",
            ports: POCKET_ID_PORTS,
            helm: None,
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Postgres],
            memory_mib: 64,
            ui: Some(UiRoute {
                host: POCKET_ID_HOST,
                service: POCKET_ID_SERVICE,
                port: POCKET_ID_HTTPS_PORT,
                annotations: &[(BACKEND_PROTOCOL_ANNOTATION, "https")],
            }),
            probe: Some(InstallProbe {
                api_version: "apps/v1",
                kind: "Deployment",
                name: POCKET_ID_SERVICE,
            }),
        },
        PlatformComponent::Dex => PlatformComponentSpec {
            id: "dex",
            display_name: "Dex OIDC",
            profile: PlatformProfile::Auth,
            description: "Issuer OIDC unique (https://dex.<tld>/dex) : passkeys (Pocket ID), clients Argo CD / Headlamp / OAuth2 Proxy, stockage Postgres",
            default_version: "0.26.0",
            instance_namespace: AUTH_NAMESPACE,
            docs_url: "https://dexidp.io",
            ports: DEX_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "dex",
                repo_url: "https://charts.dexidp.io",
                chart: "dex",
                release: "dex",
                namespace: AUTH_NAMESPACE,
                version: "0.26.0",
            }),
            manifest_urls: &[],
            depends_on: &[PlatformComponent::PocketId],
            backends: &[SharedBackend::Postgres, SharedBackend::Prometheus],
            memory_mib: 32,
            ui: Some(UiRoute {
                host: "dex",
                service: "dex",
                port: DEX_HTTPS_PORT,
                annotations: &[
                    (BACKEND_PROTOCOL_ANNOTATION, "https"),
                    (DEVICE_IDENTITY_ANNOTATION, "true"),
                ],
            }),
            probe: None,
        },
        PlatformComponent::OAuth2Proxy => PlatformComponentSpec {
            id: "oauth2-proxy",
            display_name: "OAuth2 Proxy",
            profile: PlatformProfile::Auth,
            description: "Authentification OIDC devant les apps (https://auth.<tld>), sessions dans Valkey",
            default_version: "10.7.4",
            instance_namespace: AUTH_NAMESPACE,
            docs_url: "https://oauth2-proxy.github.io/oauth2-proxy/",
            ports: OAUTH2_PROXY_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "oauth2-proxy",
                repo_url: "https://oauth2-proxy.github.io/manifests",
                chart: "oauth2-proxy",
                release: "oauth2-proxy",
                namespace: AUTH_NAMESPACE,
                version: "10.7.4",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[
                SharedBackend::Oidc,
                SharedBackend::Valkey,
                SharedBackend::Prometheus,
            ],
            memory_mib: 24,
            ui: Some(UiRoute {
                host: "auth",
                service: "oauth2-proxy",
                port: 80,
                annotations: &[(AUTH_ENDPOINT_ANNOTATION, "true")],
            }),
            probe: None,
        },
        PlatformComponent::OpenFga => PlatformComponentSpec {
            id: "openfga",
            display_name: "OpenFGA",
            profile: PlatformProfile::Auth,
            description: "Autorisation ReBAC (HTTP 8080 / gRPC 8081), datastore sur le Postgres partagé",
            default_version: "0.4.3",
            instance_namespace: AUTH_NAMESPACE,
            docs_url: "https://openfga.dev",
            ports: OPENFGA_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "openfga",
                repo_url: "https://openfga.github.io/helm-charts",
                chart: "openfga",
                release: "openfga",
                namespace: AUTH_NAMESPACE,
                version: "0.4.3",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Postgres, SharedBackend::Prometheus],
            memory_mib: 48,
            ui: None,
            probe: None,
        },
        PlatformComponent::Headlamp => PlatformComponentSpec {
            id: "headlamp",
            display_name: "Headlamp",
            profile: PlatformProfile::Observability,
            description: "UI Kubernetes (https://headlamp.<tld>) avec login OIDC Dex",
            default_version: "0.46.0",
            instance_namespace: "oasys-ops",
            docs_url: "https://headlamp.dev",
            ports: HEADLAMP_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "headlamp",
                repo_url: "https://kubernetes-sigs.github.io/headlamp/",
                chart: "headlamp",
                release: "headlamp",
                namespace: "oasys-ops",
                version: "0.46.0",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Oidc],
            memory_mib: 48,
            ui: Some(UiRoute {
                host: "headlamp",
                service: "headlamp",
                port: 80,
                annotations: &[],
            }),
            probe: None,
        },
        PlatformComponent::Perses => PlatformComponentSpec {
            id: "perses",
            display_name: "Perses",
            profile: PlatformProfile::Observability,
            description: "Dashboards-as-code (https://perses.<tld>), datasource globale sur le Prometheus partagé",
            default_version: "0.24.1",
            instance_namespace: OBSERVABILITY_NAMESPACE,
            docs_url: "https://perses.dev",
            ports: PERSES_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "perses",
                repo_url: "https://perses.github.io/helm-charts",
                chart: "perses",
                release: "perses",
                namespace: OBSERVABILITY_NAMESPACE,
                version: "0.24.1",
            }),
            manifest_urls: &[],
            depends_on: &[PlatformComponent::OAuth2Proxy],
            backends: &[SharedBackend::Prometheus],
            memory_mib: 48,
            ui: Some(UiRoute {
                host: "perses",
                service: "perses",
                port: 8080,
                annotations: &[(AUTH_ANNOTATION, "sso")],
            }),
            probe: None,
        },
        PlatformComponent::Kepler => PlatformComponentSpec {
            id: "kepler",
            display_name: "Kepler",
            profile: PlatformProfile::FinOps,
            description: "Consommation énergétique des pods, scrapée par le Prometheus partagé (:9102)",
            default_version: "0.6.2",
            instance_namespace: OBSERVABILITY_NAMESPACE,
            docs_url: "https://sustainable-computing.io",
            ports: KEPLER_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "kepler",
                repo_url: "https://sustainable-computing-io.github.io/kepler-helm-chart",
                chart: "kepler",
                release: "kepler",
                namespace: OBSERVABILITY_NAMESPACE,
                version: "0.6.2",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Prometheus],
            memory_mib: 120,
            ui: None,
            probe: None,
        },
        PlatformComponent::OpenCost => PlatformComponentSpec {
            id: "opencost",
            display_name: "OpenCost",
            profile: PlatformProfile::FinOps,
            description: "Coûts du cluster (https://opencost.<tld>) calculés depuis le Prometheus partagé",
            default_version: "2.5.35",
            instance_namespace: OBSERVABILITY_NAMESPACE,
            docs_url: "https://www.opencost.io",
            ports: OPENCOST_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "opencost",
                repo_url: "https://opencost.github.io/opencost-helm-chart",
                chart: "opencost",
                release: "opencost",
                namespace: OBSERVABILITY_NAMESPACE,
                version: "2.5.35",
            }),
            manifest_urls: &[],
            depends_on: &[PlatformComponent::OAuth2Proxy],
            backends: &[SharedBackend::Prometheus],
            memory_mib: 160,
            ui: Some(UiRoute {
                host: "opencost",
                service: "opencost",
                port: 9090,
                annotations: &[(AUTH_ANNOTATION, "sso")],
            }),
            probe: None,
        },
        PlatformComponent::ArgoCd => PlatformComponentSpec {
            id: "argo-cd",
            display_name: "Argo CD",
            profile: PlatformProfile::GitOps,
            description: "GitOps avec UI (https://argocd.<tld>), cache sur le Valkey partagé, SSO Dex (sans Redis ni Dex embarqués)",
            default_version: "10.20.6",
            instance_namespace: "argocd",
            docs_url: "https://argo-cd.readthedocs.io",
            ports: ARGOCD_PORTS,
            helm: Some(HelmChartSpec {
                repo_name: "argo",
                repo_url: "https://argoproj.github.io/argo-helm",
                chart: "argo-cd",
                release: "argocd",
                namespace: "argocd",
                version: "10.20.6",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[SharedBackend::Valkey, SharedBackend::Oidc],
            memory_mib: 480,
            ui: Some(UiRoute {
                host: "argocd",
                service: "argocd-server",
                port: 80,
                annotations: &[],
            }),
            probe: None,
        },
        PlatformComponent::Flux => PlatformComponentSpec {
            id: "flux",
            display_name: "Flux v2",
            profile: PlatformProfile::GitOps,
            description: "GitOps headless (source, kustomize, helm, notification) avec déchiffrement SOPS; sources OCI sur zot",
            default_version: "2.20.0",
            instance_namespace: "flux-system",
            docs_url: "https://fluxcd.io",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "flux2",
                repo_url: "https://fluxcd-community.github.io/helm-charts",
                chart: "flux2",
                release: "flux2",
                namespace: "flux-system",
                version: "2.20.0",
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[],
            memory_mib: 180,
            ui: None,
            probe: None,
        },
        PlatformComponent::Shipwright => PlatformComponentSpec {
            id: "shipwright",
            display_name: "Shipwright Build (ko, Buildpacks)",
            profile: PlatformProfile::Build,
            description: "Builds OCI in-cluster (stratégies ko & Buildpacks) poussant vers le zot partagé",
            default_version: "v0.22.0",
            instance_namespace: "shipwright-build",
            docs_url: "https://shipwright.io",
            ports: &[],
            helm: None,
            manifest_urls: SHIPWRIGHT_URLS,
            depends_on: &[],
            backends: &[SharedBackend::Registry],
            memory_mib: 80,
            ui: None,
            probe: Some(InstallProbe {
                api_version: "apps/v1",
                kind: "Deployment",
                name: "shipwright-build-controller",
            }),
        },
        PlatformComponent::Microcks => PlatformComponentSpec {
            id: "microcks",
            display_name: "Microcks (uber natif)",
            profile: PlatformProfile::Testing,
            description: "Mocks OpenAPI / gRPC / GraphQL (https://microcks.<tld>), image native GraalVM sans MongoDB ni Keycloak",
            default_version: "1.16.0-native",
            instance_namespace: "microcks",
            docs_url: "https://microcks.io",
            ports: MICROCKS_PORTS,
            helm: None,
            manifest_urls: &[],
            depends_on: &[PlatformComponent::OAuth2Proxy],
            backends: &[],
            memory_mib: 128,
            ui: Some(UiRoute {
                host: "microcks",
                service: "microcks",
                port: 8080,
                annotations: &[(AUTH_ANNOTATION, "sso")],
            }),
            probe: Some(InstallProbe {
                api_version: "apps/v1",
                kind: "Deployment",
                name: "microcks",
            }),
        },
        PlatformComponent::ActionsRunnerController => PlatformComponentSpec {
            id: "arc",
            display_name: "Actions Runner Controller",
            profile: PlatformProfile::Build,
            description: "Runners GitHub Actions auto-scalés (scale sets) : Linux dind/kubernetes, VM macOS et Windows, runtime Darwin (`ci.runners` d'oasys.yaml)",
            default_version: crate::ci_runners::ARC_VERSION,
            instance_namespace: crate::ci_runners::ARC_NAMESPACE,
            docs_url: "https://docs.github.com/actions/hosting-your-own-runners/managing-self-hosted-runners-with-actions-runner-controller",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "actions-runner-controller",
                repo_url: crate::ci_runners::ARC_CHARTS,
                chart: "gha-runner-scale-set-controller",
                release: crate::ci_runners::ARC_RELEASE,
                namespace: crate::ci_runners::ARC_NAMESPACE,
                version: crate::ci_runners::ARC_VERSION,
            }),
            manifest_urls: &[],
            depends_on: &[],
            backends: &[],
            memory_mib: 64,
            ui: None,
            probe: None,
        },
        PlatformComponent::SpinKube => PlatformComponentSpec {
            id: "spinkube",
            display_name: "Spin + SpinKube",
            profile: PlatformProfile::Wasm,
            description: "Opérateur WebAssembly SpinKube + SpinAppExecutor & RuntimeClass (shim containerd-shim-spin requis sur le nœud)",
            default_version: "0.4.0",
            instance_namespace: "spin-operator",
            docs_url: "https://www.spinkube.dev",
            ports: &[],
            helm: Some(HelmChartSpec {
                repo_name: "spinkube",
                repo_url: "oci://ghcr.io/spinkube/charts",
                chart: "spin-operator",
                release: "spin-operator",
                namespace: "spin-operator",
                version: "0.4.0",
            }),
            manifest_urls: SPINKUBE_URLS,
            depends_on: CERT_MANAGER_ONLY,
            backends: &[],
            memory_mib: 60,
            ui: None,
            probe: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_module_is_pinned_documented_and_unique() {
        let mut ids = HashSet::new();
        for &component in ALL_PLATFORM_COMPONENTS {
            let spec = platform_spec(component);
            assert!(ids.insert(spec.id), "id dupliqué: {}", spec.id);
            assert!(!spec.default_version.is_empty(), "{}", spec.id);
            assert!(!spec.default_version.contains("latest"), "{}", spec.id);
            assert!(spec.docs_url.starts_with("https://"), "{}", spec.id);
            assert!(spec.memory_mib > 0, "{}", spec.id);
            assert_ne!(spec.profile, PlatformProfile::All, "{}", spec.id);
            if let Some(helm) = spec.helm {
                assert_eq!(helm.version, spec.default_version, "{}", spec.id);
            } else {
                assert!(spec.probe.is_some(), "{} doit être détectable", spec.id);
            }
        }
    }

    #[test]
    fn every_profile_except_all_maps_to_its_modules() {
        for profile in PlatformProfile::value_variants() {
            let components = profile_components(*profile);
            assert!(!components.is_empty(), "{}", profile.id());
            if *profile != PlatformProfile::All {
                assert!(
                    components
                        .iter()
                        .all(|c| platform_spec(*c).profile == *profile)
                );
            }
        }
        assert_eq!(
            profile_components(PlatformProfile::All).len(),
            ALL_PLATFORM_COMPONENTS.len()
        );
    }

    #[test]
    fn core_stays_small_and_excludes_kafka() {
        let core = profile_components(PlatformProfile::Core);
        assert!(!core.contains(&PlatformComponent::Strimzi));
        assert!(core.contains(&PlatformComponent::Postgres));
        assert!(core.contains(&PlatformComponent::Valkey));
        let total: u32 = core.iter().map(|c| platform_spec(*c).memory_mib).sum();
        assert!(total < 1024, "core = {total} MiB");
    }
}
