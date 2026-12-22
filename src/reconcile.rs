//! `oasys plan` and `oasys apply`: one comparison between a manifest and the cluster, either shown
//! or carried out.
//!
//! The cluster is the source of truth. The API server itself evaluates every object
//! (`dryRun=All`), so defaults and admission never show up as differences and applying twice
//! changes nothing. Planning writes neither to the cluster nor to `~/.oasys`: local state is read
//! from a snapshot, and values still to be generated are represented by a placeholder.

use crate::ci_runners::{ARC_VERSION, helm_install_args, release_name, scale_set_values};
use crate::config::Manifest;
use crate::dns::DnsStore;
use crate::internal_db::InternalDb;
use crate::kube_client::{HelmRelease, OasysKubeClient, parse_gvk, parse_yaml_documents};
use crate::platform::{
    LOCAL_PATH_STORAGE_CLASS, PlatformInstallOptions, install_platform, missing_components,
    run_helm,
};
use crate::platform_shared::{ensure_platform_secrets, recorded_valkey_admin_password};
use crate::provision::{BackendState, check_backends, provision_backends};
use crate::render::{
    LOAD_TEST_FILE, PENDING_VALUE, ProjectInputs, RenderedFile, render_environment, render_files,
    required_platform_components, runner_values_file,
};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const LOOPBACK: &str = "127.0.0.1";
const PROJECT_LABEL: &str = "oasys.dev/project";
const ENVIRONMENT_LABEL: &str = "oasys.dev/environment";
/// Prefix of the Helm releases Oasys installs for `ci.runners`.
const RUNNER_RELEASE_PREFIX: &str = "ci-";

/// Every kind a project's manifests can contain: where objects it no longer declares are looked for.
const PROJECT_KINDS: &[(&str, &str)] = &[
    ("networking.k8s.io/v1", "Ingress"),
    ("apps/v1", "Deployment"),
    ("v1", "Service"),
    ("v1", "ConfigMap"),
    ("v1", "Secret"),
    ("networking.k8s.io/v1", "NetworkPolicy"),
    ("cilium.io/v2", "CiliumNetworkPolicy"),
    ("dapr.io/v1alpha1", "Component"),
    ("core.openfeature.dev/v1beta1", "FeatureFlagSource"),
];

/// Metadata the API server maintains by itself.
const SERVER_METADATA: &[&str] = &[
    "managedFields",
    "resourceVersion",
    "uid",
    "creationTimestamp",
    "generation",
    "selfLink",
];

/// Longest value shown in a plan.
const SHOWN_VALUE_LEN: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Create,
    Update,
    Delete,
}

impl Action {
    fn symbol(self) -> char {
        match self {
            Action::Create => '+',
            Action::Update => '~',
            Action::Delete => '-',
        }
    }
}

/// One pending change. `details` names what differs, never a secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub action: Action,
    pub resource: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ProjectPlan {
    pub project: String,
    pub environment: String,
    pub namespace: String,
    pub changes: Vec<Change>,
    pub unchanged: usize,
}

/// `oasys plan --check` found a difference; the CLI exits with status 2.
#[derive(Debug, thiserror::Error)]
#[error("des changements sont en attente")]
pub struct PendingChanges;

/// Difference between an object's document and the cluster.
enum ObjectState {
    Missing,
    Changed(Vec<String>),
    Current,
}

/// Compares the manifest with the cluster without changing either side.
pub fn plan(paths: &OasysPaths, manifest: &Manifest) -> Result<ProjectPlan> {
    let client = OasysKubeClient::connect(None)?;
    let state = InternalDb::snapshot(paths)?;
    let inputs = ProjectInputs::preview(paths, manifest, state.as_ref())?;
    let mut plan = ProjectPlan {
        project: manifest.project.clone(),
        environment: manifest.environment.clone(),
        namespace: manifest.namespace(),
        changes: Vec::new(),
        unchanged: 0,
    };

    for module in missing_components(&client, &required_platform_components(manifest))? {
        plan.pending(Action::Create, format!("platform/{module}"), Vec::new());
    }

    let recorded = match &state {
        Some(db) => DnsStore::load_from_db(db)?,
        None => DnsStore::default(),
    };
    for route in manifest.all_routes() {
        match recorded.records.get(&route).map(String::as_str) {
            Some(LOOPBACK) => plan.unchanged += 1,
            Some(other) => plan.pending(
                Action::Update,
                format!("dns/{route}"),
                vec![format!("{other} → {LOOPBACK}")],
            ),
            None => plan.pending(Action::Create, format!("dns/{route}"), Vec::new()),
        }
    }

    let valkey_admin = match &state {
        Some(db) => recorded_valkey_admin_password(db)?,
        None => None,
    }
    .unwrap_or_else(|| PENDING_VALUE.to_string());
    for check in check_backends(&client, &inputs.credentials, &valkey_admin)? {
        let resource = format!("{}/{}", check.backend, plan.namespace);
        match check.state {
            BackendState::Current => plan.unchanged += 1,
            BackendState::Outdated => {
                plan.pending(Action::Update, resource, vec![check.summary]);
            }
            BackendState::Unreachable => plan.pending(
                Action::Update,
                resource,
                vec![check.summary, "aucun pod prêt, état inconnu".to_string()],
            ),
        }
    }

    let documents = desired_documents(&client, manifest, &render_files(manifest, &inputs)?)?;
    for document in &documents {
        let resource = resource_name(document);
        match object_state(&client, document)? {
            ObjectState::Current => plan.unchanged += 1,
            ObjectState::Missing => plan.pending(Action::Create, resource, Vec::new()),
            ObjectState::Changed(fields) => plan.pending(Action::Update, resource, fields),
        }
    }

    let releases = client.helm_releases(&plan.namespace)?;
    for runner in &manifest.ci.runners {
        let name = release_name(runner);
        let values = scale_set_values(runner);
        match releases.iter().find(|release| release.name == name) {
            Some(release) if runner_is_current(release, &values) => plan.unchanged += 1,
            Some(_) => plan.pending(Action::Update, format!("helm/{name}"), Vec::new()),
            None => plan.pending(Action::Create, format!("helm/{name}"), Vec::new()),
        }
    }
    for orphan in orphans(&client, manifest, &documents, &releases)? {
        plan.pending(Action::Delete, orphan.resource(), Vec::new());
    }
    Ok(plan)
}

/// Carries out what `plan` announces, and only that. Objects the manifest no longer declares are
/// deleted on request (`prune`); databases and Valkey keys never are.
pub fn apply(paths: &OasysPaths, manifest: &Manifest, prune: bool) -> Result<()> {
    let client = OasysKubeClient::connect(None)?;
    let namespace = manifest.namespace();
    let mut changed = 0;
    let mut report = |line: String| {
        println!("  {line}");
        changed += 1;
    };

    let required = required_platform_components(manifest);
    let missing = missing_components(&client, &required)?;
    if !missing.is_empty() {
        install_platform(
            paths,
            &required,
            &PlatformInstallOptions {
                cluster: None,
                tld: manifest.domain.tld.trim_start_matches('.').to_string(),
                ignore_budget: false,
                upgrade_requested: false,
                storage_class: LOCAL_PATH_STORAGE_CLASS.to_string(),
            },
            false,
        )?;
        for module in missing {
            report(format!("+ platform/{module}"));
        }
    }

    let bundle = render_environment(paths, manifest, None)?;
    let recorded = DnsStore::load(paths)?;
    for route in manifest.all_routes() {
        if recorded.records.get(&route).map(String::as_str) != Some(LOOPBACK) {
            DnsStore::upsert_to_db(paths, &route, LOOPBACK)?;
            report(format!("+ dns/{route}"));
        }
    }

    let valkey_admin = ensure_platform_secrets(paths)?.valkey_admin;
    for summary in provision_backends(&client, &bundle.credentials, &valkey_admin)? {
        report(format!("~ {summary}"));
    }

    let documents = desired_documents(&client, manifest, &bundle.rendered)?;
    for document in &documents {
        let symbol = match object_state(&client, document)? {
            ObjectState::Current => continue,
            ObjectState::Missing => Action::Create.symbol(),
            ObjectState::Changed(_) => Action::Update.symbol(),
        };
        client.apply_object(document)?;
        report(format!("{symbol} {}", resource_name(document)));
    }

    let releases = client.helm_releases(&namespace)?;
    for runner in &manifest.ci.runners {
        let name = release_name(runner);
        let values = scale_set_values(runner);
        if releases
            .iter()
            .any(|release| release.name == name && runner_is_current(release, &values))
        {
            continue;
        }
        if !client.resource_exists("v1", "Secret", &runner.secret, Some(&namespace))? {
            bail!(
                "runner {} : le Secret {} est absent du namespace {namespace} — crée-le toi-même \
                 (GitHub App recommandée, voir docs/oasys-cri/RUNBOOK.md), Oasys ne le saisit jamais",
                runner.name,
                runner.secret,
            );
        }
        let file = bundle.output_dir.join(runner_values_file(runner));
        run_helm(&helm_install_args(manifest, runner, &file), false)?;
        report(format!("~ helm/{name}"));
    }

    let orphans = orphans(&client, manifest, &documents, &releases)?;
    let kept = if prune {
        for orphan in &orphans {
            orphan.delete(&client, &namespace)?;
            report(format!("- {}", orphan.resource()));
        }
        0
    } else {
        orphans.len()
    };

    if changed == 0 {
        println!("{namespace} : rien à changer");
    } else {
        InternalDb::open(paths)?.record_audit("env_apply", &namespace)?;
        println!("{namespace} : {changed} changement(s) appliqué(s)");
    }
    if kept > 0 {
        println!("Absents du manifeste mais conservés (oasys apply --prune les supprime) :");
        for orphan in &orphans {
            println!("  {}", orphan.resource());
        }
    }
    Ok(())
}

impl ProjectPlan {
    fn pending(&mut self, action: Action, resource: String, details: Vec<String>) {
        self.changes.push(Change {
            action,
            resource,
            details,
        });
    }
}

impl fmt::Display for ProjectPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.changes.is_empty() {
            return write!(
                formatter,
                "{} : rien à changer ({} éléments à jour)",
                self.namespace, self.unchanged
            );
        }
        for change in &self.changes {
            writeln!(formatter, "{} {}", change.action.symbol(), change.resource)?;
            for detail in &change.details {
                writeln!(formatter, "    {detail}")?;
            }
        }
        let count = |action| {
            self.changes
                .iter()
                .filter(|change| change.action == action)
                .count()
        };
        write!(
            formatter,
            "{} : {} à créer, {} à modifier, {} à supprimer (seulement avec --prune), {} à jour",
            self.namespace,
            count(Action::Create),
            count(Action::Update),
            count(Action::Delete),
            self.unchanged
        )
    }
}

/// Kubernetes documents of an environment, labelled with their owner, in application order.
fn desired_documents(
    client: &OasysKubeClient,
    manifest: &Manifest,
    files: &[RenderedFile],
) -> Result<Vec<Value>> {
    // Sans Cilium (`oasys cri`), oasys-net applique les NetworkPolicy standard.
    let cilium = client.serves_api_group("cilium.io")?;
    let mut documents = Vec::new();
    for file in files {
        if !file.name.ends_with(".yaml") || file.name == LOAD_TEST_FILE {
            continue;
        }
        let parsed = parse_yaml_documents(&file.contents)
            .with_context(|| format!("{} généré invalide", file.name))?;
        for mut document in parsed {
            if !cilium && api_group(&document) == "cilium.io" {
                continue;
            }
            label_owner(&mut document, manifest);
            encode_secret(&mut document);
            documents.push(document);
        }
    }
    Ok(documents)
}

fn api_group(document: &Value) -> &str {
    document["apiVersion"]
        .as_str()
        .and_then(|version| version.split_once('/'))
        .map_or("", |(group, _)| group)
}

fn label_owner(document: &mut Value, manifest: &Manifest) {
    let labels = &mut document["metadata"]["labels"];
    if labels.is_null() {
        *labels = json!({});
    }
    labels[PROJECT_LABEL] = json!(manifest.project);
    labels[ENVIRONMENT_LABEL] = json!(manifest.environment);
}

/// `stringData` is write-only: a key withdrawn from it stays in the Secret. `data` is owned key by
/// key like any other field.
fn encode_secret(document: &mut Value) {
    if document["kind"] != "Secret" {
        return;
    }
    let Some(Value::Object(values)) = document
        .as_object_mut()
        .and_then(|fields| fields.remove("stringData"))
    else {
        return;
    };
    document["data"] = values
        .into_iter()
        .map(|(key, value)| {
            let bytes = value.as_str().unwrap_or_default();
            let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
            (key, Value::String(encoded))
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
}

fn resource_name(document: &Value) -> String {
    format!(
        "{}/{}",
        document["kind"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase(),
        document["metadata"]["name"].as_str().unwrap_or_default()
    )
}

fn object_state(client: &OasysKubeClient, document: &Value) -> Result<ObjectState> {
    let group = api_group(document);
    if !group.is_empty() && !client.serves_api_group(group)? {
        // Its module is part of the same plan.
        return Ok(ObjectState::Missing);
    }
    let Some(live) = client.live_object(document)? else {
        return Ok(ObjectState::Missing);
    };
    let fields = differences(&live, &client.preview_object(document)?);
    Ok(if fields.is_empty() {
        ObjectState::Current
    } else {
        ObjectState::Changed(fields)
    })
}

/// Fields an application would change, with their values when those are short and public.
fn differences(live: &Value, next: &Value) -> Vec<String> {
    let secret = next["kind"] == "Secret";
    let mut fields = Vec::new();
    compare(
        &meaningful(live),
        &meaningful(next),
        "",
        secret,
        &mut fields,
    );
    fields
}

fn meaningful(object: &Value) -> Value {
    let mut object = object.clone();
    if let Some(fields) = object.as_object_mut() {
        fields.remove("status");
    }
    if let Some(metadata) = object["metadata"].as_object_mut() {
        metadata.retain(|field, _| !SERVER_METADATA.contains(&field.as_str()));
    }
    object
}

fn compare(live: &Value, next: &Value, path: &str, secret: bool, fields: &mut Vec<String>) {
    if live == next {
        return;
    }
    match (live, next) {
        (Value::Object(before), Value::Object(after)) => {
            let keys = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
            for key in keys {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                // Environment variables may carry credentials.
                let secret = secret || key == "env";
                compare(&live[key], &next[key], &path, secret, fields);
            }
        }
        (Value::Array(before), Value::Array(after)) => match (named(before), named(after)) {
            (Some(before), Some(after)) => {
                let names = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
                let known = fields.len();
                for name in names {
                    let item = |items: &BTreeMap<&str, &Value>| {
                        items.get(*name).map_or(Value::Null, |item| (*item).clone())
                    };
                    let path = format!("{path}[{name}]");
                    compare(&item(&before), &item(&after), &path, secret, fields);
                }
                if fields.len() == known {
                    fields.push(format!("{path} (ordre)"));
                }
            }
            _ if before.len() == after.len() => {
                for (index, (before, after)) in before.iter().zip(after).enumerate() {
                    compare(before, after, &format!("{path}[{index}]"), secret, fields);
                }
            }
            _ => fields.push(path.to_string()),
        },
        _ => fields.push(match (shown(live), shown(next)) {
            (Some(before), Some(after)) if !secret => format!("{path}: {before} → {after}"),
            _ => path.to_string(),
        }),
    }
}

/// List items keyed by name, when each has its own.
fn named(items: &[Value]) -> Option<BTreeMap<&str, &Value>> {
    let named = items
        .iter()
        .map(|item| Some((item.get("name")?.as_str()?, item)))
        .collect::<Option<BTreeMap<_, _>>>()?;
    (named.len() == items.len()).then_some(named)
}

fn shown(value: &Value) -> Option<String> {
    let text = match value {
        Value::Null => "absent".to_string(),
        Value::Bool(_) | Value::Number(_) => value.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(_) | Value::Object(_) => return None,
    };
    (text.chars().count() <= SHOWN_VALUE_LEN && !text.contains('\n')).then_some(text)
}

fn runner_is_current(release: &HelmRelease, values: &Value) -> bool {
    release.chart_version == ARC_VERSION && release.values == *values
}

/// Something Oasys installed for the project that its manifest no longer declares.
enum Orphan {
    Object {
        api_version: &'static str,
        kind: &'static str,
        name: String,
    },
    Release(String),
}

impl Orphan {
    fn resource(&self) -> String {
        match self {
            Orphan::Object { kind, name, .. } => format!("{}/{name}", kind.to_ascii_lowercase()),
            Orphan::Release(name) => format!("helm/{name}"),
        }
    }

    fn delete(&self, client: &OasysKubeClient, namespace: &str) -> Result<()> {
        match self {
            Orphan::Object {
                api_version,
                kind,
                name,
            } => client.delete_object(api_version, kind, namespace, name),
            Orphan::Release(name) => {
                let args = ["uninstall", name, "--namespace", namespace];
                run_helm(&args.map(str::to_string), false)
            }
        }
    }
}

/// Only objects carrying the project's own labels qualify: anything else in the namespace belongs
/// to someone else.
fn orphans(
    client: &OasysKubeClient,
    manifest: &Manifest,
    documents: &[Value],
    releases: &[HelmRelease],
) -> Result<Vec<Orphan>> {
    let declared = documents.iter().map(resource_name).collect::<BTreeSet<_>>();
    let selector = format!(
        "{PROJECT_LABEL}={},{ENVIRONMENT_LABEL}={}",
        manifest.project, manifest.environment
    );
    let namespace = manifest.namespace();
    let mut orphans = Vec::new();
    for (api_version, kind) in PROJECT_KINDS {
        let group = parse_gvk(api_version, kind)?.group;
        if !group.is_empty() && !client.serves_api_group(&group)? {
            continue;
        }
        for name in client.labelled_names(api_version, kind, &namespace, &selector)? {
            let orphan = Orphan::Object {
                api_version,
                kind,
                name,
            };
            if !declared.contains(&orphan.resource()) {
                orphans.push(orphan);
            }
        }
    }
    let runners = manifest
        .ci
        .runners
        .iter()
        .map(release_name)
        .collect::<BTreeSet<_>>();
    orphans.extend(
        releases
            .iter()
            .filter(|release| {
                release.name.starts_with(RUNNER_RELEASE_PREFIX) && !runners.contains(&release.name)
            })
            .map(|release| Orphan::Release(release.name.clone())),
    );
    Ok(orphans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_ignore_what_the_server_maintains() {
        let live = json!({
            "kind": "Deployment",
            "metadata": { "name": "api", "resourceVersion": "4", "generation": 2 },
            "spec": { "replicas": 1 },
            "status": { "readyReplicas": 1 },
        });
        let next = json!({
            "kind": "Deployment",
            "metadata": { "name": "api", "resourceVersion": "5", "generation": 3 },
            "spec": { "replicas": 1 },
        });
        assert!(differences(&live, &next).is_empty());
    }

    #[test]
    fn differences_name_fields_and_hide_sensitive_values() {
        let deployment = |replicas: u32, url: &str, image: &str| {
            json!({ "kind": "Deployment", "spec": { "replicas": replicas, "containers": [
                { "name": "api", "image": image, "env": [
                    { "name": "TOKEN", "value": url }, { "name": "PORT", "value": "80" },
                ]},
            ]}})
        };
        assert_eq!(
            differences(
                &deployment(0, "hunter2", "a:1"),
                &deployment(1, "hunter3", "a:2")
            ),
            [
                "spec.containers[api].env[TOKEN].value",
                "spec.containers[api].image: a:1 → a:2",
                "spec.replicas: 0 → 1",
            ]
        );
        let secret = |value: &str| json!({ "kind": "Secret", "data": { "KEY": value } });
        assert_eq!(differences(&secret("a"), &secret("b")), ["data.KEY"]);
    }

    #[test]
    fn differences_cover_reordered_added_and_resized_lists() {
        let list = |items: Value| json!({ "kind": "X", "items": items });
        assert_eq!(
            differences(
                &list(json!([{ "name": "a" }, { "name": "b" }])),
                &list(json!([{ "name": "b" }, { "name": "a" }]))
            ),
            ["items (ordre)"]
        );
        assert_eq!(
            differences(
                &list(json!([{ "name": "a" }])),
                &list(json!([{ "name": "a" }, { "name": "b" }]))
            ),
            ["items[b]"]
        );
        assert_eq!(
            differences(&list(json!([1])), &list(json!([1, 2]))),
            ["items"]
        );
    }

    #[test]
    fn secrets_are_applied_key_by_key() {
        let mut document = json!({ "kind": "Secret", "stringData": { "KEY": "value" } });
        encode_secret(&mut document);
        assert_eq!(
            document,
            json!({ "kind": "Secret", "data": { "KEY": "dmFsdWU=" } })
        );
    }
}
