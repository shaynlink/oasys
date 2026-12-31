//! Turns the services of a Compose file into the applications of a manifest.
//!
//! What has no equivalent is reported, never dropped in silence. The value of a variable set in
//! `.env` stays there: a manifest is meant to be committed.

use super::compose::{Port, Section, Source, Volume};
use super::manifest::{App, Dev, Draft, Secret};
use super::report::{Kind, Report};
use super::variables::{Expanded, Variables, expand, sole_variable};
use crate::render::{read_env_file, shell_quote};
use anyhow::{Context, Result, bail};
use serde_yaml_ng::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

const REGISTRY: &str = "127.0.0.1:5050";
const WORKSPACE: &str = "/workspace";
/// Version of the PostgreSQL server that Oasys shares.
const POSTGRES_MAJOR: u32 = 17;
/// The variable through which Oasys gives it.
const DATABASE_URL: &str = "DATABASE_URL";
/// Scripts that the PostgreSQL image runs on an empty disk.
const INIT_SCRIPTS: &str = "/docker-entrypoint-initdb.d";
/// How deep packages are looked for in the sources.
const PACKAGE_DEPTH: usize = 4;

/// Ports whose protocol is not HTTP: no route leads there.
const NOT_HTTP: [u16; 17] = [
    22, 25, 53, 587, 1025, 1433, 1883, 2181, 3306, 4222, 4317, 5432, 5672, 6379, 9092, 11211, 27017,
];

/// Those of databases and queues. A server that lists one first has no page for people, whatever its
/// other ports.
const DATA_PORTS: [u16; 9] = [1433, 3306, 4222, 5432, 5672, 6379, 9092, 11211, 27017];

/// Keys read below, and those whose absence changes nothing on Oasys: a machine per application
/// isolates more than what they ask for, and restarts by itself.
const UNDERSTOOD: [&str; 41] = [
    "build",
    "cap_drop",
    "command",
    "container_name",
    "cpus",
    "depends_on",
    "deploy",
    "develop",
    "entrypoint",
    "env_file",
    "environment",
    "expose",
    "extends",
    "healthcheck",
    "hostname",
    "image",
    "init",
    "labels",
    "links",
    "logging",
    "mem_limit",
    "mem_reservation",
    "memswap_limit",
    "network_mode",
    "networks",
    "pid",
    "pids_limit",
    "ports",
    "privileged",
    "profiles",
    "pull_policy",
    "restart",
    "scale",
    "security_opt",
    "stdin_open",
    "stop_grace_period",
    "stop_signal",
    "tmpfs",
    "tty",
    "volumes",
    "working_dir",
];

/// Where the files are, and what the person asked for.
pub struct Request<'a> {
    /// Absolute directory of the Compose file.
    pub compose: &'a Path,
    /// Absolute directory of the manifest.
    pub manifest: &'a Path,
    pub project: Option<&'a str>,
    pub tld: &'a str,
    pub profiles: &'a [String],
}

/// A service on its way to the manifest.
struct Service<'a> {
    name: String,
    /// Its name in the manifest.
    app: String,
    section: Section<'a>,
    environment: BTreeMap<String, String>,
    env_files: Vec<(PathBuf, BTreeMap<String, String>)>,
    volumes: Vec<Volume>,
}

struct Translator<'a> {
    request: &'a Request<'a>,
    variables: &'a Variables,
    project: String,
    report: Report,
    secrets: Vec<Secret>,
    exposed: Vec<(String, u16, u16)>,
}

pub fn translate(
    file: &Value,
    variables: &Variables,
    request: &Request,
) -> Result<(Draft, Report)> {
    let root = Section::new(file, variables);
    let services = root.section("services");
    if services.entries().next().is_none() {
        bail!("aucun service dans ce fichier Compose");
    }
    let directory = request
        .manifest
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    let project = request
        .project
        .map(String::from)
        .or_else(|| root.text("name"))
        .or(directory)
        .unwrap_or_default();
    let mut translator = Translator {
        request,
        variables,
        project: identifier(&project, 30),
        report: Report::default(),
        secrets: Vec::new(),
        exposed: Vec::new(),
    };
    for key in ["include", "configs", "secrets"] {
        if root.get(key).is_some() {
            let text = "section non lue ; `docker compose config` réunit plusieurs fichiers en un";
            translator.report.add(Kind::Todo, key, text);
        }
    }

    let mut selected = Vec::new();
    let finite = one_shot(&services, variables);
    for (name, value) in services.entries() {
        let section = Section::new(value, variables);
        if !translator.is_requested(&name, &section) {
            continue;
        }
        if let Some(reason) = refusal(&section, finite.contains(&name))? {
            translator.report.add(Kind::Skipped, &name, reason);
            continue;
        }
        let service = translator
            .read(&name, section)
            .with_context(|| format!("service {name}"))?;
        if let Some(other) = selected.iter().find(|s: &&Service| s.app == service.app) {
            bail!(
                "{} et {name} donneraient la même app {}",
                other.name,
                service.app
            );
        }
        selected.push(service);
    }
    if selected.is_empty() {
        bail!(
            "aucun service à reprendre.{}\nUn service avec un profil demande --profile <nom>, ou \
             --profile '*'",
            translator.report
        );
    }

    let shared = translator.shared_postgres(&selected);
    for service in &selected {
        translator.check_names(service, &selected);
        translator.check_disks(service, &selected);
    }
    let mut apps = Vec::new();
    for service in &selected {
        if Some(&service.app) == shared.as_ref() {
            continue;
        }
        let app = translator
            .app(service, shared.is_some())
            .with_context(|| format!("service {}", service.name))?;
        apps.push(app);
    }
    let draft = Draft {
        domain: format!("{}.{}", translator.project, request.tld),
        project: translator.project,
        exposed: translator.exposed,
        postgres: shared.is_some(),
        secrets: translator.secrets,
        apps,
    };
    Ok((draft, translator.report))
}

/// Services that others wait for the end of.
fn one_shot(services: &Section, variables: &Variables) -> BTreeSet<String> {
    let mut finite = BTreeSet::new();
    for (_, value) in services.entries() {
        for (name, condition) in Section::new(value, variables).names("depends_on") {
            if condition.text("condition").as_deref() == Some("service_completed_successfully") {
                finite.insert(name);
            }
        }
    }
    finite
}

/// Why a service cannot become an application.
fn refusal(service: &Section, finite: bool) -> Result<Option<String>> {
    let replicas = service
        .section("deploy")
        .text("replicas")
        .or_else(|| service.text("scale"));
    if finite
        || service.text("restart").as_deref() == Some("no")
        || replicas.as_deref() == Some("0")
    {
        let reason = "commande qui se termine ; Oasys ne lance que des applications qui durent. \
                      `dev.migrate` convient à une migration";
        return Ok(Some(reason.into()));
    }
    if service.get("extends").is_some() {
        let reason = "extends n'est pas lu ; `docker compose config` écrit le fichier complet";
        return Ok(Some(reason.into()));
    }
    if service.flag("privileged") {
        return Ok(Some("privileged n'a pas d'équivalent".into()));
    }
    for key in ["network_mode", "pid"] {
        if let Some(mode) = service.text(key)
            && !matches!(mode.as_str(), "bridge" | "default")
        {
            let reason = format!("{key} = {mode} : chaque application a sa propre machine");
            return Ok(Some(reason));
        }
    }
    let socket =
        |volume: &Volume| matches!(&volume.source, Source::Path(p) if p.ends_with("docker.sock"));
    if service.volumes()?.iter().any(socket) {
        return Ok(Some(
            "pilote Docker par docker.sock, qu'Oasys n'a pas".into(),
        ));
    }
    Ok(None)
}

impl<'a> Translator<'a> {
    fn is_requested(&mut self, name: &str, service: &Section) -> bool {
        let profiles = service.texts("profiles");
        let requested = self.request.profiles;
        let kept = profiles.is_empty()
            || requested
                .iter()
                .any(|profile| profile == "*" || profiles.contains(profile));
        if !kept {
            let text = format!("profil non demandé (--profile {})", profiles.join(" ou "));
            self.report.add(Kind::Skipped, name, text);
        }
        kept
    }

    fn read(&mut self, name: &str, section: Section<'a>) -> Result<Service<'a>> {
        let mut env_files = Vec::new();
        for value in section.list("env_file") {
            let (path, required) = if value.is_mapping() {
                let file = Section::new(value, self.variables);
                let required = file.text("required").as_deref() != Some("false");
                (file.text("path"), required)
            } else {
                (section.expanded(value).map(|path| path.text), true)
            };
            let path = path.context("env_file illisible")?;
            let absolute = normalized(&self.request.compose.join(&path));
            if absolute.is_file() {
                let values = read_env_file(&absolute)?;
                if values.values().any(|value| value.contains("${")) {
                    let text = format!(
                        "{path} contient des ${{VARIABLES}}, qu'Oasys laisse telles quelles"
                    );
                    self.report.add(Kind::Todo, name, text);
                }
                env_files.push((absolute, values));
            } else if required {
                let text = format!("{path} est introuvable : crée-le, puis relance l'import");
                self.report.add(Kind::Todo, name, text);
            }
        }
        for value in section.list("volumes") {
            let Some(volume) = section.expanded(value) else {
                continue;
            };
            for variable in volume.empty.iter().chain(&volume.missing) {
                let text = format!("un volume utilise {variable}, qui n'a pas de valeur dans .env");
                self.report.add(Kind::Todo, name, text);
            }
        }
        Ok(Service {
            name: name.into(),
            app: identifier(name, 40),
            environment: section.assignments("environment"),
            volumes: section.volumes()?,
            env_files,
            section,
        })
    }

    /// The PostgreSQL service that the server of Oasys can replace without changing any
    /// application: they all find it through `DATABASE_URL`.
    fn shared_postgres(&mut self, services: &[Service]) -> Option<String> {
        let postgres = services.iter().find(|service| {
            let image = service.section.text("image").unwrap_or_default();
            service.section.get("build").is_none() && repository(&image) == "postgres"
        })?;
        let image = postgres.section.text("image").unwrap_or_default();
        let major = tag(&image)
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|major| major.parse::<u32>().ok());
        let mut obstacles = Vec::new();
        if major.is_some_and(|major| major > POSTGRES_MAJOR) {
            obstacles.push(format!("il fournit PostgreSQL {POSTGRES_MAJOR}"));
        }
        if postgres
            .volumes
            .iter()
            .any(|v| v.target.starts_with(INIT_SCRIPTS))
        {
            obstacles.push("il ne lance pas de script d'initialisation".into());
        }
        let others = services
            .iter()
            .filter(|service| service.app != postgres.app);
        let found = others.flat_map(|service| self.mentions(service, &postgres.name));
        let found = found
            .filter(|key| key != DATABASE_URL)
            .collect::<BTreeSet<_>>();
        if !found.is_empty() {
            let found = found.into_iter().collect::<Vec<_>>().join(", ");
            obstacles.push(format!("il ne remplit que {DATABASE_URL}, pas {found}"));
        }
        if !obstacles.is_empty() {
            let text = format!(
                "reste une application dans sa VM ; le PostgreSQL natif d'Oasys ne convient pas : {}",
                obstacles.join(" ; ")
            );
            self.report.add(Kind::Note, &postgres.name, text);
            return None;
        }
        let text = format!(
            "remplacé par le PostgreSQL {POSTGRES_MAJOR} natif d'Oasys, qui donne {DATABASE_URL} \
             aux applications ; `oasys native postgres forward {}-dev` l'ouvre depuis le Mac",
            self.project
        );
        self.report.add(Kind::Note, &postgres.name, text);
        self.note_docker_data(postgres);
        Some(postgres.app.clone())
    }

    /// Variables of a service that hold the address of another one, or its command.
    fn mentions(&self, service: &Service, host: &str) -> Vec<String> {
        let own = service.environment.iter().map(|(key, raw)| {
            let value = expand(raw, self.variables).text;
            (key.clone(), value)
        });
        let files = service
            .env_files
            .iter()
            .flat_map(|(_, values)| values.clone());
        let mut found = own
            .chain(files)
            .filter(|(key, value)| mentions(key, value, host))
            .map(|(key, _)| key)
            .collect::<Vec<_>>();
        for key in ["entrypoint", "command"] {
            let words = service.section.command(key).unwrap_or_default();
            if words.iter().any(|word| mentions("", &word.text, host)) {
                found.push(key.into());
            }
        }
        found
    }

    /// Other services only know this one by its name in the manifest.
    fn check_names(&mut self, service: &Service, services: &[Service]) {
        let section = &service.section;
        let mut aliases = BTreeSet::from([service.name.clone()]);
        aliases.extend(section.text("container_name"));
        aliases.extend(section.text("hostname"));
        for (_, network) in section.names("networks") {
            aliases.extend(network.texts("aliases"));
        }
        for other in services {
            for link in other.section.texts("links") {
                if let Some((target, alias)) = link.split_once(':')
                    && target == service.name
                {
                    aliases.insert(alias.into());
                }
            }
        }
        aliases.remove(&service.app);
        for other in services.iter().filter(|other| other.app != service.app) {
            for alias in &aliases {
                let found = self.mentions(other, alias);
                if !found.is_empty() {
                    let text = format!(
                        "remplace l'adresse {alias} par {} dans {}",
                        service.app,
                        found.join(", ")
                    );
                    self.report.add(Kind::Todo, &other.name, text);
                }
            }
        }
    }

    /// Two machines never write to the same disk.
    fn check_disks(&mut self, service: &Service, services: &[Service]) {
        for volume in &service.volumes {
            let Source::Named(name) = &volume.source else {
                continue;
            };
            let others = services
                .iter()
                .filter(|other| other.app != service.app)
                .filter(|other| other.volumes.iter().any(|v| v.source == volume.source))
                .map(|other| other.name.as_str())
                .collect::<Vec<_>>();
            if !others.is_empty() {
                let text = format!(
                    "le volume {name} n'est plus partagé avec {} : chaque application a le sien",
                    others.join(", ")
                );
                self.report.add(Kind::Todo, &service.name, text);
            }
        }
    }

    fn app(&mut self, service: &Service, shared_postgres: bool) -> Result<App> {
        let section = &service.section;
        let mut app = App {
            name: service.app.clone(),
            image: self.image(service)?,
            ..App::default()
        };
        self.ports(service, &mut app)?;
        self.process(service, &mut app)?;
        self.environment(service, &mut app, shared_postgres);
        self.readiness(service, &mut app);

        let limits = section
            .section("deploy")
            .section("resources")
            .section("limits");
        app.cpu = limits.text("cpus").or_else(|| section.text("cpus"));
        app.memory = limits
            .text("memory")
            .or_else(|| section.text("mem_limit"))
            .map(|size| memory(&size))
            .transpose()?;
        let replicas = section
            .section("deploy")
            .text("replicas")
            .or_else(|| section.text("scale"))
            .map(|replicas| replicas.parse::<u32>())
            .transpose()
            .context("replicas illisible")?
            .filter(|replicas| *replicas > 1);
        if replicas.is_some() && app.data.is_some() {
            let text = "un seul exemplaire : deux machines ne partagent pas un disque";
            self.report.add(Kind::Note, &service.name, text);
        } else {
            app.replicas = replicas;
        }

        if section.get("depends_on").is_some() {
            let text = "depends_on n'est pas repris : tout démarre ensemble, et Oasys relance une \
                        application qui s'arrête";
            self.report.add(Kind::Note, &service.name, text);
        }
        // Its command-line client comes in the same image.
        let client = !app.command.is_empty()
            || app
                .args
                .first()
                .is_some_and(|word| !word.starts_with('-') && !word.ends_with("-server"));
        if matches!(repository(&app.image), "redis" | "valkey/valkey") && !client {
            let text = "un bloc valkey ferait tourner ce serveur sans VM, si l'application met \
                        REDIS_KEY_PREFIX devant ses clés";
            self.report.add(Kind::Note, &service.name, text);
        }
        let mut unread = section
            .entries()
            .map(|(key, _)| key)
            .filter(|key| !UNDERSTOOD.contains(&key.as_str()) && !key.starts_with("x-"))
            .collect::<Vec<_>>();
        if app.dev.is_none() && section.get("working_dir").is_some() {
            unread.push("working_dir".into());
        }
        if !unread.is_empty() {
            let text = format!("non repris : {}", unread.join(", "));
            self.report.add(Kind::Note, &service.name, text);
        }
        Ok(app)
    }

    fn image(&mut self, service: &Service) -> Result<String> {
        let image = service
            .section
            .get("image")
            .and_then(|v| service.section.expanded(v));
        let Some(build) = service.section.get("build") else {
            let image = image.context("ni image ni build")?;
            if image.text.is_empty() || !image.missing.is_empty() || !image.empty.is_empty() {
                bail!("l'image dépend de variables absentes de .env");
            }
            return Ok(image.text);
        };
        // Several services may run the same image: it is built once.
        let name = image.map_or_else(
            || service.app.clone(),
            |image| identifier(repository(&image.text).rsplit('/').next().unwrap_or(""), 40),
        );
        let image = format!("{REGISTRY}/{}/{name}:dev", self.project);
        let options = Section::new(build, self.variables);
        let context = service
            .section
            .expanded(build)
            .map(|context| context.text)
            .or_else(|| options.text("context"))
            .unwrap_or_else(|| ".".into());
        if context.contains("://") {
            let text = format!("construis son image depuis {context}, sous le nom {image}");
            self.report.add(Kind::Todo, &service.name, text);
            return Ok(image);
        }
        let context = self.relative(&self.request.compose.join(&context));
        let mut command = format!("docker build -t {image}");
        if let Some(file) = options.text("dockerfile") {
            let file = Path::new(&context).join(file);
            command += &format!(" -f {}", normalized(&file).display());
        }
        if let Some(target) = options.text("target") {
            command += &format!(" --target {target}");
        }
        for (name, raw) in options.assignments("args") {
            let value = expand(&raw, self.variables);
            // Without a value, Docker takes the one of the shell: `.env` keeps its own.
            let argument = if value.is_public() {
                shell_quote(&format!("{name}={}", value.text))
            } else {
                name
            };
            command += &format!(" --build-arg {argument}");
        }
        let text = format!(
            "Oasys ne construit pas encore les Dockerfile. Publie l'image : {command} {context} && \
             docker push {image}"
        );
        self.report.add(Kind::Todo, &service.name, text);
        Ok(image)
    }

    fn ports(&mut self, service: &Service, app: &mut App) -> Result<()> {
        let (udp, tcp): (Vec<Port>, Vec<Port>) = service
            .section
            .ports()?
            .into_iter()
            .partition(|port| port.udp);
        if !udp.is_empty() {
            let ports = udp.iter().map(|port| port.target.to_string());
            let ports = ports.collect::<Vec<_>>().join(", ");
            let text = format!("ports UDP non ouverts sur le Mac : {ports}");
            self.report.add(Kind::Note, &service.name, text);
        }
        let mut targets = Vec::new();
        for port in &tcp {
            if !targets.contains(&port.target) {
                targets.push(port.target);
            }
        }
        let http = |port: &u16| !NOT_HTTP.contains(port);
        let first = targets.first().copied();
        app.port = first
            .filter(|port| DATA_PORTS.contains(port))
            .or_else(|| targets.iter().copied().find(http))
            .or(first);
        app.ports = targets
            .into_iter()
            .filter(|port| Some(*port) != app.port)
            .collect();
        for port in &tcp {
            let Some(published) = port.published else {
                continue;
            };
            if published < 1024 {
                let text = format!("port {published} du Mac non ouvert : réservé au système");
                self.report.add(Kind::Note, &service.name, text);
            } else if let Some((other, ..)) = self.exposed.iter().find(|(_, p, _)| *p == published)
            {
                let text = format!("port {published} du Mac non ouvert : {other} l'a déjà");
                self.report.add(Kind::Note, &service.name, text);
            } else {
                self.exposed
                    .push((app.name.clone(), published, port.target));
            }
        }
        let published = |target| {
            tcp.iter()
                .any(|p| p.target == target && p.published.is_some())
        };
        app.route = app
            .port
            .filter(|port| http(port) && published(*port))
            .map(|_| format!("{}.{}.{}", app.name, self.project, self.request.tld));
        Ok(())
    }

    /// What the application runs, and the directories it finds.
    fn process(&mut self, service: &Service, app: &mut App) -> Result<()> {
        let name = &service.name;
        let entrypoint = self.command(service, "entrypoint")?;
        let command = self.command(service, "command")?;
        if let Some((source, target, sync)) = self.sources(service)
            && let Some(run) = command.as_ref().filter(|run| !run.is_empty())
            && entrypoint.as_ref().is_some_and(Vec::is_empty)
        {
            let place = if sync == "." {
                WORKSPACE.to_string()
            } else {
                format!("{WORKSPACE}/{sync}")
            };
            let mut caches = Vec::new();
            for volume in &service.volumes {
                match &volume.source {
                    Source::Named(_) | Source::Anonymous => {
                        caches.push(moved(&volume.target, &target, &place));
                    }
                    Source::Path(path) if volume.target != target => {
                        self.refuse_mount(name, path, &volume.target);
                    }
                    Source::Path(_) => {}
                }
            }
            caches.extend(packages(&source, PACKAGE_DEPTH).iter().map(|package| {
                normalized(&Path::new(&place).join(package).join("node_modules"))
                    .display()
                    .to_string()
            }));
            app.dev = Some(Dev {
                run: run
                    .iter()
                    .map(|word| moved(word, &target, &place))
                    .collect(),
                caches: named(caches),
                sync,
            });
            let text = "tourne depuis ses sources : lance `oasys dev`. Elles sont en lecture seule, \
                        sauf les dossiers de `caches`, et sans leur .env";
            self.report.add(Kind::Note, name, text);
            return Ok(());
        }
        app.command = entrypoint.unwrap_or_default();
        app.args = command.unwrap_or_default();
        let mut disks = Vec::new();
        for volume in &service.volumes {
            match &volume.source {
                Source::Named(_) => disks.push(volume.target.clone()),
                Source::Anonymous => {}
                Source::Path(path) => self.refuse_mount(name, path, &volume.target),
            }
        }
        if disks.len() > 1 {
            let text = format!(
                "un seul dossier est gardé d'un démarrage à l'autre, {} ; pas {}",
                disks[0],
                disks[1..].join(", ")
            );
            self.report.add(Kind::Todo, name, text);
        }
        if !disks.is_empty() {
            self.note_docker_data(service);
        }
        app.data = disks.into_iter().next();
        Ok(())
    }

    fn note_docker_data(&mut self, service: &Service) {
        let named = |volume: &Volume| matches!(volume.source, Source::Named(_));
        if service.volumes.iter().any(named) {
            let text = "démarre vide : les données du volume Docker ne sont pas copiées";
            self.report.add(Kind::Note, &service.name, text);
        }
    }

    fn refuse_mount(&mut self, name: &str, path: &str, target: &str) {
        let text = format!("{path} n'est pas monté sur {target} : mets ces fichiers dans l'image");
        self.report.add(Kind::Todo, name, text);
    }

    /// Nothing if the command holds a value that must stay in `.env`.
    fn command(&mut self, service: &Service, key: &str) -> Result<Option<Vec<String>>> {
        let words = service.section.command(key)?;
        let hidden = words
            .iter()
            .flat_map(|word| word.private.iter().chain(&word.missing))
            .cloned()
            .collect::<BTreeSet<_>>();
        if hidden.is_empty() {
            return Ok(Some(words.into_iter().map(|word| word.text).collect()));
        }
        let hidden = hidden.into_iter().collect::<Vec<_>>().join(", ");
        let text = format!(
            "{key} à écrire toi-même : elle contient {hidden}, dont la valeur doit rester dans .env"
        );
        self.report.add(Kind::Todo, &service.name, text);
        Ok(None)
    }

    /// The sources a service runs from, if it mounts them where it works: their directory, where the
    /// container has them, and their path from the manifest.
    fn sources(&self, service: &Service) -> Option<(PathBuf, String, String)> {
        if service.section.get("build").is_some() {
            return None;
        }
        let place = service.section.text("working_dir")?;
        let place = place.trim_end_matches('/');
        service.volumes.iter().find_map(|volume| {
            let Source::Path(path) = &volume.source else {
                return None;
            };
            let source = normalized(&self.request.compose.join(path));
            if volume.target.trim_end_matches('/') != place || !source.is_dir() {
                return None;
            }
            let sync = self.relative(&source);
            (!sync.starts_with("..") && !Path::new(&sync).is_absolute())
                .then(|| (source, volume.target.clone(), sync))
        })
    }

    fn environment(&mut self, service: &Service, app: &mut App, shared_postgres: bool) {
        // Keys to read by file. What `environment` sets wins, then the last file.
        let mut files: Vec<(String, BTreeSet<String>)> = Vec::new();
        for (path, values) in &service.env_files {
            for (_, keys) in &mut files {
                keys.retain(|key| !values.contains_key(key));
            }
            let keys = values.keys().filter(|key| {
                !service.environment.contains_key(*key)
                    && !(shared_postgres && *key == DATABASE_URL)
            });
            files.push((self.relative(path), keys.cloned().collect()));
        }
        let mut add = |file: &str, key: &str| match files.iter_mut().find(|(f, _)| f == file) {
            Some((_, keys)) => {
                keys.insert(key.into());
            }
            None => files.push((file.into(), BTreeSet::from([key.into()]))),
        };
        let dotenv = self.relative(&self.request.compose.join(".env"));
        let own = format!(".env.{}", app.name);
        let known = read_env_file(&self.request.manifest.join(&own)).unwrap_or_default();
        let mut to_write = Vec::new();
        for (key, raw) in &service.environment {
            if shared_postgres && key == DATABASE_URL {
                continue;
            }
            let value = expand(raw, self.variables);
            if value.is_public() {
                self.note_empty(&service.name, key, &value);
                app.env.insert(key.clone(), value.text);
            } else if sole_variable(raw) == Some(key)
                && value.private.iter().all(|name| name == key)
            {
                if !value.missing.is_empty() {
                    let text = format!("ajoute {key} à {dotenv}");
                    self.report.add(Kind::Todo, &service.name, text);
                }
                add(&dotenv, key);
            } else {
                if !known.contains_key(key) {
                    to_write.push(key.as_str());
                }
                add(&own, key);
            }
        }
        if !to_write.is_empty() {
            let text = format!(
                "crée {own}, hors de Git, avec {}, que le fichier Compose calcule à partir de \
                 {dotenv}",
                to_write.join(", ")
            );
            self.report.add(Kind::Todo, &service.name, text);
        }
        files.retain(|(_, keys)| !keys.is_empty());
        for (index, (file, keys)) in files.into_iter().enumerate() {
            let name = match index {
                0 => app.name.clone(),
                _ => format!("{}-{}", app.name, index + 1),
            };
            app.env_from.push(format!("secret.{name}"));
            self.secrets.push(Secret {
                name,
                file,
                keys: keys.into_iter().collect(),
            });
        }
        if let Some(dev) = &app.dev
            && let Some(target) = service.section.text("working_dir")
        {
            let place = normalized(&Path::new(WORKSPACE).join(&dev.sync));
            for value in app.env.values_mut() {
                *value = moved(value, &target, &place.display().to_string());
            }
        }
    }

    fn note_empty(&mut self, name: &str, key: &str, value: &Expanded) {
        for variable in &value.empty {
            let text = format!("{key} utilise {variable}, qui n'a pas de valeur");
            self.report.add(Kind::Note, name, text);
        }
    }

    fn readiness(&mut self, service: &Service, app: &mut App) {
        let check = service.section.section("healthcheck");
        let test = check.texts("test");
        if test.is_empty() || check.flag("disable") || test[0] == "NONE" {
            return;
        }
        let page = test.iter().find_map(|word| local_page(word));
        match page {
            Some((port, path)) => {
                app.readiness = Some((Some(port).filter(|port| Some(*port) != app.port), path));
            }
            None => {
                let text = "healthcheck non repris : Oasys ne vérifie qu'une page HTTP";
                self.report.add(Kind::Note, &service.name, text);
            }
        }
    }

    /// Path from the directory of the manifest, with `..` if it is elsewhere.
    fn relative(&self, path: &Path) -> String {
        let path = normalized(path);
        let common = self
            .request
            .manifest
            .components()
            .zip(path.components())
            .take_while(|(a, b)| a == b)
            .count();
        let up = self.request.manifest.components().count() - common;
        let mut relative = PathBuf::new();
        relative.extend(std::iter::repeat_n("..", up));
        relative.extend(path.components().skip(common));
        if relative.as_os_str().is_empty() {
            ".".into()
        } else {
            relative.display().to_string()
        }
    }
}

/// Resolves `.` and `..` without reading the disk.
fn normalized(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(out.components().next_back(), Some(Component::Normal(_))) =>
            {
                out.pop();
            }
            component => out.push(component),
        }
    }
    out
}

/// A name that a manifest accepts.
fn identifier(raw: &str, max: usize) -> String {
    let mut name = String::new();
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('-') && !name.is_empty() {
            name.push('-');
        }
    }
    if name.len() < 2 || !name.starts_with(|c: char| c.is_ascii_lowercase()) {
        name.insert_str(0, "app-");
    }
    name.truncate(max);
    name.trim_end_matches('-').into()
}

/// `library/` and Docker Hub are implied: `docker.io/library/postgres:17` is `postgres`.
fn repository(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or_default();
    let image = match image.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => name,
        _ => image,
    };
    let image = image.strip_prefix("docker.io/").unwrap_or(image);
    image.strip_prefix("library/").unwrap_or(image)
}

fn tag(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or_default();
    match image.rsplit_once(':') {
        Some((_, tag)) if !tag.contains('/') => tag,
        _ => "",
    }
}

/// Whether a value holds the address of a host, rather than a user or a scheme of the same name.
fn mentions(key: &str, value: &str, host: &str) -> bool {
    if value == host {
        let key = key.to_ascii_uppercase();
        return ["HOST", "SERVER", "ADDR", "ENDPOINT"]
            .iter()
            .any(|part| key.contains(part));
    }
    value.match_indices(host).any(|(index, _)| {
        let (before, after) = (&value[..index], &value[index + host.len()..]);
        let starts = before.is_empty()
            || before.ends_with(['@', ',', '=', ' ', '"', '\''])
            || before.ends_with("//");
        let port = |rest: &str| rest.starts_with(|c: char| c.is_ascii_digit());
        let ends = match after.strip_prefix(':') {
            Some(rest) => port(rest),
            None => {
                before.ends_with("//") && after.is_empty()
                    || before.ends_with('@')
                        && (after.is_empty() || after.starts_with(['/', ',', '?']))
                    || before.ends_with("//") && after.starts_with(['/', '?'])
            }
        };
        starts && ends
    })
}

/// Replaces a directory of the container with the one the machine has instead.
fn moved(text: &str, from: &str, to: &str) -> String {
    let from = from.trim_end_matches('/');
    let mut out = String::new();
    let mut rest = text;
    while let Some(index) = rest.find(from) {
        let (before, after) = (&rest[..index], &rest[index + from.len()..]);
        let inside = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_');
        out.push_str(before);
        let whole = !out.ends_with(inside)
            && !after.starts_with(|c: char| c != '/' && c != '.' && inside(c));
        out.push_str(if whole { to } else { from });
        rest = after;
    }
    out + rest
}

/// Port and path of the page of the container itself that a check reads.
fn local_page(text: &str) -> Option<(u16, String)> {
    ["localhost", "127.0.0.1", "0.0.0.0", "[::1]"]
        .iter()
        .find_map(|host| {
            let (_, rest) = text.split_once(&format!("http://{host}"))?;
            let end = rest.find(|c: char| c.is_whitespace() || "'\"`);|".contains(c));
            let address = &rest[..end.unwrap_or(rest.len())];
            let (port, path) = address.split_at(address.find('/').unwrap_or(address.len()));
            let port = match port.strip_prefix(':') {
                Some(port) => port.parse().ok()?,
                None if port.is_empty() => 80,
                None => return None,
            };
            Some((port, if path.is_empty() { "/" } else { path }.to_string()))
        })
}

/// `512m` and `2G` as the manifest writes them: Docker counts in powers of 1024 either way.
fn memory(raw: &str) -> Result<String> {
    let size = raw.trim().to_ascii_lowercase();
    let size = size.trim_end_matches('b').trim_end_matches('i');
    let (number, factor) = match size.chars().last() {
        Some('k') => (&size[..size.len() - 1], 1024.0),
        Some('m') => (&size[..size.len() - 1], 1024.0 * 1024.0),
        Some('g') => (&size[..size.len() - 1], 1024.0 * 1024.0 * 1024.0),
        _ => (size, 1.0),
    };
    let number: f64 = number
        .trim()
        .parse()
        .with_context(|| format!("taille de mémoire illisible : {raw:?}"))?;
    let mib = (number * factor / (1024.0 * 1024.0)).ceil() as u64;
    Ok(if mib >= 1024 && mib.is_multiple_of(1024) {
        format!("{}Gi", mib / 1024)
    } else {
        format!("{}Mi", mib.max(1))
    })
}

/// Directories of the sources that hold a `package.json`: each gets its own `node_modules`.
fn packages(source: &Path, depth: usize) -> Vec<PathBuf> {
    fn walk(root: &Path, directory: &Path, depth: usize, found: &mut Vec<PathBuf>) {
        if directory.join("package.json").is_file()
            && let Ok(relative) = directory.strip_prefix(root)
        {
            found.push(relative.to_path_buf());
        }
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten().filter(|_| depth > 0) {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let skipped = name.starts_with('.')
                || matches!(&*name, "node_modules" | "dist" | "target" | "build");
            if !skipped && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                walk(root, &entry.path(), depth - 1, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(source, source, depth, &mut found);
    found.sort();
    found
}

/// Gives each cache a name of its own, taken from its path.
fn named(paths: Vec<String>) -> Vec<(String, String)> {
    let mut caches: Vec<(String, String)> = Vec::new();
    for path in paths {
        if caches.iter().any(|(_, known)| *known == path) {
            continue;
        }
        let short = path.strip_prefix(WORKSPACE).unwrap_or(&path);
        let base = identifier(short, 45);
        let taken = |name: &String| caches.iter().any(|(known, _)| known == name);
        let numbered = (2..).map(|number| format!("{base}-{number}"));
        let name = std::iter::once(base.clone())
            .chain(numbered)
            .find(|name| !taken(name))
            .unwrap_or(base);
        caches.push((name, path));
    }
    caches
}

#[cfg(test)]
mod tests;
