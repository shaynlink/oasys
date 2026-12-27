//! Routes of the native environments, as `oasys gateway serve` follows them.

use super::ports::{Destination, accept, listen};
use super::spec::RouteSpec;
use super::sso::{self, AccountDirectory};
use super::store::{Layout, app_key};
use crate::platform::PLATFORM_NAMESPACE;
use crate::state::OasysPaths;
use anyhow::Result;
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::task::JoinHandle;

/// A host name and the application it leads to.
#[derive(Debug, PartialEq, Eq)]
pub struct NativeRoute {
    pub host: String,
    pub namespace: String,
    pub spec: RouteSpec,
    /// Several machines may answer, one per connection: a connection kept for the next request
    /// would hold on to its machine, even one that stops.
    pub balanced: bool,
}

/// What the gateway has to know of this engine.
pub struct NativeTable {
    /// Every route, with the address that answers for it.
    pub routes: Vec<(SocketAddr, NativeRoute)>,
    /// oauth2-proxy, which says who is signed in.
    pub judge: Option<SocketAddr>,
    pub accounts: Option<AccountDirectory>,
}

/// Relays from the loopback interface to the applications, one per port.
pub struct NativeRoutes {
    layout: Layout,
    relays: HashMap<(String, u16), Relay>,
}

struct Relay {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl NativeRoutes {
    pub fn new(paths: &OasysPaths) -> Self {
        Self {
            layout: Layout::new(paths),
            relays: HashMap::new(),
        }
    }

    pub fn list(&self) -> Result<Vec<NativeRoute>> {
        let mut routes = Vec::new();
        for (namespace, environment) in self.layout.environments()? {
            routes.extend(
                environment
                    .routes
                    .into_iter()
                    .map(|(host, route)| NativeRoute {
                        host,
                        namespace: namespace.clone(),
                        balanced: environment.scales.contains_key(&route.app),
                        spec: route,
                    }),
            );
        }
        Ok(routes)
    }

    /// Opens the missing relays and closes the others; must be called from within a Tokio runtime.
    pub fn sync(&mut self) -> Result<NativeTable> {
        let mut relays = HashMap::new();
        let mut table = NativeTable {
            routes: Vec::new(),
            judge: None,
            accounts: None,
        };
        let platform = self.layout.environment(PLATFORM_NAMESPACE)?;
        for route in self.list()? {
            let spec = &route.spec;
            let address = self.relay(&mut relays, &route.namespace, &spec.app, spec.port)?;
            if spec.app == sso::POCKET_ID
                && let Some(platform) = &platform
            {
                table.accounts = AccountDirectory::new(platform, address);
            }
            table.routes.push((address, route));
        }
        if platform.is_some_and(|platform| platform.apps.contains_key(sso::PROXY)) {
            let judge = self.relay(&mut relays, PLATFORM_NAMESPACE, sso::PROXY, sso::PROXY_PORT)?;
            table.judge = Some(judge);
        }
        self.relays = relays;
        Ok(table)
    }

    /// Address of the relay to an application, which joins `kept`.
    fn relay(
        &mut self,
        kept: &mut HashMap<(String, u16), Relay>,
        namespace: &str,
        app: &str,
        port: u16,
    ) -> Result<SocketAddr> {
        let key = (app_key(namespace, app), port);
        let relay = match kept.remove(&key).or_else(|| self.relays.remove(&key)) {
            Some(relay) => relay,
            None => self.open(&key)?,
        };
        let address = relay.address;
        kept.insert(key, relay);
        Ok(address)
    }

    fn open(&self, (app, port): &(String, u16)) -> Result<Relay> {
        let listener = tokio::net::TcpListener::from_std(listen(0)?)?;
        Ok(Relay {
            address: listener.local_addr()?,
            task: tokio::spawn(accept(listener, Destination::new(&self.layout, app, *port))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;
    use crate::engine::native::rollout::ScaleSpec;
    use crate::engine::native::spec::compile;

    #[tokio::test]
    async fn relays_follow_the_applied_environments() {
        let home = tempfile::tempdir().unwrap();
        let mut routes = NativeRoutes::new(&OasysPaths {
            root: home.path().into(),
        });
        assert!(routes.sync().unwrap().routes.is_empty());

        let manifest = Manifest::from_hcl(
            r#"
project "demo" {
  environment = "dev"
  domain = "demo.test"
}
app "web" {
  image = "x"
  port = 80
  routes = ["demo.test", "www.demo.test"]
}
"#,
        )
        .unwrap();
        let environment = compile(&manifest, Vec::new(), Vec::new()).unwrap();
        routes.layout.ensure().unwrap();
        routes
            .layout
            .write_environment("demo-dev", &environment)
            .unwrap();
        let first = routes.sync().unwrap().routes;
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|(_, route)| !route.balanced));
        assert_eq!(first[0].0, first[1].0, "un seul relais par application");
        let again = routes.sync().unwrap();
        assert_eq!(again.routes, first);
        assert!(again.judge.is_none() && again.accounts.is_none());

        let mut scaled = environment;
        scaled.scales.insert("web".into(), ScaleSpec::default());
        routes
            .layout
            .write_environment("demo-dev", &scaled)
            .unwrap();
        let balanced = routes.sync().unwrap().routes;
        assert!(balanced.iter().all(|(_, route)| route.balanced));
        assert_eq!(balanced[0].0, first[0].0);

        routes.layout.remove_environment("demo-dev").unwrap();
        assert!(routes.sync().unwrap().routes.is_empty());
        // An aborted relay closes its port when the runtime gets to it.
        let closed = async {
            while tokio::net::TcpStream::connect(first[0].0).await.is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), closed)
            .await
            .expect("the relay is still open");
    }
}
