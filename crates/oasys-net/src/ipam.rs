use ipnet::Ipv4Net;
use oasys_cri_state::{CriStore, SPACE_IPAM, StateError};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error)]
pub enum IpamError {
    #[error("pod CIDR {0} épuisé")]
    Exhausted(Ipv4Net),
    #[error("état IPAM: {0}")]
    State(#[from] StateError),
}

/// Adresses réservées aux VM d'infrastructure d'`oasys cri up`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfraAddresses {
    pub control_plane: Ipv4Addr,
    pub node: Ipv4Addr,
}

impl InfraAddresses {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        ip == self.control_plane || ip == self.node
    }
}

pub fn infra_addresses(subnet: Ipv4Net) -> InfraAddresses {
    let broadcast = u32::from(subnet.trunc().broadcast());
    InfraAddresses {
        control_plane: Ipv4Addr::from(broadcast - 1),
        node: Ipv4Addr::from(broadcast - 2),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Allocation {
    owner: String,
}

/// Allocateur d'adresses du pod CIDR, persistant (LiliaDB `cri_ipam`, clé = adresse).
/// La première adresse utilisable est la passerelle (hôte, côté vmnet) et n'est jamais attribuée.
pub struct Ipam {
    subnet: Ipv4Net,
    store: Arc<CriStore>,
    lock: Mutex<()>,
}

impl Ipam {
    pub fn new(subnet: Ipv4Net, store: Arc<CriStore>) -> Self {
        Self {
            subnet: subnet.trunc(),
            store,
            lock: Mutex::new(()),
        }
    }

    pub fn subnet(&self) -> Ipv4Net {
        self.subnet
    }

    /// Passerelle des pods : première adresse du sous-réseau (l'hôte macOS).
    pub fn gateway(&self) -> Ipv4Addr {
        self.subnet.hosts().next().unwrap_or(self.subnet.network())
    }

    /// Adresses fixes des VM d'infrastructure (control plane, nœud) : les deux dernières du
    /// sous-réseau, jamais attribuées aux pods.
    pub fn infra_addresses(&self) -> InfraAddresses {
        infra_addresses(self.subnet)
    }

    /// Adresse de `owner` (sandbox), allouée si nécessaire. Idempotent.
    pub fn allocate(&self, owner: &str) -> Result<Ipv4Addr, IpamError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let allocations = self.store.scan::<Allocation>(SPACE_IPAM)?;
        if let Some((ip, _)) = allocations.iter().find(|(_, a)| a.owner == owner)
            && let Ok(ip) = ip.parse()
        {
            return Ok(ip);
        }
        let used: std::collections::HashSet<String> =
            allocations.into_iter().map(|(ip, _)| ip).collect();
        let gateway = self.gateway();
        let infra = self.infra_addresses();
        let free = self
            .subnet
            .hosts()
            .filter(|ip| *ip != gateway && !infra.contains(*ip))
            .find(|ip| !used.contains(&ip.to_string()))
            .ok_or(IpamError::Exhausted(self.subnet))?;
        self.store.put(
            SPACE_IPAM,
            &free.to_string(),
            &Allocation {
                owner: owner.into(),
            },
        )?;
        Ok(free)
    }

    /// Libère toutes les adresses de `owner`. Idempotent ; renvoie le nombre libéré.
    pub fn release(&self, owner: &str) -> Result<usize, IpamError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut released = 0;
        for (ip, allocation) in self.store.scan::<Allocation>(SPACE_IPAM)? {
            if allocation.owner == owner && self.store.delete(SPACE_IPAM, &ip)? {
                released += 1;
            }
        }
        Ok(released)
    }

    /// Adresse actuellement attribuée à `owner`.
    pub fn lookup(&self, owner: &str) -> Result<Option<Ipv4Addr>, IpamError> {
        Ok(self
            .store
            .scan::<Allocation>(SPACE_IPAM)?
            .into_iter()
            .find(|(_, a)| a.owner == owner)
            .and_then(|(ip, _)| ip.parse().ok()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipam(cidr: &str) -> (tempfile::TempDir, Ipam) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(CriStore::open(&dir.path().join("s.lilia")).expect("store"));
        (dir, Ipam::new(cidr.parse().expect("cidr"), store))
    }

    #[test]
    fn allocations_are_unique_idempotent_and_skip_the_gateway() {
        let (_dir, ipam) = ipam("10.244.0.0/16");
        assert_eq!(ipam.gateway(), Ipv4Addr::new(10, 244, 0, 1));
        let a = ipam.allocate("pod-a").expect("a");
        let b = ipam.allocate("pod-b").expect("b");
        assert_eq!(a, Ipv4Addr::new(10, 244, 0, 2));
        assert_eq!(b, Ipv4Addr::new(10, 244, 0, 3));
        assert_eq!(ipam.allocate("pod-a").expect("again"), a);
        assert_eq!(ipam.lookup("pod-b").expect("lookup"), Some(b));
    }

    #[test]
    fn released_addresses_are_reused() {
        let (_dir, ipam) = ipam("10.244.0.0/16");
        let a = ipam.allocate("pod-a").expect("a");
        ipam.allocate("pod-b").expect("b");
        assert_eq!(ipam.release("pod-a").expect("release"), 1);
        assert_eq!(ipam.release("pod-a").expect("idempotent"), 0);
        assert_eq!(ipam.allocate("pod-c").expect("c"), a);
    }

    #[test]
    fn exhaustion_is_reported_and_infra_addresses_are_never_allocated() {
        let (_dir, ipam) = ipam("10.0.0.0/29");
        let infra = ipam.infra_addresses();
        assert_eq!(
            (infra.control_plane, infra.node),
            (Ipv4Addr::new(10, 0, 0, 6), Ipv4Addr::new(10, 0, 0, 5))
        );
        let allocated: Vec<Ipv4Addr> = ["a", "b", "c"]
            .iter()
            .map(|o| ipam.allocate(o).expect("alloc"))
            .collect();
        assert_eq!(
            allocated,
            [
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(10, 0, 0, 3),
                Ipv4Addr::new(10, 0, 0, 4)
            ]
        );
        assert!(matches!(
            ipam.allocate("extra"),
            Err(IpamError::Exhausted(_))
        ));
    }

    #[test]
    fn pod_cidr_infra_addresses() {
        let infra = infra_addresses("10.244.0.0/16".parse().expect("cidr"));
        assert_eq!(infra.control_plane, Ipv4Addr::new(10, 244, 255, 254));
        assert_eq!(infra.node, Ipv4Addr::new(10, 244, 255, 253));
    }
}
