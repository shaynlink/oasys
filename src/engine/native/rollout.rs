//! How many machines run an application, and how a new version replaces the previous one.
//!
//! Each machine has a slot, from 1. The first ones are for the replicas; those that follow only
//! serve during an update, for an application that must not lose any replica meanwhile.

use crate::config::WorkloadConfig;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::RangeInclusive;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaleSpec {
    pub replicas: u32,
    /// Machines added during an update.
    pub surge: u32,
    /// Replicas that may be missing during an update.
    pub unavailable: u32,
}

/// One machine, replaced in place: a second one, even for a moment, takes twice the memory.
impl Default for ScaleSpec {
    fn default() -> Self {
        Self {
            replicas: 1,
            surge: 0,
            unavailable: 1,
        }
    }
}

/// The machine of a slot, as an update sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Runs the wanted version.
    pub current: bool,
    pub ready: bool,
    pub stopping: bool,
}

/// What brings the machines one step closer to the wanted version.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub start: Vec<u32>,
    pub stop: Vec<u32>,
}

impl ScaleSpec {
    pub fn compile(app: &WorkloadConfig) -> Result<Self> {
        if app.replicas == 0 {
            bail!("replicas doit valoir au moins 1");
        }
        let strategy = app.strategy.as_ref();
        let surge = strategy.and_then(|strategy| strategy.max_surge);
        let unavailable = strategy.and_then(|strategy| strategy.max_unavailable);
        let (surge, unavailable) = match (surge, unavailable) {
            (Some(0), Some(0)) => bail!(
                "strategy : max_surge et max_unavailable ne peuvent pas être nuls tous les deux"
            ),
            (Some(surge), Some(unavailable)) => (surge, unavailable),
            (Some(surge), None) => (surge, u32::from(surge == 0)),
            (None, Some(unavailable)) => (u32::from(unavailable == 0), unavailable),
            (None, None) => (0, 1),
        };
        Ok(Self {
            replicas: app.replicas,
            surge: surge.min(app.replicas),
            unavailable,
        })
    }

    /// Slots of the replicas.
    pub fn replicas(&self) -> RangeInclusive<u32> {
        1..=self.replicas
    }

    /// Every slot an update may use.
    pub fn slots(&self) -> RangeInclusive<u32> {
        1..=self.replicas + self.surge
    }

    /// Never stops a machine that answers unless enough others do. One that does not answer has
    /// nothing to lose.
    pub fn step(&self, slots: &BTreeMap<u32, Slot>) -> Step {
        let of_replicas = || slots.range(self.replicas());
        let mut start = self
            .replicas()
            .filter(|slot| !slots.contains_key(slot))
            .collect::<Vec<_>>();
        if of_replicas().any(|(_, slot)| !slot.current && slot.ready) {
            let extra = self.replicas + 1..=self.replicas + self.surge;
            start.extend(extra.filter(|slot| !slots.contains_key(slot)));
        }
        let settled = start.is_empty() && of_replicas().all(|(_, slot)| slot.current && slot.ready);
        let mut stop = slots
            .iter()
            .filter(|(number, slot)| {
                let excess = !self.slots().contains(number)
                    || (settled && !self.replicas().contains(number));
                !slot.stopping && (!slot.current || excess)
            })
            .map(|(number, slot)| (*number, slot.ready))
            .collect::<Vec<_>>();
        stop.sort_by_key(|(number, ready)| {
            let replica = self.replicas().contains(number);
            (
                *ready,
                replica,
                if replica { *number } else { u32::MAX - number },
            )
        });
        let ready = slots.values().filter(|slot| slot.ready).count() as u32;
        let mut spare = ready.saturating_sub(self.replicas.saturating_sub(self.unavailable));
        stop.retain(|(_, ready)| {
            if *ready && spare == 0 {
                return false;
            }
            spare -= u32::from(*ready);
            true
        });
        Step {
            start,
            stop: stop.into_iter().map(|(number, _)| number).collect(),
        }
    }
}

/// Name of the machine of a slot. The first one has the name of its application, which no
/// identifier can mistake for another: none contains a dot.
pub fn machine_name(app: &str, slot: u32) -> String {
    match slot {
        1 => app.into(),
        _ => format!("{app}.{slot}"),
    }
}

/// Application and slot of a machine.
pub fn application(machine: &str) -> (&str, u32) {
    machine
        .split_once('.')
        .and_then(|(app, slot)| Some((app, slot.parse().ok()?)))
        .unwrap_or((machine, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: Slot = Slot {
        current: false,
        ready: true,
        stopping: false,
    };
    const NEW: Slot = Slot {
        current: true,
        ready: true,
        stopping: false,
    };
    const BOOTING: Slot = Slot {
        current: true,
        ready: false,
        stopping: false,
    };

    fn scale(replicas: u32, surge: u32, unavailable: u32) -> ScaleSpec {
        ScaleSpec {
            replicas,
            surge,
            unavailable,
        }
    }

    fn slots(slots: &[Slot]) -> BTreeMap<u32, Slot> {
        (1..).zip(slots.iter().copied()).collect()
    }

    /// Runs an update where a machine stops, and another gets ready, in one step. Returns the
    /// lowest number of machines that answered, and the highest number of machines.
    fn update(scale: ScaleSpec, mut slots: BTreeMap<u32, Slot>) -> (usize, usize) {
        let (mut lowest, mut highest) = (usize::MAX, 0);
        for _ in 0..50 {
            let step = scale.step(&slots);
            if step == Step::default() && slots.values().all(|slot| *slot == NEW) {
                assert!(slots.keys().copied().eq(scale.replicas()));
                return (lowest, highest);
            }
            slots.retain(|_, slot| !slot.stopping);
            for slot in slots.values_mut().filter(|slot| **slot == BOOTING) {
                *slot = NEW;
            }
            for number in step.stop {
                if let Some(slot) = slots.get_mut(&number) {
                    (slot.ready, slot.stopping) = (false, true);
                }
            }
            for number in step.start {
                slots.insert(number, BOOTING);
            }
            lowest = lowest.min(slots.values().filter(|slot| slot.ready).count());
            highest = highest.max(slots.len());
        }
        panic!("the update never ends: {slots:?}");
    }

    #[test]
    fn updates_keep_the_promised_replicas() {
        assert_eq!(update(scale(1, 0, 1), slots(&[OLD])), (0, 1));
        assert_eq!(update(scale(1, 1, 0), slots(&[OLD])), (1, 2));
        assert_eq!(update(scale(3, 0, 1), slots(&[OLD; 3])), (2, 3));
        assert_eq!(update(scale(3, 1, 0), slots(&[OLD; 3])), (3, 4));
        assert_eq!(update(scale(3, 2, 1), slots(&[OLD; 3])).1, 5);
        // From three replicas to one, with a new version at the same time.
        assert_eq!(update(scale(1, 1, 0), slots(&[OLD; 3])).0, 1);
        assert_eq!(update(scale(1, 0, 1), slots(&[NEW; 3])).0, 1);
    }

    #[test]
    fn a_version_that_never_gets_ready_leaves_the_others_alone() {
        let step = scale(2, 0, 1).step(&slots(&[BOOTING, OLD]));
        assert_eq!(step, Step::default());
        let step = scale(1, 1, 0).step(&slots(&[OLD, BOOTING]));
        assert_eq!(step, Step::default());
        // Its fix replaces it at once.
        let broken = Slot {
            ready: false,
            ..OLD
        };
        assert_eq!(scale(2, 0, 1).step(&slots(&[broken, OLD])).stop, [1]);
    }

    #[test]
    fn nothing_starts_twice() {
        let first = scale(2, 1, 0).step(&BTreeMap::new());
        assert_eq!(first.start, [1, 2]);
        let step = scale(2, 1, 0).step(&slots(&[BOOTING, BOOTING]));
        assert_eq!(step, Step::default());
    }

    #[test]
    fn machines_are_named_after_their_application() {
        assert_eq!(machine_name("api", 1), "api");
        assert_eq!(application("api"), ("api", 1));
        assert_eq!(application(&machine_name("api", 3)), ("api", 3));
    }
}
