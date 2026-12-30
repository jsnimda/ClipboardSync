use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

const FAILURE_COOLDOWN: Duration = Duration::from_secs(10);

/// The future single-instance service must supply one coordinator to every
/// pairing connection. Clones share exclusivity and cooldown. Independent
/// instances, processes and restarts have independent state, so this provides
/// no installation-wide exclusivity.
///
/// Only explicit local approval triggers acquisition. A busy slot or active
/// cooldown immediately returns [io::ErrorKind::WouldBlock] without disturbing
/// the active attempt or extending the cooldown.
///
/// Callers must obtain genuine explicit user authorization. Multiple prompts
/// can be pending concurrently. Owners must promptly drop abandoned states.
/// There are no automatic retries. This limits concurrent and repeated
/// attempts without providing a formal SAS security guarantee.
#[derive(Clone, Default)]
pub struct PairingCoordinator {
    slot: Arc<Mutex<PairingSlot>>,
}

#[derive(Default)]
enum PairingSlot {
    #[default]
    Available,
    Occupied,
    CoolingDown(Instant),
    Failed,
}

impl PairingCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn acquire(&self) -> io::Result<PairingPermit> {
        let mut slot = self
            .slot
            .lock()
            .map_err(|_| io::Error::other("pairing coordinator poisoned"))?;
        let reason = match *slot {
            PairingSlot::Failed => return Err(io::Error::other("pairing coordinator failed")),
            PairingSlot::Occupied => "pairing already in progress",
            PairingSlot::CoolingDown(until) if Instant::now() < until => "pairing cooldown active",
            _ => {
                *slot = PairingSlot::Occupied;
                return Ok(PairingPermit(Some(self.clone())));
            }
        };
        Err(io::Error::new(io::ErrorKind::WouldBlock, reason))
    }

    #[cfg(test)]
    pub(super) fn occupied(&self) -> bool {
        matches!(*self.slot.lock().unwrap(), PairingSlot::Occupied)
    }

    #[cfg(test)]
    pub(super) fn cooling_down(&self) -> bool {
        matches!(*self.slot.lock().unwrap(), PairingSlot::CoolingDown(until) if Instant::now() < until)
    }
}

// A live unfinished permit exclusively owns an Occupied slot.
pub(super) struct PairingPermit(Option<PairingCoordinator>);

impl PairingPermit {
    pub(super) fn complete(mut self) -> io::Result<()> {
        // Disarm Drop before publishing availability to another attempt.
        let coordinator = self
            .0
            .take()
            .ok_or_else(|| io::Error::other("missing coordinator"))?;
        let mut slot = coordinator
            .slot
            .lock()
            .map_err(|_| io::Error::other("pairing coordinator poisoned"))?;
        if !matches!(*slot, PairingSlot::Occupied) {
            *slot = PairingSlot::Failed;
            return Err(io::Error::other("inconsistent pairing slot"));
        }
        *slot = PairingSlot::Available;
        Ok(())
    }
}

#[cfg(test)]
impl PairingPermit {
    pub(super) fn coordinator(&self) -> PairingCoordinator {
        self.0.as_ref().unwrap().clone()
    }
}

impl Drop for PairingPermit {
    fn drop(&mut self) {
        if let Some(coordinator) = &self.0
            && let Ok(mut slot) = coordinator.slot.lock()
        {
            // Poisoned locks remain unusable. An inconsistent slot or an
            // unrepresentable deadline must also fail closed.
            *slot = match *slot {
                PairingSlot::Occupied => Instant::now()
                    .checked_add(FAILURE_COOLDOWN)
                    .map_or(PairingSlot::Failed, PairingSlot::CoolingDown),
                _ => PairingSlot::Failed,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn coordinator_cooldown_from_release() {
        let original = PairingCoordinator::new();
        let shared = original.clone();
        let permit = original.acquire().unwrap();
        drop(original);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(shared.acquire().is_err());
        assert!(shared.occupied());
        drop(permit);
        assert!(shared.cooling_down());
        for _ in 0..10 {
            assert!(shared.acquire().is_err());
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert!(shared.acquire().is_ok());
    }

    #[test]
    fn coordinator_poisoning_fails_closed() {
        let coordinator = PairingCoordinator::new();
        let permit = coordinator.acquire().unwrap();
        let shared = coordinator.clone();
        let result = std::thread::spawn(move || {
            let _slot = shared.slot.lock().unwrap();
            panic!("poison coordinator mutex");
        })
        .join();
        assert!(result.is_err());
        assert!(coordinator.slot.is_poisoned());
        assert_eq!(
            coordinator.acquire().err().unwrap().kind(),
            io::ErrorKind::Other
        );
        drop(permit);
        assert_eq!(
            coordinator.acquire().err().unwrap().kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn coordinator_inconsistent_release_fails_closed() {
        let coordinator = PairingCoordinator::new();
        let permit = coordinator.acquire().unwrap();
        *coordinator.slot.lock().unwrap() = PairingSlot::Available;
        drop(permit);
        assert_eq!(
            coordinator.acquire().err().unwrap().kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn coordinator_completion_fails_closed() {
        for poison in [false, true] {
            let coordinator = PairingCoordinator::new();
            let permit = coordinator.acquire().unwrap();
            if poison {
                let shared = coordinator.clone();
                let _ = std::thread::spawn(move || {
                    let _slot = shared.slot.lock().unwrap();
                    panic!("poison coordinator mutex");
                })
                .join();
            } else {
                *coordinator.slot.lock().unwrap() = PairingSlot::Available;
            }
            assert!(permit.complete().is_err());
            assert_eq!(
                coordinator.acquire().err().unwrap().kind(),
                io::ErrorKind::Other
            );
        }
    }

    #[test]
    fn coordinator_concurrent_acquisition() {
        let shared = PairingCoordinator::new();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let coordinator = shared.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    coordinator.acquire()
                })
            })
            .collect();
        let results: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(shared.occupied());
    }
}
