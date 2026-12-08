//! Provides clock abstractions for managing time across components.
//! Instead of accessing the system clock directly, components use the
//! `Clock` trait to obtain the current time. This allows tests to control
//! time and reliably verify time-dependent behaviour.

use std::fmt::Debug;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// Provides an abstraction over a source of time.
///
/// Implementations must:
/// - Implement `Debug` for diagnostic output.
/// - Implement `Send` to allow ownership transfer between threads.
/// - Implement `Sync` to allow safe shared access across threads.
pub trait Clock: Debug + Send + Sync {
    fn now(&self) -> SystemTime;
}

#[derive(Debug)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

#[derive(Debug)]
pub struct ManualClock {
    now: Mutex<SystemTime>,
}

impl ManualClock {
    pub fn new(init_time: SystemTime) -> Self {
        Self {
            now: Mutex::new(init_time),
        }
    }

    /// Sets the clock to a specific time.
    pub fn set(&self, time: SystemTime) {
        *self.now.lock().expect("clock mutex poisoned") = time;
    }

    /// Advances the clock by the given duration.
    pub fn advance(&self, duration: Duration) {
        *self.now.lock().expect("clock mutex poisoned") += duration;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.now.lock().expect("clock mutex poisoned")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn start_time() -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn create_manual_clock() -> ManualClock {
        ManualClock::new(start_time())
    }

    #[test]
    fn manual_clock_stands_still() {
        let clock = create_manual_clock();
        assert_eq!(clock.now(), start_time());
    }

    #[test]
    fn manual_clock_advances() {
        let clock = create_manual_clock();
        let duration = Duration::from_secs(10);
        let time1 = clock.now();

        clock.advance(duration);

        let time2 = clock.now();
        assert_eq!(time1, time2 - duration);
    }

    #[test]
    fn manual_clock_jumps() {
        let clock = create_manual_clock();
        let time = start_time() + Duration::from_secs(1000);

        clock.set(time);

        assert_eq!(clock.now(), time);
    }

    #[test]
    fn system_clock_returns_current_time() {
        let before = SystemTime::now();

        let clock = SystemClock;
        let actual = clock.now();

        let after = SystemTime::now();

        assert!(actual >= before && actual <= after);
    }

    #[test]
    fn shared_clock_sees_same_time() {
        let clock = Arc::new(create_manual_clock());
        let shared: Arc<dyn Clock> = clock.clone();
        let duration = Duration::from_secs(10);

        clock.advance(duration);

        assert_eq!(shared.now(), start_time() + duration);
    }
}
