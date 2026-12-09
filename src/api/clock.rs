use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::SystemTime;

use crate::entity::system_time;

type ClockFn = dyn Fn() -> SystemTime + Send + Sync + UnwindSafe + RefUnwindSafe;

pub(super) struct ProviderClock(Box<ClockFn>);

impl ProviderClock {
    pub(super) fn new(
        clock: impl Fn() -> SystemTime + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) -> Self {
        Self(Box::new(clock))
    }

    pub(super) fn now(&self) -> SystemTime {
        (self.0)()
    }
}

impl Default for ProviderClock {
    fn default() -> Self {
        Self::new(system_time)
    }
}

impl fmt::Debug for ProviderClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProviderClock")
    }
}
