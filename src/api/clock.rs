use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::Arc;
use std::time::SystemTime;

use crate::entity::system_time;

type ClockFn = dyn Fn() -> SystemTime + Send + Sync + UnwindSafe + RefUnwindSafe;

#[derive(Clone)]
pub(super) struct ProviderClock(Arc<ClockFn>);

impl ProviderClock {
    pub(super) fn new(
        clock: impl Fn() -> SystemTime + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) -> Self {
        Self(Arc::new(clock))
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
