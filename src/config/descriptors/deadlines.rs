use std::time::SystemTime;

use super::{IdpDescriptor, SpDescriptor};
use crate::error::SamlError;

impl IdpDescriptor {
    /// When to refresh this copy, or `None` if it has no lifetime constraints.
    ///
    /// Pass the original retrieval time, even after a failed refresh. The earliest
    /// `cacheDuration` on an enclosing group, entity or selected role sets the
    /// deadline, capped by [`Self::effective_valid_until`]. Only the latter
    /// makes the descriptor unusable. The caller fetches and retries.
    ///
    /// Zero and negative durations request immediate refresh. Calendar months
    /// use UTC. Fractional seconds must be exact to nanoseconds and fit the platform.
    ///
    /// # Errors
    /// Returns [`SamlError::Invalid`] for a malformed or unrepresentable duration
    /// or calculation, and [`SamlError::TimeWindowInvalid`] for an inexact expiry.
    pub fn refresh_at(&self, retrieved_at: SystemTime) -> Result<Option<SystemTime>, SamlError> {
        self.raw_metadata()
            .refresh_at(retrieved_at, self.effective_valid_until()?)
    }
}

impl SpDescriptor {
    /// When to refresh this copy, or `None` if it has no lifetime constraints.
    ///
    /// Pass the original retrieval time, even after a failed refresh. The earliest
    /// `cacheDuration` on an enclosing group, entity or selected role sets the
    /// deadline, capped by [`Self::effective_valid_until`]. Only the latter
    /// makes the descriptor unusable. The caller fetches and retries.
    ///
    /// Zero and negative durations request immediate refresh. Calendar months
    /// use UTC. Fractional seconds must be exact to nanoseconds and fit the platform.
    ///
    /// # Errors
    /// Returns [`SamlError::Invalid`] for a malformed or unrepresentable duration
    /// or calculation, and [`SamlError::TimeWindowInvalid`] for an inexact expiry.
    pub fn refresh_at(&self, retrieved_at: SystemTime) -> Result<Option<SystemTime>, SamlError> {
        self.raw_metadata()
            .refresh_at(retrieved_at, self.effective_valid_until()?)
    }
}
