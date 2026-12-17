use std::time::{Duration, SystemTime};

use time::{Date, Month};

use super::Metadata;
use crate::error::SamlError;
use crate::validator::offset_datetime_from_system_time;

/// Refresh and expiry times for one imported peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MetadataDeadlines {
    /// When to fetch a new copy, or `None` if the metadata sets no time limit.
    pub refresh_at: Option<SystemTime>,
    /// When typed flows stop accepting this copy, or `None` without a `validUntil` bound.
    pub effective_valid_until: Option<SystemTime>,
}

impl Metadata {
    pub(crate) fn deadlines(
        &self,
        retrieved_at: SystemTime,
        effective_valid_until: Option<SystemTime>,
    ) -> Result<MetadataDeadlines, SamlError> {
        let mut refresh_at = effective_valid_until;
        for value in &self.lifetime_bounds.cache_durations {
            let deadline = cache_deadline(retrieved_at, value).ok_or_else(|| {
                SamlError::Invalid("invalid or unrepresentable metadata cacheDuration".into())
            })?;
            refresh_at = Some(refresh_at.map_or(deadline, |bound| bound.min(deadline)));
        }
        Ok(MetadataDeadlines {
            refresh_at,
            effective_valid_until,
        })
    }
}

fn cache_deadline(retrieved: SystemTime, value: &str) -> Option<SystemTime> {
    let value = value.trim_matches([' ', '\t', '\r', '\n']);
    let negative = value.starts_with('-');
    let body = value.strip_prefix('-').unwrap_or(value).strip_prefix('P')?;
    if body.is_empty() || body.ends_with('T') {
        return None;
    }
    let (mut date, mut time) = body.split_once('T').unwrap_or((body, ""));
    let years = component(&mut date, 'Y')?;
    let months = years
        .checked_mul(12)?
        .checked_add(component(&mut date, 'M')?)?;
    let days = component(&mut date, 'D')?;
    if !date.is_empty() {
        return None;
    }
    let hours = component(&mut time, 'H')?;
    let minutes = component(&mut time, 'M')?;
    let seconds = if time.is_empty() {
        Duration::ZERO
    } else {
        parse_seconds(time.strip_suffix('S')?)?
    };
    let elapsed = Duration::from_secs(days.checked_mul(86400)?)
        .checked_add(Duration::from_secs(hours.checked_mul(3600)?))?
        .checked_add(Duration::from_secs(minutes.checked_mul(60)?))?
        .checked_add(seconds)?;
    if negative {
        return Some(retrieved);
    }
    let start = add_months(retrieved, months)?;
    let result = start.checked_add(elapsed)?;
    (result.duration_since(start).ok()? == elapsed).then_some(result)
}

fn component(input: &mut &str, unit: char) -> Option<u64> {
    let Some((digits, rest)) = input.split_once(unit) else {
        return Some(0);
    };
    *input = rest;
    unsigned(digits)
}

fn unsigned(digits: &str) -> Option<u64> {
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse().ok())?
}

fn parse_seconds(value: &str) -> Option<Duration> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let seconds = if whole.is_empty() {
        0
    } else {
        unsigned(whole)?
    };
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos = format!("{fraction:0<9}").parse().ok()?;
    Some(Duration::new(seconds, nanos))
}

fn add_months(start: SystemTime, months: u64) -> Option<SystemTime> {
    if months == 0 {
        return Some(start);
    }
    let date = offset_datetime_from_system_time(start).ok()?.date();
    let index = months.checked_add(u64::from(date.month() as u8) - 1)?;
    let year = date.year().checked_add(i32::try_from(index / 12).ok()?)?;
    let month = Month::try_from((index % 12 + 1) as u8).ok()?;
    let day = date.day().min(month.length(year));
    let end = Date::from_calendar_date(year, month, day).ok()?;
    start.checked_add((end - date).unsigned_abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_months_clamp_before_adding_days_and_seconds() {
        let january_31 = SystemTime::UNIX_EPOCH + Duration::from_secs(30 * 86400);
        let march_1 = SystemTime::UNIX_EPOCH + Duration::from_secs((365 + 59) * 86400);
        assert_eq!(
            cache_deadline(january_31, " P1Y1M1DT2H3M4.50S "),
            Some(march_1 + Duration::from_millis(7_384_500))
        );
    }

    #[test]
    fn non_positive_durations_request_immediate_refresh() {
        let now = SystemTime::UNIX_EPOCH;
        for value in ["PT0S", "-P1D"] {
            assert_eq!(cache_deadline(now, value), Some(now));
        }
    }

    #[test]
    fn malformed_or_unrepresentable_durations_have_no_deadline() {
        for value in [
            "P",
            "P1DT",
            "PT1M2H",
            "P+1D",
            "PT.S",
            "PT0.0000000001S",
            "P18446744073709551615D",
        ] {
            assert_eq!(
                cache_deadline(SystemTime::UNIX_EPOCH, value),
                None,
                "{value}"
            );
        }
    }
}
