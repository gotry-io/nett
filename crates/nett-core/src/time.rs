//! Wall time for observations, identifiers and control messages. Durations use a monotonic
//! clock. Signed expiry checks have their own fail-closed policy in nett-trust.

use std::time::{SystemTime, UNIX_EPOCH};

/// Whole milliseconds since the Unix epoch. Times before the epoch count as zero.
pub fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whole seconds since the Unix epoch, with the same policy as [`unix_ms`].
pub fn unix_seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub fn now_ms() -> u64 {
    unix_ms(SystemTime::now())
}

pub fn now_seconds() -> i64 {
    unix_seconds(SystemTime::now())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn wall_times_before_the_epoch_clamp_to_zero_and_fractions_truncate() {
        let before = UNIX_EPOCH - Duration::from_secs(2);
        let after = UNIX_EPOCH + Duration::from_micros(1_234_999);
        assert_eq!(unix_ms(before), 0);
        assert_eq!(unix_ms(after), 1234);
        assert_eq!(unix_seconds(before), 0);
        assert_eq!(unix_seconds(after), 1);
    }
}
