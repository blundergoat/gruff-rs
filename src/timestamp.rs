//! Keep UTC timestamps consistent across SARIF reports, saved baselines and history entries.

use time::UtcDateTime;

/// Return the current UTC time in Gruff's RFC 3339 format.
pub(crate) fn utc_timestamp() -> String {
    format_timestamp(UtcDateTime::now())
}

/// Returns `instant` with a numeric UTC offset and zero, three, six or nine fractional digits.
/// Keep trailing zeros within each group so saved timestamps retain their original precision.
fn format_timestamp(instant: UtcDateTime) -> String {
    let (hour, minute, second, nanos) = instant.as_hms_nano();
    let fraction = match nanos {
        0 => String::new(),
        n if n.is_multiple_of(1_000_000) => format!(".{:03}", n / 1_000_000),
        n if n.is_multiple_of(1_000) => format!(".{:06}", n / 1_000),
        n => format!(".{n:09}"),
    };
    format!(
        "{}T{hour:02}:{minute:02}:{second:02}{fraction}+00:00",
        instant.date()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Saved timestamps retain their exact spelling even when the last fractional digit is zero.
    #[test]
    fn utc_offset_and_fractional_precision_match_saved_timestamps() {
        for (nanos, expected) in [
            (0, "1970-01-02T03:04:05+00:00"),
            (10_000_000, "1970-01-02T03:04:05.010+00:00"),
            (10_000, "1970-01-02T03:04:05.000010+00:00"),
            (10, "1970-01-02T03:04:05.000000010+00:00"),
        ] {
            let instant = UtcDateTime::from_unix_timestamp_nanos(97_445_000_000_000 + nanos)
                .expect("the timestamp is within the first two days of 1970");
            assert_eq!(format_timestamp(instant), expected);
        }
    }
}
