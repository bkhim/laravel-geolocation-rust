//! Timezone helpers — mirrors the PHP `CalculatesTimezoneOffset` trait.

use chrono::{Offset, TimeZone, Utc};
use chrono_tz::Tz;
use std::str::FromStr;

/// Convert an offset expressed in seconds to hours.
pub fn offset_hours_from_seconds(seconds: i64) -> f64 {
    seconds as f64 / 3600.0
}

/// Parse a numeric UTC offset such as `"+08:00"`, `"-05:00"` or `"+0530"`
/// into hours. Returns `None` when the string is not a valid offset.
pub fn offset_hours_from_string(value: &str) -> Option<f64> {
    let value = value.trim();
    let (sign, rest) = match value.chars().next()? {
        '+' => (1.0, &value[1..]),
        '-' => (-1.0, &value[1..]),
        _ => (1.0, value),
    };

    let (hours, minutes) = if let Some((h, m)) = rest.split_once(':') {
        (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
    } else if rest.len() == 4 {
        (
            rest[0..2].parse::<i64>().ok()?,
            rest[2..4].parse::<i64>().ok()?,
        )
    } else {
        (rest.parse::<i64>().ok()?, 0)
    };

    Some(sign * (hours as f64 + minutes as f64 / 60.0))
}

/// Current UTC offset in hours for an IANA timezone identifier such as
/// `"America/New_York"`. Returns `None` for an unknown identifier.
pub fn offset_hours_for_timezone(timezone: &str) -> Option<f64> {
    if timezone.trim().is_empty() {
        return None;
    }
    let tz = Tz::from_str(timezone).ok()?;
    let now = Utc::now();
    let offset = tz
        .offset_from_utc_datetime(&now.naive_utc())
        .fix()
        .local_minus_utc();
    Some(offset_hours_from_seconds(i64::from(offset)))
}

/// Format an offset in hours the way the PHP package does: `UTC+8`, `UTC-5.5`.
pub fn format_offset(hours: f64) -> String {
    let sign = if hours >= 0.0 { "+" } else { "" };
    if hours.fract() == 0.0 {
        format!("UTC{sign}{}", hours as i64)
    } else {
        format!("UTC{sign}{hours}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_colon_offsets() {
        assert_eq!(offset_hours_from_string("+08:00"), Some(8.0));
        assert_eq!(offset_hours_from_string("-05:30"), Some(-5.5));
        assert_eq!(offset_hours_from_string("+00:00"), Some(0.0));
    }

    #[test]
    fn parses_compact_offsets() {
        assert_eq!(offset_hours_from_string("+0530"), Some(5.5));
        assert_eq!(offset_hours_from_string("-0800"), Some(-8.0));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(offset_hours_from_string("abc"), None);
        assert_eq!(offset_hours_from_string("+aa:bb"), None);
    }

    #[test]
    fn knows_iana_timezones() {
        // New York is always either -5 or -4; both are acceptable.
        let ny = offset_hours_for_timezone("America/New_York").unwrap();
        assert!(ny == -5.0 || ny == -4.0);
        assert_eq!(offset_hours_for_timezone("UTC"), Some(0.0));
        assert_eq!(offset_hours_for_timezone("Not/AZone"), None);
    }

    #[test]
    fn formats_offsets() {
        assert_eq!(format_offset(8.0), "UTC+8");
        assert_eq!(format_offset(-5.0), "UTC-5");
        assert_eq!(format_offset(5.5), "UTC+5.5");
    }
}
