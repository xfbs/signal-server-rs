//! Formatting of times for people to read.

/// Formats a time in milliseconds since the epoch as a UTC date.
pub fn format_date(millis: i64) -> String {
    let days = millis.div_euclid(86_400_000);
    // Converts days since 1970-01-01 to a civil date, after Howard Hinnant's
    // `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Formats a time in milliseconds since the epoch as a UTC date and time to
/// the second, such as `2000-02-29T13:05:09Z`.
pub fn format_timestamp(millis: i64) -> String {
    let seconds = millis.div_euclid(1000).rem_euclid(86_400);
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!(
        "{}T{hours:02}:{minutes:02}:{seconds:02}Z",
        format_date(millis)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_dates() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(86_400_000 - 1), "1970-01-01");
        assert_eq!(format_date(951_782_400_000), "2000-02-29");
        assert_eq!(format_date(1_798_761_600_000), "2027-01-01");
        assert_eq!(format_date(-1), "1969-12-31");
    }

    #[test]
    fn formats_timestamps() {
        assert_eq!(format_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_timestamp(951_830_709_999), "2000-02-29T13:25:09Z");
        assert_eq!(format_timestamp(-1), "1969-12-31T23:59:59Z");
    }
}
