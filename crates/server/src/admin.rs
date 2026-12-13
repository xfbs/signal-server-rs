//! Account administration from the command line.
//!
//! These functions work on the database directly, so they also work while the
//! server is not running. Output is plain text with tab-separated columns, so
//! it is easy to read and to process with other tools.

use crate::db::{Account, Database};
use crate::files::FileStore;
use crate::identifiers::PhoneNumber;
use std::fmt::Write;
use uuid::Uuid;

/// Finds an account by its ACI or its phone number, which starts with `+`.
pub async fn find_account(db: &Database, reference: &str) -> anyhow::Result<Option<Account>> {
    if reference.starts_with('+') {
        let number: PhoneNumber = reference.parse()?;
        db.account_by_number(&number).await
    } else {
        let aci = Uuid::try_parse(reference)
            .map_err(|_| anyhow::anyhow!("{reference:?} is neither an ACI nor a phone number"))?;
        db.account(aci).await
    }
}

/// Lists all accounts, one per line: ACI, phone number, number of devices,
/// creation date and the date any device was last seen.
pub async fn list_accounts(db: &Database) -> anyhow::Result<String> {
    let mut output = String::new();
    for account in db.accounts().await? {
        let devices = db.devices(account.aci).await?;
        let last_seen = devices.iter().map(|device| device.last_seen).max();
        writeln!(
            output,
            "{}\t{}\t{}\t{}\t{}",
            account.aci,
            account.number,
            devices.len(),
            format_date(account.created_at),
            last_seen.map(format_date).unwrap_or_default(),
        )?;
    }
    Ok(output)
}

/// Describes an account and its devices.
pub async fn show_account(db: &Database, account: &Account) -> anyhow::Result<String> {
    let username = db.username(account.aci).await?;
    let mut output = String::new();
    writeln!(output, "aci\t{}", account.aci)?;
    writeln!(output, "pni\t{}", account.pni)?;
    writeln!(output, "number\t{}", account.number)?;
    writeln!(output, "created\t{}", format_date(account.created_at))?;
    writeln!(
        output,
        "discoverable\t{}",
        account.settings.discoverable_by_phone_number
    )?;
    writeln!(output, "username\t{}", username.is_some())?;
    writeln!(
        output,
        "registration lock\t{}",
        account.settings.registration_lock.is_some()
    )?;
    for device in db.devices(account.aci).await? {
        writeln!(
            output,
            "device {}\tcreated {}\tlast seen {}\t{}",
            device.device_id,
            format_date(device.created_at),
            format_date(device.last_seen),
            device
                .settings
                .user_agent
                .as_deref()
                .unwrap_or("unknown client"),
        )?;
    }
    Ok(output)
}

/// Deletes an account with its devices, messages and profile avatars.
///
/// The phone number keeps its PNI, so registering it again gives the same
/// PNI with a new ACI.
pub async fn delete_account(
    db: &Database,
    files: &FileStore,
    account: &Account,
) -> anyhow::Result<()> {
    let avatars = db.profile_avatars(account.aci).await?;
    db.delete_account(account.aci).await?;
    for avatar in avatars {
        if let Err(error) = files.delete(&avatar).await {
            tracing::warn!(%error, avatar, "failed to delete avatar");
        }
    }
    Ok(())
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_registration as registration;

    #[test]
    fn formats_dates() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(86_400_000 - 1), "1970-01-01");
        assert_eq!(format_date(951_782_400_000), "2000-02-29");
        assert_eq!(format_date(1_798_761_600_000), "2027-01-01");
        assert_eq!(format_date(-1), "1969-12-31");
    }

    #[tokio::test]
    async fn lists_shows_and_deletes_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let files = FileStore::new(dir.path().join("files"));
        let (alice, _) = db
            .register(&registration("+14155550100", "pw"), 951_782_400_000)
            .await
            .unwrap();
        db.register(&registration("+14155550101", "pw"), 951_782_400_000)
            .await
            .unwrap();

        let list = list_accounts(&db).await.unwrap();
        assert_eq!(list.lines().count(), 2);
        assert!(list.contains(&format!(
            "{}\t+14155550100\t1\t2000-02-29\t2000-02-29",
            alice.aci
        )));

        let by_number = find_account(&db, "+14155550100").await.unwrap().unwrap();
        let by_aci = find_account(&db, &alice.aci.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_number, by_aci);
        assert!(find_account(&db, "nonsense").await.is_err());
        assert_eq!(find_account(&db, "+14155550199").await.unwrap(), None);

        let shown = show_account(&db, &by_number).await.unwrap();
        assert!(shown.contains("number\t+14155550100\n"));
        assert!(shown.contains("username\tfalse\n"));
        assert!(shown.contains("registration lock\tfalse\n"));
        assert!(shown.contains("device 1\tcreated 2000-02-29\tlast seen 2000-02-29\ttest\n"));

        delete_account(&db, &files, &by_number).await.unwrap();
        assert_eq!(find_account(&db, "+14155550100").await.unwrap(), None);
        assert_eq!(list_accounts(&db).await.unwrap().lines().count(), 1);
    }
}
