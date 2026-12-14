//! Rate limits on actions that are expensive or could be abused.
//!
//! Each limit is a leaky bucket per key, such as an account or an IP address.
//! A bucket holds a number of permits and regains one permit per regeneration
//! interval. Buckets live in memory, which is enough for a single server, so
//! they reset when the server restarts. The defaults follow the reference
//! server, and the configuration file can override them.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How many permits a bucket holds and how fast it regains them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Permits available when the bucket is full.
    pub capacity: u32,
    /// Time to regain one permit, such as `1s`, `15m` or `1200ms`.
    #[serde(with = "duration")]
    pub regeneration: Duration,
}

impl RateLimit {
    const fn new(capacity: u32, regeneration: Duration) -> Self {
        Self {
            capacity,
            regeneration,
        }
    }
}

const fn minutes(minutes: u64) -> Duration {
    Duration::from_secs(minutes * 60)
}

macro_rules! limits {
    ($($(#[doc = $doc:literal])* $variant:ident = $name:literal, $capacity:expr, $regeneration:expr;)*) => {
        /// An action with a rate limit.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Limit {
            $($(#[doc = $doc])* $variant,)*
        }

        impl Limit {
            /// All limits.
            pub const ALL: &[Limit] = &[$(Self::$variant,)*];

            /// Name of the limit in the configuration file.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// The limit unless the configuration overrides it.
            pub fn default_limit(self) -> RateLimit {
                match self {
                    $(Self::$variant => RateLimit::new($capacity, $regeneration),)*
                }
            }
        }
    };
}

limits! {
    /// Guessing registration lock tokens, by phone number.
    Pin = "pin", 10, Duration::from_secs(24 * 60 * 60);
    /// Registering or moving an account to a phone number, by number.
    Registration = "registration", 6, Duration::from_secs(30);
    /// Fetching pre-keys, by requesting and requested device.
    PreKeys = "prekeys", 6, minutes(10);
    /// Sending messages, by sender and recipient.
    Messages = "messages", 60, Duration::from_secs(1);
    /// Receiving stories, by recipient.
    Stories = "stories", 5_000, Duration::from_secs(8);
    /// Creating attachment upload forms, by account.
    Attachment = "attachment", 50, Duration::from_millis(1200);
    /// Creating device link tokens, by account.
    AllocateDevice = "allocate_device", 6, minutes(2);
    /// Linking new devices, by account.
    VerifyDevice = "verify_device", 6, minutes(2);
    /// Asking an old device to restore account data, by IP address.
    RecordDeviceTransferRequest = "record_device_transfer_request", 10, Duration::from_millis(100);
    /// Waiting for a new device's restore request, by IP address.
    WaitForDeviceTransferRequest = "wait_for_device_transfer_request", 10, Duration::from_millis(100);
    /// Announcing transfer archives, by account.
    UploadTransferArchive = "upload_transfer_archive", 10, minutes(1);
    /// Waiting for a transfer archive, by device.
    WaitForTransferArchive = "wait_for_transfer_archive", 10, Duration::from_secs(30);
    /// Starting sticker pack uploads, by account.
    StickerPack = "sticker_pack", 50, minutes(72);
    /// Fetching TURN credentials for calls, by account.
    GetCallingRelays = "get_calling_relays", 100, minutes(10);
    /// Waiting for a new device to be linked, by account.
    WaitForLinkedDevice = "wait_for_linked_device", 10, Duration::from_secs(30);
    /// Fetching profiles, by requesting account.
    Profile = "profile", 4_320, Duration::from_secs(20);
    /// Looking up accounts by username hash, by IP address.
    UsernameLookup = "username_lookup", 100, minutes(15);
    /// Confirming usernames, by account.
    UsernameSet = "username_set", 100, minutes(15);
    /// Reserving usernames, by account.
    UsernameReserve = "username_reserve", 100, minutes(15);
    /// Changing username links, by account.
    UsernameLinkOperation = "username_link_operation", 10, minutes(1);
    /// Looking up username links, by IP address.
    UsernameLinkLookup = "username_link_lookup", 100, Duration::from_secs(15);
    /// Checking whether accounts exist, by IP address.
    CheckAccountExistence = "check_account_existence", 1_000, Duration::from_secs(4);
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Checks that the configuration only overrides known limits with usable
/// values.
pub fn validate_overrides(overrides: &BTreeMap<String, RateLimit>) -> anyhow::Result<()> {
    for (name, limit) in overrides {
        anyhow::ensure!(
            Limit::ALL.iter().any(|known| known.name() == name),
            "unknown rate limit {name}"
        );
        anyhow::ensure!(
            limit.capacity > 0 && !limit.regeneration.is_zero(),
            "rate limit {name} needs a capacity and a regeneration time above zero"
        );
    }
    Ok(())
}

/// A request that exceeded a rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    /// How long until the request would be allowed.
    pub retry_after: Duration,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Permits available at `updated`.
    permits: f64,
    updated: Instant,
}

/// Leaky buckets for all limits, shared between requests.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    limits: Arc<BTreeMap<Limit, RateLimit>>,
    buckets: Arc<Mutex<HashMap<(Limit, String), Bucket>>>,
}

impl RateLimiter {
    /// Creates a limiter with the default limits, replaced by `overrides`
    /// where they name a limit.
    pub fn new(overrides: &BTreeMap<String, RateLimit>) -> Self {
        let limits = Limit::ALL
            .iter()
            .map(|&limit| {
                let rate = overrides
                    .get(limit.name())
                    .copied()
                    .unwrap_or_else(|| limit.default_limit());
                (limit, rate)
            })
            .collect();
        Self {
            limits: Arc::new(limits),
            buckets: Arc::default(),
        }
    }

    /// Takes a permit for `key` from the bucket of `limit`.
    pub fn check(&self, limit: Limit, key: &str) -> Result<(), RateLimited> {
        self.check_at(limit, key, Instant::now())
    }

    fn check_at(&self, limit: Limit, key: &str, now: Instant) -> Result<(), RateLimited> {
        let rate = self.limits[&limit];
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let bucket = buckets.entry((limit, key.to_owned())).or_insert(Bucket {
            permits: f64::from(rate.capacity),
            updated: now,
        });
        let permits = available(rate, *bucket, now);
        if permits >= 1.0 {
            *bucket = Bucket {
                permits: permits - 1.0,
                updated: now,
            };
            Ok(())
        } else {
            tracing::debug!(%limit, key, "rate limit exceeded");
            Err(RateLimited {
                retry_after: rate.regeneration.mul_f64(1.0 - permits),
            })
        }
    }

    /// Refills the bucket of `limit` for `key`, as after a successful
    /// attempt.
    pub fn reset(&self, limit: Limit, key: &str) {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        buckets.remove(&(limit, key.to_owned()));
    }

    /// Forgets buckets that are full again, which behave like new ones.
    pub fn prune(&self) {
        self.prune_at(Instant::now());
    }

    fn prune_at(&self, now: Instant) {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        buckets.retain(|(limit, _), bucket| {
            let rate = self.limits[limit];
            available(rate, *bucket, now) < f64::from(rate.capacity)
        });
    }
}

/// Permits in a bucket at `now`, after regaining permits since its last use.
fn available(rate: RateLimit, bucket: Bucket, now: Instant) -> f64 {
    let elapsed = now.saturating_duration_since(bucket.updated);
    let regained = elapsed.as_secs_f64() / rate.regeneration.as_secs_f64();
    (bucket.permits + regained).min(f64::from(rate.capacity))
}

/// Serde helper for durations written as a number with a unit, such as
/// `500ms`, `30s`, `15m`, `12h` or `7d`.
pub mod duration {
    use super::*;

    const UNITS: &[(&str, u64)] = &[
        ("ms", 1),
        ("s", 1_000),
        ("m", 60_000),
        ("h", 3_600_000),
        ("d", 86_400_000),
    ];

    /// Parses a duration with a unit.
    pub fn parse(text: &str) -> Option<Duration> {
        let split = text.find(|c: char| !c.is_ascii_digit())?;
        let (number, unit) = text.split_at(split);
        let number: u64 = number.parse().ok()?;
        let (_, millis) = UNITS.iter().find(|(name, _)| *name == unit)?;
        number.checked_mul(*millis).map(Duration::from_millis)
    }

    /// Formats a duration with the largest unit that represents it exactly.
    pub fn format(duration: Duration) -> String {
        let millis = duration.as_millis();
        let (name, size) = UNITS
            .iter()
            .rev()
            .find(|(_, size)| millis.is_multiple_of(u128::from(*size)))
            .unwrap_or(&UNITS[0]);
        format!("{}{name}", millis / u128::from(*size))
    }

    pub fn serialize<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format(*duration))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse(&text).ok_or_else(|| D::Error::custom(format!("invalid duration {text:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn limiter(capacity: u32, regeneration: Duration) -> RateLimiter {
        let overrides = [(
            "messages".to_owned(),
            RateLimit {
                capacity,
                regeneration,
            },
        )]
        .into();
        RateLimiter::new(&overrides)
    }

    #[test]
    fn names_are_unique() {
        let names: std::collections::BTreeSet<_> =
            Limit::ALL.iter().map(|limit| limit.name()).collect();
        assert_eq!(names.len(), Limit::ALL.len());
    }

    #[test]
    fn allows_capacity_then_refills() {
        let limiter = limiter(3, Duration::from_secs(10));
        let start = Instant::now();
        for _ in 0..3 {
            limiter.check_at(Limit::Messages, "a", start).unwrap();
        }
        let error = limiter.check_at(Limit::Messages, "a", start).unwrap_err();
        assert_eq!(error.retry_after, Duration::from_secs(10));
        // Other keys and limits have their own buckets.
        limiter.check_at(Limit::Messages, "b", start).unwrap();
        limiter.check_at(Limit::Profile, "a", start).unwrap();

        let later = start + Duration::from_secs(4);
        let error = limiter.check_at(Limit::Messages, "a", later).unwrap_err();
        assert_eq!(error.retry_after.as_secs(), 6);
        let later = start + Duration::from_secs(10);
        limiter.check_at(Limit::Messages, "a", later).unwrap();
        assert!(limiter.check_at(Limit::Messages, "a", later).is_err());
    }

    #[test]
    fn reset_refills_bucket() {
        let limiter = limiter(1, Duration::from_secs(10));
        let start = Instant::now();
        limiter.check_at(Limit::Messages, "a", start).unwrap();
        assert!(limiter.check_at(Limit::Messages, "a", start).is_err());
        limiter.reset(Limit::Messages, "a");
        limiter.check_at(Limit::Messages, "a", start).unwrap();
    }

    #[test]
    fn prunes_full_buckets() {
        let limiter = limiter(2, Duration::from_secs(10));
        let start = Instant::now();
        limiter.check_at(Limit::Messages, "a", start).unwrap();
        limiter.check_at(Limit::Messages, "b", start).unwrap();
        limiter.check_at(Limit::Messages, "b", start).unwrap();
        limiter.prune_at(start + Duration::from_secs(10));
        let buckets = limiter.buckets.lock().unwrap();
        assert_eq!(buckets.len(), 1);
        assert!(buckets.contains_key(&(Limit::Messages, "b".to_owned())));
    }

    #[test]
    fn validates_overrides() {
        let limit = RateLimit::new(1, Duration::from_secs(1));
        assert!(validate_overrides(&[("messages".to_owned(), limit)].into()).is_ok());
        assert!(validate_overrides(&[("nonsense".to_owned(), limit)].into()).is_err());
        let zero = RateLimit::new(0, Duration::from_secs(1));
        assert!(validate_overrides(&[("messages".to_owned(), zero)].into()).is_err());
    }

    #[test]
    fn parses_durations() {
        assert_eq!(duration::parse("1200ms"), Some(Duration::from_millis(1200)));
        assert_eq!(duration::parse("15m"), Some(minutes(15)));
        assert_eq!(duration::parse("7d"), Some(Duration::from_secs(7 * 86_400)));
        for invalid in ["", "s", "10", "1.5s", "-1s", "10 s", "10y"] {
            assert_eq!(duration::parse(invalid), None, "{invalid}");
        }
        assert_eq!(duration::format(Duration::from_millis(1200)), "1200ms");
        assert_eq!(duration::format(minutes(120)), "2h");
    }

    proptest! {
        #[test]
        fn durations_roundtrip(millis in 0u64..1_000_000_000_000) {
            let duration = Duration::from_millis(millis);
            prop_assert_eq!(duration::parse(&duration::format(duration)), Some(duration));
        }

        #[test]
        fn never_allows_more_than_capacity(
            capacity in 1u32..20,
            steps in proptest::collection::vec(0u64..2_000, 1..100),
        ) {
            let regeneration = Duration::from_secs(1);
            let limiter = limiter(capacity, regeneration);
            let start = Instant::now();
            let mut now = start;
            let mut allowed = 0u64;
            for step in steps {
                now += Duration::from_millis(step);
                if limiter.check_at(Limit::Messages, "a", now).is_ok() {
                    allowed += 1;
                }
            }
            let regained = (now - start).as_millis() as u64 / 1_000;
            prop_assert!(allowed <= u64::from(capacity) + regained);
        }
    }
}
