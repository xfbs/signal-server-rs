//! Phone number verification.
//!
//! Before registering, a client proves control of a phone number through a
//! verification session: it requests a code and then submits it. This server
//! does not send SMS or voice calls. Instead, the configured [`VerificationMode`]
//! decides which codes are accepted.

use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Number of digits in generated verification codes.
const CODE_DIGITS: u32 = 6;

/// How verification codes are checked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum VerificationMode {
    /// Any code is accepted. Only suitable for development and testing.
    Any,

    /// A single fixed code is accepted for every session.
    Fixed {
        /// The code to accept.
        code: String,
    },

    /// A random code is generated for each session. The administrator reads it
    /// with the `verification-codes` command and passes it on to the user.
    #[default]
    Admin,
}

impl VerificationMode {
    /// Returns the code to store when a client requests one, if this mode needs one.
    pub fn issue_code<R: Rng + CryptoRng>(&self, rng: &mut R) -> Option<String> {
        match self {
            Self::Admin => {
                let code = rng.random_range(0..10u32.pow(CODE_DIGITS));
                Some(format!("{code:0width$}", width = CODE_DIGITS as usize))
            }
            Self::Any | Self::Fixed { .. } => None,
        }
    }

    /// Checks a submitted code against the mode and the code issued for the session.
    pub fn check(&self, issued: Option<&str>, submitted: &str) -> bool {
        let expected = match self {
            Self::Any => return !submitted.trim().is_empty(),
            Self::Fixed { code } => code.as_str(),
            Self::Admin => match issued {
                Some(code) => code,
                None => return false,
            },
        };
        expected.as_bytes().ct_eq(submitted.as_bytes()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn any_accepts_nonempty_codes() {
        let mode = VerificationMode::Any;
        assert_eq!(mode.issue_code(&mut rand::rng()), None);
        assert!(mode.check(None, "123456"));
        assert!(!mode.check(None, " "));
    }

    #[test]
    fn fixed_accepts_only_its_code() {
        let mode = VerificationMode::Fixed {
            code: "424242".into(),
        };
        assert_eq!(mode.issue_code(&mut rand::rng()), None);
        assert!(mode.check(None, "424242"));
        assert!(!mode.check(None, "424243"));
        assert!(!mode.check(Some("111111"), "111111"));
    }

    #[test]
    fn admin_accepts_issued_code() {
        let mode = VerificationMode::Admin;
        let code = mode.issue_code(&mut StdRng::seed_from_u64(0)).unwrap();
        assert_eq!(code.len(), CODE_DIGITS as usize);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        assert!(mode.check(Some(&code), &code));
        assert!(!mode.check(Some(&code), "wrong"));
        assert!(!mode.check(None, &code));
    }

    #[test]
    fn admin_codes_are_random() {
        let mut rng = StdRng::seed_from_u64(0);
        let codes: std::collections::HashSet<_> = (0..20)
            .map(|_| VerificationMode::Admin.issue_code(&mut rng).unwrap())
            .collect();
        assert!(codes.len() > 15);
    }

    #[test]
    fn parses_from_toml() {
        let parse = |text: &str| toml::from_str::<VerificationMode>(text);
        assert_eq!(parse("mode = \"any\"").unwrap(), VerificationMode::Any);
        assert_eq!(parse("mode = \"admin\"").unwrap(), VerificationMode::Admin);
        assert_eq!(
            parse("mode = \"fixed\"\ncode = \"1\"").unwrap(),
            VerificationMode::Fixed { code: "1".into() }
        );
        assert!(parse("mode = \"fixed\"").is_err());
        assert!(parse("mode = \"sms\"").is_err());
    }
}
