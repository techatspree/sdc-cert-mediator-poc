//! Object identifiers (OIDs) as used for extended key usages.

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use x509_parser::asn1_rs::Oid as Asn1Oid;

/// An object identifier, stored as its sequence of arcs.
///
/// `Oid::new(vec![1, 3, 6, 1, 5, 5, 7, 3, 2])` is `1.3.6.1.5.5.7.3.2`.
///
/// This newtype keeps the OID types of `rcgen` and `x509-parser` out of the
/// public API, so callers do not depend on either library.
///
/// Serialized in dotted notation (`"2.25.3"`) through [`FromStr`] and
/// [`Display`](std::fmt::Display), so the rules of [`Oid::new`] also apply
/// when an OID is read back, e.g. from the audit log or a configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Oid(Vec<u64>);

/// Formats the OID in dotted notation, e.g. `2.25.3`.
impl std::fmt::Display for Oid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let string = self
            .0
            .iter()
            .map(u64::to_string)
            .collect::<Vec<String>>()
            .join(".");
        write!(f, "{}", string)
    }
}

impl FromStr for Oid {
    type Err = OidError;

    /// Accepts exactly the strings [`Display`](std::fmt::Display) produces,
    /// so parsing is its inverse.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let arcs = s
            .split('.')
            .map(parse_arc)
            .collect::<Result<Vec<u64>, OidError>>()?;
        Oid::new(arcs)
    }
}

/// Parses one arc in canonical decimal form.
///
/// `u64::from_str` alone would also accept a leading `+` and leading zeros
/// (`"+3"`, `"03"`), which `Display` never writes.
fn parse_arc(arc: &str) -> Result<u64, OidError> {
    let canonical = !arc.is_empty()
        && arc.bytes().all(|b| b.is_ascii_digit())
        && !(arc.len() > 1 && arc.starts_with('0'));
    if !canonical {
        return Err(OidError::InvalidFormat);
    }
    // Only digits are left, so the parse can fail on overflow alone.
    arc.parse().map_err(|_| OidError::ArcTooLarge)
}

impl TryFrom<String> for Oid {
    type Error = OidError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Oid> for String {
    fn from(oid: Oid) -> Self {
        oid.to_string()
    }
}

impl Oid {
    /// Creates an OID from its arcs after checking the structural rules of
    /// X.690 (8.19.4), so an invalid OID is rejected here instead of failing
    /// later when it is DER-encoded.
    ///
    /// # Errors
    ///
    /// Returns an [`OidError`] if there are fewer than two arcs, the first arc
    /// is greater than 2, or the first arc is 0 or 1 and the second is 40 or
    /// greater.
    pub fn new(arcs: Vec<u64>) -> Result<Self, OidError> {
        let [first, second, ..] = arcs.as_slice() else {
            return Err(OidError::TooFewArcs { count: arcs.len() });
        };

        if *first > 2 {
            return Err(OidError::InvalidFirstArc { arc: *first });
        }
        if *first <= 1 && *second >= 40 {
            return Err(OidError::InvalidSecondArc {
                first: *first,
                second: *second,
            });
        }
        Ok(Oid(arcs))
    }

    /// Converts an OID parsed by x509-parser.
    ///
    /// Crate-internal so that x509-parser types stay out of the public API.
    ///
    /// # Errors
    ///
    /// Returns [`OidError::ArcTooLarge`] if an arc does not fit into `u64`,
    /// and the errors of [`Oid::new`] otherwise.
    pub(crate) fn from_asn1(oid: &Asn1Oid) -> Result<Self, OidError> {
        let arcs: Vec<u64> = oid.iter().ok_or(OidError::ArcTooLarge)?.collect();
        Oid::new(arcs)
    }

    /// Converts the OID into an `rcgen` extended key usage.
    pub(crate) fn to_rcgen_eku(&self) -> rcgen::ExtendedKeyUsagePurpose {
        rcgen::ExtendedKeyUsagePurpose::Other(self.0.clone())
    }
}

/// Reasons why [`Oid::new`] rejects a u64 vector for Oid creation.
#[derive(Debug)]
pub enum OidError {
    /// Fewer than two arcs were given.
    TooFewArcs {
        /// Number of arcs given.
        count: usize,
    },
    /// The first arc is greater than 2.
    InvalidFirstArc {
        /// The rejected first arc.
        arc: u64,
    },
    /// The first arc is 0 or 1 and the second arc is 40 or greater.
    InvalidSecondArc {
        /// The first arc.
        first: u64,
        /// The rejected second arc.
        second: u64,
    },
    /// An arc does not fit into `u64`.
    ArcTooLarge,
    /// A string is not an OID in dotted notation: an arc is empty, not a
    /// decimal number, signed or has leading zeros.
    InvalidFormat,
}

impl std::fmt::Display for OidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooFewArcs { count } => write!(f, "an OID needs at least two arcs, got {count}"),
            Self::InvalidFirstArc { arc } => {
                write!(f, "the first arc of an OID must be 0, 1 or 2, got {arc}")
            }
            Self::InvalidSecondArc { first, second } => write!(
                f,
                "the second arc of an OID must be less than 40 when the first arc is {first}, got {second}"
            ),
            Self::ArcTooLarge => write!(f, "arc does not fit into u64"),
            Self::InvalidFormat => write!(f, "not an OID in dotted notation"),
        }
    }
}

impl std::error::Error for OidError {}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    #[test]
    fn oid_displays_dotted() {
        let oid = Oid::new(vec![2, 25, 3]).expect("failed creating OID");
        assert_eq!(oid.to_string(), "2.25.3");
    }

    #[test]
    fn oid_rejects_too_few_arcs() {
        assert!(matches!(
            Oid::new(vec![]),
            Err(OidError::TooFewArcs { count: 0 })
        ));
        assert!(matches!(
            Oid::new(vec![2]),
            Err(OidError::TooFewArcs { count: 1 })
        ));
    }

    #[test]
    fn oid_rejects_first_arc_above_two() {
        assert!(matches!(
            Oid::new(vec![3, 1]),
            Err(OidError::InvalidFirstArc { arc: 3 })
        ));
    }

    #[test]
    fn oid_rejects_second_arc_40_under_0_and_1() {
        assert!(matches!(
            Oid::new(vec![1, 40]),
            Err(OidError::InvalidSecondArc {
                first: 1,
                second: 40
            })
        ));
        assert!(matches!(
            Oid::new(vec![0, 40]),
            Err(OidError::InvalidSecondArc {
                first: 0,
                second: 40
            })
        ));
        // 39 is the last allowed value below 0 and 1
        assert!(Oid::new(vec![1, 39]).is_ok());
    }

    #[test]
    fn oid_accepts_large_second_arc_under_2() {
        assert!(Oid::new(vec![2, 999]).is_ok());
    }

    #[test]
    fn asn1_oid_with_arc_above_u64_is_rejected() {
        // 2.25.2^64: the third arc is one above u64::MAX
        let bytes: &[u8] = &[
            0x69, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        let asn1_oid = Asn1Oid::new(Cow::Borrowed(bytes));

        assert!(matches!(
            Oid::from_asn1(&asn1_oid),
            Err(OidError::ArcTooLarge)
        ));
    }

    #[test]
    fn oid_roundtrips_through_string() {
        // 2.999 is the case the parser of asn1-rs would reject.
        for dotted in ["1.3.6.1.5.5.7.3.2", "2.999"] {
            let oid: Oid = dotted.parse().expect("failed parsing OID");
            assert_eq!(oid.to_string(), dotted);
        }
    }

    #[test]
    fn oid_serializes_as_dotted_string() {
        let oid = Oid::new(vec![2, 25, 3]).expect("failed creating OID");

        let json = serde_json::to_string(&oid).expect("failed serializing OID");
        assert_eq!(json, r#""2.25.3""#);
        assert_eq!(
            serde_json::from_str::<Oid>(&json).expect("failed deserializing OID"),
            oid
        );
    }

    #[test]
    fn non_canonical_strings_are_rejected() {
        for dotted in ["", "1..3", "1.3.", "1.+3", "1.03", "1.3.a", " 1.3"] {
            assert!(
                matches!(dotted.parse::<Oid>(), Err(OidError::InvalidFormat)),
                "{dotted:?} was accepted"
            );
        }
    }

    #[test]
    fn oversized_arc_in_string_is_too_large() {
        assert!(matches!(
            "1.3.18446744073709551616".parse::<Oid>(),
            Err(OidError::ArcTooLarge)
        ));
    }
}
