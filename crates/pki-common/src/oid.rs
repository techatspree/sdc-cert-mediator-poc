//! Object identifiers (OIDs) as used for extended key usages.

use x509_parser::asn1_rs::Oid as Asn1Oid;

/// An object identifier, stored as its sequence of arcs.
///
/// `Oid::new(vec![1, 3, 6, 1, 5, 5, 7, 3, 2])` is `1.3.6.1.5.5.7.3.2`.
///
/// This newtype keeps the OID types of `rcgen` and `x509-parser` out of the
/// public API, so callers do not depend on either library.
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let oid = Oid::new(vec![2, 25, 3]).expect("valid OID");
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
}
