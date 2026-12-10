//! Object identifiers (OIDs) as used for extended key usages.

/// An object identifier, stored as its sequence of arcs.
///
/// `Oid(vec![1, 3, 6, 1, 5, 5, 7, 3, 2])` is `1.3.6.1.5.5.7.3.2`.
///
/// This newtype keeps the OID types of `rcgen` and `x509-parser` out of the
/// public API, so callers do not depend on either library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oid(pub Vec<u64>);

impl Oid {
    /// Converts the OID into an `rcgen` extended key usage.
    pub(crate) fn to_rcgen_eku(&self) -> rcgen::ExtendedKeyUsagePurpose {
        rcgen::ExtendedKeyUsagePurpose::Other(self.0.clone())
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_displays_dotted() {
        let oid = Oid(vec![2, 25, 3]);
        assert_eq!(oid.to_string(), "2.25.3");
    }
}
