//! Parsing helpers shared by CSRs and certificates.

use x509_parser::{
    asn1_rs::{FromDer, Oid as Asn1Oid},
    x509::X509Name,
};

use crate::{Oid, OidError};

/// Reasons why parsing may fail. Mapped to the public error of the caller.
pub(crate) enum ParseError {
    /// The subject contains no common name.
    MissingCommonName,
    /// The subject contains more than one common name, so the identity is
    /// not unique.
    AmbiguousCommonName,
    /// The input is not valid DER, has trailing bytes, uses OID arcs larger
    /// than `u64`, or contains a common name that is not a valid string.
    Malformed,
}

impl From<OidError> for ParseError {
    fn from(_: OidError) -> Self {
        Self::Malformed
    }
}

/// Returns the common name of `subject`, which must contain exactly one.
pub(crate) fn single_common_name(subject: &X509Name) -> Result<String, ParseError> {
    let subject_cns = subject
        .iter_common_name()
        .map(|cn| cn.as_str())
        .collect::<Result<Vec<&str>, _>>()
        .map_err(|_| ParseError::Malformed)?;

    // exactly one CN is required
    let common_name = match subject_cns.as_slice() {
        [] => return Err(ParseError::MissingCommonName),
        [cn] => cn.to_string(),
        _ => return Err(ParseError::AmbiguousCommonName),
    };

    Ok(common_name)
}

/// Decodes the raw value of an extended key usage extension into its OIDs.
///
/// The value is decoded as SEQUENCE OF OID instead of using x509-parser's
/// `ExtendedKeyUsage`. That type stores standard purposes such as clientAuth
/// as booleans and only custom ones in `other`, so reading `other` alone
/// would silently drop them. Decoding the raw value reports every OID alike.
pub(crate) fn decode_extended_key_usages(value: &[u8]) -> Result<Vec<Oid>, ParseError> {
    let (rest, eku_oids) = Vec::<Asn1Oid>::from_der(value).map_err(|_| ParseError::Malformed)?;

    if !rest.is_empty() {
        return Err(ParseError::Malformed);
    }

    eku_oids
        .iter()
        .map(Oid::from_asn1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(ParseError::from)
}
