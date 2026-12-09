#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oid(pub Vec<u64>);

impl Oid {
    pub(crate) fn to_rcgen_eku(&self) -> rcgen::ExtendedKeyUsagePurpose {
        rcgen::ExtendedKeyUsagePurpose::Other(self.0.clone())
    }
}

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
