//! Canonical public discovery namespace. A name is not an authorization
//! credential and does not replace the transport's network isolation.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryNetworkName<'a>(&'a str);

impl<'a> DiscoveryNetworkName<'a> {
    pub const PRODUCTION: DiscoveryNetworkName<'static> = DiscoveryNetworkName("production");
    pub const TESTNET: DiscoveryNetworkName<'static> = DiscoveryNetworkName("testnet");

    /// Require one canonical representation; never trim, fold case, or fall
    /// back to production on an invalid name.
    pub fn parse(name: &'a str) -> Option<Self> {
        let bytes = name.as_bytes();
        if !(1..=64).contains(&bytes.len())
            || !bytes[0].is_ascii_lowercase()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            || bytes.last() == Some(&b'-')
        {
            return None;
        }
        Some(Self(name))
    }

    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_have_one_canonical_representation() {
        for name in ["production", "testnet", "lab-2026", "a"] {
            assert_eq!(DiscoveryNetworkName::parse(name).unwrap().as_str(), name);
        }
        for name in [
            "",
            "Production",
            "testnet ",
            " dev",
            "a_",
            "a-",
            "-a",
            "тест",
        ] {
            assert!(DiscoveryNetworkName::parse(name).is_none());
        }
        assert!(DiscoveryNetworkName::parse(&"a".repeat(65)).is_none());
    }
}
