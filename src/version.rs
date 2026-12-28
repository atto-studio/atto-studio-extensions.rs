//! Strict version and API-version primitives used by extension manifests.

use std::fmt;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Error returned when a version string is not in the accepted strict form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionError {
    /// The string did not contain exactly three numeric components.
    Format,
    /// A component was empty or contained a non-digit.
    NonNumeric,
    /// A component had a leading zero (for example `01`).
    LeadingZero,
    /// A component did not fit in a `u32`.
    Overflow,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Format => "expected exactly major.minor.patch",
            Self::NonNumeric => "version components must be numeric",
            Self::LeadingZero => "version components must not have leading zeros",
            Self::Overflow => "version component exceeds u32",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for VersionError {}

/// A strict `major.minor.patch` version.
///
/// Pre-release and build metadata are intentionally not accepted in this
/// milestone; manifests must use three numeric components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Major component.
    pub major: u32,
    /// Minor component.
    pub minor: u32,
    /// Patch component.
    pub patch: u32,
}

impl Version {
    /// Constructs a version from its components.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parses a strict `major.minor.patch` string.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] for malformed, overflowing, or zero-padded
    /// components.
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let mut parts = input.split('.');
        let major = parse_component(parts.next().ok_or(VersionError::Format)?)?;
        let minor = parse_component(parts.next().ok_or(VersionError::Format)?)?;
        let patch = parse_component(parts.next().ok_or(VersionError::Format)?)?;
        if parts.next().is_some() {
            return Err(VersionError::Format);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_component(input: &str) -> Result<u32, VersionError> {
    if input.is_empty() {
        return Err(VersionError::Format);
    }
    if !input.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VersionError::NonNumeric);
    }
    if input.len() > 1 && input.starts_with('0') {
        return Err(VersionError::LeadingZero);
    }
    input.parse::<u32>().map_err(|_| VersionError::Overflow)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for Version {
    type Err = VersionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Version {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(D::Error::custom)
    }
}

/// A `major.minor` extension API version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiVersion {
    /// Major component. Breaking changes require a new major.
    pub major: u16,
    /// Minor component. Additive changes increment this.
    pub minor: u16,
}

impl ApiVersion {
    /// Constructs an API version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Parses a strict `major.minor` string.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] for malformed or overflowing components.
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let mut parts = input.split('.');
        let major = parse_component(parts.next().ok_or(VersionError::Format)?)?;
        let minor = parse_component(parts.next().ok_or(VersionError::Format)?)?;
        if parts.next().is_some() {
            return Err(VersionError::Format);
        }
        let major = u16::try_from(major).map_err(|_| VersionError::Overflow)?;
        let minor = u16::try_from(minor).map_err(|_| VersionError::Overflow)?;
        Ok(Self { major, minor })
    }

    /// Returns `true` when an extension built for `self` can run against `host`.
    ///
    /// Compatibility requires an identical major version and an extension
    /// minor version no newer than the host minor version.
    #[must_use]
    pub const fn is_compatible_with(self, host: Self) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for ApiVersion {
    type Err = VersionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ApiVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiVersion, Version, VersionError};

    #[test]
    fn parses_and_orders_versions() {
        let a = Version::parse("1.2.3").expect("valid");
        assert_eq!(a, Version::new(1, 2, 3));
        assert!(Version::parse("1.2.10").expect("valid") > a);
        assert_eq!(a.to_string(), "1.2.3");
    }

    #[test]
    fn rejects_loose_versions() {
        assert_eq!(Version::parse("1.2"), Err(VersionError::Format));
        assert_eq!(Version::parse("1.2.3.4"), Err(VersionError::Format));
        assert_eq!(Version::parse("1.2.03"), Err(VersionError::LeadingZero));
        assert_eq!(Version::parse("1.2.x"), Err(VersionError::NonNumeric));
        assert_eq!(Version::parse("1.2.3-beta"), Err(VersionError::NonNumeric));
    }

    #[test]
    fn api_compatibility_is_major_locked() {
        let host = ApiVersion::new(1, 4);
        assert!(ApiVersion::new(1, 0).is_compatible_with(host));
        assert!(ApiVersion::new(1, 4).is_compatible_with(host));
        assert!(!ApiVersion::new(1, 5).is_compatible_with(host));
        assert!(!ApiVersion::new(2, 0).is_compatible_with(host));
    }
}
