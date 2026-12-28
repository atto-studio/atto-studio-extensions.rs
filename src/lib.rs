//! Extension SDK and isolation contracts for [Atto Studio](https://github.com/atto-studio).
//!
//! * Versioned manifests with strict ids, versions, entry paths, host-call
//!   declarations, command and language contributions and resource limits.
//! * Package identity derived from SHA-256 over the manifest and module bytes.
//! * Declared host calls are requests only: every call requires both a matching
//!   manifest declaration and an explicit [`HostPolicy`] grant.
//! * Workspace filesystem access is confined to the canonical policy root.
//! * A deterministic [`MockRuntime`] models memory and step caps and lifecycle
//!   order. Real WebAssembly execution is not implemented in this milestone.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod manifest;
pub mod runtime;
pub mod version;

pub use manifest::{
    parse_manifest, validate_host_call, validate_manifest, CommandContribution, ExtensionManifest,
    HostCall, LanguageContribution, Limits, ManifestError, MANIFEST_SCHEMA_VERSION,
    MAX_MANIFEST_BYTES, MAX_PERMISSIONS,
};
pub use runtime::{
    ExtensionError, ExtensionInstance, ExtensionPackage, HostPolicy, HostRequest, HostResponse,
    LifecycleEvent, MockRuntime, PackageDigest, MAX_MODULE_BYTES, WASM_HEADER,
};
pub use version::{ApiVersion, Version, VersionError};
