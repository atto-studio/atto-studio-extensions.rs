//! Versioned extension manifest schema and fail-closed validation.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::version::{ApiVersion, Version, VersionError};

/// Supported manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Maximum accepted manifest JSON size (256 KiB), checked before parsing.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum number of declared host calls.
pub const MAX_PERMISSIONS: usize = 64;
/// Maximum number of command contributions.
pub const MAX_COMMANDS: usize = 64;
/// Maximum number of language contributions.
pub const MAX_LANGUAGES: usize = 32;
/// Maximum number of file extensions per language contribution.
pub const MAX_LANGUAGE_EXTENSIONS: usize = 32;
/// Minimum extension memory cap (1 MiB).
pub const MIN_MEMORY_BYTES: u64 = 1024 * 1024;
/// Maximum extension memory cap (256 MiB).
pub const MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum execution step budget.
pub const MIN_EXEC_STEPS: u64 = 1_000;
/// Maximum execution step budget.
pub const MAX_EXEC_STEPS: u64 = 100_000_000;
/// Maximum serialized argument schema size.
pub const MAX_ARGS_SCHEMA_BYTES: usize = 16 * 1024;

const MAX_ID_SEGMENT: usize = 32;
const MAX_ID_TOTAL: usize = 65;
const MAX_ENTRY_BYTES: usize = 256;
const MAX_COMMAND_ID: usize = 64;
const MAX_TITLE_CHARS: usize = 128;
const MAX_LANGUAGE_ID: usize = 32;
const MAX_EXTENSION_SUFFIX: usize = 16;
const MAX_HOST_BYTES: usize = 253;

/// A host capability requested by an extension.
///
/// Declarations are requests, never grants. The host must additionally allow
/// the call through a [`crate::HostPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostCall {
    /// Read files beneath the workspace. `None` means the whole workspace.
    FsRead {
        /// Optional workspace-relative glob. Must be relative and free of `..`.
        #[serde(default)]
        path_glob: Option<String>,
    },
    /// Write files beneath the workspace. `None` means the whole workspace.
    FsWrite {
        /// Optional workspace-relative glob. Must be relative and free of `..`.
        #[serde(default)]
        path_glob: Option<String>,
    },
    /// Open a network connection to a validated lowercase hostname.
    Net {
        /// Hostname without scheme, port, or path.
        host: String,
    },
    /// Read the clipboard.
    ClipboardRead,
    /// Write the clipboard.
    ClipboardWrite,
    /// Show a bounded user-visible notification.
    UiNotify,
    /// Execute a named program. The host still applies its own process policy.
    Exec {
        /// Basename of the program; no path separators are accepted.
        program: String,
    },
}

impl HostCall {
    /// Returns a short stable label for audit logs and errors.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::FsRead { .. } => "fs_read",
            Self::FsWrite { .. } => "fs_write",
            Self::Net { .. } => "net",
            Self::ClipboardRead => "clipboard_read",
            Self::ClipboardWrite => "clipboard_write",
            Self::UiNotify => "ui_notify",
            Self::Exec { .. } => "exec",
        }
    }
}

/// A command contributed to the editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandContribution {
    /// Stable command identifier.
    pub id: String,
    /// Human-readable command title.
    pub title: String,
    /// Optional JSON Schema for command arguments.
    #[serde(default)]
    pub args_schema: Option<serde_json::Value>,
}

/// A language contribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanguageContribution {
    /// Stable language identifier.
    pub id: String,
    /// File extensions beginning with a dot, for example `.atto`.
    pub extensions: Vec<String>,
}

/// Resource limits enforced by the isolated runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Maximum linear memory in bytes.
    #[serde(default = "default_memory_bytes")]
    pub max_memory_bytes: u64,
    /// Maximum interpreter/execution steps per command.
    #[serde(default = "default_exec_steps")]
    pub max_exec_steps: u64,
}

const fn default_memory_bytes() -> u64 {
    64 * 1024 * 1024
}

const fn default_exec_steps() -> u64 {
    10_000_000
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_memory_bytes: default_memory_bytes(),
            max_exec_steps: default_exec_steps(),
        }
    }
}

/// A versioned extension manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    /// Manifest schema version. Only [`MANIFEST_SCHEMA_VERSION`] is accepted.
    pub schema_version: u32,
    /// Extension identity, `publisher.name`.
    pub id: String,
    /// Extension version, strict `major.minor.patch`.
    pub version: Version,
    /// Extension API version, `major.minor`.
    pub api_version: ApiVersion,
    /// Relative path to the Wasm module.
    pub entry: String,
    /// Requested host capabilities.
    #[serde(default)]
    pub permissions: Vec<HostCall>,
    /// Command contributions.
    #[serde(default)]
    pub commands: Vec<CommandContribution>,
    /// Language contributions.
    #[serde(default)]
    pub languages: Vec<LanguageContribution>,
    /// Runtime limits.
    #[serde(default)]
    pub limits: Limits,
}

/// Structured manifest/package validation failures with stable codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Manifest JSON exceeded the pre-parse size bound.
    TooLarge {
        /// Observed size.
        size: usize,
        /// Allowed size.
        limit: usize,
    },
    /// JSON parsing failed. The message is truncated and never contains secrets.
    Malformed(String),
    /// Unknown schema version.
    UnsupportedSchema(u32),
    /// Invalid extension identifier.
    InvalidId,
    /// Invalid extension version.
    InvalidVersion(VersionError),
    /// Invalid extension API version.
    InvalidApiVersion(VersionError),
    /// Extension API is not compatible with the host API.
    IncompatibleApi {
        /// Extension major.
        extension_major: u16,
        /// Extension minor.
        extension_minor: u16,
        /// Host major.
        host_major: u16,
        /// Host minor.
        host_minor: u16,
    },
    /// Invalid entry path.
    InvalidEntry,
    /// Too many declared permissions.
    TooManyPermissions(usize),
    /// A permission declaration is malformed.
    InvalidPermission,
    /// Too many command contributions.
    TooManyCommands(usize),
    /// A command contribution is malformed.
    InvalidCommand,
    /// A command identifier was declared twice.
    DuplicateCommand,
    /// Too many language contributions.
    TooManyLanguages(usize),
    /// A language contribution is malformed.
    InvalidLanguage,
    /// Runtime limits are outside the accepted range.
    InvalidLimits,
}

impl ManifestError {
    /// Returns a stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => "manifest_too_large",
            Self::Malformed(_) => "manifest_malformed",
            Self::UnsupportedSchema(_) => "manifest_unsupported_schema",
            Self::InvalidId => "manifest_invalid_id",
            Self::InvalidVersion(_) => "manifest_invalid_version",
            Self::InvalidApiVersion(_) => "manifest_invalid_api_version",
            Self::IncompatibleApi { .. } => "manifest_incompatible_api",
            Self::InvalidEntry => "manifest_invalid_entry",
            Self::TooManyPermissions(_) => "manifest_too_many_permissions",
            Self::InvalidPermission => "manifest_invalid_permission",
            Self::TooManyCommands(_) => "manifest_too_many_commands",
            Self::InvalidCommand => "manifest_invalid_command",
            Self::DuplicateCommand => "manifest_duplicate_command",
            Self::TooManyLanguages(_) => "manifest_too_many_languages",
            Self::InvalidLanguage => "manifest_invalid_language",
            Self::InvalidLimits => "manifest_invalid_limits",
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { size, limit } => {
                write!(f, "manifest is {size} bytes; limit is {limit}")
            }
            Self::Malformed(msg) => write!(f, "manifest JSON is malformed: {msg}"),
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported manifest schema version {version}")
            }
            Self::InvalidId => {
                f.write_str("extension id must be publisher.name (lowercase a-z0-9-)")
            }
            Self::InvalidVersion(err) => write!(f, "invalid extension version: {err}"),
            Self::InvalidApiVersion(err) => write!(f, "invalid extension api_version: {err}"),
            Self::IncompatibleApi {
                extension_major,
                extension_minor,
                host_major,
                host_minor,
            } => write!(
                f,
                "extension API {extension_major}.{extension_minor} is incompatible with host API \
                 {host_major}.{host_minor}"
            ),
            Self::InvalidEntry => {
                f.write_str("entry must be a relative .wasm path without traversal")
            }
            Self::TooManyPermissions(count) => {
                write!(
                    f,
                    "{count} permissions declared; limit is {MAX_PERMISSIONS}"
                )
            }
            Self::InvalidPermission => f.write_str("a host call declaration is invalid"),
            Self::TooManyCommands(count) => {
                write!(f, "{count} commands declared; limit is {MAX_COMMANDS}")
            }
            Self::InvalidCommand => f.write_str("a command contribution is invalid"),
            Self::DuplicateCommand => f.write_str("duplicate command id"),
            Self::TooManyLanguages(count) => {
                write!(f, "{count} languages declared; limit is {MAX_LANGUAGES}")
            }
            Self::InvalidLanguage => f.write_str("a language contribution is invalid"),
            Self::InvalidLimits => f.write_str("limits are outside the accepted range"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// Parses and validates manifest JSON against a host API version.
///
/// The size bound is enforced before JSON parsing. Unknown fields are rejected
/// by the schema.
///
/// # Errors
///
/// Returns [`ManifestError`] for oversized, malformed, or invalid manifests.
pub fn parse_manifest(
    bytes: &[u8],
    host_api: ApiVersion,
) -> Result<ExtensionManifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge {
            size: bytes.len(),
            limit: MAX_MANIFEST_BYTES,
        });
    }
    let manifest: ExtensionManifest = serde_json::from_slice(bytes)
        .map_err(|err| ManifestError::Malformed(truncate(&err.to_string())))?;
    validate_manifest(&manifest, host_api)?;
    Ok(manifest)
}

/// Validates a manifest against a host API version.
///
/// # Errors
///
/// Returns [`ManifestError`] describing the first failed invariant.
pub fn validate_manifest(
    manifest: &ExtensionManifest,
    host_api: ApiVersion,
) -> Result<(), ManifestError> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ManifestError::UnsupportedSchema(manifest.schema_version));
    }
    validate_id(&manifest.id)?;
    if !manifest.api_version.is_compatible_with(host_api) {
        return Err(ManifestError::IncompatibleApi {
            extension_major: manifest.api_version.major,
            extension_minor: manifest.api_version.minor,
            host_major: host_api.major,
            host_minor: host_api.minor,
        });
    }
    if !valid_entry(&manifest.entry) {
        return Err(ManifestError::InvalidEntry);
    }
    if manifest.permissions.len() > MAX_PERMISSIONS {
        return Err(ManifestError::TooManyPermissions(
            manifest.permissions.len(),
        ));
    }
    for call in &manifest.permissions {
        validate_host_call(call)?;
    }
    if manifest.commands.len() > MAX_COMMANDS {
        return Err(ManifestError::TooManyCommands(manifest.commands.len()));
    }
    let mut command_ids = BTreeSet::new();
    for command in &manifest.commands {
        validate_command(command)?;
        if !command_ids.insert(command.id.as_str()) {
            return Err(ManifestError::DuplicateCommand);
        }
    }
    if manifest.languages.len() > MAX_LANGUAGES {
        return Err(ManifestError::TooManyLanguages(manifest.languages.len()));
    }
    let mut language_ids = BTreeSet::new();
    for language in &manifest.languages {
        validate_language(language)?;
        if !language_ids.insert(language.id.as_str()) {
            return Err(ManifestError::InvalidLanguage);
        }
    }
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&manifest.limits.max_memory_bytes)
        || !(MIN_EXEC_STEPS..=MAX_EXEC_STEPS).contains(&manifest.limits.max_exec_steps)
    {
        return Err(ManifestError::InvalidLimits);
    }
    Ok(())
}

/// Validates one host call declaration.
///
/// # Errors
///
/// Returns [`ManifestError::InvalidPermission`] when the declaration is unsafe
/// or malformed.
pub fn validate_host_call(call: &HostCall) -> Result<(), ManifestError> {
    match call {
        HostCall::FsRead { path_glob } | HostCall::FsWrite { path_glob } => {
            if let Some(glob) = path_glob {
                if !valid_relative_glob(glob) {
                    return Err(ManifestError::InvalidPermission);
                }
            }
        }
        HostCall::Net { host } => {
            if !valid_hostname(host) {
                return Err(ManifestError::InvalidPermission);
            }
        }
        HostCall::ClipboardRead | HostCall::ClipboardWrite | HostCall::UiNotify => {}
        HostCall::Exec { program } => {
            if !valid_program(program) {
                return Err(ManifestError::InvalidPermission);
            }
        }
    }
    Ok(())
}

fn truncate(message: &str) -> String {
    message.chars().take(160).collect()
}

fn validate_id(id: &str) -> Result<(), ManifestError> {
    if id.len() > MAX_ID_TOTAL {
        return Err(ManifestError::InvalidId);
    }
    let mut parts = id.split('.');
    let publisher = parts.next().ok_or(ManifestError::InvalidId)?;
    let name = parts.next().ok_or(ManifestError::InvalidId)?;
    if parts.next().is_some() {
        return Err(ManifestError::InvalidId);
    }
    if !valid_id_segment(publisher) || !valid_id_segment(name) {
        return Err(ManifestError::InvalidId);
    }
    Ok(())
}

fn valid_id_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_ID_SEGMENT
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_entry(entry: &str) -> bool {
    if entry.is_empty() || entry.len() > MAX_ENTRY_BYTES {
        return false;
    }
    if entry.starts_with('/') || entry.contains('\\') || entry.contains(':') {
        return false;
    }
    if entry.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let mut last = "";
    for component in entry.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return false;
        }
        last = component;
    }
    last.ends_with(".wasm") && last.len() > ".wasm".len()
}

fn valid_relative_glob(glob: &str) -> bool {
    if glob.is_empty() || glob.len() > MAX_ENTRY_BYTES {
        return false;
    }
    if glob.starts_with('/') || glob.contains('\\') || glob.contains(':') {
        return false;
    }
    if glob.bytes().any(|b| {
        b.is_ascii_control()
            || !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'*' | b'?'))
    }) {
        return false;
    }
    glob.split('/')
        .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_BYTES || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn valid_program(program: &str) -> bool {
    !program.is_empty()
        && program.len() <= 64
        && !program.starts_with('.')
        && program
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_command(command: &CommandContribution) -> Result<(), ManifestError> {
    if command.id.is_empty() || command.id.len() > MAX_COMMAND_ID {
        return Err(ManifestError::InvalidCommand);
    }
    let mut bytes = command.id.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit() => {}
        _ => return Err(ManifestError::InvalidCommand),
    }
    if !bytes
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ManifestError::InvalidCommand);
    }
    if command.title.is_empty()
        || command.title.chars().count() > MAX_TITLE_CHARS
        || command.title.chars().any(char::is_control)
    {
        return Err(ManifestError::InvalidCommand);
    }
    if let Some(schema) = &command.args_schema {
        if !schema.is_object() {
            return Err(ManifestError::InvalidCommand);
        }
        let encoded = serde_json::to_vec(schema).map_err(|_| ManifestError::InvalidCommand)?;
        if encoded.len() > MAX_ARGS_SCHEMA_BYTES {
            return Err(ManifestError::InvalidCommand);
        }
    }
    Ok(())
}

fn validate_language(language: &LanguageContribution) -> Result<(), ManifestError> {
    if language.id.is_empty()
        || language.id.len() > MAX_LANGUAGE_ID
        || !language
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ManifestError::InvalidLanguage);
    }
    if language.extensions.is_empty() || language.extensions.len() > MAX_LANGUAGE_EXTENSIONS {
        return Err(ManifestError::InvalidLanguage);
    }
    let mut seen = BTreeSet::new();
    for extension in &language.extensions {
        let Some(suffix) = extension.strip_prefix('.') else {
            return Err(ManifestError::InvalidLanguage);
        };
        if suffix.is_empty()
            || suffix.len() > MAX_EXTENSION_SUFFIX
            || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(ManifestError::InvalidLanguage);
        }
        if !seen.insert(extension.as_str()) {
            return Err(ManifestError::InvalidLanguage);
        }
    }
    Ok(())
}
