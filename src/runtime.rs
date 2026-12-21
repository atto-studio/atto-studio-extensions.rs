//! Package identity, deterministic mock Wasm runtime and host-call isolation.
//!
//! Real WebAssembly execution is not implemented in this milestone. Packages
//! carry a Wasm header plus a small deterministic instruction stream that the
//! [`MockRuntime`] executes under memory and step caps. This models the
//! isolation contract (install, activate, invoke, host calls, deactivate and
//! dispose) without claiming a Wasm engine.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::{
    parse_manifest, validate_host_call, ExtensionManifest, HostCall, ManifestError,
};
use crate::version::{ApiVersion, Version};

/// Maximum accepted module size, in bytes.
pub const MAX_MODULE_BYTES: usize = 1024 * 1024;
/// Maximum bytes a single host filesystem read or write may move.
pub const MAX_HOST_FILE_BYTES: usize = 1024 * 1024;
/// Maximum host argument count.
pub const MAX_HOST_ARGS: usize = 32;
/// Maximum host argument length.
pub const MAX_HOST_ARG_BYTES: usize = 1024;
/// Wasm magic plus version 1 header accepted by package validation.
pub const WASM_HEADER: [u8; 8] = *b"\0asm\x01\0\0\0";

/// Structured extension errors. No variant includes file contents, tokens or
/// package bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionError {
    /// The manifest failed validation.
    Manifest(ManifestError),
    /// The module was empty, too large or lacked the Wasm header.
    InvalidModule {
        /// Stable reason label.
        reason: &'static str,
    },
    /// The package digest did not match the pinned digest.
    PackageMismatch,
    /// A field failed validation.
    InvalidInput {
        /// Field label.
        field: &'static str,
    },
    /// The requested lifecycle transition is not valid in the current state.
    InvalidState {
        /// State the instance is currently in.
        state: &'static str,
    },
    /// A command is not declared by the manifest.
    UnknownCommand,
    /// The manifest did not declare the requested host call.
    UndeclaredHostCall,
    /// The host policy denied the request.
    PolicyDenied {
        /// Host call label.
        call: &'static str,
    },
    /// A workspace path escaped the configured root.
    PathEscape,
    /// A host filesystem request could not be satisfied.
    NotFound,
    /// Execution exceeded its step budget.
    StepLimit {
        /// Configured maximum steps.
        limit: u64,
    },
    /// Execution exceeded its memory cap.
    MemoryLimit {
        /// Configured maximum bytes.
        limit: u64,
    },
    /// Module bytecode was malformed.
    MalformedModule,
    /// Local filesystem I/O failed.
    Io,
}

impl ExtensionError {
    /// Stable snake_case error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Manifest(error) => error.code(),
            Self::InvalidModule { .. } => "invalid_module",
            Self::PackageMismatch => "package_mismatch",
            Self::InvalidInput { .. } => "invalid_input",
            Self::InvalidState { .. } => "invalid_state",
            Self::UnknownCommand => "unknown_command",
            Self::UndeclaredHostCall => "undeclared_host_call",
            Self::PolicyDenied { .. } => "policy_denied",
            Self::PathEscape => "path_escape",
            Self::NotFound => "not_found",
            Self::StepLimit { .. } => "step_limit",
            Self::MemoryLimit { .. } => "memory_limit",
            Self::MalformedModule => "malformed_module",
            Self::Io => "io",
        }
    }
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(error) => write!(f, "manifest error: {error}"),
            Self::InvalidModule { reason } => write!(f, "invalid module: {reason}"),
            Self::InvalidInput { field } => write!(f, "invalid input: {field}"),
            Self::InvalidState { state } => write!(f, "invalid lifecycle state: {state}"),
            Self::PolicyDenied { call } => write!(f, "host policy denied {call}"),
            Self::StepLimit { limit } => write!(f, "execution exceeded step limit {limit}"),
            Self::MemoryLimit { limit } => write!(f, "execution exceeded memory limit {limit}"),
            other => f.write_str(match other {
                Self::PackageMismatch => "package identity mismatch",
                Self::UnknownCommand => "unknown command",
                Self::UndeclaredHostCall => "undeclared host call",
                Self::PathEscape => "path escapes workspace",
                Self::NotFound => "not found",
                Self::MalformedModule => "malformed module",
                Self::Io => "io error",
                Self::Manifest(_)
                | Self::InvalidModule { .. }
                | Self::InvalidInput { .. }
                | Self::InvalidState { .. }
                | Self::PolicyDenied { .. }
                | Self::StepLimit { .. }
                | Self::MemoryLimit { .. } => "extension error",
            }),
        }
    }
}

impl std::error::Error for ExtensionError {}

impl From<ManifestError> for ExtensionError {
    fn from(error: ManifestError) -> Self {
        Self::Manifest(error)
    }
}

/// SHA-256 digest identifying an extension package (manifest plus module).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PackageDigest([u8; 32]);

impl fmt::Debug for PackageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PackageDigest({})", self.to_hex())
    }
}

impl PackageDigest {
    /// Parses a 64-character hex digest.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::InvalidInput`] for malformed hex.
    pub fn from_hex(value: &str) -> Result<Self, ExtensionError> {
        let bytes = decode_hex(value).ok_or(ExtensionError::InvalidInput { field: "digest" })?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| ExtensionError::InvalidInput { field: "digest" })?;
        Ok(Self(array))
    }

    /// Lowercase hex encoding.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    /// Constant-time digest comparison.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

/// A validated extension package with a content-derived identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionPackage {
    manifest: ExtensionManifest,
    manifest_bytes: Vec<u8>,
    module: Vec<u8>,
    identity: PackageDigest,
}

impl ExtensionPackage {
    /// Parse and validate a package from manifest JSON and module bytes.
    ///
    /// # Errors
    ///
    /// Returns manifest validation, module size/header and input errors.
    pub fn from_parts(
        manifest_bytes: &[u8],
        module_bytes: &[u8],
        host_api: ApiVersion,
    ) -> Result<Self, ExtensionError> {
        let manifest = parse_manifest(manifest_bytes, host_api)?;
        if module_bytes.is_empty() {
            return Err(ExtensionError::InvalidModule {
                reason: "module is empty",
            });
        }
        if module_bytes.len() > MAX_MODULE_BYTES {
            return Err(ExtensionError::InvalidModule {
                reason: "module exceeds the size limit",
            });
        }
        if module_bytes.len() < WASM_HEADER.len()
            || module_bytes[..WASM_HEADER.len()] != WASM_HEADER
        {
            return Err(ExtensionError::InvalidModule {
                reason: "module lacks the wasm header",
            });
        }
        let identity = compute_digest(manifest_bytes, module_bytes);
        Ok(Self {
            manifest,
            manifest_bytes: manifest_bytes.to_vec(),
            module: module_bytes.to_vec(),
            identity,
        })
    }

    /// Validated manifest.
    #[must_use]
    pub fn manifest(&self) -> &ExtensionManifest {
        &self.manifest
    }

    /// Raw manifest bytes included in the identity.
    #[must_use]
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    /// Module bytes.
    #[must_use]
    pub fn module(&self) -> &[u8] {
        &self.module
    }

    /// Content-derived package identity.
    #[must_use]
    pub fn identity(&self) -> &PackageDigest {
        &self.identity
    }

    /// Verify that the package matches a previously pinned digest.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::PackageMismatch`] when the digest differs.
    pub fn verify_identity(&self, expected: &PackageDigest) -> Result<(), ExtensionError> {
        if self.identity.matches(expected) {
            Ok(())
        } else {
            Err(ExtensionError::PackageMismatch)
        }
    }
}

fn compute_digest(manifest_bytes: &[u8], module_bytes: &[u8]) -> PackageDigest {
    let mut hasher = Sha256::new();
    hasher.update(b"atto-extension-package-v1:");
    hasher.update((manifest_bytes.len() as u64).to_be_bytes());
    hasher.update(manifest_bytes);
    hasher.update((module_bytes.len() as u64).to_be_bytes());
    hasher.update(module_bytes);
    PackageDigest(hasher.finalize().into())
}

/// Host policy grants, independent of what an extension declares. Declarations
/// are requests; both the declaration and the policy must allow a call.
#[derive(Debug, Clone)]
pub struct HostPolicy {
    workspace_root: PathBuf,
    allow_fs_read: bool,
    allow_fs_write: bool,
    allow_net: BTreeSet<String>,
    allow_clipboard_read: bool,
    allow_clipboard_write: bool,
    allow_ui_notify: bool,
    allow_exec: BTreeSet<String>,
}

impl HostPolicy {
    /// Create a deny-all policy rooted at a canonicalized workspace directory.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::InvalidInput`] when the root is not an
    /// existing directory.
    pub fn new(workspace_root: impl AsRef<Path>) -> Result<Self, ExtensionError> {
        let root = fs::canonicalize(workspace_root).map_err(|_| ExtensionError::InvalidInput {
            field: "workspace_root",
        })?;
        if !root.is_dir() {
            return Err(ExtensionError::InvalidInput {
                field: "workspace_root",
            });
        }
        Ok(Self {
            workspace_root: root,
            allow_fs_read: false,
            allow_fs_write: false,
            allow_net: BTreeSet::new(),
            allow_clipboard_read: false,
            allow_clipboard_write: false,
            allow_ui_notify: false,
            allow_exec: BTreeSet::new(),
        })
    }

    /// Allow or deny workspace-scoped filesystem reads.
    #[must_use]
    pub fn fs_read(mut self, allow: bool) -> Self {
        self.allow_fs_read = allow;
        self
    }

    /// Allow or deny workspace-scoped filesystem writes.
    #[must_use]
    pub fn fs_write(mut self, allow: bool) -> Self {
        self.allow_fs_write = allow;
        self
    }

    /// Allow connections to one validated hostname.
    #[must_use]
    pub fn net_host(mut self, host: &str) -> Self {
        self.allow_net.insert(host.to_owned());
        self
    }

    /// Allow or deny clipboard reads.
    #[must_use]
    pub fn clipboard_read(mut self, allow: bool) -> Self {
        self.allow_clipboard_read = allow;
        self
    }

    /// Allow or deny clipboard writes.
    #[must_use]
    pub fn clipboard_write(mut self, allow: bool) -> Self {
        self.allow_clipboard_write = allow;
        self
    }

    /// Allow or deny UI notifications.
    #[must_use]
    pub fn ui_notify(mut self, allow: bool) -> Self {
        self.allow_ui_notify = allow;
        self
    }

    /// Allow executing one validated program name (argv-only).
    #[must_use]
    pub fn exec_program(mut self, program: &str) -> Self {
        self.allow_exec.insert(program.to_owned());
        self
    }
}

/// A host call request issued by an extension instance.
#[derive(Clone, PartialEq, Eq)]
pub enum HostRequest {
    /// Read a workspace-relative file.
    FsRead {
        /// Relative path.
        path: String,
    },
    /// Write a workspace-relative file.
    FsWrite {
        /// Relative path.
        path: String,
        /// Content to write.
        content: String,
    },
    /// Open a simulated network request to a host.
    Net {
        /// Destination hostname.
        host: String,
        /// Request payload.
        payload: String,
    },
    /// Read the clipboard (simulated in this milestone).
    ClipboardRead,
    /// Write the clipboard (simulated in this milestone).
    ClipboardWrite {
        /// Text to place on the clipboard.
        text: String,
    },
    /// Show a notification (simulated in this milestone).
    UiNotify {
        /// Message text.
        message: String,
    },
    /// Run a program (simulated, argv-only in this milestone).
    Exec {
        /// Program basename.
        program: String,
        /// Arguments.
        args: Vec<String>,
    },
}

impl fmt::Debug for HostRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FsRead { path } => f.debug_struct("FsRead").field("path", path).finish(),
            Self::FsWrite { path, .. } => f.debug_struct("FsWrite").field("path", path).finish(),
            Self::Net { host, .. } => f.debug_struct("Net").field("host", host).finish(),
            Self::ClipboardRead => f.write_str("ClipboardRead"),
            Self::ClipboardWrite { .. } => f.write_str("ClipboardWrite(<redacted>)"),
            Self::UiNotify { .. } => f.write_str("UiNotify(<redacted>)"),
            Self::Exec { program, args } => f
                .debug_struct("Exec")
                .field("program", program)
                .field("argc", &args.len())
                .finish(),
        }
    }
}

impl HostRequest {
    fn call(&self) -> HostCall {
        match self {
            Self::FsRead { .. } => HostCall::FsRead { path_glob: None },
            Self::FsWrite { .. } => HostCall::FsWrite { path_glob: None },
            Self::Net { host, .. } => HostCall::Net { host: host.clone() },
            Self::ClipboardRead => HostCall::ClipboardRead,
            Self::ClipboardWrite { .. } => HostCall::ClipboardWrite,
            Self::UiNotify { .. } => HostCall::UiNotify,
            Self::Exec { program, .. } => HostCall::Exec {
                program: program.clone(),
            },
        }
    }

    fn validate(&self) -> Result<(), ExtensionError> {
        match self {
            Self::FsRead { path } | Self::FsWrite { path, .. } => validate_relative_path(path)?,
            Self::Net { host, payload } => {
                validate_host_call(&HostCall::Net { host: host.clone() })?;
                if payload.len() > MAX_HOST_FILE_BYTES {
                    return Err(ExtensionError::InvalidInput { field: "payload" });
                }
            }
            Self::ClipboardRead => {}
            Self::ClipboardWrite { text } => {
                if text.len() > MAX_HOST_FILE_BYTES {
                    return Err(ExtensionError::InvalidInput { field: "text" });
                }
            }
            Self::UiNotify { message } => {
                if message.is_empty()
                    || message.len() > 4096
                    || message.chars().any(char::is_control)
                {
                    return Err(ExtensionError::InvalidInput { field: "message" });
                }
            }
            Self::Exec { program, args } => {
                validate_host_call(&HostCall::Exec {
                    program: program.clone(),
                })?;
                if args.len() > MAX_HOST_ARGS
                    || args.iter().any(|arg| {
                        arg.len() > MAX_HOST_ARG_BYTES || arg.chars().any(char::is_control)
                    })
                {
                    return Err(ExtensionError::InvalidInput { field: "args" });
                }
            }
        }
        Ok(())
    }
}

/// Response from a host call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostResponse {
    /// File bytes read from the workspace.
    Bytes(Vec<u8>),
    /// Text response (clipboard read).
    Text(String),
    /// Operation was acknowledged (writes, simulated calls).
    Acknowledged,
}

fn validate_relative_path(path: &str) -> Result<(), ExtensionError> {
    if path.is_empty() || path.len() > 512 || path.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(ExtensionError::InvalidInput { field: "path" });
    }
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        return Err(ExtensionError::PathEscape);
    }
    for component in candidate.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ExtensionError::PathEscape);
            }
        }
    }
    Ok(())
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    glob_match(pattern.as_bytes(), text.as_bytes())
}

fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.starts_with(b"**/") {
        if glob_match(&pattern[3..], text) {
            return true;
        }
        if let Some(index) = text.iter().position(|&byte| byte == b'/') {
            return glob_match(pattern, &text[index + 1..]);
        }
        return false;
    }
    if pattern.starts_with(b"*") {
        return glob_match(&pattern[1..], text)
            || (!text.is_empty() && glob_match(pattern, &text[1..]));
    }
    if pattern.starts_with(b"?") {
        return !text.is_empty() && glob_match(&pattern[1..], &text[1..]);
    }
    match (pattern.first(), text.first()) {
        (None, None) => true,
        (Some(a), Some(b)) if a == b => glob_match(&pattern[1..], &text[1..]),
        _ => false,
    }
}

/// Deterministic mock execution counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MockRuntime {
    steps_used: u64,
    memory_used: u64,
}

impl MockRuntime {
    /// Create a zeroed runtime.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute module bytecode after the 8-byte Wasm header under `limits`.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::StepLimit`], [`ExtensionError::MemoryLimit`]
    /// or [`ExtensionError::MalformedModule`] when execution fails.
    pub fn execute(
        &mut self,
        module: &[u8],
        max_steps: u64,
        max_memory_bytes: u64,
    ) -> Result<(), ExtensionError> {
        self.steps_used = 0;
        self.memory_used = 0;
        if module.len() < WASM_HEADER.len() || module[..WASM_HEADER.len()] != WASM_HEADER {
            return Err(ExtensionError::InvalidModule {
                reason: "module lacks the wasm header",
            });
        }
        let code = &module[WASM_HEADER.len()..];
        let mut index = 0usize;
        while index < code.len() {
            let opcode = code[index];
            index += 1;
            match opcode {
                0x00 => return Ok(()),
                0x01 => {
                    let amount = read_u32(code, &mut index)?;
                    self.steps_used = self.steps_used.saturating_add(u64::from(amount));
                    if self.steps_used > max_steps {
                        return Err(ExtensionError::StepLimit { limit: max_steps });
                    }
                }
                0x02 => {
                    let amount = read_u32(code, &mut index)?;
                    self.memory_used = self.memory_used.saturating_add(u64::from(amount));
                    if self.memory_used > max_memory_bytes {
                        return Err(ExtensionError::MemoryLimit {
                            limit: max_memory_bytes,
                        });
                    }
                }
                _ => return Err(ExtensionError::MalformedModule),
            }
        }
        Ok(())
    }

    /// Steps consumed by the last execution.
    #[must_use]
    pub fn steps_used(&self) -> u64 {
        self.steps_used
    }

    /// Memory bytes consumed by the last execution.
    #[must_use]
    pub fn memory_used(&self) -> u64 {
        self.memory_used
    }
}

fn read_u32(code: &[u8], index: &mut usize) -> Result<u32, ExtensionError> {
    let end = index
        .checked_add(4)
        .ok_or(ExtensionError::MalformedModule)?;
    let bytes = code
        .get(*index..end)
        .ok_or(ExtensionError::MalformedModule)?;
    let array: [u8; 4] = bytes
        .try_into()
        .map_err(|_| ExtensionError::MalformedModule)?;
    *index = end;
    Ok(u32::from_le_bytes(array))
}

/// Lifecycle and activity events recorded by an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// The extension was activated.
    Activated {
        /// Extension id.
        id: String,
        /// Extension version.
        version: Version,
    },
    /// A command was invoked.
    CommandInvoked {
        /// Command id.
        id: String,
    },
    /// A host call was authorized and handled.
    HostCall {
        /// Stable host call label.
        label: &'static str,
    },
    /// The extension was deactivated.
    Deactivated,
    /// The extension was disposed.
    Disposed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstanceState {
    Loaded,
    Active,
    Deactivated,
    Disposed,
}

impl InstanceState {
    const fn label(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Active => "active",
            Self::Deactivated => "deactivated",
            Self::Disposed => "disposed",
        }
    }
}

/// A loaded extension instance with lifecycle tracking and host-call checks.
pub struct ExtensionInstance {
    package: ExtensionPackage,
    policy: HostPolicy,
    runtime: MockRuntime,
    state: InstanceState,
    events: Vec<LifecycleEvent>,
}

impl fmt::Debug for ExtensionInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionInstance")
            .field("id", &self.package.manifest.id)
            .field("version", &self.package.manifest.version)
            .field("state", &self.state.label())
            .field("events", &self.events.len())
            .finish_non_exhaustive()
    }
}

impl ExtensionInstance {
    /// Load a validated package under a host policy.
    #[must_use]
    pub fn load(package: ExtensionPackage, policy: HostPolicy) -> Self {
        Self {
            package,
            policy,
            runtime: MockRuntime::new(),
            state: InstanceState::Loaded,
            events: Vec::new(),
        }
    }

    /// Load a package only if it matches a pinned identity.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::PackageMismatch`] when identity differs.
    pub fn load_pinned(
        package: ExtensionPackage,
        policy: HostPolicy,
        expected: &PackageDigest,
    ) -> Result<Self, ExtensionError> {
        package.verify_identity(expected)?;
        Ok(Self::load(package, policy))
    }

    /// Package identity.
    #[must_use]
    pub fn identity(&self) -> &PackageDigest {
        self.package.identity()
    }

    /// Manifest.
    #[must_use]
    pub fn manifest(&self) -> &ExtensionManifest {
        self.package.manifest()
    }

    /// Lifecycle state label.
    #[must_use]
    pub fn state(&self) -> &'static str {
        self.state.label()
    }

    /// Recorded lifecycle events in order.
    #[must_use]
    pub fn events(&self) -> &[LifecycleEvent] {
        &self.events
    }

    /// Runtime counters from the last execution.
    #[must_use]
    pub fn runtime(&self) -> MockRuntime {
        self.runtime
    }

    /// Run the activation hook and enter the active state.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::InvalidState`] unless loaded, or runtime
    /// limits/malformed module errors.
    pub fn activate(&mut self) -> Result<(), ExtensionError> {
        if self.state != InstanceState::Loaded {
            return Err(ExtensionError::InvalidState {
                state: self.state.label(),
            });
        }
        self.run_module()?;
        self.state = InstanceState::Active;
        self.events.push(LifecycleEvent::Activated {
            id: self.package.manifest.id.clone(),
            version: self.package.manifest.version,
        });
        Ok(())
    }

    /// Invoke a declared command while active.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::InvalidState`], [`ExtensionError::UnknownCommand`]
    /// or runtime errors.
    pub fn invoke_command(&mut self, command_id: &str) -> Result<(), ExtensionError> {
        if self.state != InstanceState::Active {
            return Err(ExtensionError::InvalidState {
                state: self.state.label(),
            });
        }
        if !self
            .package
            .manifest
            .commands
            .iter()
            .any(|command| command.id == command_id)
        {
            return Err(ExtensionError::UnknownCommand);
        }
        self.run_module()?;
        self.events.push(LifecycleEvent::CommandInvoked {
            id: command_id.to_owned(),
        });
        Ok(())
    }

    /// Run the deactivation hook.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::InvalidState`] unless active, or runtime
    /// errors.
    pub fn deactivate(&mut self) -> Result<(), ExtensionError> {
        if self.state != InstanceState::Active {
            return Err(ExtensionError::InvalidState {
                state: self.state.label(),
            });
        }
        self.run_module()?;
        self.state = InstanceState::Deactivated;
        self.events.push(LifecycleEvent::Deactivated);
        Ok(())
    }

    /// Dispose the instance. Disposal is always permitted once loaded.
    ///
    /// # Errors
    ///
    /// Returns [`ExtensionError::InvalidState`] when already disposed.
    pub fn dispose(&mut self) -> Result<(), ExtensionError> {
        if self.state == InstanceState::Disposed {
            return Err(ExtensionError::InvalidState {
                state: self.state.label(),
            });
        }
        self.state = InstanceState::Disposed;
        self.events.push(LifecycleEvent::Disposed);
        Ok(())
    }

    /// Perform a host call. The manifest declaration and the host policy must
    /// both allow it; otherwise the call fails closed before any side effect.
    ///
    /// # Errors
    ///
    /// Returns authorization, validation, path and I/O errors.
    pub fn host_call(&mut self, request: HostRequest) -> Result<HostResponse, ExtensionError> {
        if self.state != InstanceState::Active {
            return Err(ExtensionError::InvalidState {
                state: self.state.label(),
            });
        }
        request.validate()?;
        if !self.declared(&request) {
            return Err(ExtensionError::UndeclaredHostCall);
        }
        let response = self.authorize_and_handle(&request)?;
        self.events.push(LifecycleEvent::HostCall {
            label: request.call().label(),
        });
        Ok(response)
    }

    fn run_module(&mut self) -> Result<(), ExtensionError> {
        let limits = self.package.manifest.limits;
        let module = self.package.module.clone();
        self.runtime
            .execute(&module, limits.max_exec_steps, limits.max_memory_bytes)
    }

    fn declared(&self, request: &HostRequest) -> bool {
        let permissions = &self.package.manifest.permissions;
        match request {
            HostRequest::FsRead { path } => permissions.iter().any(|call| match call {
                HostCall::FsRead { path_glob } => path_glob
                    .as_deref()
                    .map_or(true, |glob| glob_matches(glob, path)),
                _ => false,
            }),
            HostRequest::FsWrite { path, .. } => permissions.iter().any(|call| match call {
                HostCall::FsWrite { path_glob } => path_glob
                    .as_deref()
                    .map_or(true, |glob| glob_matches(glob, path)),
                _ => false,
            }),
            HostRequest::Net { host, .. } => permissions
                .iter()
                .any(|call| matches!(call, HostCall::Net { host: allowed } if allowed == host)),
            HostRequest::ClipboardRead => permissions.contains(&HostCall::ClipboardRead),
            HostRequest::ClipboardWrite { .. } => permissions.contains(&HostCall::ClipboardWrite),
            HostRequest::UiNotify { .. } => permissions.contains(&HostCall::UiNotify),
            HostRequest::Exec { program, .. } => permissions.iter().any(
                |call| matches!(call, HostCall::Exec { program: allowed } if allowed == program),
            ),
        }
    }

    fn authorize_and_handle(&self, request: &HostRequest) -> Result<HostResponse, ExtensionError> {
        match request {
            HostRequest::FsRead { path } => {
                if !self.policy.allow_fs_read {
                    return Err(ExtensionError::PolicyDenied { call: "fs_read" });
                }
                let resolved = resolve_existing(&self.policy.workspace_root, path)?;
                let metadata =
                    fs::symlink_metadata(&resolved).map_err(|_| ExtensionError::NotFound)?;
                if metadata.file_type().is_symlink() {
                    return Err(ExtensionError::PathEscape);
                }
                if !metadata.is_file() {
                    return Err(ExtensionError::NotFound);
                }
                if metadata.len() > MAX_HOST_FILE_BYTES as u64 {
                    return Err(ExtensionError::InvalidInput { field: "file" });
                }
                let bytes = fs::read(&resolved).map_err(|_| ExtensionError::Io)?;
                if bytes.len() > MAX_HOST_FILE_BYTES {
                    return Err(ExtensionError::InvalidInput { field: "file" });
                }
                Ok(HostResponse::Bytes(bytes))
            }
            HostRequest::FsWrite { path, content } => {
                if !self.policy.allow_fs_write {
                    return Err(ExtensionError::PolicyDenied { call: "fs_write" });
                }
                if content.len() > MAX_HOST_FILE_BYTES {
                    return Err(ExtensionError::InvalidInput { field: "content" });
                }
                let resolved = resolve_for_write(&self.policy.workspace_root, path)?;
                fs::write(&resolved, content.as_bytes()).map_err(|_| ExtensionError::Io)?;
                Ok(HostResponse::Acknowledged)
            }
            HostRequest::Net { host, .. } => {
                if !self.policy.allow_net.contains(host) {
                    return Err(ExtensionError::PolicyDenied { call: "net" });
                }
                Ok(HostResponse::Acknowledged)
            }
            HostRequest::ClipboardRead => {
                if !self.policy.allow_clipboard_read {
                    return Err(ExtensionError::PolicyDenied {
                        call: "clipboard_read",
                    });
                }
                Ok(HostResponse::Text(String::new()))
            }
            HostRequest::ClipboardWrite { .. } => {
                if !self.policy.allow_clipboard_write {
                    return Err(ExtensionError::PolicyDenied {
                        call: "clipboard_write",
                    });
                }
                Ok(HostResponse::Acknowledged)
            }
            HostRequest::UiNotify { .. } => {
                if !self.policy.allow_ui_notify {
                    return Err(ExtensionError::PolicyDenied { call: "ui_notify" });
                }
                Ok(HostResponse::Acknowledged)
            }
            HostRequest::Exec { program, .. } => {
                if !self.policy.allow_exec.contains(program) {
                    return Err(ExtensionError::PolicyDenied { call: "exec" });
                }
                Ok(HostResponse::Acknowledged)
            }
        }
    }
}

fn resolve_existing(root: &Path, relative_path: &str) -> Result<PathBuf, ExtensionError> {
    validate_relative_path(relative_path)?;
    let joined = root.join(relative_path);
    let canonical = fs::canonicalize(&joined).map_err(|_| ExtensionError::NotFound)?;
    if !canonical.starts_with(root) {
        return Err(ExtensionError::PathEscape);
    }
    Ok(canonical)
}

fn resolve_for_write(root: &Path, relative_path: &str) -> Result<PathBuf, ExtensionError> {
    validate_relative_path(relative_path)?;
    let path = Path::new(relative_path);
    let file_name = path
        .file_name()
        .ok_or(ExtensionError::InvalidInput { field: "path" })?;
    let parent_rel = path.parent().unwrap_or_else(|| Path::new(""));
    let parent = if parent_rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        let joined = root.join(parent_rel);
        let canonical = fs::canonicalize(&joined).map_err(|_| ExtensionError::NotFound)?;
        if !canonical.starts_with(root) {
            return Err(ExtensionError::PathEscape);
        }
        if !canonical.is_dir() {
            return Err(ExtensionError::NotFound);
        }
        canonical
    };
    let target = parent.join(file_name);
    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(ExtensionError::PathEscape);
            }
            let canonical = fs::canonicalize(&target).map_err(|_| ExtensionError::Io)?;
            if !canonical.starts_with(root) {
                return Err(ExtensionError::PathEscape);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ExtensionError::Io),
    }
    Ok(target)
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() != 64 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(32);
    for pair in bytes.chunks_exact(2) {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        output.push((high << 4) | low);
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}
