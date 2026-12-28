//! Additive contract tests: version/API overflow, manifest defaults and
//! exact size/count limits, host-call declaration validation, digest hex
//! case handling, mock-runtime exact-limit and reset behaviour, policy
//! construction errors, dispose-from-loaded, host-call size/arg boundaries,
//! and `?` glob matching — none of which are covered by `tests/extensions.rs`.

use atto_studio_extensions::manifest::{
    parse_manifest, validate_host_call, CommandContribution, HostCall, LanguageContribution,
    Limits, MAX_ARGS_SCHEMA_BYTES, MAX_COMMANDS, MAX_LANGUAGES, MAX_LANGUAGE_EXTENSIONS,
    MAX_MANIFEST_BYTES, MAX_MEMORY_BYTES, MAX_PERMISSIONS, MIN_EXEC_STEPS, MIN_MEMORY_BYTES,
};
use atto_studio_extensions::runtime::{
    ExtensionError, ExtensionInstance, ExtensionPackage, HostPolicy, HostRequest, HostResponse,
    LifecycleEvent, MockRuntime, PackageDigest, MAX_HOST_ARGS, MAX_HOST_ARG_BYTES,
    MAX_HOST_FILE_BYTES, MAX_MODULE_BYTES, WASM_HEADER,
};
use atto_studio_extensions::{ApiVersion, Version, VersionError};
use serde_json::{json, Value};
use std::path::PathBuf;

fn api() -> ApiVersion {
    ApiVersion::parse("1.0").expect("api")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-ext-additive-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::canonicalize(&dir).expect("canonical")
}

fn base_manifest(permissions: Vec<Value>) -> Value {
    json!({
        "schema_version": 1,
        "id": "atto.test",
        "version": "0.1.0",
        "api_version": "1.0",
        "entry": "extension.wasm",
        "permissions": permissions,
        "commands": [{ "id": "test.run", "title": "Run test" }],
        "languages": [{ "id": "atto", "extensions": [".atto"] }],
        "limits": { "max_memory_bytes": 1048576, "max_exec_steps": 10000 }
    })
}

fn module(instructions: &[u8]) -> Vec<u8> {
    let mut bytes = WASM_HEADER.to_vec();
    bytes.extend_from_slice(instructions);
    bytes
}

fn work(steps: u32) -> Vec<u8> {
    let mut out = vec![0x01];
    out.extend_from_slice(&steps.to_le_bytes());
    out
}

fn alloc(bytes: u32) -> Vec<u8> {
    let mut out = vec![0x02];
    out.extend_from_slice(&bytes.to_le_bytes());
    out
}

fn ok_module() -> Vec<u8> {
    let mut instr = work(100);
    instr.extend(alloc(4096));
    instr.push(0x00);
    module(&instr)
}

fn package_from(manifest: &Value, module_bytes: &[u8]) -> Result<ExtensionPackage, ExtensionError> {
    let bytes = serde_json::to_vec(manifest).expect("manifest json");
    ExtensionPackage::from_parts(&bytes, module_bytes, api())
}

fn make_instance(manifest: &Value, module_bytes: &[u8], policy: HostPolicy) -> ExtensionInstance {
    let package = package_from(manifest, module_bytes).expect("package");
    ExtensionInstance::load(package, policy)
}

fn parse_code(manifest: &Value) -> &'static str {
    let bytes = serde_json::to_vec(manifest).expect("json");
    parse_manifest(&bytes, api()).expect_err("invalid").code()
}

#[test]
fn version_and_api_overflow_and_compatibility_edges() {
    assert_eq!(
        Version::parse("4294967295.4294967295.4294967295").expect("max"),
        Version::new(u32::MAX, u32::MAX, u32::MAX)
    );
    assert_eq!(
        Version::parse("4294967296.0.0"),
        Err(VersionError::Overflow)
    );
    assert_eq!(Version::parse("1..2"), Err(VersionError::Format));
    assert_eq!(Version::parse("1.2."), Err(VersionError::Format));
    assert_eq!(Version::parse("01.2.3"), Err(VersionError::LeadingZero));
    assert_eq!(Version::parse("1.2.3 "), Err(VersionError::NonNumeric));
    assert_eq!(Version::parse("1.2.3.4"), Err(VersionError::Format));
    assert_eq!(Version::parse(""), Err(VersionError::Format));
    assert_eq!(
        Version::parse("4294967295.4294967295.4294967295")
            .expect("max")
            .to_string(),
        "4294967295.4294967295.4294967295"
    );
    assert!(Version::new(1, 0, 0) < Version::new(1, 0, 1));

    // ApiVersion components are u16: 65535 ok, 65536 overflows.
    assert_eq!(
        ApiVersion::parse("65535.65535").expect("max"),
        ApiVersion::new(u16::MAX, u16::MAX)
    );
    assert_eq!(ApiVersion::parse("65536.0"), Err(VersionError::Overflow));
    assert_eq!(ApiVersion::parse("0.65536"), Err(VersionError::Overflow));
    assert_eq!(ApiVersion::parse("1"), Err(VersionError::Format));
    assert_eq!(ApiVersion::parse("1.0.0"), Err(VersionError::Format));
    assert_eq!(ApiVersion::parse("01.0"), Err(VersionError::LeadingZero));
    assert_eq!(ApiVersion::parse("1.x"), Err(VersionError::NonNumeric));
    assert_eq!(ApiVersion::parse("1.0").expect("api").to_string(), "1.0");

    let host = ApiVersion::new(1, 4);
    assert!(ApiVersion::new(1, 4).is_compatible_with(host));
    assert!(ApiVersion::new(0, 99).is_compatible_with(ApiVersion::new(0, 99)));
    assert!(!ApiVersion::new(0, 100).is_compatible_with(ApiVersion::new(0, 99)));
    assert!(!ApiVersion::new(2, 0).is_compatible_with(ApiVersion::new(1, 99)));
}

#[test]
fn manifest_defaults_and_exact_size_boundary() {
    // Minimal manifest: permissions/commands/languages/limits all default.
    let minimal = json!({
        "schema_version": 1,
        "id": "atto.min",
        "version": "1.2.3",
        "api_version": "1.0",
        "entry": "ext.wasm"
    });
    let parsed =
        parse_manifest(&serde_json::to_vec(&minimal).expect("json"), api()).expect("minimal");
    assert!(parsed.permissions.is_empty());
    assert!(parsed.commands.is_empty());
    assert!(parsed.languages.is_empty());
    assert_eq!(parsed.limits.max_memory_bytes, 64 * 1024 * 1024);
    assert_eq!(parsed.limits.max_exec_steps, 10_000_000);
    assert_eq!(Limits::default(), parsed.limits);

    // Exactly MAX_MANIFEST_BYTES (trailing whitespace) parses; +1 is TooLarge.
    let base = serde_json::to_vec(&base_manifest(vec![])).expect("json");
    assert!(base.len() < MAX_MANIFEST_BYTES);
    let mut padded = base.clone();
    padded.resize(MAX_MANIFEST_BYTES, b' ');
    assert!(parse_manifest(&padded, api()).is_ok());
    let mut over = padded.clone();
    over.push(b' ');
    assert_eq!(
        parse_manifest(&over, api()).expect_err("oversized").code(),
        "manifest_too_large"
    );
}

#[test]
fn manifest_limits_and_count_boundaries() {
    // Memory / step limits: inclusive bounds ok, one outside rejected.
    for (memory, steps, ok) in [
        (MIN_MEMORY_BYTES, MIN_EXEC_STEPS, true),
        (MAX_MEMORY_BYTES, 100_000_000, true),
        (MIN_MEMORY_BYTES - 1, MIN_EXEC_STEPS, false),
        (MAX_MEMORY_BYTES + 1, MIN_EXEC_STEPS, false),
        (MIN_MEMORY_BYTES, MIN_EXEC_STEPS - 1, false),
        (MIN_MEMORY_BYTES, 100_000_001, false),
    ] {
        let mut value = base_manifest(vec![]);
        value["limits"]["max_memory_bytes"] = json!(memory);
        value["limits"]["max_exec_steps"] = json!(steps);
        if ok {
            assert!(
                parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok(),
                "{memory}/{steps}"
            );
        } else {
            assert_eq!(
                parse_code(&value),
                "manifest_invalid_limits",
                "{memory}/{steps}"
            );
        }
    }

    // Commands: 64 ok, 65 too many.
    let mut value = base_manifest(vec![]);
    value["commands"] = json!((0..MAX_COMMANDS)
        .map(|i| json!({ "id": format!("cmd.{i}"), "title": "T" }))
        .collect::<Vec<_>>());
    assert!(parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok());
    value["commands"] = json!((0..=MAX_COMMANDS)
        .map(|i| json!({ "id": format!("cmd.{i}"), "title": "T" }))
        .collect::<Vec<_>>());
    assert_eq!(parse_code(&value), "manifest_too_many_commands");

    // Languages: 32 ok, 33 too many; duplicate language id is invalid.
    let mut value = base_manifest(vec![]);
    value["languages"] = json!((0..MAX_LANGUAGES)
        .map(|i| json!({ "id": format!("lang-{i}"), "extensions": [".x"] }))
        .collect::<Vec<_>>());
    assert!(parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok());
    value["languages"] = json!((0..=MAX_LANGUAGES)
        .map(|i| json!({ "id": format!("lang-{i}"), "extensions": [".x"] }))
        .collect::<Vec<_>>());
    assert_eq!(parse_code(&value), "manifest_too_many_languages");
    let mut dup = base_manifest(vec![]);
    dup["languages"] = json!([
        { "id": "atto", "extensions": [".atto"] },
        { "id": "atto", "extensions": [".at"] }
    ]);
    assert_eq!(parse_code(&dup), "manifest_invalid_language");

    // Language extensions: 32 ok, 33 rejected; duplicates rejected.
    let mut value = base_manifest(vec![]);
    value["languages"] = json!([{ "id": "atto", "extensions": (0..MAX_LANGUAGE_EXTENSIONS).map(|i| format!(".e{i}")).collect::<Vec<_>>() }]);
    assert!(parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok());
    value["languages"] = json!([{ "id": "atto", "extensions": (0..=MAX_LANGUAGE_EXTENSIONS).map(|i| format!(".e{i}")).collect::<Vec<_>>() }]);
    assert_eq!(parse_code(&value), "manifest_invalid_language");
    let mut dup_ext = base_manifest(vec![]);
    dup_ext["languages"] = json!([{ "id": "atto", "extensions": [".atto", ".atto"] }]);
    assert_eq!(parse_code(&dup_ext), "manifest_invalid_language");

    // Permissions at exactly MAX_PERMISSIONS is ok.
    let mut value = base_manifest(vec![]);
    value["permissions"] = json!((0..MAX_PERMISSIONS)
        .map(|_| json!({ "kind": "clipboard_read" }))
        .collect::<Vec<_>>());
    assert!(parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok());

    // Command args_schema must be an object within MAX_ARGS_SCHEMA_BYTES.
    let mut bad_schema = base_manifest(vec![]);
    bad_schema["commands"] = json!([{ "id": "c", "title": "T", "args_schema": [1, 2] }]);
    assert_eq!(parse_code(&bad_schema), "manifest_invalid_command");
    let mut big_schema = base_manifest(vec![]);
    big_schema["commands"] = json!([{ "id": "c", "title": "T", "args_schema": { "pad": "x".repeat(MAX_ARGS_SCHEMA_BYTES) } }]);
    assert_eq!(parse_code(&big_schema), "manifest_invalid_command");
}

#[test]
fn manifest_id_and_entry_boundaries() {
    // Id segments: 32 chars ok, 33 rejected; total >65 rejected; wrong arity rejected.
    let mut value = base_manifest(vec![]);
    value["id"] = json!(format!("{}.{}", "a".repeat(32), "b".repeat(32)));
    assert!(parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok());
    value["id"] = json!(format!("{}.{}", "a".repeat(33), "b"));
    assert_eq!(parse_code(&value), "manifest_invalid_id");
    value["id"] = json!(format!("{}.{}", "a".repeat(32), "b".repeat(33)));
    assert_eq!(parse_code(&value), "manifest_invalid_id");
    for bad in ["onlyone", "a.b.c", ".name", "name.", "a..b", "a_b.c", "A.b"] {
        let mut v = base_manifest(vec![]);
        v["id"] = json!(bad);
        assert_eq!(parse_code(&v), "manifest_invalid_id", "{bad:?}");
    }
    // Entry: exactly 256 bytes ok, 257 rejected; bare ".wasm" rejected.
    let mut value = base_manifest(vec![]);
    value["entry"] = json!(format!("{}.wasm", "a".repeat(251)));
    assert!(parse_manifest(&serde_json::to_vec(&value).expect("json"), api()).is_ok());
    value["entry"] = json!(format!("{}.wasm", "a".repeat(252)));
    assert_eq!(parse_code(&value), "manifest_invalid_entry");
    for bad in [
        ".wasm",
        "dir/.wasm",
        "a.wasm/",
        "/abs.wasm",
        "a\\b.wasm",
        "a:b.wasm",
        "a.wasm\n",
    ] {
        let mut v = base_manifest(vec![]);
        v["entry"] = json!(bad);
        assert_eq!(parse_code(&v), "manifest_invalid_entry", "{bad:?}");
    }
}

#[test]
fn validate_host_call_boundaries() {
    assert!(validate_host_call(&HostCall::FsRead {
        path_glob: Some("src/?.atto".to_owned())
    })
    .is_ok());
    assert!(validate_host_call(&HostCall::FsWrite {
        path_glob: Some("**/*.atto".to_owned())
    })
    .is_ok());
    assert!(validate_host_call(&HostCall::FsRead { path_glob: None }).is_ok());
    for bad in ["", "/abs", "../x", "a//b", "a/./b", "a\\b", "a:b", "a b"] {
        assert_eq!(
            validate_host_call(&HostCall::FsRead {
                path_glob: Some(bad.to_owned())
            })
            .expect_err("glob")
            .code(),
            "manifest_invalid_permission",
            "{bad:?}"
        );
    }
    // Hostname labels: 63 ok, 64 rejected; trailing dot / leading hyphen rejected.
    assert!(validate_host_call(&HostCall::Net {
        host: format!("{}.example.com", "a".repeat(63))
    })
    .is_ok());
    assert!(validate_host_call(&HostCall::Net {
        host: format!("{}.example.com", "a".repeat(64))
    })
    .is_err());
    for bad in [
        "example.com.",
        "-bad.example.com",
        "bad-.example.com",
        "EXAMPLE.com",
        "a..b",
        "",
    ] {
        assert!(
            validate_host_call(&HostCall::Net {
                host: bad.to_owned()
            })
            .is_err(),
            "{bad:?}"
        );
    }
    // Program: 64 ok, 65 rejected; leading dot / separator rejected.
    assert!(validate_host_call(&HostCall::Exec {
        program: "a".repeat(64)
    })
    .is_ok());
    assert!(validate_host_call(&HostCall::Exec {
        program: "a".repeat(65)
    })
    .is_err());
    for bad in [".hidden", "a/b", "a\\b", "", "a b"] {
        assert!(
            validate_host_call(&HostCall::Exec {
                program: bad.to_owned()
            })
            .is_err(),
            "{bad:?}"
        );
    }
    assert_eq!(HostCall::FsRead { path_glob: None }.label(), "fs_read");
    assert_eq!(
        HostCall::Exec {
            program: "git".to_owned()
        }
        .label(),
        "exec"
    );
}

#[test]
fn package_digest_hex_case_and_length() {
    let digest = PackageDigest::from_hex(&"ab".repeat(32)).expect("lower");
    assert_eq!(digest.to_hex(), "ab".repeat(32));
    // Uppercase and mixed case are accepted (unlike other hex decoders).
    assert!(PackageDigest::from_hex(&"AB".repeat(32))
        .expect("upper")
        .matches(&digest));
    assert!(PackageDigest::from_hex(&"aB".repeat(32))
        .expect("mixed")
        .matches(&digest));
    assert!(PackageDigest::from_hex(&"ab".repeat(31)).is_err());
    assert!(PackageDigest::from_hex(&"ab".repeat(33)).is_err());
    assert!(PackageDigest::from_hex(&"gg".repeat(32)).is_err());
    assert!(PackageDigest::from_hex("").is_err());
    assert_eq!(
        PackageDigest::from_hex("zz").expect_err("bad").code(),
        "invalid_input"
    );
    // Module exactly at MAX_MODULE_BYTES (header + halt padding) is accepted.
    let manifest = base_manifest(vec![]);
    let bytes = serde_json::to_vec(&manifest).expect("json");
    let mut exact = WASM_HEADER.to_vec();
    exact.resize(MAX_MODULE_BYTES, 0x00);
    assert!(ExtensionPackage::from_parts(&bytes, &exact, api()).is_ok());
}

#[test]
fn mock_runtime_exact_limits_reset_and_halt() {
    let mut runtime = MockRuntime::new();
    // Exactly at both caps succeeds; one over fails.
    runtime
        .execute(&module(&work(1000)), 1000, 1024)
        .expect("exact steps");
    assert_eq!(runtime.steps_used(), 1000);
    assert_eq!(runtime.memory_used(), 0);
    assert_eq!(
        runtime
            .execute(&module(&work(1001)), 1000, 1024)
            .expect_err("over")
            .code(),
        "step_limit"
    );
    runtime
        .execute(&module(&alloc(1024)), 1000, 1024)
        .expect("exact memory");
    assert_eq!(runtime.memory_used(), 1024);
    assert_eq!(
        runtime
            .execute(&module(&alloc(1025)), 1000, 1024)
            .expect_err("over")
            .code(),
        "memory_limit"
    );
    // Cumulative work across instructions counts against the cap.
    let mut cumulative = work(600);
    cumulative.extend(work(401));
    assert_eq!(
        runtime
            .execute(&module(&cumulative), 1000, 1024)
            .expect_err("cumulative")
            .code(),
        "step_limit"
    );
    // A second execute resets counters (no accumulation across runs).
    runtime
        .execute(&ok_module(), 10_000, 1024 * 1024)
        .expect("ok");
    assert_eq!(runtime.steps_used(), 100);
    assert_eq!(runtime.memory_used(), 4096);
    runtime
        .execute(&module(&[0x00]), 10_000, 1024 * 1024)
        .expect("halt only");
    assert_eq!(runtime.steps_used(), 0);
    assert_eq!(runtime.memory_used(), 0);
    // Header-only module (no instructions) succeeds; halt ignores trailing bytes.
    runtime.execute(&WASM_HEADER, 0, 0).expect("header only");
    runtime
        .execute(&module(&[0x00, 0x7f]), 0, 0)
        .expect("halt first");
    // Truncated alloc operand is malformed; bad header is invalid_module.
    assert_eq!(
        runtime
            .execute(&module(&[0x02, 0x01]), 10, 10)
            .expect_err("truncated")
            .code(),
        "malformed_module"
    );
    assert_eq!(
        runtime.execute(b"nope", 10, 10).expect_err("header").code(),
        "invalid_module"
    );
}

#[test]
fn host_policy_construction_and_dispose_from_loaded() {
    assert_eq!(
        HostPolicy::new("/definitely/not/a/real/dir-atto-additive")
            .expect_err("missing")
            .code(),
        "invalid_input"
    );
    let root = temp_dir("policy-file");
    let file = root.join("file.txt");
    std::fs::write(&file, b"x").expect("write");
    assert_eq!(
        HostPolicy::new(&file).expect_err("file").code(),
        "invalid_input"
    );
    // Dispose is permitted directly from loaded, without activation.
    let mut instance = make_instance(
        &base_manifest(vec![]),
        &ok_module(),
        HostPolicy::new(&root).expect("policy"),
    );
    assert_eq!(instance.state(), "loaded");
    instance.dispose().expect("dispose from loaded");
    assert_eq!(instance.state(), "disposed");
    assert_eq!(instance.events(), &[LifecycleEvent::Disposed]);
    // Dispose from active also works and records both events.
    let mut instance = make_instance(
        &base_manifest(vec![]),
        &ok_module(),
        HostPolicy::new(&root).expect("policy"),
    );
    instance.activate().expect("activate");
    instance.dispose().expect("dispose from active");
    assert_eq!(instance.events().len(), 2);
    assert!(matches!(instance.events()[1], LifecycleEvent::Disposed));
}

#[test]
fn host_call_size_arg_and_not_found_boundaries() {
    let root = temp_dir("host-bounds");
    std::fs::create_dir_all(root.join("src")).expect("src");
    std::fs::write(root.join("src/main.atto"), b"hello").expect("write");
    let manifest = base_manifest(vec![
        json!({ "kind": "fs_read" }),
        json!({ "kind": "fs_write" }),
        json!({ "kind": "net", "host": "api.example.com" }),
        json!({ "kind": "clipboard_write" }),
        json!({ "kind": "ui_notify" }),
        json!({ "kind": "exec", "program": "git" }),
    ]);
    let policy = HostPolicy::new(&root)
        .expect("policy")
        .fs_read(true)
        .fs_write(true)
        .net_host("api.example.com")
        .clipboard_write(true)
        .ui_notify(true)
        .exec_program("git");
    let mut instance = make_instance(&manifest, &ok_module(), policy);
    instance.activate().expect("activate");

    // Missing file and directory reads are NotFound, not Io.
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead {
                path: "src/missing.atto".into()
            })
            .expect_err("missing")
            .code(),
        "not_found"
    );
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead { path: "src".into() })
            .expect_err("dir")
            .code(),
        "not_found"
    );
    // Write into a missing parent is NotFound.
    assert_eq!(
        instance
            .host_call(HostRequest::FsWrite {
                path: "no-dir/out.txt".into(),
                content: "x".into()
            })
            .expect_err("parent")
            .code(),
        "not_found"
    );
    // Oversized write content is InvalidInput; exactly MAX_HOST_FILE_BYTES is ok.
    assert_eq!(
        instance
            .host_call(HostRequest::FsWrite {
                path: "big.txt".into(),
                content: "x".repeat(MAX_HOST_FILE_BYTES + 1)
            })
            .expect_err("oversized")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        instance.host_call(HostRequest::FsWrite {
            path: "big.txt".into(),
            content: "x".repeat(MAX_HOST_FILE_BYTES)
        }),
        Ok(HostResponse::Acknowledged)
    );
    // Net payload at the cap is ok; one byte over is InvalidInput.
    assert!(instance
        .host_call(HostRequest::Net {
            host: "api.example.com".into(),
            payload: "x".repeat(MAX_HOST_FILE_BYTES)
        })
        .is_ok());
    assert_eq!(
        instance
            .host_call(HostRequest::Net {
                host: "api.example.com".into(),
                payload: "x".repeat(MAX_HOST_FILE_BYTES + 1)
            })
            .expect_err("payload")
            .code(),
        "invalid_input"
    );
    // ClipboardWrite oversized is InvalidInput.
    assert_eq!(
        instance
            .host_call(HostRequest::ClipboardWrite {
                text: "x".repeat(MAX_HOST_FILE_BYTES + 1)
            })
            .expect_err("clipboard")
            .code(),
        "invalid_input"
    );
    // UiNotify: exactly 4096 ok, 4097 and empty rejected.
    assert!(instance
        .host_call(HostRequest::UiNotify {
            message: "x".repeat(4096)
        })
        .is_ok());
    assert_eq!(
        instance
            .host_call(HostRequest::UiNotify {
                message: "x".repeat(4097)
            })
            .expect_err("long")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        instance
            .host_call(HostRequest::UiNotify {
                message: String::new()
            })
            .expect_err("empty")
            .code(),
        "invalid_input"
    );
    // Exec: exactly MAX_HOST_ARGS args and MAX_HOST_ARG_BYTES arg ok; one over rejected.
    assert!(instance
        .host_call(HostRequest::Exec {
            program: "git".into(),
            args: vec!["x".to_owned(); MAX_HOST_ARGS]
        })
        .is_ok());
    assert!(instance
        .host_call(HostRequest::Exec {
            program: "git".into(),
            args: vec!["x".repeat(MAX_HOST_ARG_BYTES)]
        })
        .is_ok());
    assert_eq!(
        instance
            .host_call(HostRequest::Exec {
                program: "git".into(),
                args: vec!["x".repeat(MAX_HOST_ARG_BYTES + 1)]
            })
            .expect_err("arg bytes")
            .code(),
        "invalid_input"
    );
}

#[test]
fn glob_question_mark_matches_exactly_one_character() {
    let root = temp_dir("glob-q");
    std::fs::create_dir_all(root.join("src")).expect("src");
    std::fs::write(root.join("src/a.atto"), b"one").expect("write");
    std::fs::write(root.join("src/ab.atto"), b"two").expect("write");
    let manifest = base_manifest(vec![
        json!({ "kind": "fs_read", "path_glob": "src/?.atto" }),
    ]);
    let policy = HostPolicy::new(&root).expect("policy").fs_read(true);
    let mut instance = make_instance(&manifest, &ok_module(), policy);
    instance.activate().expect("activate");
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead {
                path: "src/a.atto".into()
            })
            .expect("one char"),
        HostResponse::Bytes(b"one".to_vec())
    );
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead {
                path: "src/ab.atto".into()
            })
            .expect_err("two chars")
            .code(),
        "undeclared_host_call"
    );
    // `*` matches across directory separators in this glob implementation.
    let manifest = base_manifest(vec![
        json!({ "kind": "fs_read", "path_glob": "src/*.atto" }),
    ]);
    let mut instance = make_instance(
        &manifest,
        &ok_module(),
        HostPolicy::new(&root).expect("policy").fs_read(true),
    );
    instance.activate().expect("activate");
    std::fs::create_dir_all(root.join("src/sub")).expect("sub");
    std::fs::write(root.join("src/sub/deep.atto"), b"deep").expect("write");
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead {
                path: "src/sub/deep.atto".into()
            })
            .expect("star"),
        HostResponse::Bytes(b"deep".to_vec())
    );
    // Command/language contribution structs are constructible via public API.
    let _ = CommandContribution {
        id: "x".to_owned(),
        title: "X".to_owned(),
        args_schema: None,
    };
    let _ = LanguageContribution {
        id: "atto".to_owned(),
        extensions: vec![".atto".to_owned()],
    };
    let _ = Limits {
        max_memory_bytes: MIN_MEMORY_BYTES,
        max_exec_steps: MIN_EXEC_STEPS,
    };
}
