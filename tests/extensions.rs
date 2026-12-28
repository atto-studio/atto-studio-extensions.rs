//! Integration tests for extension manifests, package identity, isolation and
//! lifecycle.

use atto_studio_extensions::{
    ApiVersion, ExtensionError, ExtensionInstance, ExtensionPackage, HostPolicy, HostRequest,
    HostResponse, LifecycleEvent, MockRuntime, PackageDigest, Version, WASM_HEADER,
};
use serde_json::{json, Value};
use std::path::PathBuf;

fn api() -> ApiVersion {
    ApiVersion::parse("1.0").expect("api")
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-ext-{tag}-{}-{}",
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

fn package_from(manifest: &Value, module_bytes: &[u8]) -> Result<ExtensionPackage, ExtensionError> {
    let bytes = serde_json::to_vec(manifest).expect("manifest json");
    ExtensionPackage::from_parts(&bytes, module_bytes, api())
}

fn make_instance(manifest: &Value, module_bytes: &[u8], policy: HostPolicy) -> ExtensionInstance {
    let package = package_from(manifest, module_bytes).expect("package");
    ExtensionInstance::load(package, policy)
}

fn ok_module() -> Vec<u8> {
    let mut instr = work(100);
    instr.extend(alloc(4096));
    instr.push(0x00);
    module(&instr)
}

#[test]
fn fixture_extension_loads_with_stable_identity() {
    let manifest_bytes =
        std::fs::read(fixture_path("extension-demo/manifest.json")).expect("manifest");
    let module_bytes =
        std::fs::read(fixture_path("extension-demo/extension.wasm")).expect("module");
    let package =
        ExtensionPackage::from_parts(&manifest_bytes, &module_bytes, api()).expect("package");
    assert_eq!(package.manifest().id, "atto.demo");
    assert_eq!(package.manifest().version, Version::new(0, 1, 0));
    assert_eq!(package.manifest().commands.len(), 1);
    assert_eq!(package.manifest().commands[0].id, "demo.hello");
    assert_eq!(package.manifest().languages[0].id, "atto");
    assert_eq!(package.manifest().languages[0].extensions, vec![".atto"]);
    let digest = package.identity().to_hex();
    assert_eq!(digest.len(), 64);
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(PackageDigest::from_hex(&digest)
        .expect("parse")
        .matches(package.identity()));
    assert!(PackageDigest::from_hex("zz").is_err());

    // Deterministic identity for identical inputs and distinct for a change.
    let again = ExtensionPackage::from_parts(&manifest_bytes, &module_bytes, api()).expect("again");
    assert!(again.identity().matches(package.identity()));
    let mut changed_module = module_bytes.clone();
    changed_module.push(0x00);
    let changed =
        ExtensionPackage::from_parts(&manifest_bytes, &changed_module, api()).expect("changed");
    assert!(!changed.identity().matches(package.identity()));

    // The incompatible fixture manifest is rejected when parsed against 1.0.
    let incompatible =
        std::fs::read(fixture_path("extension-incompatible/manifest.json")).expect("manifest");
    let error = ExtensionPackage::from_parts(&incompatible, &module_bytes, api()).expect_err("api");
    assert_eq!(error.code(), "manifest_incompatible_api");

    // A changed manifest alters identity too.
    let mut changed_manifest = manifest_bytes.clone();
    changed_manifest.extend_from_slice(b"\n");
    let changed = ExtensionPackage::from_parts(&changed_manifest, &module_bytes, api())
        .expect("changed manifest");
    assert!(!changed.identity().matches(package.identity()));
}

#[test]
fn pinned_identity_is_required_to_load() {
    let manifest = base_manifest(vec![]);
    let package = package_from(&manifest, &ok_module()).expect("package");
    let pin = package.identity().clone();
    let root = temp_dir("pin");
    let policy = HostPolicy::new(&root).expect("policy");
    let pinned = ExtensionInstance::load_pinned(package, policy, &pin).expect("load pinned");
    assert!(pinned.identity().matches(&pin));

    let other = package_from(&manifest, &module(&[0x00])).expect("other");
    let wrong = PackageDigest::from_hex(&"0".repeat(64)).expect("digest");
    let error =
        ExtensionInstance::load_pinned(other, HostPolicy::new(&root).expect("policy"), &wrong)
            .expect_err("mismatch");
    assert_eq!(error, ExtensionError::PackageMismatch);
    assert_eq!(error.code(), "package_mismatch");
}

#[test]
fn manifest_validation_rejects_incompatible_and_malformed_manifests() {
    let good_module = ok_module();
    let host = api();
    let cases: Vec<(Value, &str)> = vec![
        (
            {
                let mut value = base_manifest(vec![]);
                value["schema_version"] = json!(2);
                value
            },
            "manifest_unsupported_schema",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["api_version"] = json!("2.0");
                value
            },
            "manifest_incompatible_api",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["api_version"] = json!("1.5");
                value
            },
            "manifest_incompatible_api",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["id"] = json!("AttO.test");
                value
            },
            "manifest_invalid_id",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["version"] = json!("1.2");
                value
            },
            "manifest_malformed",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["entry"] = json!("../escape.wasm");
                value
            },
            "manifest_invalid_entry",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["entry"] = json!("extension.txt");
                value
            },
            "manifest_invalid_entry",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["unknown_field"] = json!(true);
                value
            },
            "manifest_malformed",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["permissions"] = json!([{ "kind": "fs_read", "path_glob": "../*" }]);
                value
            },
            "manifest_invalid_permission",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["permissions"] = json!([{ "kind": "net", "host": "https://example.com" }]);
                value
            },
            "manifest_invalid_permission",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["permissions"] = json!([{ "kind": "exec", "program": "../sh" }]);
                value
            },
            "manifest_invalid_permission",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["limits"]["max_memory_bytes"] = json!(1024);
                value
            },
            "manifest_invalid_limits",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["limits"]["max_exec_steps"] = json!(100_000_001);
                value
            },
            "manifest_invalid_limits",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["commands"] = json!([
                    { "id": "dup", "title": "One" },
                    { "id": "dup", "title": "Two" }
                ]);
                value
            },
            "manifest_duplicate_command",
        ),
        (
            {
                let mut value = base_manifest(vec![]);
                value["languages"] = json!([{ "id": "atto", "extensions": ["atto"] }]);
                value
            },
            "manifest_invalid_language",
        ),
    ];
    for (manifest, expected) in cases {
        let bytes = serde_json::to_vec(&manifest).expect("json");
        let error = ExtensionPackage::from_parts(&bytes, &good_module, host).expect_err("invalid");
        assert_eq!(error.code(), expected);
    }
    // Malformed JSON and oversized manifests fail before parsing.
    assert_eq!(
        ExtensionPackage::from_parts(b"{not json", &good_module, host)
            .expect_err("malformed")
            .code(),
        "manifest_malformed"
    );
    let huge = vec![b' '; atto_studio_extensions::MAX_MANIFEST_BYTES + 1];
    assert_eq!(
        ExtensionPackage::from_parts(&huge, &good_module, host)
            .expect_err("oversized")
            .code(),
        "manifest_too_large"
    );
    // Too many permissions.
    let mut value = base_manifest(vec![]);
    value["permissions"] = json!((0..=atto_studio_extensions::MAX_PERMISSIONS)
        .map(|_| json!({ "kind": "clipboard_read" }))
        .collect::<Vec<_>>());
    assert_eq!(
        package_from(&value, &good_module)
            .expect_err("permissions")
            .code(),
        "manifest_too_many_permissions"
    );
}

#[test]
fn invalid_modules_are_rejected_before_loading() {
    let manifest = base_manifest(vec![]);
    let host = api();
    let bytes = serde_json::to_vec(&manifest).expect("json");
    assert_eq!(
        ExtensionPackage::from_parts(&bytes, &[], host)
            .expect_err("empty")
            .code(),
        "invalid_module"
    );
    assert_eq!(
        ExtensionPackage::from_parts(&bytes, b"not wasm at all", host)
            .expect_err("header")
            .code(),
        "invalid_module"
    );
    let mut oversized = WASM_HEADER.to_vec();
    oversized.resize(atto_studio_extensions::MAX_MODULE_BYTES + 1, 0);
    assert_eq!(
        ExtensionPackage::from_parts(&bytes, &oversized, host)
            .expect_err("oversized")
            .code(),
        "invalid_module"
    );
}

#[test]
fn runtime_enforces_memory_and_step_limits() {
    let root = temp_dir("limits");
    let mut memory_manifest = base_manifest(vec![]);
    memory_manifest["limits"]["max_memory_bytes"] = json!(1024 * 1024);
    let mut instance = make_instance(
        &memory_manifest,
        &module(&alloc(2 * 1024 * 1024)),
        HostPolicy::new(&root).expect("policy"),
    );
    let error = instance.activate().expect_err("memory");
    assert_eq!(error, ExtensionError::MemoryLimit { limit: 1024 * 1024 });
    assert_eq!(error.code(), "memory_limit");
    assert_eq!(instance.state(), "loaded");

    let mut step_manifest = base_manifest(vec![]);
    step_manifest["limits"]["max_exec_steps"] = json!(1000);
    let mut instance = make_instance(
        &step_manifest,
        &module(&work(1001)),
        HostPolicy::new(&root).expect("policy"),
    );
    let error = instance.activate().expect_err("steps");
    assert_eq!(error, ExtensionError::StepLimit { limit: 1000 });
    assert_eq!(error.code(), "step_limit");
    assert_eq!(instance.state(), "loaded");

    // Malformed bytecode and truncated operands fail closed.
    let mut instance = make_instance(
        &base_manifest(vec![]),
        &module(&[0x7f]),
        HostPolicy::new(&root).expect("policy"),
    );
    assert_eq!(
        instance.activate().expect_err("opcode").code(),
        "malformed_module"
    );
    let mut instance = make_instance(
        &base_manifest(vec![]),
        &module(&[0x01, 0x02]),
        HostPolicy::new(&root).expect("policy"),
    );
    assert_eq!(
        instance.activate().expect_err("operand").code(),
        "malformed_module"
    );

    // The mock runtime reports counters from a successful run.
    let mut runtime = MockRuntime::new();
    runtime
        .execute(&ok_module(), 10_000, 1024 * 1024)
        .expect("ok");
    assert_eq!(runtime.steps_used(), 100);
    assert_eq!(runtime.memory_used(), 4096);
    assert_eq!(
        runtime
            .execute(&module(&alloc(2048)), 10_000, 1024)
            .expect_err("limit")
            .code(),
        "memory_limit"
    );
}

#[test]
fn lifecycle_hooks_run_in_order_and_gate_operations() {
    let root = temp_dir("lifecycle");
    let manifest = base_manifest(vec![json!({ "kind": "ui_notify" })]);
    let policy = HostPolicy::new(&root).expect("policy").ui_notify(true);
    let mut instance = make_instance(&manifest, &ok_module(), policy);
    assert_eq!(instance.state(), "loaded");
    assert_eq!(
        instance
            .invoke_command("test.run")
            .expect_err("not active")
            .code(),
        "invalid_state"
    );
    assert_eq!(
        instance
            .host_call(HostRequest::UiNotify {
                message: "hello".into()
            })
            .expect_err("not active")
            .code(),
        "invalid_state"
    );

    instance.activate().expect("activate");
    assert_eq!(instance.state(), "active");
    assert_eq!(
        instance.activate().expect_err("double activate").code(),
        "invalid_state"
    );
    instance.invoke_command("test.run").expect("command");
    assert_eq!(
        instance
            .invoke_command("missing")
            .expect_err("unknown")
            .code(),
        "unknown_command"
    );
    let response = instance
        .host_call(HostRequest::UiNotify {
            message: "saved".into(),
        })
        .expect("notify");
    assert_eq!(response, HostResponse::Acknowledged);
    assert_eq!(
        instance
            .host_call(HostRequest::ClipboardRead)
            .expect_err("undeclared")
            .code(),
        "undeclared_host_call"
    );
    assert_eq!(instance.runtime().steps_used(), 100);

    instance.deactivate().expect("deactivate");
    assert_eq!(instance.state(), "deactivated");
    assert_eq!(
        instance.deactivate().expect_err("double deactivate").code(),
        "invalid_state"
    );
    assert_eq!(
        instance
            .invoke_command("test.run")
            .expect_err("inactive")
            .code(),
        "invalid_state"
    );
    assert_eq!(
        instance.activate().expect_err("reactivate").code(),
        "invalid_state"
    );
    instance.dispose().expect("dispose");
    assert_eq!(instance.state(), "disposed");
    assert_eq!(
        instance.dispose().expect_err("double dispose").code(),
        "invalid_state"
    );

    let events = instance.events();
    let parsed: Vec<String> = events
        .iter()
        .map(|event| match event {
            LifecycleEvent::Activated { id, version } => format!("activated:{id}@{version}"),
            LifecycleEvent::CommandInvoked { id } => format!("command:{id}"),
            LifecycleEvent::HostCall { label } => format!("host:{label}"),
            LifecycleEvent::Deactivated => "deactivated".to_owned(),
            LifecycleEvent::Disposed => "disposed".to_owned(),
        })
        .collect();
    assert_eq!(
        parsed,
        vec![
            "activated:atto.test@0.1.0",
            "command:test.run",
            "host:ui_notify",
            "deactivated",
            "disposed"
        ]
    );
}

#[test]
fn workspace_filesystem_access_is_declared_and_confined() {
    let root = temp_dir("fs");
    let outside = temp_dir("fs-outside");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("secret")).expect("secret dir");
    std::fs::create_dir_all(root.join("out")).expect("out dir");
    std::fs::write(
        root.join("src/main.atto"),
        b"pub fnc main(): int { return 1; }",
    )
    .expect("write");
    std::fs::write(root.join("secret/private.txt"), b"private-data").expect("write");
    std::fs::write(outside.join("outside.txt"), b"outside-data").expect("write");

    let manifest = base_manifest(vec![
        json!({ "kind": "fs_read", "path_glob": "**/*.atto" }),
        json!({ "kind": "fs_write", "path_glob": "out/*" }),
    ]);
    let policy = HostPolicy::new(&root)
        .expect("policy")
        .fs_read(true)
        .fs_write(true);
    let mut instance = make_instance(&manifest, &ok_module(), policy);
    instance.activate().expect("activate");

    // Allowed read inside the declared glob.
    let response = instance
        .host_call(HostRequest::FsRead {
            path: "src/main.atto".into(),
        })
        .expect("read");
    assert_eq!(
        response,
        HostResponse::Bytes(b"pub fnc main(): int { return 1; }".to_vec())
    );

    // Outside the declared glob: undeclared, not even attempted.
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead {
                path: "secret/private.txt".into(),
            })
            .expect_err("glob")
            .code(),
        "undeclared_host_call"
    );
    // Declaration allows out/*, policy is set, write succeeds.
    let response = instance
        .host_call(HostRequest::FsWrite {
            path: "out/result.txt".into(),
            content: "written".into(),
        })
        .expect("write");
    assert_eq!(response, HostResponse::Acknowledged);
    assert_eq!(
        std::fs::read(root.join("out/result.txt")).expect("read back"),
        b"written"
    );
    // Another path outside the glob is denied.
    assert_eq!(
        instance
            .host_call(HostRequest::FsWrite {
                path: "src/main.atto".into(),
                content: "overwrite".into(),
            })
            .expect_err("glob")
            .code(),
        "undeclared_host_call"
    );
    assert_eq!(
        std::fs::read(root.join("src/main.atto")).expect("unchanged"),
        b"pub fnc main(): int { return 1; }"
    );
    // Traversal is rejected even if the declaration is broad.
    let broad = base_manifest(vec![
        json!({ "kind": "fs_read" }),
        json!({ "kind": "fs_write" }),
    ]);
    let policy = HostPolicy::new(&root)
        .expect("policy")
        .fs_read(true)
        .fs_write(true);
    let mut broad_instance = make_instance(&broad, &ok_module(), policy);
    broad_instance.activate().expect("activate broad");
    for bad in ["../outside.txt", "src/../../outside.txt", "/etc/passwd"] {
        assert_eq!(
            broad_instance
                .host_call(HostRequest::FsRead { path: bad.into() })
                .expect_err("escape")
                .code(),
            "path_escape"
        );
    }
    assert_eq!(
        broad_instance
            .host_call(HostRequest::FsWrite {
                path: "../escape.txt".into(),
                content: "no".into(),
            })
            .expect_err("escape")
            .code(),
        "path_escape"
    );
    assert!(!root.parent().expect("parent").join("escape.txt").exists());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("outside.txt"), root.join("link.txt"))
            .expect("symlink");

        assert_eq!(
            broad_instance
                .host_call(HostRequest::FsRead {
                    path: "link.txt".into()
                })
                .expect_err("symlink")
                .code(),
            "path_escape"
        );
        assert_eq!(
            broad_instance
                .host_call(HostRequest::FsWrite {
                    path: "link.txt".into(),
                    content: "overwrite".into()
                })
                .expect_err("symlink")
                .code(),
            "path_escape"
        );
        assert_eq!(
            std::fs::read(outside.join("outside.txt")).expect("outside"),
            b"outside-data"
        );
    }
}

#[test]
fn declared_calls_still_require_host_policy() {
    let root = temp_dir("policy");
    std::fs::create_dir_all(root.join("src")).expect("dir");
    std::fs::write(root.join("src/main.atto"), b"hello").expect("write");
    let manifest = base_manifest(vec![
        json!({ "kind": "fs_read" }),
        json!({ "kind": "fs_write" }),
        json!({ "kind": "net", "host": "api.example.com" }),
        json!({ "kind": "clipboard_read" }),
        json!({ "kind": "clipboard_write" }),
        json!({ "kind": "ui_notify" }),
        json!({ "kind": "exec", "program": "git" }),
    ]);
    let deny_all = HostPolicy::new(&root).expect("policy");
    let mut instance = make_instance(&manifest, &ok_module(), deny_all);
    instance.activate().expect("activate");
    let denied_requests = vec![
        HostRequest::FsRead {
            path: "src/main.atto".into(),
        },
        HostRequest::FsWrite {
            path: "src/out.txt".into(),
            content: "x".into(),
        },
        HostRequest::Net {
            host: "api.example.com".into(),
            payload: "x".into(),
        },
        HostRequest::ClipboardRead,
        HostRequest::ClipboardWrite { text: "x".into() },
        HostRequest::UiNotify {
            message: "hi".into(),
        },
        HostRequest::Exec {
            program: "git".into(),
            args: vec!["status".into()],
        },
    ];
    for request in denied_requests {
        let code = request.call_label_for_test();
        assert_eq!(
            instance.host_call(request).expect_err("denied").code(),
            "policy_denied",
            "expected {code} to be policy denied"
        );
    }
    assert!(!root.join("src/out.txt").exists());

    // Granting the policy enables each declared call.
    let allow_all = HostPolicy::new(&root)
        .expect("policy")
        .fs_read(true)
        .fs_write(true)
        .net_host("api.example.com")
        .clipboard_read(true)
        .clipboard_write(true)
        .ui_notify(true)
        .exec_program("git");
    let mut instance = make_instance(&manifest, &ok_module(), allow_all);
    instance.activate().expect("activate");
    assert_eq!(
        instance
            .host_call(HostRequest::FsRead {
                path: "src/main.atto".into()
            })
            .expect("read"),
        HostResponse::Bytes(b"hello".to_vec())
    );
    assert_eq!(
        instance
            .host_call(HostRequest::ClipboardRead)
            .expect("clipboard"),
        HostResponse::Text(String::new())
    );
    assert_eq!(
        instance
            .host_call(HostRequest::UiNotify {
                message: "shown".into()
            })
            .expect("notify"),
        HostResponse::Acknowledged
    );
    assert_eq!(
        instance
            .host_call(HostRequest::Exec {
                program: "git".into(),
                args: vec!["status".into()],
            })
            .expect("exec"),
        HostResponse::Acknowledged
    );
    // A different network host is not declared.
    assert_eq!(
        instance
            .host_call(HostRequest::Net {
                host: "evil.example.com".into(),
                payload: "x".into(),
            })
            .expect_err("other host")
            .code(),
        "undeclared_host_call"
    );
    // Bad arguments and oversized messages fail validation.
    assert_eq!(
        instance
            .host_call(HostRequest::UiNotify {
                message: "bad\nmessage".into()
            })
            .expect_err("control")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        instance
            .host_call(HostRequest::Exec {
                program: "git".into(),
                args: vec!["x".to_owned(); 33],
            })
            .expect_err("args")
            .code(),
        "invalid_input"
    );
}

trait HostRequestTestExt {
    fn call_label_for_test(&self) -> &'static str;
}

impl HostRequestTestExt for HostRequest {
    fn call_label_for_test(&self) -> &'static str {
        match self {
            Self::FsRead { .. } => "fs_read",
            Self::FsWrite { .. } => "fs_write",
            Self::Net { .. } => "net",
            Self::ClipboardRead => "clipboard_read",
            Self::ClipboardWrite { .. } => "clipboard_write",
            Self::UiNotify { .. } => "ui_notify",
            Self::Exec { .. } => "exec",
        }
    }
}

#[test]
fn request_debug_and_errors_do_not_leak_payloads() {
    let request = HostRequest::FsWrite {
        path: "out/secret.txt".into(),
        content: "top-secret-content".into(),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("top-secret-content"));
    let clipboard = HostRequest::ClipboardWrite {
        text: "clipboard-secret".into(),
    };
    assert!(!format!("{clipboard:?}").contains("clipboard-secret"));
    let notify = HostRequest::UiNotify {
        message: "notify-secret".into(),
    };
    assert!(!format!("{notify:?}").contains("notify-secret"));
    let error = ExtensionError::PolicyDenied { call: "fs_write" };
    assert!(!error.to_string().contains("secret"));
    assert_eq!(error.code(), "policy_denied");
    assert_eq!(
        ExtensionError::UnknownCommand.to_string(),
        "unknown command"
    );
}
