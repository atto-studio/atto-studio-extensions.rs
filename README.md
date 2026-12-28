# atto-studio-extensions.rs

Extension SDK and isolation for [Atto Studio](https://github.com/atto-studio).

> Status: local hardened scaffold of the extension manifest, permission and lifecycle model, with a deterministic mock runtime. Nothing is published; Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.

## Implementation status

- Versioned extension manifests with strict ids, versions, entry paths, host-call declarations, command/language contributions and resource limits.
- Package identity is SHA-256 over manifest and module bytes.
- Declared host calls are requests only; execution requires both a manifest declaration and an explicit `HostPolicy` grant; workspace filesystem access is confined to the canonical policy root.
- Deterministic `MockRuntime` models Wasm header checks, memory/step caps and lifecycle ordering; workspace file calls are policy-checked.

## Build and test

Use a current stable Rust toolchain (verified with rustc/cargo 1.98.0):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Verification record

- Date: 2026-12-20
- Platform: macOS 26.6.2 arm64 (Apple Silicon)
- Toolchain: rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05)
- Implementation revision: `26620deb353eb72edc99ad6a3070517a756fe5fa` (this README status update is the following documentation-only commit)
- Source audit: no `LICENSE` file added (licensing pending); `#![forbid(unsafe_code)]`; crate lints deny `clippy::all` and `missing_docs`; shell-interpolation greps clean; production source outside test modules has no `unwrap`/`expect`; the source grep counts 2 matches, all inside inline `#[cfg(test)]` test code.
- Evidence labels: `VERIFIED` = command executed locally with the stated outcome; `FAILED` = executed and failed (none at final verification); `NOT_EXECUTED` = not run or not available.

| Check | Outcome |
| --- | --- |
| Formatting: `cargo fmt --all -- --check` | VERIFIED (pass) |
| Lints: `cargo clippy --all-targets --all-features -- -D warnings` | VERIFIED (pass) |
| Tests: `cargo test --all-targets --all-features` | VERIFIED (12 (3 manifest/version tests in the library target plus 9 in `tests/extensions.rs`) passed, 0 failed) |
| GitHub Actions CI on `ubuntu-latest` | VERIFIED (run 50699884413 passed for revision `b117a9b40933b68ce794fe8609b7404e086780fd`) |
| Windows builds/tests | NOT_EXECUTED (no Windows runner configured) |

## Known limitations and non-claims

- Real WebAssembly execution is not implemented; the runtime is a deterministic mock interpreter, not a Wasm engine.
- No extension marketplace, signing registry or desktop extension UI integration is included.
- Linux CI passed on GitHub Actions; Windows execution is NOT_EXECUTED.


## Scope and ownership

Owns extension contracts; registry distributes packages.

## Planned capabilities

- Versioned manifests, editor commands and language contributions.
- Wasm isolation and lifecycle hooks.

## Security and correctness requirements

Deny undeclared host calls; cap memory and execution; validate package identity before loading. Fail closed on invalid input or missing authorization. Record actionable errors without secrets.

## Initial acceptance criteria

Load fixture extension; reject incompatible manifests and unauthorized filesystem access. Record exact source revisions, commands, platform and actual outcomes; distinguish VERIFIED, FAILED and NOT_EXECUTED.

## Dependencies and integration

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs)
- [Harness](https://github.com/atto-studio/atto-harness.rs)
- [Agent runtime](https://github.com/atto-studio/atto-agent.rs)
- [Internal protocol](https://github.com/atto-studio/atto-studio-protocol.rs)
- [Atto language and tooling](https://github.com/atto-lang): canonical syntax and upstream compiler services.

Links identify integration boundaries, not released dependencies. Pin compatible revisions once interfaces exist.

## Roadmap

1. Define architecture, interfaces and threat model.
2. Create minimal buildable scaffolding and deterministic fixtures.
3. Implement acceptance criteria and negative tests.
4. Qualify applicable macOS, Linux and Windows targets, including ARM64 and x86-64, before claiming support.

## Contributing and licensing

Use focused pull requests with reproducible evidence. Do not commit secrets or private source. Report suspected vulnerabilities privately to maintainers rather than publishing exploit details. License selection and a dedicated disclosure channel remain pending; public visibility is not a license grant.
