# Additive notes — extensions

Branch: `additive-tests-docs-2026-12-20` (from `main`).

## What was added

- `tests/additive_contracts.rs` — 10 new public-API-only tests (12 → 22 total
  passing under `cargo test --all-targets --all-features`):
  - `version_and_api_overflow_and_compatibility_edges` — `u32`/`u16` overflow,
    empty components, leading zeros, `ApiVersion` compatibility at equal
    minor.
  - `manifest_defaults_and_exact_size_boundary` — omitted
    permissions/commands/languages/limits default correctly; manifest at
    exactly `MAX_MANIFEST_BYTES` parses, one byte over is `manifest_too_large`.
  - `manifest_limits_and_count_boundaries` — memory/step limits at inclusive
    bounds, command/language/language-extension counts at and beyond caps,
    duplicate language ids/extensions, `args_schema` object/size rules.
  - `manifest_id_and_entry_boundaries` — id segment/total length and arity,
    entry at exactly 256 bytes, bare `.wasm` rejection.
  - `validate_host_call_boundaries` — glob, hostname label (63/64) and
    program (64/65) validation via the public `validate_host_call`.
  - `package_digest_hex_case_and_length` — `PackageDigest::from_hex` accepts
    uppercase/mixed case, rejects wrong lengths; module at exactly
    `MAX_MODULE_BYTES` accepted.
  - `mock_runtime_exact_limits_reset_and_halt` — exact step/memory caps,
    cumulative work, counter reset between runs, halt ignoring trailing
    bytes, truncated operand.
  - `host_policy_construction_and_dispose_from_loaded` — `HostPolicy::new`
    rejects missing roots and files; dispose permitted directly from
    `loaded` and from `active`.
  - `host_call_size_arg_and_not_found_boundaries` — `NotFound` for missing
    files/directories/missing parents, `MAX_HOST_FILE_BYTES` write/net/
    clipboard bounds, `UiNotify` 4096-byte bound, `MAX_HOST_ARGS` /
    `MAX_HOST_ARG_BYTES` exec bounds.
  - `glob_question_mark_matches_exactly_one_character` — `?` matches exactly
    one character; `*` spans directory separators.

No existing file was modified; only the new test file was added. No
dependencies were added and no Python was used.

## `.atto` fixture

Skipped: this crate has no `.atto` fixtures (its fixtures are extension
manifests and mock Wasm modules under `fixtures/`), so there is no existing
Atto syntax to extend. The eval crate carries the additive `.atto` fixture
instead.

## Remaining gaps

- **Windows: NOT_EXECUTED.** Path confinement, symlink handling and
  `HostPolicy` canonicalisation are tested on Unix only; no Windows host was
  available to execute the suite there.
- **Licensing pending.** Manifests carry no license field and package
  identity does not attest licensing.
- **`publish = false`.** The crate is not published to crates.io.
- **Mock runtime only.** `MockRuntime` executes a small deterministic
  instruction stream; real WebAssembly execution is not implemented.

## Future work

1. Execute the suite on a Windows host to close the NOT_EXECUTED gap,
   especially for path confinement and symlink escape handling.
2. Replace (or wrap) `MockRuntime` with a real Wasm engine behind the same
   lifecycle/host-call contract, keeping the step/memory caps.
3. Add a license field to the manifest schema (with a compatibility story
   for schema version 1) once licensing requirements are settled.
