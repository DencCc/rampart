<img src="assets/logo.svg" width="120" height="120" alt="Rampart logo">

# Rampart

A single-binary Rust tool for hardening compiled software against reverse
engineering, credential leaks, and casual tampering. It runs two ways: as a
CLI (`rampart build`) and as an MCP server (`rampart mcp`) that an AI coding
agent can call directly while it builds a project.

## What it does

Four MCP tools, each backed by real logic, not stubs:

| Tool | What it actually does |
|---|---|
| `analyze_attack_surface` | Walks a source tree and flags hardcoded API keys, license checks, crypto key material, and other sensitive patterns, using regexes plus Shannon entropy on the matched value. |
| `inject_protection_markers` | For Rust files: parses the file with `syn`, inserts a `shield_runtime::checkpoint()` call at the top of each named function, and generates a `shield_runtime.rs` module with XOR string encryption keyed off a static byte array. For other languages: returns a code snippet to add by hand; it does not touch the file. |
| `build_hardened` | Detects the project's language and runs the matching real toolchain (`cargo`, `cmake`, `nuitka`, `javascript-obfuscator`, `dotnet`, `strip`). Reports which steps actually ran, succeeded, or were skipped for a missing tool — it never reports success it didn't verify. |
| `audit_binary` | Reads the built artifact and reports overall and block-level entropy, extracted ASCII/UTF-16LE strings matched against known secret patterns (AWS, Stripe, Slack, Bearer, PEM headers) and a high-entropy heuristic, and the ELF/PE/Mach-O symbol table via `goblin`. |

## Modes

```
rampart build --target <path> --level <1-3>   # direct CLI use
rampart mcp                                    # MCP server over stdio
rampart init-skill [--path <dir>]              # writes SKILL.md + .mcp.json
```

The MCP server speaks newline-delimited JSON-RPC 2.0 on stdin/stdout; all
logging goes to stderr, so stdout carries only protocol messages.

## Language support

| Language | `build_hardened` status |
|---|---|
| Rust | Full: `cargo build --release` + `strip`. Verified end to end. |
| Python | Full: compiles to a native executable with Nuitka (`--standalone`). Verified end to end — produced a working `.exe` from a sample script. |
| JavaScript / TypeScript | Full: obfuscates with `javascript-obfuscator` (control-flow flattening, string array, dead code injection). Prefers a locally installed binary; falls back to `npx --yes` with an explicit warning if it has to fetch the package. Verified end to end. |
| .NET / C# | Full: `dotnet publish -c Release`. Verified end to end. |
| C / C++ | Builds with CMake if a `CMakeLists.txt` exists, then strips. No CMake project, no build. |
| Unity (C#) | Reports IL2CPP as unavailable; it needs the Unity Editor GUI, which this tool doesn't drive. Not tested — no Unity install on the build machine. |

`analyze_attack_surface` and `audit_binary` aren't language-specific: the
first works on any text source tree, the second on any ELF/PE/Mach-O binary.

## Why `inject_protection_markers` has no anti-debug code

The first design included debugger/ptrace detection and a scheme to pad an
LLM's context with decoy branches. Both were dropped. A detection-and-react
hook is a single branch — patch it out and it's gone, as the crack test
below shows for the license check itself. The string-encryption layer works
differently: sensitive strings are XOR-encrypted with a key derived
(FNV-1a, counter-based) from a static 32-byte seed. Patch any byte of that
seed and every string encrypted with the old key decrypts to garbage —
there's no single branch to bypass. `checkpoint()`, the function injected
at the top of marked functions, is a permanent no-op that returns `true`;
it marks a function as "protected" and gives a later integration point,
nothing more.

## Security model

An automated review of the first commit flagged three findings. Here's how
each was handled:

1. **`build_hardened` runs `cargo`/`cmake`/`dotnet`/`nuitka` on `target`.**
   This is a local CLI/MCP tool, not a network service: whoever calls it
   already has shell access to the same machine and could run those
   commands directly. No privilege boundary is crossed. It should never run
   against a target an untrusted third party supplied to a hosted service —
   that's outside its design.
2. **`npx --yes javascript-obfuscator` and Nuitka's
   `--assume-yes-for-downloads` fetch and run code without confirmation.**
   Fixed for the JS path: `build_js_ts` now prefers an already-installed
   `javascript-obfuscator` binary (no network call) and only falls back to
   `npx --yes` when that's missing, adding an explicit warning to the
   report when it does. Left as is for Nuitka: `--assume-yes-for-downloads`
   fetches Nuitka's own pinned, checksum-verified compiler, not an
   arbitrary registry package — a materially different risk, and one
   already noted under Known limitations.
3. **`inject_protection_markers`'s file writes aren't scoped to a project
   root.** Checked: the writes already touch only the directory holding the
   single file the caller passed, under two fixed names
   (`shield_runtime.rs`, `main.rs`/`lib.rs`) — there's no path beyond that.
   Documented as a comment on `ensure_runtime_module` in
   `src/markers/inject.rs`.

## Red team findings

A deliberately vulnerable sample app (a hardcoded Stripe-style API key, a
plaintext license check, a plaintext "premium" message) was run through all
four tools, then attacked. Three real bugs turned up and were fixed:

1. `analyze_attack_surface` missed typed constant declarations —
   `const API_KEY: &str = "sk_live_...";` broke the regex's assumption that
   the quoted value follows `:`/`=` directly. Fixed by adding an optional
   type-annotation group to the relevant patterns.
2. `build_hardened` reported success from a stale binary left over in
   `target/release` even when the current compile failed. Fixed in
   `build_rust` and `build_c_cpp`: a failed compile step now skips the
   strip step and returns no artifact, instead of silently reusing an old
   one.
3. `audit_binary` missed secrets whose value doesn't contain a keyword like
   "secret" or "api_key" — a plaintext Stripe key sat untouched in the
   binary and went unreported. Fixed by adding known service-key patterns
   (AWS, Stripe, Slack, Bearer, PEM headers) and a high-entropy fallback
   check, with pattern matches ranked ahead of the high-entropy guesses so
   the latter can't crowd out a confirmed hit under the report's cap.

Then came an actual crack attempt. The stripped release binary was
disassembled with `objdump`; the `je` instruction gating the license
comparison was found and flipped to an unconditional `jmp` with a one-byte
patch. Result: any 14-character string now passes the license check, and
`checkpoint()` — a permanent no-op by design — did nothing to stop it. This
confirms the known limitation above rather than finding a new hole. A
second patch, flipping one byte of the `KEY_SEED` array, left the license
check untouched (it doesn't depend on encryption) but turned the decrypted
"premium" message into garbage, which is exactly what the string-encryption
design claims will happen.

## Known limitations

* `analyze_attack_surface` is regex-based, not AST-based: it produces false
  positives and false negatives, and its findings need a human or agent to
  review them.
* `audit_binary`'s PE `likely_stripped` check relies on
  `pe.exports.is_empty() && !debug_data`. Most EXEs have no export table
  anyway, so this mostly reduces to "is there a CodeView debug directory" —
  which GNU/MinGW builds with embedded DWARF data can lack even when the
  binary still carries real symbols (observed during testing on this
  project's own debug build).
* `inject_protection_markers` only auto-injects into `.rs` files. For
  C/C++, Python, JS/TS, and C#, it returns a snippet to add by hand and
  doesn't touch the file.
* OLLVM/Hikari, IL2CPP/ConfuserEx, and VMProtect/Themida aren't installed
  on the build machine, so `build_hardened` never actually invokes them —
  it reports them as unavailable rather than faking success.
* Bytenode/QuickJS embedding and Electron ASAR encryption aren't automated.

## Building from source

Requires a Rust toolchain. On Windows without the MSVC linker, the GNU
target works fine with MinGW-w64:

```
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup default stable-x86_64-pc-windows-gnu
cargo build --release
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
