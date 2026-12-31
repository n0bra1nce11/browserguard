# Architecture

```
 popup      dashboard ─────── engine worker (Rust/WASM: files, rules, graph)
   │            │
   │            ├──────────── IndexedDB (lists, changes, findings, reviews,
   │ messages   │                        policies, file results, gaps)
   └──────── background ───── engine (Rust/WASM: comparison, rules)
                │
             adapter ──────── browser API (management, alarms, notifications)
```

| Part | Folder | Task |
|---|---|---|
| Engine | `crates/bg-engine` | All parsing, rules, policies, comparison and graph logic. No unsafe code, no browser access. |
| WASM facade | `crates/bg-wasm` | One JSON function and one step-by-step package session. |
| Adapter | `src/platform` | The only code that calls browser functions. It describes what each browser can and cannot report. |
| Background | `src/background` | Collects lists, monitors after consent, records gaps. It can stop at any time, so nothing important lives only in memory. |
| Store | `src/store` | Versioned database, transactions, retention and validated backups. |
| Reports | `src/reports` | Redaction first, then formats. |
| Interface | `src/ui` | React. Text from extensions and files is only ever shown as text. |

## Trust boundaries

- **Browser to adapter.** Extension names and descriptions come from other authors. They are cleaned of control characters and limited in length.
- **File to worker.** Untrusted bytes stay in the worker. Only a checked, size-limited result comes back.
- **Page to background.** Only the two pages of the extension can send messages, in exact, documented shapes. Other extensions and websites get no answer.
- **Backup, policy and assessment to store.** Strict schemas reject unknown fields. A restore replaces everything in one transaction or changes nothing.

Refreshes in the background and in the dashboard share one lock, so two writers never compare against the same list. The content security policy allows only packaged scripts, styles and WebAssembly.

## Build

`scripts/manifest.mjs` holds both manifests and the list of allowed permissions. `scripts/verify-dist.mjs` checks the built files, and `scripts/package.mjs` checks them again after packing.
