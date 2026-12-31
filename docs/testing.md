# Testing

| Layer | What it checks | Command |
|---|---|---|
| Rust | Archive, manifest, page and script reading, rules, policies, comparison, graph | `cargo test --workspace --locked` |
| Unit | Storage, migration, backup, monitoring, messages, reports, manifests, release files | `npm test` |
| Real browsers | The built extension in Chromium and Firefox | `npm run test:e2e` |
| Fuzzing | The four entry points for untrusted input | `cargo +nightly fuzz run <target>` |
| Package | Permissions, security policy, forbidden functions, addresses, file list | `npm run verify:dist` |

Unit tests use the real WebAssembly engine and an in-memory IndexedDB. Only the browser's extension functions are replaced there. A result from such a test is never called a browser test.

## Real browser suites

Each run starts a real browser with a new temporary profile, loads the built extension and deletes the profile afterwards. Clicks and keys are the browser's own trusted input. The browser's permission question is answered in the browser, not skipped.

- **foundation**: starting state, security policy, refused messages, WebAssembly in both contexts.
- **workflow**: permission refused, granted and taken back, list, analysis, comparison, graph, findings, policy, reports, backup, deletion, restore, popup. It also runs axe-core in every section, in both themes, and checks the layout at phone width.
- **interface**: focus, links, dates, editors and container tabs.
- **lifecycle**: the background service is stopped, the browser is closed, and events or gaps are found afterwards.
- **hostile**: names, manifests, archives and scripts that try to inject, exhaust or confuse.

The test extensions in `tests/fixtures/extensions` are synthetic and harmless.

## Fuzzing

The targets are `manifest`, `package`, `javascript` and `request`. They check that nothing panics, that limits hold, and that results stay valid. Before a release each target runs for at least 15 minutes.

## What is not tested

Other operating systems, browser versions other than the ones in [Compatibility](compatibility.md), store installation, screen readers with real users, and real extensions from other authors. axe-core finds only a part of all accessibility problems.
