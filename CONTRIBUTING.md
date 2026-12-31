# Contributing

1. Open an issue first for anything larger than a small fix.
2. Write a failing test, then the change.
3. Run the checks below in this order. All of them must pass. Some tests check the built files and are skipped without a build.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
npm run wasm
npm run typecheck
npm run lint
npm run build
npm test
npm run verify:dist
npm run verify:source
npm run test:e2e
```

`npm run test:e2e` needs Linux with Chromium, Firefox, `geckodriver`, `Xvfb` and `xdotool`. It uses new temporary profiles and never your own.

## Rules that do not change

- No new permission, host access, content script, network request or remote code.
- No function that changes another extension.
- Imported code is data. It is never run, resolved or fetched.
- A missing value is "unknown", never "none". Text never claims that something is safe, malicious or was observed when it was not.
- Test files are harmless and synthetic. Do not add real extensions, real inventories or secrets.

By contributing you agree that your work is licensed under GPL-3.0-only.
