# BrowserGuard

BrowserGuard helps you understand the extensions in your browser: what each one may access, what changed, and what an extension file declares before you install it. Everything runs on your device. There is no account, no server and no telemetry.

It runs in Chromium-based browsers (130 or later) and Firefox (140 or later).

![Overview with a map of extensions by site access](docs/images/overview.png)

## What it does

- **Lists your extensions** with the permissions and site access that the browser reports, after you allow it.
- **Explains permissions** in plain words, for each extension and across all of them.
- **Analyzes extension files** (ZIP, XPI, CRX or `manifest.json`) without running them, and compares two versions.
- **Draws access relationships** between extensions, permissions, sites and scripts, with the same data as a list.
- **Records changes**: new, removed, updated, or extended access. Monitoring starts only when you turn it on.
- **Checks your own policies**, for example "only these extensions" or "no access to cookies".
- **Keeps your review**: notes, status and accepted risks with a reason and an end date.
- **Exports reports** as HTML, Markdown, CSV and JSON. Site names, identifiers and notes are left out unless you include them.

## What it does not do

- It does not say that an extension is safe or malicious. It shows evidence and names what it could not check.
- It does not see what an extension actually did. It shows possible access and code patterns.
- It does not turn off, remove, update or change other extensions or browser settings.
- It does not read your history, cookies, passwords, page contents or files, and it cannot ask for that access.

Read [Limitations](docs/limitations.md) before you rely on a result.

## Install

Version 1.0.0 is not in the browser stores yet, and the Firefox file is not signed. [Installation](docs/installation.md) explains how to load it for testing, and what that means.

## Documentation

| For users | For reviewers and developers |
|---|---|
| [Installation](docs/installation.md) | [Architecture](docs/architecture.md) |
| [User guide](docs/user-guide.md) | [Static analysis and its boundaries](docs/static-analysis.md) |
| [Permissions](docs/permissions.md) | [Testing](docs/testing.md) |
| [Evidence and confidence](docs/evidence.md) | [Releasing](docs/releasing.md) |
| [Privacy](docs/privacy.md) | [Contributing](CONTRIBUTING.md) |
| [Compatibility](docs/compatibility.md) and [limitations](docs/limitations.md) | [Security policy](SECURITY.md) |

## Build

You need Node.js 24, Rust 1.101.0 with the `wasm32-unknown-unknown` target, and `wasm-bindgen-cli` 0.2.132.

```bash
npm ci
npm run wasm
npm run build
npm test
```

The unpacked extensions are then in `dist/chromium` and `dist/firefox`.

## How it was made

BrowserGuard was designed and written with substantial help from an AI coding assistant, under the direction of its maintainer. The code reviews before this release were also done by AI. No independent human security audit has taken place.

## License

[GPL-3.0-only](LICENSE). Third-party components are listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
