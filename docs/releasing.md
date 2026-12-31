# Releasing

1. Set the version in `scripts/manifest.mjs`, `package.json` and `Cargo.toml`, and update `CHANGELOG.md`.
2. Start from a clean checkout and run every check in [CONTRIBUTING](../CONTRIBUTING.md).
3. Run each fuzz target for at least 15 minutes:

   ```bash
   cargo +nightly fuzz run package -- -max_total_time=900
   ```

   Targets: `manifest`, `package`, `javascript`, `request`.
4. Check the dependencies: `npm audit`, `cargo audit`, `cargo deny check` and `npm run notices -- --check`.
5. Create the packages with `npm run package`. The files and `SHA256SUMS` are in `release/`.
6. Repeat steps 2 and 5 in a second clean checkout. The checksums must be the same.
7. Load both packages in new browser profiles and go through the [user guide](user-guide.md).

Store submission and signing are separate steps. They need the maintainer's own accounts.
