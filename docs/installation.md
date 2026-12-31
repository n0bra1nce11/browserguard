# Installation

BrowserGuard 1.0.0 is not in the Chrome Web Store or on addons.mozilla.org. Until it is, you can only load it as a developer. Browsers treat such extensions differently: they show warnings, and they do not update them.

First compare the SHA-256 value of the file with `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS
```

## Chromium

Tested with Chromium only. Other Chromium-based browsers were not tested, see [compatibility](compatibility.md).

1. Unpack `browserguard-1.0.0-chromium.zip` into a folder that you will keep.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Choose **Load unpacked** and select the folder.

The extension stays installed after a restart. Do not move or delete the folder.

## Firefox

Firefox installs only signed add-ons permanently. The file in this release is not signed.

1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on** and select `browserguard-1.0.0-firefox-unsigned.xpi`.

Firefox removes a temporary add-on when it closes. The stored data normally stays in the profile, because the add-on has a fixed identifier, but download a backup before you rely on it.

## Remove it

Remove BrowserGuard on the extension page of your browser. This also deletes its data. Download a backup first if you want to keep it.

After installation, open the dashboard and go to the **Permission center**. BrowserGuard has no access to your extensions until you allow it there.
