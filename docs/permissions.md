# Permissions

| Permission | Chromium | Firefox | Why |
|---|---|---|---|
| `storage` | always | always | Keeps settings on this device. |
| `management` | you decide | you decide | Reads the list of installed extensions. |
| `notifications` | you decide | you decide | Shows a message about new findings. |
| `alarms` | you decide | always | A timer for regular checks. Firefox does not allow it to be optional. |

BrowserGuard asks only when you press a button in the permission center. You can take a permission back there or on the extension page of your browser. File analysis, stored history, reports and settings keep working without any of the optional ones.

## About `management`

Browsers have no read-only version of this permission. The same permission also lets an extension turn other extensions on or off, and the browser's question says so. BrowserGuard contains no code that does that. The release check (`npm run verify:dist`, also part of `npm run package`) fails if such a function appears in the packaged files.

## Never requested

Site access, browsing history, cookies, tabs, scripting, web requests, clipboard, downloads, debugger, native messaging, proxy and privacy settings. None of them is in the manifest, so the browser cannot grant them.
