# Compatibility

Tested with Chromium 156 and Firefox 153 ESR on Linux. The minimum versions are Chromium 130 and Firefox 140. Versions between the minimum and the tested one, other operating systems, and other Chromium-based browsers were not tested for this release.

| Function | Chromium | Firefox |
|---|---|---|
| Extension list | yes, without built-in component extensions | yes, without built-in system add-ons |
| Permissions of enabled extensions | yes | yes |
| Permissions of disabled extensions | yes | not reported |
| Sites reached through content scripts | not reported | not reported |
| The browser's own permission warnings | yes | not available |
| Why an extension is disabled | permission increase only | not reported |
| Notice installs and removals | yes, with monitoring | yes, with monitoring |
| Regular checks | optional permission | included |
| File analysis, policies, history, reports | yes | yes |

BrowserGuard does not run in private windows, and its dashboard does not open in Firefox container tabs. Firefox for Android is not supported.
