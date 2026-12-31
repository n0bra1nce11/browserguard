# Limitations

**It shows possible access, not behavior.** Browsers do not let an extension see what another extension does. An extension with wide access may never use it, and one with little access can still be harmful.

**The browser decides what is visible.** Built-in extensions are hidden. No browser reports the sites that an extension reaches through content scripts. Import the package to see them.

**An imported file may differ from the installed version.** BrowserGuard cannot read installed files. An identical identifier is shown as a claim, not as proof.

**Static analysis is incomplete.** Code can be written so that names are built while it runs, loaded later, or hidden in a file that does not look like a script. No pattern found does not mean that nothing is there. See [Static analysis](static-analysis.md).

**File signatures are not checked.** A CRX file is unpacked, but BrowserGuard does not verify who signed it.

**Monitoring has gaps.** Nothing is recorded while the browser is closed or BrowserGuard is turned off. These periods appear in the history. An extension that was added and removed within a gap is not visible.

**Monitoring starts fully after a restart of the background service.** Browsers pass new access and event listeners to it only then. This usually takes less than a minute, and the permission center says while it is pending. Changes in that time are found by comparing lists.

**A restart of the computer or browser looks like a gap.** Sites and permissions are compared with the last stored list, so the time of such a change is a period, not a moment.

**Container tabs and private windows.** Browsers keep their data apart. The dashboard refuses to open in a Firefox container tab, and BrowserGuard does not run in private windows.

**Browser settings are not checked.** Reading Safe Browsing, privacy or update settings needs permissions that BrowserGuard does not request. They are shown as unknown.

**Another extension with strong privileges can mislead it.** Debugger access, or software on the computer, can change the browser or BrowserGuard itself.

**Limits for files.** 20 MB for each file, 5,000 entries, 64 MB unpacked, and a time limit for each analysis. Anything skipped is listed in the result. Scripts and pages over 2 MB are not analyzed.
