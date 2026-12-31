# Evidence and confidence

Each statement in BrowserGuard has a type of evidence.

| Word | Meaning |
|---|---|
| Observed | The browser reported it. |
| Declared | It is written in an imported manifest. |
| Derived | A fixed rule concluded it. |
| Indicator | A code pattern that needs review. The code was not run. |
| Unknown | Not available or not supported. |
| Conflicting | Sources disagree. |

**Priority** shows how much access is involved and how soon you should look. It is not a probability that an extension is harmful. BrowserGuard never gives one.

**Confidence** shows how directly the evidence supports the statement. High confidence in "has access to every website" means that the browser said so. It says nothing about intent.

## Kinds of findings

- **Needs context**: normal for some extensions. A password manager needs access to sites. A calculator does not.
- **Weak setting**: a setting in a package that lowers its own protection.
- **Policy mismatch**: does not meet a rule that you wrote.
- **Change**: something is different from the previous list.
- **Not covered**: BrowserGuard could not check it.

## When a finding comes back

A review applies to the evidence that you saw. BrowserGuard stores a fingerprint of that evidence with your decision. The finding asks for you again if:

- the evidence changed, for example because the extension gained another permission,
- the end date of an accepted risk has passed, or
- you marked it as done, it went away, and it returned.

Exceptions to a policy work the same way: they cover the access that you saw, not later access.

An extension that is turned off keeps its findings with a lower priority, because it cannot use its access until someone turns it on.

## Unknown is not "none"

Browsers leave out some information. Firefox, for example, does not report the permissions of disabled add-ons. BrowserGuard then shows "Not reported", keeps the last known access with its date, and does not count the extension as harmless.
