# User guide

## First steps

1. Open BrowserGuard from the toolbar and choose **Open permission center**.
2. Read what extension access means, then turn it on. The browser asks you to confirm.
3. Go to **Overview** and choose **Refresh list**.

The first list is the starting point. Later lists are compared with it.

**Overview** shows a map of your extensions. The closer to the center, the wider the site access that the browser reports. An outer circle around a dot marks an extension that needs your review. A crowded ring shows a few names and a number for the rest. The list below the map holds every extension, and also those that are turned off or whose access is unknown. In a narrow window you see only the list.

## Understand an extension

Open **Extensions** and choose a name. You see its site access, each permission with an explanation, findings, changes and your note. **Access relationships** shows the same as a drawing. Dashed lines show what could be reached.

![Access relationships](images/access.png)

## Check a file before you install it

1. Open **Manifest and package analysis** and choose a ZIP, XPI, CRX or `manifest.json` file.
2. Open the result. Look at the findings, the declared access and the code patterns.
3. To see what an update changes, analyze both versions and choose **Compare packages**.

![Analysis of a package](images/package.png)

## Work through findings

**Findings** shows what waits for you. Open one, read the evidence and what it does not show, then set a status:

- **In review**: you are looking into it.
- **Risk accepted**: you know about it and it is fine. Give a reason. With an end date, the finding comes back after that day.
- **Done**: you dealt with the cause.

A finding opens again when its evidence changes. [Evidence and confidence](evidence.md) explains when.

## Watch for changes

Choose **Start monitoring** in the permission center. BrowserGuard then notices installs, removals and state changes while the browser runs. Turn on scheduled checks (Chromium) to also find changes that no event reported. **History** lists changes and the periods that nothing covers.

## Write a policy

Open **Policies** and choose **New policy**. "Only approved extensions" starts with everything you have now, so any new extension creates a finding. Export a policy to use it in another browser. To allow a single case, open its finding and add an exception with a reason. The exception ends when the access changes.

## Share a report

**Reports** shows a preview. Choose what to include, then download HTML or Markdown for reading, CSV for a spreadsheet, or JSON for the evidence. Someone else can open the JSON file in their own BrowserGuard.

## Move or delete your data

**Settings** has backup, restore, retention limits and deletion. A backup is not encrypted.
