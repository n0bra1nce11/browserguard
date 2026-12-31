# Static analysis and its boundaries

A Rust engine, compiled to WebAssembly, reads imported files in a separate worker. The worker has no access to browser functions beyond its own files, and the engine has no function to run, load or fetch anything.

## What happens with a file

1. The archive index is read with fixed limits for entries, sizes and names. Entries with unsafe names, encryption, links or conflicting sizes are refused and listed. A file whose index can be read in more than one way is refused as a whole, because another program could then see other contents.
2. Entries are unpacked one at a time in memory, up to a limit. Nothing is written to disk.
3. The manifest is read as JSON. Unknown keys are reported.
4. JavaScript is parsed into a syntax tree. Scripts are also recognized by content, because some browsers run files with almost any name. So a `notes.txt` that holds working code is read as code. Code written inside a page is read too. BrowserGuard looks for names of browser functions, ways to create code while running, network functions and addresses.
5. HTML and SVG files are scanned for script addresses, inline scripts and event handlers. The scanner is not a complete HTML parser. Two rules make up for that. Every `<script` in a page is either read, or the page is marked as only partly read. The same mark is set if browsers could understand a script address in another way. So an ordinary page can be marked too, for example one with a script tag in a comment.
6. Rules turn the results into findings.

Deeply nested code is refused before it reaches the parser. If the parser still stops, the worker is replaced, the entry is marked as failed, and the rest of the file is analyzed. The same happens to an entry that makes no progress for 10 seconds. After repeated failures the file is read once more without its scripts. The result then says that it is incomplete.

## What a match means

A match says "this name appears at this position". It does not say that the line is ever reached. `eval` in a library that is never called is still a match.

## What it cannot see

- Names that are built while the code runs, or hidden behind variables. Simple joined text such as `'coo' + 'kies'` is resolved. A computed access to the browser interface is reported as "[computed name]".
- Code that is downloaded later.
- Code in a file that BrowserGuard does not recognize as a script. See the next section.
- What a server does with data.
- The content of WebAssembly files, images and other binary files. They get a hash only.

## Files that are not scripts

A package also holds texts, styles, fonts and data. For these files BrowserGuard records a hash and looks for signs of code. The file list shows them as "No script found", and the result says how many there are. "No script found" is not proof: an author can build a file that only a browser understands as code.

If such a file mentions browser functions or ways to run code, the file is shown as "Not fully read" and the package as incomplete. This also happens with ordinary documentation that contains code examples.

BrowserGuard reads text as UTF-8, or as UTF-16 if the file is marked or clearly written that way. A script that is loaded with another character set can mean something else to the browser.

Images, sound, video and CSV files are not searched, because browsers refuse to run them as scripts.

Code excerpts are never stored or shown, because source code can contain secrets. For the same reason, BrowserGuard shows a name from the code only if it is a known function name, and an address only as scheme and host.
