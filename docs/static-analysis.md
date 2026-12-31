# Static analysis and its boundaries

A Rust engine, compiled to WebAssembly, reads imported files in a separate worker. The worker has no access to browser functions beyond its own files, and the engine has no function to run, load or fetch anything.

## What happens with a file

1. The archive index is read with fixed limits for entries, sizes and names. Entries with unsafe names, encryption, links or conflicting sizes are refused and listed.
2. Entries are unpacked one at a time in memory, up to a limit. Nothing is written to disk.
3. The manifest is read as JSON. Unknown keys are reported.
4. JavaScript is parsed into a syntax tree. BrowserGuard looks for names of browser functions, ways to create code while running, network functions and addresses.
5. HTML is scanned for script references, inline scripts and event handlers.
6. Rules turn the results into findings.

Deeply nested code is refused before it reaches the parser. If the parser still stops, the worker is replaced, the entry is marked as failed, and the rest of the file is analyzed.

## What a match means

A match says "this name appears at this position". It does not say that the line is ever reached. `eval` in a library that is never called is still a match.

## What it cannot see

- Names that are built from parts while the code runs, or hidden behind variables.
- Code that is downloaded later.
- What a server does with data.
- The content of WebAssembly files, images and other binary files. They get a hash only.

Code excerpts are never stored or shown, because source code can contain secrets.
