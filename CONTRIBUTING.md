# Contributing

## Your wallet is not on the list?

Email **recovery@anviled.io** — we build the extraction script for it and
publish it here, usually within 3 working days.

## Found an error in an extractor?

Email **recovery@anviled.io** and include:

- the wallet name and version (if you know it) and/or the year the wallet file was created
- which extractor you ran and what happened (error text, wrong output)

Do NOT include wallet files, seed phrases, or passwords — we never need them.
The same information works as a GitHub Issue.

## Scope

- Hash lines only. The cracking modules/kernels are not published and are not open to contributions.
- Extractors: Python 3.8+, standard library only, read-only, zero network access, no third-party packages.
