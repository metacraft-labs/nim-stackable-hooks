# Stackable Hooks — Developer & Agent Guide

This repository contains the cross-platform stackable hooks framework for Nim, providing priority-ordered hook registry dispatch, thread-local reentrancy guards, and child-process shim propagation.

For specific details, refer to the following documents:

- **Architecture and Code Layout**: [docs/contributors/architecture.md](docs/contributors/architecture.md)
  - Detail on Core Components (Registry, Reentrancy Guard, Propagation).
  - Directory structure layout mapping to source files.
  - Test suites and Nimble integration details.

- **Low-Level Platform Primitives**: [docs/contributors/platform-primitives.md](docs/contributors/platform-primitives.md)
  - Detailed descriptions of OS-specific interposition mechanisms.
  - Linux `LD_PRELOAD` & raw syscall interposing.
  - macOS VM remap, interposing, and body patch.
  - Windows PE Import Address Table (IAT) patching & inline hooks.

## Public Repository: Cite Nothing Private

nim-stackable-hooks is public. Do not cite a private repository, or its
specifications, milestone plans or issues, from any file here: not by
repository name, not by a path inside a private repository, not by spec or
plan file name, not by a dated issue name that is not one of this
repository's own `issues/` files, and not by a private milestone or
requirement id (the check's header lists the forms). Name hosts by role ("a
Linux CI host"), never by host or account name, and name no internal owner.
Write the reason in the comment, doc or test header itself, in words a reader
of this repository can check. `just lint` runs
`scripts/check_private_references.sh`, which refuses any such citation; its
header lists exactly what it matches.
