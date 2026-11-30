# The M-FW-3 record keeps superseded blockers and gives the IAT helpers no disposition

Status: open (awaiting decision for the IAT part). Recorded 2026-11-30 from reading
`docs/mfw3-mcr-migration-blockers.md` and `docs/mfw0-mcr-monkey-patch-inventory.md`
at nim-stackable-hooks `agents` `6f65725` (identical at `afbdbe8` and on `dev`).
Kind: stale, and a gap. Severity: low. Source: specification review, 2026-11;
checked by an independent reader.

## Observed

`docs/mfw3-mcr-migration-blockers.md` states the milestone done, at the top and
in its last section:

> Status: DONE after final parent-level review on 2026-06-30. (top of the document)

> M-FW-3 is DONE after final parent-level review. [...] Final review confirmed
> every helper family named in this document is either migrated to stackable
> primitives or explicitly retained as MCR-owned policy/event/lifecycle code.
> (§ "M-FW-3 Status")

The sections in between still state the migration as outstanding, with nothing
marking them as superseded:

> The parent milestone is still open because the Linux helper families below
> have not yet been migrated in MCR. (paragraph before § "Boundary")

> The Linux helper families below still need explicit MCR-side migration work
> to avoid changing observable recorder behavior. (§ "Audit Result")

> Still missing after M-FW-3D: [...] live migration of MCR's program syscall
> scanner to the new helper symbols. (§ "Program-Text Raw Syscall Scan and INT3 Trap")

> Still missing after M-FW-3E: [...] live MCR migration of
> `recording/vdso_patch.nim` to the helper APIs. (§ "Linux vDSO Patching")

while § "Linux program-text syscall-scan migration" says "Implemented in M-FW-3I
and accepted after independent review" and § "Linux vDSO Patching" says the
M-FW-3J pass "is complete after independent review". § "Windows Inline and
No-Suspend Hooks" has a heading "Missing stackable-hooks APIs:" with nothing
under it.

The IAT helpers have no disposition. `docs/mfw0-mcr-monkey-patch-inventory.md`,
§ "Windows Inline and IAT Helpers", lists as extraction candidates the "IAT
walker" and "Preserve tracked IAT patch records and retroactive unpatch as
generic mechanics", and keeps with MCR "CLR-specific policy deciding when to
retroactively unpatch IAT entries". The M-FW-3 record never mentions IAT, so
its closing claim about "every helper family named in this document" does not
cover them. `src/stackable_hooks/platform/windows_iat_patcher.nim` exports the
tracked patch and retroactive-unpatch procedures and also `isUnpatchableForClr`,
the CLR unpatch set.

## Expected

The record states the current split of each helper family once: the shared
mechanism, what MCR keeps, the pass that migrated it, and the runtime evidence
still owed (already listed under § "Remaining Validation"). Text that a later
pass superseded is not left reading as current. The IAT helpers get an explicit
disposition; which one is a decision for the owner (see Decision needed).

## Evidence

Inferred from reading, then demonstrated by a search over the documents (see
Confirmation); nothing was built or run. An independent reader upheld the claim, added the empty
"Missing stackable-hooks APIs:" heading, and noted that § "Remaining
Validation" already lists the outstanding runtime tests, which narrows the
reviewer's trigger ("overlooking genuinely outstanding runtime tests") to a
reader of the family sections alone.

## Related

None found: searched `issues/` (open) and the history of `issues/` on all
branches for "mfw3", "migration-blockers" and "M-FW-3".

## Confirmation

Confirmed 2026-11-30 by a search over the documents at `agents` `6f65725`
(Linux, GNU grep). The final status and the superseded statements stand side by
side, and the M-FW-3 record never names the IAT helpers:

```text
$ grep -n -E 'DONE|still open|still blocked|still not behavior-preserving|remains blocked|remains partial|Still missing|Still not addressed|still need' docs/mfw3-mcr-migration-blockers.md
3:Status: DONE after final parent-level review on 2026-06-30. The original
20:bookkeeping. M-FW-3 remains blocked on the other helper families listed below.
57:still open because the Linux helper families below have not yet been migrated
95:helper families below still need explicit MCR-side migration work to avoid
126:  but still need migration design once the low-level helpers are consumed;
149:Still not addressed by M-FW-3B:
160:original-call trampoline primitives. MCR migration is still blocked because the
202:Still missing after M-FW-3D:
239:Still missing after M-FW-3E:
256:after independent review; parent M-FW-3 remains partial until POSIX atomic/JIT
453:M-FW-3 is DONE after final parent-level review. The first parent migration pass
$ grep -c -i 'iat' docs/mfw3-mcr-migration-blockers.md
0
$ grep -n -i 'iat' docs/mfw0-mcr-monkey-patch-inventory.md
180:### Windows Inline and IAT Helpers
187:- Already partly extracted in `nim-stackable-hooks/src/stackable_hooks/platform/windows_iat_patcher.nim`
194:  allocator, inline install/uninstall API, transaction API, and IAT walker.
197:- Preserve tracked IAT patch records and retroactive unpatch as generic
207:- CLR-specific policy deciding when to retroactively unpatch IAT entries, beyond
215:- MCR: continue composing inline/IAT primitives into NT-detour, loader-detour,
277:- [x] Windows inline/IAT coverage includes the already extracted helpers plus
```

(The `iat` search of the inventory also matched line 88, "immediate", which is
not about IAT and is left out above.) The text defect needs no test. The IAT
disposition waits for the decision below.

## Decision needed

Which disposition do the inventoried IAT mechanics (walker, tracked patch
records, retroactive unpatch) get: migrated to the shared
`windows_iat_patcher.nim`, or retained by MCR? And does the CLR unpatch set
belong in the shared module, given the inventory keeps CLR policy with MCR?
