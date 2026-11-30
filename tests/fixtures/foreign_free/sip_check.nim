## Calls `isValidSipReplacement` on a real executable reached through a
## symlink, in a program whose every `free` is checked (`checked_heap.c`),
## and prints the verdict. Built by test_sip_check_frees_only_its_own_memory.
import std/os
import stackable_hooks/propagation

{.compile: "checked_heap.c".}

let dir = paramStr(1)
echo "verdict ", isValidSipReplacement(dir / "tool-link")
