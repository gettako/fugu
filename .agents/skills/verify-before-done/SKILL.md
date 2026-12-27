---
name: verify-before-done
description: "Prove Fugu work is done before claiming it. Use when finishing any change and before committing, closing an issue or reporting status."
---
# verify-before-done

"Should work" is not a status. Done means there is evidence someone else can re-run.

1. **Run it.** Tests for the change and its neighbours pass, and you can name the command.
   Request-path changes are also exercised through a real Traefik and CrowdSec.
2. **Read the diff.** It holds only what was asked for: no dead code, stray files or secrets.
3. **Check the docs.** Links resolve, and the README, `AGENTS.md` and `docs/decisions.md` agree.
4. **Check the push.** After pushing, compare the remote commit with the local one.

Lead the report with the verdict, then the evidence, then what was not tested. Committed is not
pushed, pushed is not deployed, and deployed is not tested.
