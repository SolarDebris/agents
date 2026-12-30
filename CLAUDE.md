# How to work in this repository

This repository is public. Never put firmware, device names tied to findings, or details of unpatched bugs in it.

## Trusting results

1. Settle the right answers by running them before a test starts. A string or an advisory line is not an answer.
2. Repeat important results with separate code, not just the same script again.
3. If a control gives the wrong result, stop and find out why before going on.
4. "I couldn't do it" is not "it can't be done". After a few narrow tries, write "not settled".
5. Match a bug to a CVE by its exact place in the code, not by its topic.
6. Say what was repeated, what was only read, and what was not checked. Look up every date, version and number you write down.

## Running agents

7. Give each run its own folder, and remove old reports, crash files and hints first. Two runs must never share a folder.
8. Don't start more heavy runs than the machine has cores, and check that nothing is left running afterwards.
9. Ask every agent what got in its way, then fix that.

## Improving the agents

10. When several agents hit the same problem, build a shared tool in `tools/` instead of adding more advice.
11. Try a tool on this machine before recommending it in the instructions.
