# Testing findings

## Finding a published bug from two builds

**Finding a published bug from two builds.** Match the functions of both builds, then look first at functions that lost an unsafe call (`strcpy`, `sprintf`, `system`) or gained a length check. A new feature also brings new checks, so see whether the older build has that feature at all. Then run the same request on both builds.

## Is it really fixed?

**Is it really fixed?** An old attack that stops working is not proof. Compare the code, find the change that stops it, and check that a harmless input still reaches the same place. If the input is still not cleaned, follow it to the next place it is used, setting up the state needed to get there. Settings that the device creates at first boot, such as `/etc/config/wireless`, are often missing from the image, and code that stops early for lack of them looks fixed. Run the same harmless input as a positive control on **every** build, since a new build may also be stricter about the packet format.

**Is the action still there?** When a fix adds a check, also look for the thing it protects. It may have been removed, or renamed, or a similar action may be left with a weaker check.

## The finding is wrong, or seems to need full access

**If a finding is wrong as worded**, say so, then look at the code next to it: the real flaw may be in a neighbouring path. Report that as a new lead.

**Do not drop a lead because it seems to need full access.** Ask when else that state can be reached: before first set-up, after a reset, or by an earlier owner. Then check whether it lasts: does the setting survive set-up, a new password and a restart? Run the steps in order, each on the result of the one before.

## Logins, filters and checks

**Test each account type.** "A logged-in user" may mean only the administrator. Log in as each type the firmware has and say which ones work.

**A filter that blocks characters** is only as good as its list. For text that reaches a shell, try each separator by itself (`;`, `|`, `&`, `$( )`, backticks, a new line) with a harmless marker file, one per run.

**If a claim says a check blocks something**, follow what happens to the check's result. Some checks run on another thread or only write a log line, and the program carries on.

## Overflows

**Follow an overflow to what it hits.** List the fields after the buffer and who uses each one later, in other libraries too. A stored length, a file path or a flag can matter more than a crash. Do not call an overflow harmless, or stop at "past the end", before this is done. Until then, report the write past the buffer and call its effect "not settled". Before you claim control of the return address, compare its distance from the buffer with the largest message the program accepts. A memory-corruption bug can also be **two-stage**: the input is stored first (in NVRAM, flash or a settings file) at any length, and the overflow happens later, when another code path copies the stored value into a fixed buffer, on a second request or at the next start. Treat persisted settings as sinks, and test the next-boot path, not only the request that stores the value.

**No crash does not mean no bug.** Most RTOS firmware has no memory protection, so an overflow corrupts its neighbours silently. Detect it directly:

- Hook memory writes and flag any outside the destination buffer (not on MIPS, see "MIPS" in `unicorn.md`)
- Replace the allocator with one that puts each block against an unmapped page
- Watch the saved return address and compare it on return

## Crashes

**A crash does not mean a bug.** Rule out unmapped peripherals, missing stubs and uninitialised globals first. Record the faulting address and PC, reproduce from a clean start, and show that changing the input changes the fault.
