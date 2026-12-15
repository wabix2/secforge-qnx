# Engineering log - SecForge-QNX

Dates come from Git history (`git log --date=short`), file timestamps, the VM's own file timestamps and
screenshot clocks. Where the exact day was not recorded, a date range is given instead of a guess.

## 2026-11-14
- Chose the project: SecForge-QNX ("Harden and Prove") for the QNX Global Hackathon 2026, category Developer Tooling & Host Tools.
- Wrote the QNX-independent ddmin minimizer (host/secforge/minimize.py) with unit tests.

## 2026-11-15
- Installed QNX SDP 8.0 with QNX Software Center (folder C:\Users\Admin\qnx800, 8.0.6 packages, env script qnxsdp-env.bat). Date from the file timestamp of qnxsdp-env.bat.

## 2026-11-15 to 2026-11-17 (exact days not recorded)
- Installed QEMU 11.1.0 for Windows.
- Built a QNX 8.0 x86_64 image with mkqnximage and booted it in QEMU on Windows 10 (uname, pidin worked).
- Windows workarounds:
  - mkqnximage's generated QEMU command fails on Windows (rng-random): run QEMU myself with -object rng-builtin,id=rng0.
  - Networking: -netdev user,id=net0,hostfwd=tcp::2222-:22 and -device virtio-net-pci,netdev=net0.
  - SSH to the VM needs -c aes128-ctr -m hmac-sha2-256, otherwise "Corrupted MAC".
  - mkqnximage --ssh-ident needs forward slashes (C:/Users/...), backslashes are dropped.

## 2026-11-17
- Built an open-mode image (--secpol=open). Boot log shows "Starting policy generator"; secpolgenerate runs with -t 100 -S -c -s options from /proc/boot/secpolgen_start.sh. (Date from the VM's own file timestamps in /dev/secpolgenerate.)
- Retrieved the generated policy over SSH with `ssh ... cat /dev/secpolgenerate/policy` (73 lines). Baseline policy: 487 lines. Do not use scp for this: the QNX docs say scp copies only the stat() size and secpolgenerate has no meaningful file size.
- secpolcompile accepted baseline + generated update (merged) with no errors.
- Built a secure-mode image (--secpol=secure --policy=policy-merged.txt).
- Parked, not needed for the core loop: secpolmonitor trace-logger errors, secpolpush use, dumper_t access to /dev/slog2.

## 2026-11-17 to 2026-11-20 (exact days not recorded; end date confirmed by Git)
- Secure image booted; SSH worked; no secpolgenerate process, /dev/secpolgenerate absent, secpol -v: 4 blobs OK.
- Enforcement evidence (docs/evidence-run1.txt): `on -T random_t sleep 1` and `secpolpush` are denied in the secure image and allowed in the open image (serial console). Legitimate commands work.
- First manual minimization (docs/evidence-run2.txt): removed `mac_policy` from the generated console_t rule; rebuild took 70 s; image booted; console `secpolpush` changed from "File exists" to "Operation not permitted".
- Build lessons:
  - Stop QEMU before rebuilding, or "output/disk-qemu: Device or resource busy".
  - If output/ifs.bin fails to write, delete the stale file and rebuild.
  - Set MKFS_PATH to the target/qnx/x86_64 folders so mkifs finds multiboot.boot.
  - QNX commands go in the SSH or QEMU window (prompt "#"), Windows commands in a Windows prompt.

## 2026-11-20
- Created the public GitHub repo wabix2/secforge-qnx. Same day (Git history): first commit, project files moved to the repo root, baseline / generated / merged policies added as evidence, LICENSE and README created on GitHub, evidence-run2.txt added.

## 2026-11-21
- Wrote the policy parser (host/secforge/policy.py), the atoms CLI and the headless probe (host/secforge/probe.py). Parser commit: 2026-11-21.

## 2026-11-25
- Registered for the hackathon on Devpost (confirmed by this date).
- Probe on the reduced image: boot 46.9 s, SSH after 57.4 s, 5 of 5 checks passed. Commit: headless probe script.
- Single trials with the runner: full policy 86 s, policy without mac_policy 53 s.
- Added the trial runner, automin and the 28-permission candidates list (commit 2c9c7b9).
- Run 1 of the automated minimizer (workdir C:\qnxwork\run1): 59 trials in 7,735 s. 17 of 28 candidates removed, 11 required. 9 trials passed, 12 were rejected at build time by the QNX policy compiler, 38 booted but SSH never answered. Result files stamped 3:20 PM. Saved to evidence/run1/. The final policy was a passing trial and each of the 11 single removals failed afterwards.

## 2026-11-28
- Power cut during evidence copying; files re-copied and checked. Commit f62adb9 (run 1 evidence, console check) and two uploads of documentation files through GitHub.
- Added a serial-console check to the probe (types /proc/boot/echo SFCON$((20+22)) at the serial console, expects SFCON42) and shortened timeouts to 60 s and 75 s.
- Verified in separate trials: the full policy passes (112 s); the run-1 minimized policy also passes, including the console check (52 s). Removing console_t spawn and fork therefore did not break the console. QNX's secpol documentation example shows non-privileged abilities such as spawn and fork granted by default, so those entries look redundant.
- Started run 2 (same candidates, stronger checks). It was interrupted before finishing.

## 2026-12-05
- Decided not to finish run 2: the run-1 final policy already passed the stronger checks, and run 1 had shown every single removal of a kept permission failing, so a stronger check set cannot enlarge the removable set.
- Added the HTML report generator (host/secforge/report.py) and built the run-1 report: 17 of 28 removed; unique permission entries 224 -> 207; privileged static abilities 129 -> 118. Commit: final README and log, regenerated report.
- Captured `secpol` output on the compiled policies of the full image (console_t holds MAC_POLICY) and the minimized image (no type holds MAC_POLICY; SPAWN and FORK still granted). Screenshots are stamped 12/5/2026 8:44 AM and 8:51 AM. Commit: secpol evidence (docs/evidence-secpol.txt, evidence/secpol/).

## 2026-12-10
- Submitted SecForge-QNX to the QNX Global Hackathon on Devpost (category Developer Tooling & Host Tools) with a narrated 2:25 demo video on YouTube, gallery images and the repo link.

## 2026-12-13
- Added the Apache License 2.0 text to the repo (Git commit 71160d7).

## 2026-12-15
- Fixed the removal breakdown in the README and added the env.bat helper (Git commit a489288).

## Final status
| Item | State |
|---|---|
| QNX 8.0 images build and boot (open and secure) in QEMU on Windows | Done |
| Policy parser, ddmin minimizer, trial runner, headless probe, report | Done, 27 tests pass |
| Run 1: 17 of 28 suspects removable | Done |
| Re-verification of the minimized policy with the serial-console check | Done |
| Direct proof with secpol on the compiled policies (before / after) | Done (docs/evidence-secpol.txt) |
| Run 2 (stronger checks, full rerun) | Not completed; not needed (see 2026-12-05) |
| Demo video, Devpost submission | Done (2026-12-10) |

## Known limits
- A removal means "unneeded for the tested workload" (boot, SSH login, file write and read, ls, pidin, two denied attacks, and a serial-console command in the verification), not "proven unnecessary".
- Four removals (spawn, fork) are non-privileged abilities that QNX grants by default, so they are cleanup, not tightening.
- qconn_t debug permissions were removed: remote debugging through qconn is not tested.
- The candidate list is a shortlist chosen by reading the policy, not the whole policy.
