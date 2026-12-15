# SecForge-QNX - Harden and Prove

Test-guided least-privilege minimizer for QNX OS 8.0 security policies.

QNX's `secpolgenerate` writes a policy from what a system did while it ran, and
the QNX docs say to review it by hand for permissions a process does not need.
SecForge automates that review: it removes a permission, rebuilds the image,
boots it in QEMU, runs functional checks and attack checks, and keeps the
removal only if everything still passes. The search uses delta debugging (ddmin).

Hackathon: QNX Global Hackathon 2026. Category: Developer Tooling & Host Tools.
Target: QNX SDP 8.0 (QNX Everywhere), QEMU x86_64, Windows host.

## Result (run 1)
- 28 suspect permissions tested; **17 removed, 11 required**; 59 trials in 7,735 s.
- Unique permission entries: 224 before, 207 after. Privileged static abilities:
  129 before, 118 after. Removed privileged abilities include `mac_policy` and
  `able_create` (console_t, io_sock_t), `xprocess_debug` / `xprocess_mem_read`
  (qconn_t, io_usb_t) and broad `xprocess_query` ranges.
- Of the 17 removals, 11 are privileged abilities (the security gain). 4 are `spawn`
  and `fork` on `console_t` and `dhcpcd_t`: non-privileged abilities that QNX's own
  documentation example shows granted by default, so those are cleanup, not
  tightening. The other 2 are a custom ability (`qconn_t network/jailroot`) and
  `dumper_t dumper`.
- 12 of the failed trials were rejected by QNX's policy compiler: a type cannot be
  allowed to switch to another type (`settypeid`) that holds abilities it lacks.
  SecForge finds these dependencies automatically.
- Full details: `evidence/run1/report.html`, `result.json`, `trials.jsonl`.
- The final policy was re-verified in a separate trial with an extra serial-console
  check (a command typed at the serial console must start a new process): passed.

## What a trial checks
Legitimate: `uname -a`, write and read a file in /data, `ls /`, `pidin ar` sees sshd.
Attacks that must be denied with "Operation not permitted": `on -T random_t sleep 1`
(change security type) and `secpolpush` (change the enforced policy).
A trial also fails if the policy does not compile, the image does not boot, or
SSH never answers. Later versions also check a serial-console command.

## Honest limits
A removal means "unneeded for the tested workload", not "proven unnecessary".
`qconn_t` debug permissions were removed: remote debugging through qconn is not
tested. The candidate list (`candidates.txt`) is a shortlist chosen by reading the
policy; each candidate is tested, not assumed. See `docs/log.md` for the full history.

## Requirements (Windows)
- QNX SDP 8.0 from QNX Everywhere (qcc, mkqnximage, secpolcompile)
- QEMU 11 for Windows, Python 3.13, an SSH key (~/.ssh/id_ed25519)
- A helper `C:\qnxvm\env.bat` that sets up the QNX tools, adds QEMU to PATH and
  sets MKFS_PATH. A copy is in `scripts/env.bat`: copy it to that location and edit
  the paths for your machine (paths are constants in `host/secforge/runner.py` and
  `probe.py`)
- Ports 2222 (SSH) and 5555 (serial) free; run only one VM at a time

## Usage
```
set PYTHONPATH=host
python -m pytest tests
python -m secforge.cli atoms evidence\policies\policy-merged.txt
python -m secforge.trial --policy evidence\run1\policy-minimized.txt --workdir C:\qnxwork\t1
python -m secforge.automin --policy evidence\policies\policy-merged.txt --candidates candidates.txt --workdir C:\qnxwork\run1
python -m secforge.report --policy evidence\policies\policy-merged.txt --minimized evidence\run1\policy-minimized.txt --run-dir evidence\run1 --out evidence\run1\report.html
```
Results are saved after every trial, so an interrupted run resumes when repeated.

## Repository layout
- `host/secforge/policy.py` - parses a policy into removable permissions, renders it back
- `host/secforge/minimize.py` - ddmin core (QNX-independent, unit-tested)
- `host/secforge/runner.py` - one trial: build image with mkqnximage, boot, check
- `host/secforge/probe.py` - headless QEMU boot, SSH and serial-console checks
- `host/secforge/automin.py`, `trial.py`, `cli.py`, `report.py` - command line tools
- `candidates.txt` - permissions to test
- `scripts/env.bat` - example environment helper (QNX tools, QEMU, MKFS_PATH)
- `evidence/policies/` - baseline, generated update and merged policy
- `evidence/run1/` - result.json, trial log, minimized policy, HTML report
- `docs/log.md` - engineering log; `docs/evidence-run1.txt`, `docs/evidence-run2.txt`

## License
Apache-2.0 (see LICENSE).
