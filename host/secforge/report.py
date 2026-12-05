"""Build a self-contained HTML report from a minimizer run.

    set PYTHONPATH=host
    python -m secforge.report --policy evidence\\policies\\policy-merged.txt ^
        --minimized evidence\\run1\\policy-minimized.txt --run-dir evidence\\run1 ^
        --out evidence\\run1\\report.html

Reads result.json and trials.jsonl written by secforge.automin. Descriptions and
the privileged / not-privileged column come from the QNX 8.0 Abilities Reference.
"""
import argparse
import html
import json
import os
import sys
from typing import Dict, List, Optional

from secforge.policy import Policy

# Static abilities that the QNX 8.0 Abilities Reference marks as NOT privileged.
NON_PRIVILEGED = {"fork", "map_fixed", "pgrp", "prot_exec", "prot_write_and_exec",
                  "public_channel", "sigev_thread", "spawn", "untrusted_exec", "rconstraint"}
# Static abilities that the reference marks as privileged (only the ones seen in our policy).
PRIVILEGED = {"able_create", "channel_connect", "chroot", "confset", "getid", "interrupt", "io",
              "mac_policy", "mem_lock", "mem_peer", "mem_phys", "pathspace", "rlimit", "rsrcdbmgr",
              "session", "setgid", "settypeid", "setuid", "srandom", "xprocess_debug",
              "xprocess_mem_read", "xprocess_query"}

DESCRIPTIONS = {
    "mac_policy": "Change the security policy that the kernel enforces.",
    "able_create": "Allocate permanent identifiers for new named abilities.",
    "xprocess_debug": "Open another process's /proc as/ctl file for writing (needed to debug it).",
    "xprocess_mem_read": "Open another process's /proc as file for reading (core files, debugging, full pidin).",
    "xprocess_query": "Read information about other processes (/proc/<pid>/*, except as).",
    "mem_peer": "Manipulate a peer process's memory.",
    "confset": "Set configuration strings with confstr().",
    "chroot": "Change the process's root directory.",
    "settypeid": "Start a process with, or switch to, a given security type.",
    "spawn": "Spawn processes with exec/spawn/posix_spawn.",
    "fork": "Create a process with fork().",
    "network/privport": "Bind privileged (low) ports.",
    "network/rawsocket": "Open raw sockets (ping, etc.).",
    "network/admin": "Network administration (create interfaces, sysctl).",
    "network/jailroot": "Use the root network jail.",
}


def ability_name(label: str) -> str:
    """'console_t xprocess_query:20-22' -> 'xprocess_query'."""
    return label.split(" ", 1)[1].split(":", 1)[0]


def classify(ability: str) -> str:
    if ability in NON_PRIVILEGED:
        return "no"
    if ability in PRIVILEGED:
        return "yes"
    if "/" in ability:
        return "custom"
    return "other"


def kept_reasons(kept: List[str], trials: List[dict]) -> Dict[str, str]:
    """Explain why each kept permission is required.

    ddmin ends with one trial per kept permission (remove just that one), in kept
    order, so the last len(kept) trials map one-to-one onto the kept list."""
    tail = trials[-len(kept):] if kept else []
    out: Dict[str, str] = {}
    if len(tail) != len(kept) or any(t.get("passed") for t in tail):
        return {k: "required (a trial without it failed)" for k in kept}
    for label, t in zip(kept, tail):
        if t.get("stage") == "build":
            errs = [l.strip() for l in t.get("detail", "").splitlines() if l.strip().startswith("error:")]
            out[label] = "QNX rejects the policy at build time without it" + (f": {errs[0][7:]}" if errs else "")
        elif t.get("stage") == "ssh":
            out[label] = "image boots but SSH login stops working without it"
        else:
            out[label] = "checks fail without it: " + (t.get("detail") or t.get("stage", ""))
    return out


def summarize_trials(trials: List[dict]) -> Dict[str, float]:
    return {
        "total": len(trials),
        "passed": sum(1 for t in trials if t.get("passed")),
        "build_rejected": sum(1 for t in trials if not t.get("passed") and t.get("stage") == "build"),
        "ssh_timeout": sum(1 for t in trials if not t.get("passed") and t.get("stage") == "ssh"),
        "other_failed": sum(1 for t in trials if not t.get("passed") and t.get("stage") not in ("build", "ssh")),
        "hours": round(sum(t.get("total_seconds", 0) for t in trials) / 3600, 2),
    }


def count_privileged(policy: Policy) -> int:
    return sum(1 for i in policy.unique_indexes
               if classify(policy.atoms[i].ability) == "yes")


def build_html(policy_text: str, minimized_text: str, result: dict, trials: List[dict]) -> str:
    before, after = Policy(policy_text), Policy(minimized_text)
    stats = summarize_trials(trials)
    reasons = kept_reasons(result["kept_candidates"], trials)
    esc = html.escape

    def row(label: str, extra: str) -> str:
        ab = ability_name(label)
        priv = classify(ab)
        shown = {"yes": "privileged", "no": "not privileged", "custom": "custom ability", "other": "-"}[priv]
        return (f"<tr><td><code>{esc(label)}</code></td><td>{shown}</td>"
                f"<td>{esc(DESCRIPTIONS.get(ab, ''))}</td><td>{esc(extra)}</td></tr>")

    removed_rows = "\n".join(row(l, "") for l in result["removed"])
    kept_rows = "\n".join(row(l, reasons.get(l, "")) for l in result["kept_candidates"])
    p_before, p_after = count_privileged(before), count_privileged(after)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SecForge-QNX run report</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;line-height:1.45;color:#1b1b1b;background:#fff}}
table{{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.92rem}}
th,td{{border:1px solid #ccc;padding:.4rem .55rem;text-align:left;vertical-align:top}}
th{{background:#f1f1f1}} code{{font-size:.85rem}} .box{{background:#f6f8fa;border:1px solid #ddd;padding:.7rem 1rem;border-radius:6px}}
@media (prefers-color-scheme: dark){{body{{background:#111;color:#e8e8e8}}th{{background:#222}}th,td{{border-color:#444}}.box{{background:#1a1a1a;border-color:#444}}}}
</style></head><body>
<h1>SecForge-QNX run report</h1>
<p>Test-guided least-privilege minimization of a QNX 8.0 security policy.
Each removal was kept only if a rebuilt image booted, the legitimate checks passed and the attack checks were still denied.</p>
<div class="box"><b>Result:</b> {len(result['removed'])} of {result['candidates']} suspect permissions removed,
{len(result['kept_candidates'])} required.<br>
Permission entries (unique): {len(before.unique_indexes)} before, {len(after.unique_indexes)} after.
Privileged static abilities: {p_before} before, {p_after} after.<br>
{stats['total']} trials: {stats['passed']} passed, {stats['build_rejected']} rejected by the QNX policy compiler,
{stats['ssh_timeout']} booted but SSH never answered, {stats['other_failed']} other failures; {stats['hours']} hours of trials.</div>
<h2>Removed (still passed every check)</h2>
<table><tr><th>Permission</th><th>Class (QNX docs)</th><th>What it allows</th><th></th></tr>
{removed_rows}</table>
<h2>Kept (removing it broke something)</h2>
<table><tr><th>Permission</th><th>Class (QNX docs)</th><th>What it allows</th><th>Why it is required</th></tr>
{kept_rows}</table>
<h2>How to read this honestly</h2>
<p>"Removed" means unneeded for the tested workload (the checks listed in the README: boot, SSH login, file write and read,
<code>ls</code>, <code>pidin</code>, and two attacks that must be denied). It does not prove a permission is unnecessary
for every workload. QNX's own example output shows that non-privileged abilities such as spawn and fork are granted by default,
so removing them is policy cleanup rather than tightening; removing privileged abilities is the security gain.
The candidate list is a shortlist chosen by reading the policy, not the whole policy.</p>
</body></html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True, help="policy before minimization")
    ap.add_argument("--minimized", required=True)
    ap.add_argument("--run-dir", required=True, help="folder with result.json and trials.jsonl")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    read = lambda p: open(p, encoding="utf-8", errors="replace").read()
    result = json.loads(read(os.path.join(a.run_dir, "result.json")))
    trials = [json.loads(l) for l in read(os.path.join(a.run_dir, "trials.jsonl")).splitlines() if l.strip()]
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(build_html(read(a.policy), read(a.minimized), result, trials))
    print("wrote", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
