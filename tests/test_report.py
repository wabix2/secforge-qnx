import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "host"))
from secforge.report import ability_name, classify, kept_reasons, summarize_trials, build_html

def test_ability_name_and_class():
    assert ability_name("console_t xprocess_query:20-22,24") == "xprocess_query"
    assert classify("mac_policy") == "yes"
    assert classify("spawn") == "no"
    assert classify("network/admin") == "custom"

def test_kept_reasons_maps_last_trials_in_order():
    kept = ["a_t spawn", "b_t chroot:0"]
    trials = [{"passed": True, "stage": "checks"},
              {"passed": False, "stage": "ssh", "detail": "timeout"},
              {"passed": False, "stage": "build", "detail": "x\nerror: type 'b_t' cannot be granted ability 'y'\nz"}]
    r = kept_reasons(kept, trials)
    assert "SSH" in r["a_t spawn"]
    assert "rejects" in r["b_t chroot:0"] and "cannot be granted" in r["b_t chroot:0"]

def test_kept_reasons_falls_back_when_tail_does_not_match():
    r = kept_reasons(["a_t spawn"], [{"passed": True}])
    assert "required" in r["a_t spawn"]

def test_summary_counts():
    t = [{"passed": True, "total_seconds": 3600}, {"passed": False, "stage": "build", "total_seconds": 0},
         {"passed": False, "stage": "ssh", "total_seconds": 0}]
    s = summarize_trials(t)
    assert (s["total"], s["passed"], s["build_rejected"], s["ssh_timeout"], s["hours"]) == (3, 1, 1, 1, 1.0)

def test_build_html_contains_key_facts():
    pol = "allow console_t self:ability {\n spawn\n mac_policy\n};\nallow sshd_t self:ability {\n chroot:0\n};\n"
    mini = "allow sshd_t self:ability {\n chroot:0\n};\n"
    result = {"candidates": 2, "removed": ["console_t mac_policy"], "kept_candidates": ["sshd_t chroot:0"]}
    trials = [{"passed": True, "stage": "checks", "total_seconds": 10},
              {"passed": False, "stage": "ssh", "total_seconds": 100, "detail": ""}]
    out = build_html(pol, mini, result, trials)
    assert "console_t mac_policy" in out and "sshd_t chroot:0" in out and "<html" in out
