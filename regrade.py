#!/usr/bin/env python3
"""Re-run the hidden tests on saved workspaces. The first grading stays in result.json as passed_first."""
import concurrent.futures as cf, json, pathlib, re, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parent


def one(p):
    d = p.parent; r = json.loads(p.read_text())
    if "passed_first" not in r:
        r["passed_first"] = r["passed"]; (d / "grade_first.txt").write_text((d / "grade.txt").read_text())
    g = subprocess.run([ROOT / "grade.sh", r["task"], d / "work"], capture_output=True, text=True)
    (d / "grade.txt").write_text(g.stdout)
    count = lambda w: int((re.findall(rf"(\d+) {w}", g.stdout) or [0])[-1])
    r |= dict(passed=g.returncode == 0 and not r["edited_tests"] and not r["timed_out"], checks_passed=count("passed"), checks_failed=count("failed") + count("error"))
    p.write_text(json.dumps(r)); return r


with cf.ThreadPoolExecutor(6) as ex:
    R = list(ex.map(one, sorted(pathlib.Path(sys.argv[1]).resolve().glob("*/result.json"))))
print("first", sum(r["passed_first"] for r in R), "now", sum(r["passed"] for r in R), "of", len(R))
for r in R:
    if r["passed"] != r["passed_first"] or not r["passed"]: print(r["client"], r["model"], r["task"], r["run"], r["passed_first"], "->", r["passed"], "timeout" if r["timed_out"] else "")
