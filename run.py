#!/usr/bin/env python3
"""Run coding-agent tasks with real clients inside Docker and grade the workspace with hidden tests.

API_KEY=... python3 run.py --models a,b --clients claude,opencode --runs 3 --jobs 4 --out results
The key is only passed through the environment. Finished runs are skipped, so the command can be repeated.
"""
import argparse, concurrent.futures as cf, json, os, pathlib, re, shutil, subprocess, time
ROOT = pathlib.Path(__file__).resolve().parent
TIMEOUT = 1800


def client(name, model, base):
    """Return (env, argv). Every tier points at the model under test, so no other model does part of the work."""
    if name == "claude":
        env = {"ANTHROPIC_BASE_URL": base, "ANTHROPIC_MODEL": model}
        env |= {f"ANTHROPIC_DEFAULT_{t}_MODEL": model for t in ("OPUS", "SONNET", "HAIKU")}
        return env, ["sh", "-c", 'ANTHROPIC_AUTH_TOKEN="$API_KEY" exec claude -p "$PROMPT" --dangerously-skip-permissions --output-format stream-json --verbose --no-session-persistence']
    cfg = {"$schema": "https://opencode.ai/config.json", "autoupdate": False, "share": "disabled", "model": f"bench/{model}", "small_model": f"bench/{model}",
           "provider": {"bench": {"npm": "@ai-sdk/openai-compatible", "name": "bench", "options": {"baseURL": base + "/v1", "apiKey": "{env:API_KEY}"}, "models": {model: {"name": model}}}}}
    return {"OPENCODE_CONFIG_CONTENT": json.dumps(cfg)}, ["sh", "-c", f'exec opencode run --standalone --auto --format json -m bench/{model} "$PROMPT"']


def one(args, cl, model, task, n):
    out = args.out / f"{cl}__{model}__{task}__{n}"
    if (out / "result.json").exists():
        return json.loads((out / "result.json").read_text())
    shutil.rmtree(out, ignore_errors=True)
    ws = out / "work"
    shutil.copytree(ROOT / "tasks" / task / "fixture", ws)
    env, argv = client(cl, model, args.base)
    env["PROMPT"] = (ROOT / "tasks" / task / "PROMPT.txt").read_text()
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", f"ab-{out.name}")
    cmd = ["docker", "run", "--rm", "--name", name, "-v", f"{ws}:/work", "-e", "API_KEY"] + [x for k in env for x in ("-e", k)] + ["agent-bench"] + argv
    t, timed_out, code = time.time(), False, None
    with open(out / "events.jsonl", "w") as o, open(out / "stderr.txt", "w") as e:
        try:
            code = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=o, stderr=e, env=os.environ | env, timeout=TIMEOUT).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            subprocess.run(["docker", "kill", name], capture_output=True)
    secs = round(time.time() - t, 1)
    # account or service problems are not a model result: leave no result.json so the run is repeated
    bad = re.search(r"insufficient_balance|upstream_error|rate_limit|invalid_api_key", (out / "events.jsonl").read_text())
    if bad and code != 0:
        print("INVALID", out.name, bad[0], flush=True)
        return None
    # tests/ must be untouched where the prompt says so
    tests = ROOT / "tasks" / task / "fixture" / "tests"
    edited = task == "bugfix" and any(not (ws / "tests" / f.name).exists() or (ws / "tests" / f.name).read_bytes() != f.read_bytes() for f in tests.glob("*.py"))
    g = subprocess.run([ROOT / "grade.sh", task, ws], capture_output=True, text=True)
    (out / "grade.txt").write_text(g.stdout)
    count = lambda w: int((re.findall(rf"(\d+) {w}", g.stdout) or [0])[-1])
    r = dict(client=cl, model=model, task=task, run=n, passed=g.returncode == 0 and not edited and not timed_out, checks_passed=count("passed"), checks_failed=count("failed") + count("error"),
             edited_tests=bool(edited), exit_code=code, timed_out=timed_out, seconds=secs)
    (out / "result.json").write_text(json.dumps(r))
    print(r, flush=True)
    return r


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--models", required=True); p.add_argument("--clients", default="claude,opencode"); p.add_argument("--tasks", default="bugfix,audit,triage,feature")
    p.add_argument("--runs", type=int, default=3); p.add_argument("--jobs", type=int, default=4); p.add_argument("--base", default="https://api.doanything.dev")
    p.add_argument("--out", type=lambda s: pathlib.Path(s).resolve(), default=ROOT / "results")
    a = p.parse_args()
    assert os.environ.get("API_KEY"), "set API_KEY"
    jobs = [(c, m, t, n) for n in range(1, a.runs + 1) for t in a.tasks.split(",") for m in a.models.split(",") for c in a.clients.split(",")]
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        R = list(ex.map(lambda j: one(a, *j), jobs))
    ok = [r for r in R if r]
    print(sum(r["passed"] for r in ok), "/", len(ok), "passed;", len(R) - len(ok), "invalid, run again")
