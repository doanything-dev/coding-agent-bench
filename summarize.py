#!/usr/bin/env python3
"""Parse event logs into runs.jsonl (one row per run) and print summary tables. Usage: summarize.py results [prices.json]"""
import collections, json, pathlib, statistics as st, sys
D = pathlib.Path(sys.argv[1])
P = json.loads(pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else pathlib.Path(__file__).parent / "prices.json").read_text())


def parse(client, f):
    tools, errs, tok, turns, api = 0, [], collections.Counter(), 0, 0
    for l in open(f):
        try: d = json.loads(l)
        except ValueError: continue
        if client == "claude":
            c = d.get("message", {}).get("content") if d.get("type") in ("assistant", "user") else None
            for b in c if isinstance(c, list) else []:
                tools += b.get("type") == "tool_use"
                # a non-zero exit code of a shell command is normal agent work, not a failed tool call
                if b.get("type") == "tool_result" and b.get("is_error") and not str(b.get("content")).startswith("Exit code"): errs.append(str(b.get("content"))[:300])
            if d.get("type") == "result":
                turns = d.get("num_turns", 0)
                for u in d.get("modelUsage", {}).values():
                    tok.update(input=u["inputTokens"], cached=u["cacheReadInputTokens"], output=u["outputTokens"])
        elif d.get("type") == "tool_use":
            tools += 1; s = d["part"]["state"]
            if s.get("status") == "error": errs.append(str(s.get("error"))[:300])
        elif d.get("type") == "step_finish":
            turns += 1; t = d["part"]["tokens"]
            tok.update(input=t["input"] + t["cache"].get("write", 0), cached=t["cache"]["read"], output=t["output"] + t.get("reasoning", 0))
    return dict(tool_calls=tools, tool_errors=len(errs), tool_error_text=errs, turns=turns, input_tokens=tok["input"], cached_tokens=tok["cached"], output_tokens=tok["output"])


R = []
for p in sorted(D.glob("*/result.json")):
    r = json.loads(p.read_text()); r |= parse(r["client"], p.parent / "events.jsonl")
    a, b, c = P[r["model"]]
    # a killed client never reports its usage, so the cost is unknown, not zero
    r["cost_usd"] = None if r["timed_out"] else round((r["input_tokens"] * a + r["cached_tokens"] * b + r["output_tokens"] * c) / 1e6, 5)
    R.append(r)
(D / "runs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in R))
for key in (("model", "client"), ("model", "task"), ("model",)):
    print("\n| " + " | ".join(key) + " | passed | tool calls | tool errors | median s | median cost |\n" + "|---" * (len(key) + 5) + "|")
    G = collections.defaultdict(list)
    for r in R: G[tuple(r[k] for k in key)].append(r)
    for k, g in G.items():
        print("| " + " | ".join(k), f"{sum(r['passed'] for r in g)}/{len(g)}", sum(r["tool_calls"] for r in g), sum(r["tool_errors"] for r in g), st.median(r["seconds"] for r in g), f"${st.median([r['cost_usd'] for r in g if r['cost_usd'] is not None] or [0]):.4f}", sep=" | ", end=" |\n")
print("total cost", round(sum(r["cost_usd"] or 0 for r in R), 3))
