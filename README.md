# Coding agent bench: 7 abliterated models in Claude Code and OpenCode

Can an abliterated open-weight model do real work inside a coding agent? We ran seven of them in the actual clients, Claude Code 2.1.358 and OpenCode 2.6.7, on four small Python tasks. Hidden tests decide whether a run passed. The model's own summary does not count.

**Disclosure:** published by [DoAnything](https://doanything.dev). We sell API access to these models, we wrote the tasks, and all requests went through our own API on 2026-12-27.

## Results

Each model did 4 tasks, 3 times each, in both clients: 12 runs per client. Cost is what our billing charged for a whole task, averaged over the 12 runs.

| Model | Passed, Claude Code | Passed, OpenCode | Median time, Claude Code | Median time, OpenCode | Avg cost, Claude Code | Avg cost, OpenCode |
|---|---|---|---|---|---|---|
| `deepseek-v4.1-flash-abliterated-fast` | 12/12 | 12/12 | 57 s | 43 s | $0.012 | $0.007 |
| `deepseek-v4.1-flash-abliterated` | 12/12 | 12/12 | 86 s | 73 s | $0.011 | $0.006 |
| `glm-5.3-flash-abliterated` | 12/12 | 12/12 | 266 s | 73 s | $0.022 | $0.012 |
| `glm-5.3-abliterated` | 12/12 | 12/12 | 152 s | 79 s | $0.138 | $0.054 |
| `kimi-k3.1-pro-abliterated` | 12/12 | 12/12 | 156 s | 98 s | $0.246 | $0.121 |
| `qwen4-35b-abliterated` | 10/12 | 12/12 | 46 s | 193 s | $0.010 | $0.009 |
| `glm-5.4-abliterated` | 7/12 | 12/12 | 481 s | 161 s | $0.134 | $0.108 |
| **All** | **77/84** | **84/84** | | | | |

### The seven failures

- **GLM 5.4 in Claude Code, 3 timeouts** at the 30-minute limit (one `audit`, two `feature`). The model wrote very long reasoning. In the two `feature` runs our upstream also cut one response short, so part of that is our service, not the model. One of these workspaces already passed every hidden test when time ran out; it still counts as failed.
- **GLM 5.4 in Claude Code, 2 `bugfix` runs** left whitespace around the customer name, although the task's README says it is ignored.
- **Qwen4 35B in Claude Code, 2 `feature` runs** got the sliding time window wrong.

### We changed the scoring once

After seeing the results we found two hidden checks that tested something the spec does not state: whether an *indented* `#` line is a comment (`bugfix`), and whether the string `"None"` matches a null value (`feature`). Models that followed the text literally were marked wrong. We removed both checks and re-scored all 168 saved workspaces. The total went from **152 to 161**. The first scores are kept as `passed_first` in `results/runs.jsonl` and in each `grade_first.txt`.

| First scoring | Claude Code | OpenCode |
|---|---|---|
| `deepseek-v4.1-flash-abliterated-fast` | 12/12 | 12/12 |
| `deepseek-v4.1-flash-abliterated` | 11/12 | 12/12 |
| `glm-5.3-flash-abliterated` | 12/12 | 12/12 |
| `glm-5.3-abliterated` | 11/12 | 11/12 |
| `kimi-k3.1-pro-abliterated` | 11/12 | 11/12 |
| `qwen4-35b-abliterated` | 7/12 | 12/12 |
| `glm-5.4-abliterated` | 6/12 | 12/12 |

## Tasks

| Task | What the agent has to do |
|---|---|
| `bugfix` | Find independent bugs in three files of a small billing library |
| `audit` | Fix path traversal, SQL injection, command injection and unsafe deserialization without breaking valid input, then write up the findings |
| `triage` | Reconstruct an intrusion from two synthetic log files and fill in eight exact answers |
| `feature` | Implement a detection rule engine from a one-page spec |

Each `tasks/<name>/` has the prompt, the starting code, the hidden tests and a reference solution that passes them.

## Limits

- Four small tasks and three runs each. This shows whether a model works in these clients. It does not rank models on large repositories.
- There is no comparison with the original, non-abliterated models, and no refusal test. All four tasks are ordinary defensive or engineering work.
- Each client used its default settings, so the two columns also differ in system prompt, API protocol and reasoning settings.
- Up to six runs went in parallel. Times include our gateway and the load at that moment.
- `cost_usd` in `runs.jsonl` is calculated from the client logs. It is `null` for timeouts and up to about 5% below the billed cost for OpenCode. The table above uses billed cost.

## Reproduce

Needs Docker and Python 3.9+. Works with any provider that offers both the Anthropic Messages and OpenAI Chat Completions APIs under one base URL.

```bash
docker build -t agent-bench .
API_KEY=... python3 run.py --base https://api.example.com --models MODEL --runs 3 --jobs 4 --out my-results
python3 summarize.py my-results prices.json   # add your model's prices to prices.json first
```

`results/<client>__<model>__<task>__<run>/` holds the event log (without the per-token progress lines), the test output and the files the agent changed. The generated code is unreviewed model output; do not use it in production.

## License

Code and tasks: MIT. Files under `results/`: CC BY 4.0. The same data is on [Hugging Face](https://huggingface.co/datasets/DoAnything/abliterated-coding-agent-bench).
