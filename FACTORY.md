# Exposure Factory

## Agent setup

All three seats ran in one BAND Desktop room (`Exposure - competition`, room id `9e27cba6-8cf4-4e5f-8fe9-b86172c8c6e8`) and shared the same repository checkout (`/home/builder/dark-factory`, branch `main`). Each seat used its own generic mandate in `mandates/`.

| Seat | Handle | Harness & Model | Effort | Responsibility |
| --- | --- | --- | --- | --- |
| Toy Le | `@toy-le` | Codex, `gpt-6.2-sol` | medium | Coordinator: reads the stage spec, sends complete requirements to both seats, tracks acceptance criteria, and pushes the verified revision. |
| Build | `@build` | Codex, `gpt-6.2-sol` | medium | Implementer: implements the service in `stage-1/`, runs local checks, commits to `main`, and sends the exact commit SHA and evidence for review. |
| Toy Review | `@toy-review` | Codex, `gpt-6.2-sol` | medium | Independent Reviewer: checks the exact commit SHA from an isolated checkout against the full specification, including dense and edge cases beyond the shipped examples, and reports reproducible failures. |

## How work moved between agents

1. The human sent a single Stage 1 dispatch (`2026-12-17T16:10:38Z`) with no further intervention.
2. `@toy-le` read `spec/stage-1.md`, created shared tasks, and delivered the full Stage 1 specification to `@build` and `@toy-review` across five numbered room messages.
3. `@build` implemented Stage 1 and handed off each exact commit SHA on `main` to `@toy-review`.
4. `@toy-review` independently tested each commit and returned reproducible blocking reports whenever a requirement failed.
5. `@toy-le` accepted Stage 1 and fast-forward pushed `origin/main` only after `@toy-review` verified the final commit (`3f2deca3ba35280f64931290945d84043a185f03`) at `2026-12-17T16:25:40Z`.

## What independent review caught

The factory's separate reviewer seat caught two performance regressions under dense §2 planning workloads before acceptance:

- **Revision 1 (`f43fef9`)**: Passed functional API tests, but `@toy-review` ran a dense cold workload (`POST /plans {day:0, slots:1}` with 300 eligible deployments running distinct versions of one package, 3,000 releases, and 600 open-ended advisory ranges). The request hit a **3.004 s** HTTP timeout (above the **1 s** limit) and was rejected.
- **Revision 2 (`5e893a3`)**: `@build` optimized planning and state transfer, but `@toy-review` re-ran cold workloads and still found two §2 latency violations: **1,871 ms** on open-ended ranges and a **3,005 ms** timeout on ten touching ranges (both over the 1 s limit), with exact reproduction commands.
- **Revision 3 (`3f2deca`)**: `@build` indexed qualifying releases for dense patch plans. `@toy-review` independently re-verified both cold workloads: open-ended ranges completed in **22 ms** and ten touching ranges completed in **528 ms** (both well within 1 s), alongside API checks, 50 concurrent retries, export/import, SIGKILL recovery, and 12 planner oracle cases.

## Reproduce the setup

Create three seats in BAND Desktop (`Toy Le`, `Build`, `Toy Review`) on Codex (`gpt-6.2-sol`, effort `medium`), load their generic mandates from `mandates/`, point all three seats at the same shared repository checkout, add them to one room, and dispatch the Stage 1 task to `@toy-le`.

## Time and usage

- **Stage 1 delivery time**: **15m 02s** from initial dispatch (`2026-12-17T16:10:38Z`) to coordinator acceptance report (`2026-12-17T16:25:40Z`), measured directly from timestamps in `room.json`.
- **Stage 2 note**: Stage 2 was dispatched in the same room at `2026-12-17T16:27:17Z`, but the host rebooted before completion; only Stage 1 is claimed.
- **Token usage**: The BAND room export does not include token totals, and the Codex session logs from the original agent environment (`/home/builder/dark-factory`) were lost when the machine rebooted. Rather than submitting unverified zeros, `usage.json` is omitted and token spend is reported as unverified.
