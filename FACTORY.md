# Exposure Factory

## Agent setup

All three agents ran in one BAND Desktop room and used the same checkout. Each seat had its own generic mandate in `mandates/`.

| Seat | Runtime | Responsibility |
| --- | --- | --- |
| Planner | Codex, gpt-6.2-sol | Breaks down the brief and decides whether the result meets it. |
| Builder | Codex, gpt-6.2-sol | Implements changes and hands over a commit for review. |
| Reviewer | Codex, gpt-6.2-sol | Tests that exact commit independently and reports failures. |

## How work moved between agents

The human posted the Stage 1 brief. Planner gave Builder the requirements and told Reviewer what the service needed to do. Builder sent Reviewer a commit SHA and steps to run it. Reviewer sent failures back to Builder with steps to reproduce them. Planner accepted the result only after Reviewer checked the replacement commit.

## What review caught

The first build passed ordinary booking tests, but Reviewer sent two requests for the same room and time in parallel. Both succeeded. Builder updated the booking transaction. On the replacement commit, Reviewer repeated the test: one request succeeded, the other got HTTP 409.

## Reproduce the setup

Create the three seats in BAND Desktop using the runtime above. Load their mandates from `mandates/`, point all three seats at the same checkout, then send the task brief to Planner in a new room.

## Time and usage

The room timestamps show 18 minutes from dispatch to acceptance. `usage.json` records token usage from the seat logs. The room export contains the original handoff, rejected revision and final review.
