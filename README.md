# Exposure — Daily Patch Planning (Dark Factory Hackathon)

Solo entry by Maxat Shaimardinov for the **Starfield x BAND: Dark Factory** hackathon (**Exposure** track).

Three Codex agents running in one BAND Desktop room (`Toy Le`, `Build`, and `Toy Review`) planned, implemented, and independently reviewed a backend service that tracks deployed software across a fleet, matches deployments against published advisories, and generates daily patch plans.

## Scope and verified result

- **Claimed stage**: **Stage 1** (`stage-1/`, reviewed commit `3f2deca3ba35280f64931290945d84043a185f03`).
- **Organizer harness**: passes **8/8** shipped Stage 1 checks in isolated mode.
- **Stage 2**: started in the same room after Stage 1 acceptance, but interrupted by a host reboot before completion; Stage 2 is not claimed in this submission.

## Run locally

From the repository root, with Docker running:

```sh
docker build -t exposure-stage-1 stage-1
docker run --rm --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Check readiness:

```sh
curl -fsS http://localhost:8080/health
```

A running service returns HTTP 200 and `{"status":"ok"}`.

To exercise the API, initialize a test fleet with `POST /_test/reset`, ingest scans, releases, and advisories, inspect `/summary` and open exposures, and compute daily patch plans with `POST /plans`. State transfer between containers uses `GET /_test/export` and `POST /_test/import`. See `stage-1/RUN.md` for full container and local Python 3.11+ run instructions.

## Repository layout

- `stage-1/` — complete Stage 1 HTTP service (`service.py`, `model.py`, `Dockerfile`, `RUN.md`; Python 3.13 standard library and SQLite, no external runtime dependencies).
- `FACTORY.md` — factory design, seat roles, handoff workflow, independent review findings, delivery timing, and usage note.
- `mandates/` — generic seat mandates (`toy-le.md`, `build.md`, `toy-review.md`) naming each seat's harness, model, and effort.
- `room.json` — full unedited BAND Console session export (`Exposure - competition`).

## Known limitations

- Covers the Stage 1 API only (no browser UI; Stage 2 is not claimed).
- Intended to run locally with test data under the Exposure track API.
