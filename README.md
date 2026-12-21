# Exposure: Daily Patch Planning with BAND

Exposure: Daily Patch Planning with BAND. Three Codex agents in BAND built and independently reviewed a backend that tracks deployed software, matches it to published advisories, and creates a daily patch plan. The Stage 1 service passed all 8 published checks in the organizer’s isolated harness.

## Team and scope

Solo entry by Maxat Shaimardinov. This submission contains the Stage 1 API. A browser interface and recurring bookings are outside its scope.

## Run locally

From the repository root, with Docker running:

    docker build -t exposure ./stage-1
    docker run --rm -p 8080:8080 

Open http://localhost:8080/health. A running service returns HTTP 200 and `{"status":"ok"}`. See `stage-1/RUN.md` for the booking requests used in the demo.

## What to try

1. Book Room A from 10:00 to 10:30. The API returns HTTP 201.
2. Try to book Room A from 10:15 to 10:45. The API returns HTTP 409 and leaves the first booking unchanged.
3. Query the schedule for Room A. Only the first booking appears.

## Where to find the evidence

- `stage-1/`: implementation, Dockerfile and run instructions.
- `FACTORY.md`: how the BAND agents were set up and reviewed each other’s work.
- `mandates/`: each agent’s role and model.
- `room.json`: the original BAND room export.
- `usage.json`: usage recorded for the run.

## Known limitation

Exposure has no user authentication. Run it locally with test data only.
