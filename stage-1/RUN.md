# Run Exposure Stage 1

From the repository root, build and start the service in Docker.

```sh
docker build -t exposure-stage-1 stage-1
docker run --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Run `curl -fsS http://localhost:8080/health` to check readiness. Initialize a test fleet with
`POST /_test/reset` using the Stage 1 reset body. `docker restart exposure-stage-1` preserves
the SQLite journal and request results in the container’s writable layer. To transfer state to
another container, pass the JSON from `GET /_test/export` to `POST /_test/import` unchanged.

The service also runs locally with Python 3.11 or newer and uses only the standard library.

```sh
PORT=8080 STATE_DB=./exposure.sqlite python3 stage-1/service.py
```

Plans use Stage 1’s starting policy, ordering eligible exposures by weight and choosing the
oldest qualifying release. Each plan records at most one upgrade per deployment and package.
Only a later scan changes what a deployment runs.
