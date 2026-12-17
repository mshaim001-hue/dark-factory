"""HTTP routing and a durable journal for Exposure Stage 1."""

import hashlib
import json
import os
import re
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

from model import Fleet, Refusal, conflict, fields, missing, require, validate

FORMAT = "exposure-stage-1-v1"
ROUTES = {
    ("POST", "/releases"): ("release", ("feed",)),
    ("POST", "/advisories"): ("advisory", ("feed",)),
    ("POST", "/advisories/{id}/exploited"): ("exploit", ("feed",)),
    ("GET", "/advisories/{id}"): ("read_advisory", ("ops",)),
    ("GET", "/deployments/{id}"): ("read_deployment", ("team", "ops")),
    ("POST", "/deployments/{id}/scans"): ("scan", ("scanner",)),
    ("POST", "/deployments/{id}/changes"): ("change", ("ops",)),
    ("POST", "/tokens"): ("token", ("ops",)),
    ("POST", "/plans"): ("plan", ("ops",)),
    ("GET", "/exposures"): ("exposures", ("team", "ops")),
    ("GET", "/summary"): ("summary", ("ops",)),
}
PATTERNS = [(method, re.compile(re.escape(path).replace(r"\{id\}", r"([^/]+)")), route)
            for (method, path), route in ROUTES.items() if "{id}" in path]


def route_for(method, path):
    if (method, path) in ROUTES and "{id}" not in path:
        operation, allowed = ROUTES[method, path]
        return operation, allowed, None
    for verb, pattern, route in PATTERNS:
        match = pattern.fullmatch(path)
        if verb == method and match is not None:
            return *route, match[1]
    return None, (), None


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


def decode(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (TypeError, ValueError, RecursionError):
        raise Refusal(422, "validation_failed", "Expected valid JSON") from None


def check_resource(fleet, operation, resource, caller):
    if operation in ("read_advisory", "exploit"):
        fleet.advisory(resource)
    if operation in ("read_deployment", "scan", "change"):
        fleet.deployment(resource, caller)


def mutation_result(fleet, operation, resource, body, recorded_plan=None):
    try:
        return fleet.apply(operation, resource, body, recorded_plan)
    except Refusal as error:
        return error.status, error.response


def digest(reset, events):
    checksum = hashlib.sha256()
    checksum.update(encode(reset).encode("ascii"))
    for event in events:
        checksum.update(b"\n")
        checksum.update(encode(event).encode("ascii"))
    return checksum.hexdigest()


def replay(reset, events, trusted=False):
    fleet = Fleet(reset)
    retries = {}
    for event in events:
        fields(event, ("role", "key", "path", "body", "status", "response"))
        role, key, path = event["role"], event["key"], event["path"]
        require(isinstance(path, str) and isinstance(role, str)
                and isinstance(key, str) and 1 <= len(key) <= 200, "Invalid journal entry")
        operation, allowed, resource = route_for("POST", path)
        require(role in allowed and (role, key) not in retries, "Invalid journal caller or key")
        check_resource(fleet, operation, resource, (role, ""))
        body = event["body"]
        validate(operation, body)
        saved_plan = None
        if operation == "plan" and event["status"] == 201:
            # Restore the original decisions even if the planner changes.
            fields(event["response"], ("plan",))
            plan = event["response"]["plan"]
            fields(plan, ("day", "slots", "upgrades"))
            saved_plan = plan["upgrades"]
            if not trusted:
                fleet.validate_plan(body["day"], body["slots"], saved_plan)
        status, response = mutation_result(fleet, operation, resource, body, saved_plan)
        require(status == event["status"] and encode(response) == encode(event["response"]),
                "Journal result does not match")
        retries[role, key] = (path, encode(body), status, encode(response))
    return fleet, retries


class Store:
    def __init__(self, filename):
        Path(filename).parent.mkdir(parents=True, exist_ok=True)
        self.lock = Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS seed (body TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (entry TEXT NOT NULL)")
        self.db.commit()
        row = self.db.execute("SELECT body FROM seed").fetchone()
        self.seed = json.loads(row[0]) if row else None
        self.fleet, self.retries = replay(self.seed, self.events(), trusted=True)

    def events(self):
        return (json.loads(row[0]) for row in self.db.execute("SELECT entry FROM journal ORDER BY rowid"))

    def replace(self, seed, events, fleet, retries):
        with self.db:
            self.db.execute("DELETE FROM seed")
            self.db.execute("DELETE FROM journal")
            self.db.execute("INSERT INTO seed VALUES (?)", (encode(seed),))
            self.db.executemany("INSERT INTO journal VALUES (?)", ((encode(event),) for event in events))
        self.seed, self.fleet, self.retries = seed, fleet, retries

    def test_endpoint(self, method, path, raw):
        if method == "GET" and path == "/_test/export":
            events = list(self.events())
            document = dict(format=FORMAT, reset=self.seed, events=events,
                            checksum=digest(self.seed, events))
            return 200, encode(document)
        if method == "POST" and path == "/_test/reset":
            seed = decode(raw)
            require(seed is not None, "Expected reset configuration")
            self.replace(seed, [], Fleet(seed), {})
            return 204, ""
        if method == "POST" and path == "/_test/import":
            snapshot = decode(raw)
            fields(snapshot, ("format", "reset", "events", "checksum"))
            seed, events = snapshot["reset"], snapshot["events"]
            require(snapshot["format"] == FORMAT and isinstance(events, list)
                    and (seed is not None or not events), "Invalid state transfer format")
            require(snapshot["checksum"] == digest(seed, events), "Invalid state transfer checksum")
            try:
                fleet, retries = replay(seed, events)
            except Refusal:
                raise Refusal(422, "validation_failed", "Invalid state transfer journal") from None
            self.replace(seed, events, fleet, retries)
            return 204, ""
        missing()

    def dispatch(self, method, path, query, headers, raw):
        if method == "GET" and path == "/health":
            return 200, '{"status":"ok"}'
        with self.lock:
            try:
                if path.startswith("/_test/"):
                    return self.test_endpoint(method, path, raw)
                return self.handle_api(method, path, query, headers, raw)
            except Refusal as error:
                return error.status, encode(error.response)

    def handle_api(self, method, path, query, headers, raw):
        scheme, _, supplied = headers.get("Authorization", "").partition(" ")
        caller = self.fleet.caller(supplied if scheme.lower() == "bearer" else None)
        operation, allowed, resource = route_for(method, path)
        if operation is None:
            missing()
        if caller[0] not in allowed:
            raise Refusal(403, "forbidden", "Caller cannot perform this operation")
        check_resource(self.fleet, operation, resource, caller)
        if method == "GET":
            if operation == "read_advisory":
                result = {"advisory": self.fleet.advisories[resource]}
            elif operation == "read_deployment":
                result = {"deployment": self.fleet.deployments[resource]}
            elif operation == "exposures":
                result = self.fleet.exposures(caller, parse_qs(query, keep_blank_values=True))
            else:
                result = self.fleet.summary()
            return 200, encode(result)

        body = decode(raw)
        validate(operation, body)
        keys = headers.get_all("Idempotency-Key", [])
        require(len(keys) == 1 and 1 <= len(keys[0]) <= 200, "Invalid Idempotency-Key")
        key = caller[0], keys[0]
        fingerprint = encode(body)
        if key in self.retries:
            past_path, past_body, status, response = self.retries[key]
            if (path, fingerprint) != (past_path, past_body):
                conflict("idempotency_key_reuse")
            return status, response

        status, response = mutation_result(self.fleet, operation, resource, body)
        event = dict(role=key[0], key=key[1], path=path, body=body, status=status, response=response)
        try:
            with self.db:
                self.db.execute("INSERT INTO journal VALUES (?)", (encode(event),))
        except sqlite3.Error:
            # The cache may have advanced. Restarting reconstructs it from committed entries.
            os._exit(1)
        response_text = encode(response)
        self.retries[key] = path, fingerprint, status, response_text
        return status, response_text


class Handler(BaseHTTPRequestHandler):
    def request(self):
        target = urlsplit(self.path)
        raw = b""
        if self.command == "POST":
            length = self.headers.get("Content-Length", "0")
            if re.fullmatch(r"[0-9]{1,18}", length):
                raw = self.rfile.read(int(length))
        status, payload = self.server.store.dispatch(
            self.command, unquote(target.path), target.query, self.headers, raw,
        )
        encoded = payload.encode("ascii")
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        if encoded:
            self.wfile.write(encoded)

    do_GET = do_POST = request

    def log_message(self, format, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    sys.set_int_max_str_digits(0)  # The API does not bound nonnegative days.
    store = Store(os.environ.get("STATE_DB", "/data/exposure.sqlite"))
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.store = store
        server.serve_forever()
