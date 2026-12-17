"""Validation and state transitions for Exposure Stage 1."""

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache
from heapq import nsmallest
from operator import itemgetter

IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


class Refusal(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.response = {"error": {"code": code, "message": message}}


def require(condition, message):
    if not condition:
        raise Refusal(422, "validation_failed", message)


def conflict(code):
    raise Refusal(409, code, code.replace("_", " ").capitalize())


def missing():
    raise Refusal(404, "not_found", "Resource not found")


def fields(value, required, optional=()):
    require(isinstance(value, dict), "Expected an object")
    require(set(required) <= value.keys() <= set(required) | set(optional),
            "Unexpected or missing fields")


def matching(value, pattern, field):
    require(isinstance(value, str) and pattern.fullmatch(value), f"Invalid {field}")


def integer(value, field, minimum, maximum=None):
    require(type(value) is int and value >= minimum and (maximum is None or value <= maximum),
            f"Invalid {field}")


def token(value):
    require(isinstance(value, str) and value != "", "Expected a nonempty token")


def windows(value):
    require(isinstance(value, list) and 1 <= len(value) <= 7, "Invalid windows")
    for day in value:
        integer(day, "window", 0, 6)
    require(len(set(value)) == len(value), "Duplicate windows")


@lru_cache(maxsize=8192)
def version_key(value):
    return tuple(map(int, value.split(".")))


def range_keys(value):
    return tuple(tuple(version_key(r[name]) if r[name] is not None else None
                       for name in ("introduced", "fixed")) for r in value)


@lru_cache(maxsize=131072)
def affected(ranges, version):
    return any((start is None or start <= version) and (end is None or version < end)
               for start, end in ranges)


def validate_reset(body):
    roles = ("feed_token", "scanner_token", "ops_token")
    fields(body, ("teams", "deployments", *roles))
    tokens = list(body[role] for role in roles)
    teams = set()
    deployments = set()
    require(isinstance(body["teams"], list), "Expected a team list")
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        matching(team["team_id"], IDENTIFIER, "team_id")
        require(team["team_id"] not in teams, "Duplicate team ID")
        teams.add(team["team_id"])
        tokens.append(team["token"])
    for value in tokens:
        token(value)
    require(len(set(tokens)) == len(tokens), "Duplicate token")
    require(isinstance(body["deployments"], list), "Expected a deployment list")
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        matching(deployment["deployment_id"], IDENTIFIER, "deployment_id")
        matching(deployment["team_id"], IDENTIFIER, "team_id")
        require(deployment["team_id"] in teams, "Unknown team")
        require(deployment["deployment_id"] not in deployments, "Duplicate deployment ID")
        deployments.add(deployment["deployment_id"])
        integer(deployment["criticality"], "criticality", 1, 5)
        windows(deployment["windows"])


def validate(operation, body):
    required = {
        "release": ("package", "version"),
        "advisory": ("advisory_id", "package", "ranges", "severity", "likelihood"),
        "exploit": (),
        "scan": ("packages",),
        "change": (),
        "token": ("token",),
        "plan": ("slots",),
    }
    optional = {"change": ("criticality", "windows"), "token": ("role", "team_id")}
    fields(body, ("day", *required[operation]), optional.get(operation, ()))
    integer(body["day"], "day", 0)

    if operation in ("release", "advisory"):
        matching(body["package"], PACKAGE, "package")
    if operation == "release":
        matching(body["version"], VERSION, "version")
    if operation == "advisory":
        matching(body["advisory_id"], IDENTIFIER, "advisory_id")
        integer(body["severity"], "severity", 0, 100)
        integer(body["likelihood"], "likelihood", 0, 1000)
        ranges = body["ranges"]
        require(isinstance(ranges, list) and 1 <= len(ranges) <= 10, "Invalid ranges")
        for bounds in ranges:
            fields(bounds, ("introduced", "fixed"))
            for value in bounds.values():
                if value is not None:
                    matching(value, VERSION, "range boundary")
            start, end = bounds["introduced"], bounds["fixed"]
            require(start is None or end is None or version_key(start) < version_key(end),
                    "Range must end after it starts")
    if operation == "scan":
        require(isinstance(body["packages"], list), "Expected a package list")
        seen = set()
        for entry in body["packages"]:
            fields(entry, ("package", "version"))
            matching(entry["package"], PACKAGE, "package")
            matching(entry["version"], VERSION, "version")
            require(entry["package"] not in seen, "Duplicate package")
            seen.add(entry["package"])
    if operation == "change":
        require(len(body) > 1, "Expected a deployment change")
        if "criticality" in body:
            integer(body["criticality"], "criticality", 1, 5)
        if "windows" in body:
            windows(body["windows"])
    if operation == "token":
        token(body["token"])
        require(("role" in body) != ("team_id" in body), "Specify one token recipient")
        if "role" in body:
            require(body["role"] in ("feed", "scanner"), "Invalid role")
        else:
            matching(body["team_id"], IDENTIFIER, "team_id")
    if operation == "plan":
        integer(body["slots"], "slots", 0, 1000)


def fix_delay(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def weight(deployment, advisory, overdue):
    return deployment["criticality"] * advisory_weight(advisory, overdue)


def advisory_weight(advisory, overdue):
    return (advisory["severity"] * (10 if advisory["exploited_day"] is not None else 1)
            * (5 if overdue else 1))


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.tokens = {}
        self.active_token = {}
        self.deployments = {}
        self.installed = {}
        self.releases = defaultdict(dict)
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.open = {}
        self.plans = {}
        self.sorted_releases = {}
        self.targets = {}
        self.exposure_profiles = {}
        self.plan_choices = {}
        self.summary_cache = None
        if reset is not None:
            validate_reset(reset)
            for role in ("feed", "scanner", "ops"):
                self.set_token((role, ""), reset[f"{role}_token"])
            for team in reset["teams"]:
                self.set_token(("team", team["team_id"]), team["token"])
            for record in reset["deployments"]:
                deployment_id = record["deployment_id"]
                self.deployments[deployment_id] = dict(record, packages=[], last_scan_day=None)
                self.installed[deployment_id] = {}
                self.open[deployment_id] = {}

    def set_token(self, caller, value):
        self.active_token[caller] = value
        self.tokens[value] = caller

    def caller(self, value):
        caller = self.tokens.get(value)
        if caller is None or self.active_token[caller] != value:
            raise Refusal(401, "unauthenticated", "Unknown or missing bearer token")
        return caller

    def deployment(self, deployment_id, caller):
        record = self.deployments.get(deployment_id)
        if record is None or (caller[0] == "team" and caller[1] != record["team_id"]):
            missing()
        return record

    def advisory(self, advisory_id):
        if advisory_id not in self.advisories:
            missing()
        return self.advisories[advisory_id]

    def apply(self, operation, resource, body, recorded_plan=None):
        day = body["day"]
        if day < self.day:
            conflict("stale_time")
        change = getattr(self, f"write_{operation}")
        if operation == "plan":
            result = change(resource, body, recorded_plan)
        else:
            result = change(resource, body)
        self.day = day
        self.summary_cache = None
        return result

    def write_release(self, resource, body):
        releases = self.releases[body["package"]]
        if body["version"] in releases:
            conflict("already_released")
        releases[body["version"]] = body["day"]
        self.plan_choices.clear()
        self.sorted_releases.pop(body["package"], None)
        for advisory_id in self.by_package.get(body["package"], {}):
            self.targets.pop(advisory_id, None)
        return 201, {"release": body}

    def write_advisory(self, resource, body):
        advisory_id = body["advisory_id"]
        if advisory_id in self.advisories:
            conflict("already_exists")
        advisory = {key: value for key, value in body.items() if key != "day"}
        day = body["day"]
        advisory.update(published_day=day, exploited_day=None)
        self.advisories[advisory_id] = advisory
        package = advisory["package"]
        ranges = range_keys(advisory["ranges"])
        self.by_package[package][advisory_id] = ranges
        for deployment_id, packages in self.installed.items():
            version = packages.get(package)
            if version is not None and affected(ranges, version_key(version)):
                self.open[deployment_id][advisory_id] = (day, day + fix_delay(advisory["severity"]))
                self.exposure_profiles.pop(deployment_id, None)
        self.plan_choices.clear()
        return 201, {"advisory": advisory}

    def write_exploit(self, resource, body):
        advisory = self.advisories[resource]
        if advisory["exploited_day"] is not None:
            conflict("already_exploited")
        self.advisories[resource] = dict(advisory, exploited_day=body["day"])
        self.plan_choices.clear()
        return 200, {"advisory": self.advisories[resource]}

    def write_scan(self, resource, body):
        packages = {entry["package"]: entry["version"] for entry in body["packages"]}
        if any(version not in self.releases.get(package, {}) for package, version in packages.items()):
            conflict("unknown_release")
        old = self.open[resource]
        current = {}
        profile = []
        day = body["day"]
        for package, version in packages.items():
            parsed = version_key(version)
            for advisory_id, ranges in self.by_package.get(package, {}).items():
                if affected(ranges, parsed):
                    if advisory_id in old:
                        current[advisory_id] = old[advisory_id]
                    else:
                        severity = self.advisories[advisory_id]["severity"]
                        current[advisory_id] = (day, day + fix_delay(severity))
                    profile.append((advisory_id, current[advisory_id][1], parsed))
        self.open[resource] = current
        self.installed[resource] = packages
        self.exposure_profiles[resource] = tuple(profile)
        self.plan_choices.clear()
        entries = [{"package": name, "version": packages[name]} for name in sorted(packages)]
        deployment = dict(self.deployments[resource], packages=entries, last_scan_day=day)
        self.deployments[resource] = deployment
        return 200, {"deployment": deployment}

    def write_change(self, resource, body):
        changes = {key: value for key, value in body.items() if key != "day"}
        deployment = dict(self.deployments[resource], **changes)
        self.deployments[resource] = deployment
        return 200, {"deployment": deployment}

    def write_token(self, resource, body):
        caller = ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
        if caller not in self.active_token:
            missing()
        if body["token"] in self.tokens:
            conflict("token_taken")
        self.set_token(caller, body["token"])
        return 200, {"token": {key: value for key, value in body.items() if key != "token"}}

    def write_plan(self, resource, body, recorded_plan):
        day, slots = body["day"], body["slots"]
        if day in self.plans:
            conflict("already_planned")
        upgrades = self.upgrades(day, slots) if recorded_plan is None else recorded_plan
        plan = dict(body, upgrades=upgrades)
        self.plans[day] = plan
        return 201, {"plan": plan}

    def qualifying_releases(self, advisory_id, package):
        if advisory_id not in self.targets:
            releases = self.sorted_releases.get(package)
            if releases is None:
                releases = sorted((version_key(value), value) for value in self.releases[package])
                self.sorted_releases[package] = releases
            covered = []
            for start, end in self.by_package[package][advisory_id]:
                first = 0 if start is None else bisect_left(releases, start, key=itemgetter(0))
                stop = len(releases) if end is None else bisect_left(releases, end, key=itemgetter(0))
                covered.append((first, stop))
            # Gaps in the union of covered release positions are the qualifying releases.
            eligible = []
            cursor = 0
            for first, stop in sorted(covered):
                if first > cursor:
                    eligible.extend(releases[cursor:first])
                cursor = max(cursor, stop)
            eligible.extend(releases[cursor:])
            self.targets[advisory_id] = eligible
        return self.targets[advisory_id]

    def upgrades(self, day, slots):
        if not slots:
            return []
        fixable = {}
        for package, advisories in self.by_package.items():
            if package in self.releases:
                for advisory_id in advisories:
                    releases = self.qualifying_releases(advisory_id, package)
                    if releases:
                        advisory = self.advisories[advisory_id]
                        fixable[advisory_id] = package, releases, advisory_weight(advisory, False)
        if not fixable:
            return []
        eligible = []
        weekday = day % 7
        for deployment_id, exposures in self.open.items():
            deployment = self.deployments[deployment_id]
            if weekday not in deployment["windows"]:
                continue
            if deployment_id not in self.exposure_profiles:
                installed = {package: version_key(version)
                             for package, version in self.installed[deployment_id].items()}
                self.exposure_profiles[deployment_id] = tuple(
                    (advisory_id, deadline, installed[self.advisories[advisory_id]["package"]])
                    for advisory_id, (_, deadline) in exposures.items()
                )
            profile = self.exposure_profiles[deployment_id]
            for package, (negative_weight, advisory_id, target) in self.choices(profile, day, fixable).items():
                eligible.append((negative_weight * deployment["criticality"], deployment_id,
                                 advisory_id, package, target))
        return [{"deployment_id": deployment_id, "package": package, "version": target}
                for _, deployment_id, _, package, target in nsmallest(slots, eligible)]

    def choices(self, profile, day, fixable):
        # Criticality scales every advisory on a deployment equally. A profile can
        # share its best upgrade until a qualifying exposure becomes overdue.
        cached = self.plan_choices.get(profile)
        if cached is not None:
            until, best = cached
            if until is None or day <= until:
                return best
        highest = {}
        next_deadline = None
        for advisory_id, deadline, version in profile:
            options = fixable.get(advisory_id)
            if options is None:
                continue
            package, releases, base_weight = options
            if releases[-1][0] <= version:
                continue
            overdue = day > deadline
            if not overdue and (next_deadline is None or deadline < next_deadline):
                next_deadline = deadline
            priority = -base_weight * (5 if overdue else 1), advisory_id
            previous = highest.get(package)
            if previous is None or priority < previous[0]:
                highest[package] = priority, version, releases
        best = {}
        for package, (priority, version, releases) in highest.items():
            index = bisect_right(releases, version, key=itemgetter(0))
            best[package] = *priority, releases[index][1]
        self.plan_choices[profile] = next_deadline, best
        return best

    def validate_plan(self, day, slots, upgrades):
        require(isinstance(upgrades, list) and len(upgrades) <= slots, "Invalid recorded plan")
        selected = set()
        weekday = day % 7
        for entry in upgrades:
            fields(entry, ("deployment_id", "package", "version"))
            deployment_id, package, target = entry["deployment_id"], entry["package"], entry["version"]
            matching(deployment_id, IDENTIFIER, "deployment_id")
            matching(package, PACKAGE, "package")
            matching(target, VERSION, "version")
            deployment = self.deployments.get(deployment_id)
            require(deployment is not None and weekday in deployment["windows"], "Invalid plan window")
            current = self.installed[deployment_id].get(package)
            require(current is not None and target in self.releases.get(package, {})
                    and version_key(target) > version_key(current), "Invalid plan upgrade")
            group = deployment_id, package
            require(group not in selected, "Repeated plan upgrade")
            require(any(advisory_id in self.open[deployment_id] and not affected(ranges, version_key(target))
                        for advisory_id, ranges in self.by_package.get(package, {}).items()),
                    "Plan upgrade closes no exposure")
            selected.add(group)
        if len(selected) < slots:
            require(len(self.upgrades(day, slots)) == len(selected), "Recorded plan leaves a usable slot")

    def exposures(self, caller, query):
        require(query.keys() <= {"deployment_id", "limit", "after"}, "Unknown query parameter")
        require(all(len(values) == 1 for values in query.values()), "Repeated query parameter")
        deployment_id = query.get("deployment_id", [None])[0]
        limit = query.get("limit", ["100"])[0]
        require(re.fullmatch(r"[0-9]+", limit) and len(limit.lstrip("0")) <= 3, "Invalid limit")
        limit = int(limit.lstrip("0") or "0")
        integer(limit, "limit", 1, 500)
        cursor = query.get("after", [None])[0]
        after = ("", "")
        if cursor is not None:
            parts = cursor.split("/")
            require(len(parts) == 2, "Invalid cursor")
            for part in parts:
                matching(part, IDENTIFIER, "cursor ID")
            after = tuple(parts)
        if deployment_id is not None:
            self.deployment(deployment_id, caller)
        deployment_ids = [deployment_id] if deployment_id is not None else sorted(self.deployments)
        results = []
        for current in deployment_ids:
            if current < after[0]:
                continue
            if caller[0] == "team" and self.deployments[current]["team_id"] != caller[1]:
                continue
            for advisory_id, (opened, deadline) in sorted(self.open[current].items()):
                if (current, advisory_id) <= after:
                    continue
                if len(results) == limit:
                    return {"exposures": results, "has_more": True}
                advisory = self.advisories[advisory_id]
                package = advisory["package"]
                results.append({
                    "deployment_id": current, "advisory_id": advisory_id, "package": package,
                    "version": self.installed[current][package], "opened_day": opened,
                    "fix_by": deadline, "exploited": advisory["exploited_day"] is not None,
                    "overdue": self.day > deadline,
                })
        return {"exposures": results, "has_more": False}

    def summary(self):
        if self.summary_cache is None:
            overdue = exploited = risk = total = 0
            for deployment_id, exposures in self.open.items():
                deployment = self.deployments[deployment_id]
                total += len(exposures)
                for advisory_id, (_, deadline) in exposures.items():
                    advisory = self.advisories[advisory_id]
                    late = self.day > deadline
                    overdue += late
                    exploited += advisory["exploited_day"] is not None
                    risk += weight(deployment, advisory, late)
            self.summary_cache = dict(day=self.day, open_exposures=total, overdue=overdue,
                                      exploited_open=exploited, risk=risk)
        return self.summary_cache
