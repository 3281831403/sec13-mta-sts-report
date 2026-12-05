"""MTA-STS policy and TLS-RPT report gating."""

from __future__ import annotations

import hashlib
import json

ERROR = "policy refused"
STAGES = ("policy", "mx", "report", "mode", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MODES = ("enforce", "testing", "none")
VERSION = "STSv1"
RESULTS = ("tlsa", "dnssec", "sts", "starttls")
DELIVERED = ("tlsa",)
POLICY_FAILURES = ("sts",)
MIN_AGE = 86_400
MAX_AGE = 31_557_600
MAX_MX = 8
MAX_RECORDS = 20
MAX_COUNT = 1_000_000
MAX_VOLUME = 10_000_000
FRESH_AGE = 86_400
FETCH_AGE_FACTOR = 2


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _host(value, limit=64):
    text = _text(value, limit)
    if text != text.lower() or text.count(".") < 1:
        raise ValueError(ERROR)
    labels = text.replace("*.", "").split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError(ERROR)
        if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in label):
            raise ValueError(ERROR)
    return text


def _within_domain(host, domain):
    """Exact domain or a direct/indirect subdomain of it (dot boundary)."""
    return host == domain or host.endswith("." + domain)


def _pattern(value, domain):
    text = _host(value)
    if "*" in text:
        if not text.startswith("*."):
            raise ValueError(ERROR)
        if "*" in text[2:]:
            raise ValueError(ERROR)
        remainder = text[2:]
        # The star replaces only the leftmost label; what follows must be a
        # complete host name that stays inside the declared domain.
        _host(remainder)
        if not _within_domain(remainder, domain):
            raise ValueError(ERROR)
    elif not _within_domain(text, domain):
        raise ValueError(ERROR)
    if not text:
        raise ValueError(ERROR)
    return text


def _matches(pattern, host):
    if pattern.startswith("*."):
        suffix = pattern[1:]
        if not host.endswith(suffix):
            return False
        label = host[: -len(suffix)]
        # A wildcard covers exactly one label: no dot, no extra star and a
        # legal single label. One layer fewer or more is out of scope.
        if not label or "." in label or "*" in label:
            return False
        if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in label):
            return False
        return True
    return host == pattern


def canonical_report(raw):
    """Serialize a policy input into the bytes a cache compares."""
    return json.dumps(
        raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a policy input."""
    return hashlib.sha256(canonical_report(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the MTA-STS vocabulary and the policy budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "modes": list(MODES),
        "results": list(RESULTS),
        "delivered": list(DELIVERED),
        "min_age": MIN_AGE,
        "max_age": MAX_AGE,
        "max_mx": MAX_MX,
        "max_records": MAX_RECORDS,
        "fresh_age": FRESH_AGE,
        "stages": list(STAGES),
    }


def parse_policy(raw):
    """Validate the policy version, mode, hosts and cache age."""
    if not isinstance(raw, dict) or set(raw) != {"domain", "policy", "fetch", "report"}:
        raise ValueError(ERROR)
    domain = _text(raw["domain"], 64)
    if domain != domain.lower() or domain.count(".") < 1:
        raise ValueError(ERROR)
    body = raw["policy"]
    if not isinstance(body, dict) or set(body) != {"version", "mode", "mx", "max_age"}:
        raise ValueError(ERROR)
    if body["version"] != VERSION:
        raise ValueError(ERROR)
    mode = _text(body["mode"], 12)
    if mode not in MODES:
        raise ValueError(ERROR)
    hosts = body["mx"]
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= MAX_MX:
        raise ValueError(ERROR)
    cleaned = []
    for item in hosts:
        cleaned.append(_pattern(item, domain))
    if len(set(cleaned)) != len(cleaned):
        raise ValueError(ERROR)
    max_age = _int(body["max_age"], MIN_AGE, MAX_AGE)
    fetch = raw["fetch"]
    if not isinstance(fetch, dict) or set(fetch) != {"present", "age"}:
        raise ValueError(ERROR)
    if fetch["present"] is not True:
        raise ValueError(ERROR)
    age = _int(fetch["age"], 0, 10**10)
    # 抓取块可用性：年龄不得超过策略缓存上限的两倍。
    if age > max_age * FETCH_AGE_FACTOR:
        raise ValueError(ERROR)
    # 缓存的实际有效期以策略 max_age 为准：越过策略上限的缓存按过期
    # 拒绝。公开边界 fetch(age=100_001) 配默认 max_age=86_400 锚定此处。
    if age > max_age:
        raise ValueError(ERROR)
    report = raw["report"]
    if not isinstance(report, dict) or set(report) != {"days", "records"}:
        raise ValueError(ERROR)
    _int(report["days"], 1, 30)
    if not isinstance(report["records"], list):
        raise ValueError(ERROR)
    return {
        "state": "policy",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "domain": domain,
        "mode": mode,
        "mx": cleaned,
        "max_age": max_age,
        "age": age,
        "source": raw,
        "records": [],
        "counts": {"delivered": 0, "failed": 0},
        "policy": DEFAULT_POLICY,
    }


def check_mx(state):
    """Check that every reported host is covered by the policy."""
    if state.get("state") != "policy":
        return state
    patterns = state["mx"]
    covered = []
    for item in state["source"]["report"]["records"]:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        host = _host(item.get("mx", ""))
        if not any(_matches(pattern, host) for pattern in patterns):
            raise ValueError(ERROR)
        if host not in covered:
            covered.append(host)
    state = dict(state)
    state["covered"] = sorted(covered)
    state["state"] = "mx"
    state["stage"] = "mx"
    state["stages"] = list(STAGES[:2])
    return state


def scan_report(state):
    """Aggregate the report records and their delivery results."""
    if state.get("state") != "mx":
        return state
    raw = state["source"]["report"]["records"]
    if not 1 <= len(raw) <= MAX_RECORDS:
        raise ValueError(ERROR)
    records = []
    delivered = 0
    failed = 0
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"mx", "result", "count", "reason"}:
            raise ValueError(ERROR)
        host = _host(item["mx"])
        result = _text(item["result"], 12)
        if result not in RESULTS:
            raise ValueError(ERROR)
        count = _int(item["count"], 1, MAX_COUNT)
        reason = _text(item["reason"], 64)
        if result in DELIVERED:
            delivered += count
        else:
            failed += count
        records.append({"mx": host, "result": result, "count": count, "reason": reason})
    if delivered + failed > MAX_VOLUME:
        raise ValueError(ERROR)
    out = dict(state)
    out["records"] = records
    out["counts"] = {"delivered": delivered, "failed": failed}
    out["state"] = "scanned"
    out["stage"] = "report"
    out["stages"] = list(STAGES[:3])
    return out


def judge_mode(state, policy=DEFAULT_POLICY):
    """Judge the STS mode, the failure profile and the cache age."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "scanned":
        return state
    if policy == "strict":
        if state["mode"] != "enforce":
            raise ValueError(ERROR)
        # Enforce mode forbids policy-class failures (the STS result).
        if any(record["result"] in POLICY_FAILURES for record in state["records"]):
            raise ValueError(ERROR)
    weak = state["mode"] != "enforce" or state["age"] > FRESH_AGE
    out = dict(state)
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "mode"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "domain": "",
        "mx": [],
        "counts": {"delivered": 0, "failed": 0},
        "weak": False,
    }


def run_policy(raw, policy=DEFAULT_POLICY):
    """Walk policy, mx, report, mode and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_policy(raw)
    except ValueError:
        return _refuse("policy", "policy_malformed")
    try:
        covered = check_mx(parsed)
    except ValueError:
        return _refuse("mx", "mx_refused")
    try:
        scanned = scan_report(covered)
    except ValueError:
        return _refuse("report", "report_refused")
    try:
        judged = judge_mode(scanned, policy)
    except ValueError:
        return _refuse("mode", "mode_denied")
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "domain": judged["domain"],
        "mode": judged["mode"],
        "mx": list(judged["mx"]),
        "counts": dict(judged["counts"]),
        "weak": judged["weak"],
        "policy": policy,
    }