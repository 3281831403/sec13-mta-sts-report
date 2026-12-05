"""Public tests for MTA-STS policy and TLS-RPT gating."""

from __future__ import annotations

import hashlib

import pytest

from mtasts import (
    STAGES,
    canonical_report,
    check_mx,
    digest_of,
    judge_mode,
    parse_policy,
    profile,
    run_policy,
    scan_report,
)


def policy(mode="enforce", mx=None, max_age=86_400, version="STSv1"):
    return {
        "version": version,
        "mode": mode,
        "mx": ["mail.example.com", "*.backup.example.com"] if mx is None else list(mx),
        "max_age": max_age,
    }


def fetch(age=100, present=True):
    return {"present": present, "age": age}


def rec(mx="mail.example.com", result="tlsa", count=5, reason="delivered"):
    return {"mx": mx, "result": result, "count": count, "reason": reason}


def document(policy_value=None, fetch_value=None, records=None):
    return {
        "domain": "example.com",
        "policy": policy() if policy_value is None else dict(policy_value),
        "fetch": fetch() if fetch_value is None else dict(fetch_value),
        "report": {"days": 1, "records": [rec()] if records is None else list(records)},
    }


def covered(raw):
    return check_mx(parse_policy(raw))


def scanned(raw):
    return scan_report(check_mx(parse_policy(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["modes"] == ["enforce", "testing", "none"]
    assert front["min_age"] == 86_400
    assert front["results"] == ["tlsa", "dnssec", "sts", "starttls"]
    assert canonical_report({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_policy(document())
    assert parsed["state"] == "policy" and parsed["stages"] == ["policy"]
    assert digest_of(document()) == hashlib.sha256(canonical_report(document())).hexdigest()
    with pytest.raises(ValueError):
        profile("lax")


def test_policy_fields_and_cache_age():
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(version="STSv2")))
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(mode="strict")))
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(max_age=86_399)))
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(max_age=31_557_601)))
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(mx=["Mail.example.com"])))
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(mx=["mail.*.example.com"])))
    with pytest.raises(ValueError):
        parse_policy(document(policy_value=policy(mx=["mail.example.com", "mail.example.com"])))
    with pytest.raises(ValueError):
        parse_policy(document(fetch_value=fetch(present=False)))
    with pytest.raises(ValueError):
        parse_policy(document(fetch_value=fetch(age=100_001)))

    kept = parse_policy(document(policy_value=policy(mode="testing", max_age=86_400)))
    assert kept["mode"] == "testing" and kept["mx"][1] == "*.backup.example.com"


def test_mx_coverage_and_wildcards():
    one = covered(document(records=[rec(mx="edge.backup.example.com")]))
    assert one["state"] == "mx" and one["stages"] == list(STAGES[:2])

    with pytest.raises(ValueError):
        covered(document(records=[rec(mx="deep.edge.backup.example.com")]))
    with pytest.raises(ValueError):
        covered(document(records=[rec(mx="other.example.net")]))
    with pytest.raises(ValueError):
        covered(document(records=[rec(mx="mail.example.com.evil.net")]))

    plain = covered(document(records=[rec(mx="mail.example.com")]))
    assert plain["covered"] == ["mail.example.com"]


def test_report_counts_and_volume():
    with pytest.raises(ValueError):
        scanned(document(records=[rec(count=0)]))
    with pytest.raises(ValueError):
        scanned(document(records=[rec(result="x509")]))
    with pytest.raises(ValueError):
        scanned(document(records=[rec(count=1_000_000) for _ in range(11)]))

    mixed = scanned(
        document(
            records=[
                rec(mx="mail.example.com", result="tlsa", count=30),
                rec(mx="edge.backup.example.com", result="starttls", count=4),
            ]
        )
    )
    assert mixed["counts"] == {"delivered": 30, "failed": 4}
    assert mixed["stages"] == list(STAGES[:3])


def test_mode_judgement_and_verdicts():
    enforce = scanned(document(records=[rec(result="tlsa", count=9)]))
    judged = judge_mode(enforce, "strict")
    assert judged["weak"] is False and judged["stages"] == list(STAGES[:4])

    broken = scanned(document(records=[rec(result="sts", count=2)]))
    with pytest.raises(ValueError):
        judge_mode(broken, "strict")
    testing = scanned(document(policy_value=policy(mode="testing"), records=[rec(result="sts", count=2)]))
    assert judge_mode(testing, "relaxed")["weak"] is True
    with pytest.raises(ValueError):
        judge_mode(testing, "strict")

    out = run_policy(document(policy_value=policy(version="STSv2")), "relaxed")
    assert out["stage"] == "policy" and out["stages"] == ["policy"]
    out = run_policy(document(records=[rec(mx="other.example.net")]), "relaxed")
    assert out["stage"] == "mx" and out["stages"] == list(STAGES[:2])
    out = run_policy(document(records=[rec(result="sts")]), "strict")
    assert out["stage"] == "mode" and out["stages"] == list(STAGES[:4])

    good = run_policy(document(), "strict")
    assert good["state"] == "accepted" and good["stages"] == list(STAGES)
    assert good["mode"] == "enforce" and good["counts"] == {"delivered": 5, "failed": 0}