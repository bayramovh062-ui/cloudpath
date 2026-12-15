"""Bounded 0-25 risk score: formula boundaries, monotonicity, fixtures."""
from __future__ import annotations

import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from cloudpath.parser import load_account  # noqa: E402
from cloudpath.rules.base import Finding  # noqa: E402
from cloudpath.scoring import MAX_SCORE, raw_score, risk_score, scale_raw  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "fixtures")


def _finding(severity: str) -> Finding:
    return Finding(
        rule_id="T", title="t", severity=severity, attacker="a",
        path=[], story="", recommendation="",
    )


def _crit(n: int) -> list[Finding]:
    return [_finding("critical") for _ in range(n)]


def findings_for(target: int) -> list[Finding]:
    """Findings whose raw sum equals `target` (critical=10, high=5, medium=2)."""
    out = []
    r = target
    while r >= 10:
        out.append(_finding("critical"))
        r -= 10
    if r % 2 == 1:
        assert r >= 5, f"cannot build raw={target}"
        out.append(_finding("high"))
        r -= 5
    while r >= 2:
        out.append(_finding("medium"))
        r -= 2
    assert r == 0, f"cannot build raw={target}"
    return out


def test_raw_score_is_unbounded_sum():
    assert raw_score(_crit(3)) == 30
    assert raw_score([_finding("critical"), _finding("high"), _finding("medium")]) == 17
    assert raw_score([]) == 0


def test_display_score_boundaries():
    # (raw points via findings, expected display score)
    cases = [
        (0, 0),      # clean account
        (5, 5),      # one high
        (10, 10),    # one critical — counts fully
        (15, 15),    # boundary: still counts fully
        (16, 16),    # first half-value point rounds up (15.5 -> 16)
        (20, 18),    # scenario D raw
        (25, 20),    # scenario B raw
        (30, 23),    # advanced test raw (22.5 -> 23, round half up)
        (35, 25),    # saturation point
        (40, 25),    # beyond saturation stays capped
        (100, 25),   # pathological input still bounded
    ]
    for raw, expected in cases:
        fs = findings_for(raw)
        assert raw_score(fs) == raw
        assert risk_score(fs) == expected, f"raw={raw}"


def test_score_is_integer_in_range_for_every_fixture():
    for path in sorted(glob.glob(os.path.join(FIXTURES, "scenario_*.json"))):
        findings = __import__("cloudpath.analyze", fromlist=["analyze"]).analyze(
            load_account(path)
        )
        score = risk_score(findings)
        assert isinstance(score, int)
        assert 0 <= score <= MAX_SCORE, os.path.basename(path)


def test_scale_raw_boundaries():
    cases = [
        (0, 0), (5, 5), (10, 10), (15, 15), (16, 16), (20, 18), (25, 20),
        (30, 23), (35, 25), (40, 25), (100, 25),
    ]
    for raw, expected in cases:
        assert scale_raw(raw) == expected, f"raw={raw}"


def test_score_is_monotonic_in_raw_score():
    # Every raw value must map to a non-decreasing display score.
    prev = -1
    for raw in range(0, 201):
        score = scale_raw(raw)
        assert 0 <= score <= MAX_SCORE
        assert score >= prev, f"raw={raw} decreased: {prev} -> {score}"
        prev = score


def test_scenario_scores_old_vs_new():
    """Documented mapping: only raw>15 scenarios change (B 25->20, D 20->18)."""
    expected = {
        "scenario_a_lambda_privesc": 10,
        "scenario_b_iam_permissions": 20,
        "scenario_c_clean": 0,
        "scenario_d_assume_chain": 18,
        "scenario_e_assume_no_permission": 10,
        "scenario_f_passrole_ec2": 10,
        "scenario_g_passrole_ec2_no_trust": 0,
        "scenario_h_cloudtrail_evasion": 10,
        "scenario_i_cloudtrail_denied": 0,
        "scenario_j_lambda_env_secrets": 5,
        "scenario_k_lambda_env_clean": 0,
        "scenario_l_s3_public": 10,
        "scenario_n_imdsv1": 5,
        "scenario_o_imdsv1_required": 0,
        "scenario_p_passrole_ec2_scoped": 10,
        "scenario_q_passrole_ec2_partial": 0,
    }
    from cloudpath.analyze import analyze

    for name, score in expected.items():
        findings = analyze(load_account(os.path.join(FIXTURES, name + ".json")))
        assert risk_score(findings) == score, name


def test_verify_uses_bounded_score():
    import json

    from cloudpath.fixes import verify

    path = os.path.join(FIXTURES, "scenario_b_iam_permissions.json")
    result = verify(json.load(open(path, encoding="utf-8")))
    assert result["score_before"] == 20
    assert result["score_after"] == 0
