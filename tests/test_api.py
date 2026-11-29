from fastapi.testclient import TestClient

from api import app

client = TestClient(app)

DEV = "arn:aws:iam::111122223333:user/dev-ali"
FN = "arn:aws:lambda:eu-west-1:111122223333:function:report-generator"
ROLE = "arn:aws:iam::111122223333:role/lambda-admin-role"


def sample(name):
    return client.get(f"/samples/{name}").json()


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_samples_list_and_get():
    ids = {s["id"] for s in client.get("/samples").json()}
    assert ids == {"scenario_a_lambda_privesc", "scenario_b_iam_permissions", "scenario_c_clean"}
    assert "UserDetailList" in sample("scenario_a_lambda_privesc")
    assert client.get("/samples/nope").status_code == 404
    assert client.get("/samples/..%2Fparser").status_code == 404


def test_analyze_scenario_a_replay_and_graph():
    data = client.post("/analyze", json=sample("scenario_a_lambda_privesc")).json()
    assert data["summary"]["findings"] == 1
    assert data["summary"]["risk_score"] == 10
    finding = data["findings"][0]
    assert finding["id"] == "f1"
    assert [(s["source"], s["target"]) for s in finding["replay"]] == [
        (DEV, FN),
        (FN, ROLE),
        (ROLE, "outcome:admin"),
    ]
    assert finding["policy"]["Statement"][0]["Effect"] == "Deny"

    nodes = {n["id"] for n in data["graph"]["nodes"]}
    assert {DEV, FN, ROLE, "outcome:admin"} <= nodes
    edges = {(e["source"], e["target"]): e for e in data["graph"]["edges"]}
    for step in finding["replay"]:
        assert edges[(step["source"], step["target"])]["attack"] is True
    # developers may update every function, but only the admin-role one is an attack edge
    other_fn = "arn:aws:lambda:eu-west-1:111122223333:function:image-resizer"
    assert edges[(DEV, other_fn)]["attack"] is False


def test_analyze_scenario_b_graph_is_consistent():
    data = client.post("/analyze", json=sample("scenario_b_iam_permissions")).json()
    assert data["summary"]["findings"] == 3
    assert data["summary"]["by_severity"] == {"critical": 2, "high": 1}
    node_ids = {n["id"] for n in data["graph"]["nodes"]}
    for edge in data["graph"]["edges"]:
        assert edge["source"] in node_ids and edge["target"] in node_ids
    for finding in data["findings"]:
        assert finding["replay"], finding["rule_id"]


def test_analyze_clean_scenario_has_no_outcome_node():
    data = client.post("/analyze", json=sample("scenario_c_clean")).json()
    assert data["summary"]["findings"] == 0
    assert all(n["kind"] != "outcome" for n in data["graph"]["nodes"])
    assert all(e["attack"] is False for e in data["graph"]["edges"])


def test_verify_scenario_b():
    data = client.post("/verify", json=sample("scenario_b_iam_permissions")).json()
    assert data["score_before"] == 25
    assert data["score_after"] == 0
    assert data["paths_removed"] == 3
    assert data["after"]["summary"]["findings"] == 0
    assert all(e["attack"] is False for e in data["after"]["graph"]["edges"])
    assert {g["principal"] for g in data["guardrails"]} == {"dev-nigar", "dev-kamran", "ops-farid"}


def test_results_table_is_measured_not_hardcoded():
    data = client.get("/results").json()
    rows = {r["id"]: r for r in data["scenarios"]}
    assert rows["scenario_a_lambda_privesc"]["paths"] == 1
    assert rows["scenario_b_iam_permissions"]["score_before"] == 25
    assert all(r["score_after"] == 0 and r["closed"] for r in rows.values())
    assert all(r["false_positives"] == 0 and r["missed"] == 0 for r in rows.values())
    assert rows["scenario_c_clean"]["paths"] == 0
    assert data["qr_guard"]["suspicious_total"] > 0


def test_invalid_bodies_are_rejected_cleanly():
    assert client.post("/analyze", json={"hello": "world"}).status_code == 422
    assert client.post("/analyze", json={"UserDetailList": [{"oops": 1}]}).status_code == 422
    assert client.post("/verify", json={"hello": "world"}).status_code == 422
