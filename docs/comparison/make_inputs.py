"""Regenerate the CloudSplaining-compatible inputs in cloudsplaining-input/.

CloudSplaining's `scan` command expects the exact shape of
`aws iam get-account-authorization-details` output. The CloudPath fixtures
carry extra keys (`_meta`, `LambdaFunctions`) and omit some fields that a
real export always contains (`PolicyId`, `Path`, `UserId`, ...). This script
strips the extra keys and fills the missing fields with clearly synthetic
placeholders. No policy content is changed.

Usage (from repo root, venv active):
    python docs/comparison/make_inputs.py
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / "fixtures"
DST = Path(__file__).resolve().parent / "cloudsplaining-input"


def synth(prefix: str, name: str) -> str:
    return prefix + hashlib.md5(name.encode()).hexdigest()[:16].upper()


def main() -> None:
    DST.mkdir(exist_ok=True)
    for path in sorted(SRC.glob("scenario_*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        data.pop("_meta", None)
        data.pop("LambdaFunctions", None)
        for item in data.get("UserDetailList", []):
            item.setdefault("Path", "/")
            item.setdefault("UserId", synth("AIDAEXAMPLE", item.get("UserName", "user")))
            item.setdefault("Arn", f"arn:aws:iam::111122223333:user/{item.get('UserName', 'user')}")
            item.setdefault("GroupList", [])
        for item in data.get("RoleDetailList", []):
            item.setdefault("Path", "/")
            item.setdefault("RoleId", synth("AROAEXAMPLE", item.get("RoleName", "role")))
            item.setdefault("Arn", f"arn:aws:iam::111122223333:role/{item.get('RoleName', 'role')}")
            item.setdefault("AssumeRolePolicyDocument", {"Version": "2012-10-17", "Statement": []})
        for item in data.get("GroupDetailList", []):
            item.setdefault("Path", "/")
            item.setdefault("GroupId", synth("AGPAEXAMPLE", item.get("GroupName", "group")))
            item.setdefault("Arn", f"arn:aws:iam::111122223333:group/{item.get('GroupName', 'group')}")
        for pol in data.get("Policies", []):
            pol.setdefault("Path", "/")
            pol.setdefault("PolicyId", synth("ANPAEXAMPLE", pol.get("PolicyName", "policy")))
            pol.setdefault("CreateDate", "2024-01-01T00:00:00+00:00")
            pol.setdefault("UpdateDate", "2024-01-01T00:00:00+00:00")
            pol.setdefault("AttachmentCount", 1)
            pol.setdefault("IsAttachable", True)
            pol.setdefault("Description", "")
            for version in pol.get("PolicyVersionList", []):
                version.setdefault("VersionId", "v1")
                version.setdefault("IsDefaultVersion", True)
                version.setdefault("CreateDate", "2024-01-01T00:00:00+00:00")
        out = DST / path.name
        out.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print("wrote", out)


if __name__ == "__main__":
    main()
