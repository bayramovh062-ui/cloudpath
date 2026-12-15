# CloudPath: project brief (for another AI assistant or a new contributor)

Qısa Azərbaycan dilində xülasə: CloudPath təhlükəsizlik layihəsidir. Giriş məlumatı oğurlanandan (məsələn, saxta QR kod vasitəsilə) sonra hücumçunun AWS hesabında nə qədər irəli gedə biləcəyini göstərir, düzəliş təklif edir və düzəlişdən sonra yolun bağlandığını yenidən yoxlayır. Aşağıda eyni məzmun ingilis dilindədir ki, hər AI asanlıqla başa düşsün.

## 1. What this is

CloudPath is a student project for the **BEU "Kiberinnovasiya" cybersecurity project contest** (Baku Engineering University; registration 5 Dec 2026, submission 14 Dec, final 16 Dec; solo participant; goal is to win a place). The author is a second-year Information Security student and a frontend developer.

One-sentence pitch: *A two-layer defence that covers the whole path from a stolen login to a taken-over cloud account.*

- **Layer 1, QR-Guard (small, not built yet):** checks a link extracted from a QR code **without opening the page** (redirect chain, domain age, brand impersonation, SSRF-safe) and explains the result in plain Azerbaijani.
- **Layer 2, CloudPath (main, partly built):** reads an exported AWS IAM configuration **offline, read-only**, builds a graph of who can reach what, finds privilege-escalation paths to administrator, explains each path as a short story, generates a ready guardrail policy, applies it to the data and **re-runs the analysis to prove the path is gone**, with a risk score before and after.

## 2. Why it matters (real, current)

- QR phishing is growing fast in 2026 (Microsoft and ESET reports) and is a common way to steal logins.
- Cloud breaches often escalate within minutes through over-broad IAM permissions. A 2026 Sysdig analysis described an AWS intrusion where stolen credentials led to administrator access in under 10 minutes, including a Lambda code-injection escalation. CloudPath's first rule models exactly that path.
- Small teams cannot see dangerous permission *combinations*: each permission looks harmless alone.

## 3. How it must work when finished (demo flow, about 3 minutes)

1. Show a fake QR code. A normal phone camera just opens it. QR-Guard says: "Do not open: domain created 2 days ago, imitates AWS login" (Azerbaijani).
2. Assume the attacker got a login anyway. Upload a (synthetic) IAM export to the CloudPath web UI.
3. The UI shows a graph; a red path highlights `user -> Lambda function -> admin role`, with a plain-language story and the policy that grants it.
4. **Attack replay:** an animation walks the path step by step.
5. Press **Fix**: the guardrail is applied, the same analysis runs again, the path disappears and the risk score drops (e.g. 20 -> 0).
6. Show the results table over the synthetic scenarios (honest numbers).

## 4. Honest positioning (do not overclaim)

Similar tools exist: PMapper, AWSPX, Cloudsplaining, Prowler (attack paths need Prowler App), cloud-audit, and commercial CNAPPs. Never claim "first" or "no analogue". Defensible differences: (a) whole chain including the QR-phishing entry stage, (b) verified re-analysis after the fix, (c) fully offline and safe, (d) Azerbaijani, plain-language output, (e) interactive attack replay. Test data is **synthetic**; say so.

## 5. Safety rules (hard constraints)

- Never put real AWS keys, real account exports or secrets in the repo. Only synthetic fixtures (`fixtures/`, account id 111122223333 is the AWS documentation example).
- CloudPath is read-only and offline: no calls to AWS, nothing is modified except in-memory copies.
- QR-Guard must never open or render a suspicious page: no JavaScript execution, max 5 redirects with timeout, block private/internal IPs (SSRF protection). Analyse phishing URLs from public lists **as text only**.
- This is a **defensive** tool. Do not add exploitation or credential-stealing code.

## 6. Architecture and file map

```
cloudpath/
  PLAN.md, README.md, AI_BRIEF.md, pytest.ini, .gitignore
  backend/
    requirements.txt              fastapi, uvicorn, networkx, pytest
    cloudpath/
      parser.py                   IAM export JSON -> Account model; Principal.can(action, resource)
      graph.py                    networkx DiGraph: principal -can_update_code-> lambda -runs_as-> role
      rules/
        base.py                   Finding dataclass, grant_sources, pretty_source
        lambda_code_update.py     LAMBDA-CODE-UPDATE (user can update code of an admin-role Lambda)
        passrole_lambda.py        PASSROLE-LAMBDA (resource-aware: needs admin role trusting Lambda)
        permission_rules.py       data-driven table (Spec) of 7 IAM escalation permissions
        __init__.py               RULES registry
      analyze.py                  analyze(account) -> findings; CLI: python -m cloudpath.analyze <json> [--verify]
      fixes.py                    fix_policy, apply_fixes, verify (apply guardrails, re-analyse)
      scoring.py                  bounded 0-25 risk_score (raw: critical 10, high 5, medium 2)
    qrguard/                      analyze.py (scoring), brands.py, net.py (live mode, SSRF guard), decode.py (QR image), service.py
  fixtures/                       synthetic IAM exports: scenario A (Lambda path), B (several paths + scoped users that must NOT fire), C (clean)
  tests/                          pytest, 20 tests
  frontend/                       React + Vite + Tailwind (built; see src/pages). Needs browser verification
  docs/                           EMPTY (slides, demo script, results table)
```

Input format: output of `aws iam get-account-authorization-details`, optionally plus a `LambdaFunctions` array (the `Functions` list from `aws lambda list-functions`).

Key semantics (keep consistent):
- `Principal.can(action, resource)`: Allow with a Condition still counts (worst case for the defender); a Deny **with** a Condition is ignored; an unconditional Deny wins.
- Rules treat "any resource" as `can(action, "*")`; resource-scoped grants do not trigger broad-permission rules.
- A `Finding` carries `story` and `recommendation` in Azerbaijani, `evidence`, and a machine-readable `fix` (`kind`, `name`, `deny_actions`, `resources`).
- The guardrail is an explicit Deny added as an inline policy `cloudpath-guardrail`; `verify()` proves it removes the paths.

## 7. Conventions

- Code, identifiers, comments, commit messages: English. User-facing text (stories, recommendations, UI): Azerbaijani. Put resource names in «guillemets» to avoid Azerbaijani suffix problems.
- Run tests: `cd` to repo root, `pytest` (pytest.ini sets `pythonpath = backend`). Run CLI: `cd backend && python -m cloudpath.analyze ../fixtures/scenario_b_iam_permissions.json --verify`.
- Every new rule needs: a fixture where it must fire, a fixture where it must not (scoped or already admin), and a test that `verify()` removes it.
- Windows console: the CLI reconfigures stdout to UTF-8 for Azerbaijani characters.

## 8. Status and next tasks

Done: parser, graph, 16 rules (incl. LAMBDA-CONFIG-UPDATE, ASSUME-ROLE-CHAIN and the Phase F set), fixes and verification, risk score + note, scenarios A/B/C, FastAPI, frontend (browser-verified), QR-Guard (analysis + QR image decode), tests (198 passing), Phase G UX (filters, JSON/Markdown reports, policy diffs), Phase A hardening, Phase B docs (README, docs/DEMO_SCRIPT.md, docs/RESULTS.md, docs/CloudPath_Project_Document.docx, docs/CloudPath_Presentation.pptx via docs/build_documents.py, docs/VIDEO_STORYBOARD.md). See README status for the exact list.

Next, in order:
1. DONE: `backend/api.py` (FastAPI) with /analyze, /verify, /samples, /results, /qr/check, /qr/decode.
2. DONE, verified in a browser: Frontend (React + Cytoscape.js): upload, graph with highlighted paths, finding cards (story, policy, fix), **Fix** button, before/after score, attack-replay animation.
3. DONE except real-camera testing: QR-Guard (minimal): QR decode (opencv/pyzbar), URL checks without opening the page, brand-impersonation (Levenshtein + brand list incl. AWS/Microsoft/Google/Okta and local banks/services), Azerbaijani explanation, test set of about 20 benign + 20 suspicious links (text only).
4. DONE (Phase C): ASSUME-ROLE-CHAIN rule detects multi-step sts:AssumeRole chains (scenarios D/E fixtures); replay shows real intermediate hops.
DONE (Phase D): QR-Guard hardened — DNS resolved once and connection pinned to the validated IP (no rebinding window), Host/TLS SNI preserved, every redirect revalidated, ALLOW_LIVE defaults to off.
DONE (Phase E): expected findings live in fixture _meta.expected_findings; CloudSplaining 0.9.1 run for real on sanitized scenario copies (docs/comparison/, results in docs/RESULTS.md); PMapper needs a live AWS account so it was NOT run; real IAM export still pending.
DONE (Phase F): PASSROLE-EC2, CLOUDTRAIL-EVASION (reaches_admin=False so it never feeds assume chains), LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, EC2-IMDSV1. Last three are manual_remediation (fix={} -> policy=null, no guardrail, verify() cannot close them). Parser now also reads LambdaFunctions[].Environment.Variables NAMES ONLY (values never stored), Buckets[].PublicAccessBlockConfiguration/Policy and Reservations[].Instances[].MetadataOptions.HttpTokens; missing data -> rule stays silent.
5. Record the demo video manually following docs/VIDEO_STORYBOARD.md.
6. Real IAM export test (with the owner's consent), official DOCX template if required by the contest.

Deadline logic: by 7 Dec the attack replay + verified fix must work in the UI; otherwise shift time to the QR-Guard demo.
