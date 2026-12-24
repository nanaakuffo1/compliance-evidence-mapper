# compliance-evidence-mapper

Automated AWS evidence collection mapped to NIST 800-53 Rev. 5 controls and SOC 2 Trust Services Criteria — built to replace manual, point-in-time evidence gathering with a repeatable, code-driven control check.

## Why this exists

Most SOC 2 and NIST readiness work still runs on manual evidence pulls: screenshots of IAM console pages, exported CloudTrail logs, spreadsheet crosswalks rebuilt every audit cycle. This tool automates that first mile. It collects evidence directly from AWS APIs (IAM, CloudTrail, GuardDuty, Config), evaluates it against a curated NIST 800-53 control catalog, maps each result to the corresponding SOC 2 criteria, and outputs an audit-ready Markdown report.

This is a continuous-assurance pattern, not a point-in-time audit pattern: the same script that produces this quarter's evidence package can run on a schedule to catch control drift between audits.

## What it checks

| Control | Title | SOC 2 Mapping | Evidence Source |
|---|---|---|---|
| AC-2 | Account Management | CC6.1, CC6.2 | IAM |
| AC-3 | Access Enforcement | CC6.1 | IAM |
| IA-2 | Identification and Authentication (MFA) | CC6.1, CC6.6 | IAM |
| AU-2 | Event Logging | CC7.2 | CloudTrail |
| AU-6 | Audit Record Review | CC7.2, CC7.3 | CloudTrail |
| CM-6 | Configuration Settings | CC7.1, CC8.1 | AWS Config |
| SI-4 | System Monitoring | CC7.1, CC7.2 | GuardDuty |
| SC-7 | Boundary Protection | CC6.6, CC6.7 | GuardDuty |

This is a deliberately curated subset of 800-53, not the full catalog. It covers the controls that are directly observable through AWS API evidence, which is the honest scope for what an automated tool like this can verify versus what still requires policy review, personnel checks, or physical security evidence.

## Quick start (no AWS account needed)

The tool ships with realistic sample data so you can see full output without any AWS credentials:

```bash
git clone https://github.com/nanaakuffo1/compliance-evidence-mapper.git
cd compliance-evidence-mapper
pip install -r requirements.txt
python main.py
```

This generates `reports/evidence_report_demo.md` — a full control evaluation report with a mix of PASS, PARTIAL, and FAIL findings, the way a real environment actually looks.

## Running against a real AWS account

```bash
# configure credentials via aws configure, environment variables, or an IAM role
python main.py --mode live
```

Requires read-only IAM permissions: `iam:List*`, `iam:Get*`, `cloudtrail:LookupEvents`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `guardduty:List*`, `guardduty:Get*`, `config:Describe*`.

## Example output

```
### ⚠️ AC-2 — Account Management
- Status: PARTIAL
- SOC 2 mapping: CC6.1, CC6.2
- Finding: 1 account(s) with credentials unused for 90+ days: contractor-temp.

### ❌ IA-2 — Identification and Authentication
- Status: FAIL
- SOC 2 mapping: CC6.1, CC6.6
- Finding: 2 user(s) without MFA: svc-deployment, contractor-temp.
```

## Architecture

```
compliance-evidence-mapper/
├── collectors/          # one module per AWS evidence source (IAM, CloudTrail, GuardDuty, Config)
├── mappings/            # the NIST 800-53 / SOC 2 control catalog
├── sample_data/         # fixture data powering demo mode
├── tests/               # pytest suite for control evaluation logic
├── mapper.py            # evidence-to-control evaluation engine
├── report_generator.py  # Markdown report renderer
└── main.py               # CLI entrypoint
```

Each collector supports both a `live` mode (real boto3 calls) and a `demo` mode (bundled fixtures), so the evaluation and reporting logic can be fully tested and demonstrated without touching a production AWS account.

## Running tests

```bash
pip install pytest
python -m pytest tests/ -v
```

## Roadmap

- [ ] Add NIST AI RMF control checks for AI/ML workload evidence (Bedrock guardrails, model access logging)
- [ ] Add TX-RAMP / StateRAMP control mappings
- [ ] Support scheduled runs (cron / EventBridge) with drift alerting between evidence snapshots
- [ ] Export to CSV/JSON in addition to Markdown for GRC platform ingestion (OpenLane, Archer)

## About

Built by [Nana Akuffo](https://www.linkedin.com/in/nana-akuffo-cisa-mism-399b78101), CISA | PMP | Security+, Senior Cybersecurity & GRC leader. This tool reflects the shift from manual audit readiness work toward automated, code-driven continuous assurance.

## License

MIT

## How AI is used here

AI is part of the workflow, with human accountability. AI prepares research, drafts, mappings, scripts, tests, and adversarial review. I decide scope, risk judgment, priorities, approvals, and merges. AI does not approve its own work. Operating rules are in [CLAUDE.md](CLAUDE.md) and [.claude/SECURITY-RULES.md](.claude/SECURITY-RULES.md).

## Additional AWS evidence example

`examples/aws/collect_aws_evidence.py` is a read-only boto3 collector for IAM, CloudTrail, GuardDuty, and S3 evidence, mapped to SOC 2 and NIST SP 800-53. A fictional output sample is in `sample-output/aws-evidence-sample.json`.

## Tests

```bash
python3 -m pytest -q tests
```
