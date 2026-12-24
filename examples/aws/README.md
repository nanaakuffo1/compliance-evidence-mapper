# AWS Evidence Collector Example

Read-only Python example for collecting GRC evidence from AWS.

## What it collects

- IAM account summary, password policy, users, MFA count, access key status
- CloudTrail trail configuration and logging status
- GuardDuty detector status
- S3 public access block, encryption, versioning, MFA delete

Each section includes control references for SOC 2 and NIST SP 800-53.

## Run

```bash
pip install boto3
python3 collect_aws_evidence.py --profile audit-readonly --region us-east-1
```

Use a read-only role such as SecurityAuditor. Do not run with admin keys.

## Output

- Timestamped JSON evidence file
- SHA-256 manifest for tamper detection
- API errors recorded as evidence gaps

## Safety

- Read-only API calls only
- No secret values collected
- Access key IDs masked to last four characters
- Sample output in this repo is fictional
