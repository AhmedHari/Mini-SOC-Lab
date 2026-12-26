# Mini SOC: Authentication and Endpoint Alert Triage

An offline, defensive Level-1 Security Operations Center lab. The casebook uses fictional normalized sign-in, identity and endpoint events to demonstrate log ingestion, correlation, alert prioritization and evidence-driven triage.

```mermaid
flowchart LR
    A[Synthetic JSONL event stream] --> B[Schema check + UTC normalization]
    B --> C[Sort and deduplicate IDs]
    C --> D[Sliding-window rule engine]
    D --> E[Alert JSON + evidence references]
    E --> F[Analyst review and escalation]
```

## Quick start

Python 3.10+, no dependencies or external services:

```bash
python3 -m unittest -v
python3 soc.py sample-events.jsonl --output incident-report.json
```

The example produces 9 accepted events and four alerts. See the generated `incident-report.json` and actual test output in `evidence.txt`. Event IDs correlate alerts with the input records; a SHA-256 digest records the exact input file (not a signed chain of custody).

| Rule | Trigger | Initial severity |
| --- | --- | --- |
| AUTH-01 | 5 failures in 5 min for the same user, host and source | Medium |
| AUTH-02 | Successful sign-in following that threshold within the window | High |
| IAM-01 | Privilege change | Medium |
| EDR-01 | Normalized endpoint alert | Medium |

## Analyst case SOC-001

The synthetic record shows repeated failed sign-ins followed by success, plus a privilege change. This does **not** establish account compromise. In a real authorized SOC, retrieve source log context, check identity and MFA activity, confirm the user's expected activity by approved means, compare recent changes with authorization records, and examine the endpoint alert. Escalate corroborated suspicious activity using the incident response policy; preserve relevant evidence and do not disable an account without authorization.

Training exercise: add one benign sign-in, a sequence outside the correlation window, and an approved privilege change record. Explain which alerts should be raised, what additional evidence is required, and which event should be escalated first. Draft a concise incident handoff with detection, impact, evidence, uncertainty, next steps and owner.

## Limitations and safety

No real endpoint, directory service, SIEM, EDR, external network, exploit, or live security test is involved. The events are fictional, UDP/TCP traffic is not captured and this is a batch correlation prototype rather than a SOC platform. It assumes stable event IDs; event-ID collisions need source-specific handling. Single-key correlation misses distributed failures, thresholds are illustrative and alerts need human review. Production use requires source normalization, protected time synchronization, access control, retention, ingestion security, rule tuning and incident workflow integration. Do not publish real security logs or personal data.

AI-assisted training implementation; independent analyst validation is a separate milestone.
