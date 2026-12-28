# EU AI Act checks in Rego

I'm Shubhra, an enterprise architect. I have chaired architecture review boards, and AI use cases were among the things we reviewed. The same questions came up each time. Who can stop this system? Are the logs kept? Has anyone checked the data for bias?

In April 2026 I started writing those questions down as code, so that a pull request could ask them before a review board had to. In December 2026 I went back over it, fixed the gaps I found and updated it for the new EU dates.

You describe your AI system in one JSON file. The policies read it and tell you which EU AI Act duties it doesn't meet yet.

## Scope

```mermaid
flowchart LR
  A[ai-system.json] --> B[Schema check]
  B --> C[Manifest check]
  C --> D{High-risk<br/>under Annex III?}
  D -->|Yes| E[Articles 9, 10, 12, 13, 14]
  D -->|Any system| F[Article 50 and GDPR checks]
  E --> G[Pass, warn or block the pull request]
  F --> G
```

| Policy file | What it checks |
|---|---|
| `manifest.rego` | Every section and system field is filled in, with known values |
| `classification.rego` | Raises the risk tier to high for Annex III areas, whatever the file says. Blocks systems declared as prohibited (Article 5) |
| `article9_risk_management.rego` | Risk management, monitoring after launch (Article 72), incident reporting (Article 73) |
| `article10_data_governance.rego` | Data documentation, bias checks and GDPR lawful basis |
| `article12_logging.rego` | Logging is on and logs are kept for at least 180 days |
| `article13_50_transparency.rego` | Instructions, known limits, telling people they are dealing with AI |
| `article14_human_oversight.rego` | When a person reviews, how they can stop the system, and who is responsible |

### What it can't do

- It checks what you declare, not what the system really does. If the file is wrong, the result is wrong.
- It finds a prohibited system only if you declare it as one.
- The Annex III areas are broad here. All insurance counts as high-risk, for example, though the Act covers only some of it.
- It doesn't cover Article 11 (technical documentation) or Article 15 (accuracy and security).
- It is my reading of the Act, not legal advice.

### Dates

The Digital Omnibus on AI, Regulation (EU) 2026/1744, moved the high-risk dates in July 2026.

| What | Applies from |
|---|---|
| Article 50, transparency | 2 August 2026 |
| Article 50(2), marking AI-generated content, for systems on the market before 2 August 2026 | 2 December 2026 |
| High-risk systems under Annex III | 2 December 2027 |
| High-risk AI built into regulated products | 2 August 2028 |

## Try it

1. Install [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) and [Conftest](https://www.conftest.dev/install/).
2. Run the example that passes:

   ```bash
   conftest test examples/passing.json --policy policies/ --all-namespaces
   ```

3. Run the one that fails, and read the messages:

   ```bash
   conftest test examples/failing.json --policy policies/ --all-namespaces
   ```

4. Copy `examples/passing.json` to `ai-system.json` in your own repo and describe your system.
5. Copy the `policies` and `schemas` folders into your repo, and `workflow-template/eu-ai-act.yml` into `.github/workflows/`. Each pull request is then checked.

To stop a merge when the check fails, make it a required check in your GitHub branch rules.

The company and system in the examples are invented.

## Reference

Run the tests:

```bash
opa test policies/ tests/ schemas/ -v
```

Check a file against the schema:

```bash
opa eval --fail -d schemas/ai-system.schema.json -i ai-system.json '[ok, _] := json.match_schema(input, data); ok'
```

Each policy is a package under `eu_ai_act` with two sets of messages: `deny` blocks and `warn` only warns.

To add your own rule, put a new file in `policies/`:

```rego
package my_company.ai

import data.eu_ai_act.classification
import rego.v1

deny contains msg if {
  classification.effective_risk_tier == "high"
  not input.system.approval_id
  msg := "High-risk systems need an approval ID from the review board."
}
```

## Licence

MIT
