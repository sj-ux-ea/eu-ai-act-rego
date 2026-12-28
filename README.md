# EU AI Act and DPDP checks in Rego

I'm Shubhra, an enterprise architect. I have chaired architecture review boards, and AI use cases were among the things we reviewed. The same questions came up each time. Who can stop this system? Are the logs kept? Has anyone checked the data for bias?

In April 2026 I started turning those questions into code with Claude, so that a pull request could ask them before a review board had to. In December 2026 I went back over it, fixed the gaps I found and updated it for the new EU dates. I also added India's data protection law, the DPDP Act, because the same system is often used in both places and the two laws ask for different things.

You describe your AI system in one JSON file. The policies read it and tell you which duties it doesn't meet yet. They check what you declare, not what the system really does, so a pass is not proof.

## Scope

```mermaid
flowchart LR
  A[ai-system.json] --> B[Schema and<br/>manifest check]
  B --> C{Where is<br/>it used?}
  C -->|EU| D{High-risk<br/>under Annex III?}
  D -->|Yes| E[Articles 9, 10, 12, 13, 14]
  C -->|EU| F[Articles 5 and 50, GDPR]
  C -->|India| G[DPDP]
  E --> H[Pass, warn or block]
  F --> H
  G --> H
```

| Policy file | What it checks |
|---|---|
| `manifest.rego` | Every section and system field is filled in, with known values |
| `classification.rego` | Raises the risk tier to high for Annex III areas, whatever the file says. Blocks systems declared as prohibited (Article 5) |
| `article5_prohibited.rego` | The two bans added in December 2026: intimate content made without consent, and child sexual abuse material |
| `article9_risk_management.rego` | Risk management, monitoring after launch (Article 72), incident reporting (Article 73) |
| `article10_data_governance.rego` | Data documentation, bias checks and GDPR lawful basis |
| `article12_logging.rego` | Logging is on and logs are kept for at least 180 days |
| `article13_50_transparency.rego` | Instructions, known limits, telling people they are dealing with AI. Also emotion recognition, biometric categorisation, deepfakes and AI-written public text |
| `article14_human_oversight.rego` | When a person reviews, how they can stop the system, and who is responsible |
| `jurisdiction.rego` | Reads `system.used_in` and decides which law applies. If it is left out, the system is treated as used in the EU |
| `dpdp.rego` | India: legal basis, notice, consent, security, breach reporting, deletion, children's data and one year of logs |

### What it can't do

- It can't tell if an answer is true. Anyone can write anything in the file, so step 7 below makes a named person approve the answers.
- It finds a prohibited system only if you declare it as one.
- The Annex III areas are broad here. All insurance counts as high-risk, for example, though the Act covers only some of it.
- It doesn't cover Article 11 (technical documentation) or Article 15 (accuracy and security).
- For DPDP, it doesn't cover Consent Managers, transfers outside India, the extra duties of Significant Data Fiduciaries, or the exemptions for some uses of children's data.
- It is my reading of the two laws, not legal advice.

### Dates

The Digital Omnibus on AI, Regulation (EU) 2026/1744, moved the high-risk dates in July 2026.

| What | Applies from |
|---|---|
| Article 50, transparency | 2 August 2026 |
| Article 50(2), marking AI-generated content, for systems on the market before 2 August 2026 | 2 December 2026 |
| New bans under Article 5 | 2 December 2026 |
| High-risk systems under Annex III | 2 December 2027 |
| High-risk AI built into regulated products | 2 August 2028 |

For DPDP, the duties checked here apply from 13 May 2027.

### Where the two laws differ

| | EU | India (DPDP) |
|---|---|---|
| Legitimate interests as a basis | Allowed under GDPR | Not a basis. Use consent, or a use listed in section 7 |
| How long logs are kept | At least 180 days, for high-risk systems | At least one year |

So a system can pass one and fail the other. `examples/eu-and-india.json` shows this.

### Warn or block

DPDP checks only warn for now. To make them block, change `dpdp_mode` to `block` in `settings/settings.json`.

## Try it

1. Install [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) and [Conftest](https://www.conftest.dev/install/).
2. Run the example that passes:

   ```bash
   conftest test examples/passing.json --policy policies/ --data settings/ --all-namespaces
   ```

3. Run the one that fails, and read the messages:

   ```bash
   conftest test examples/failing.json --policy policies/ --data settings/ --all-namespaces
   ```

4. Run the one used in both the EU and India. It passes, with DPDP warnings:

   ```bash
   conftest test examples/eu-and-india.json --policy policies/ --data settings/ --all-namespaces
   ```

5. Copy `examples/passing.json` to `ai-system.json` in your own repo and describe your system.
6. Copy the `policies`, `schemas` and `settings` folders into your repo, and `workflow-template/eu-ai-act.yml` into `.github/workflows/`. Each pull request is then checked.
7. Protect it. In your repo's branch rules, make the check required. Then add a `.github/CODEOWNERS` file and require approval from code owners, so the team can't approve its own answers:

   ```
   /ai-system.json      @your-risk-lead
   /policies/           @your-risk-lead
   /settings/           @your-risk-lead
   /schemas/            @your-risk-lead
   /.github/            @your-risk-lead
   ```

The company and system in the examples are invented.

## Reference

Run the tests:

```bash
opa test policies/ tests/ schemas/ settings/ -v
```

Check a file against the schema:

```bash
opa eval --fail -d schemas/ai-system.schema.json -i ai-system.json '[ok, _] := json.match_schema(input, data); ok'
```

Each policy is a package under `eu_ai_act` or `dpdp` with two sets of messages: `deny` blocks and `warn` only warns.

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
