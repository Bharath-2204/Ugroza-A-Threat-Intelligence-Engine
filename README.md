# Ugroza: A Threat Intelligence Engine

**Research threat actors. Inspect the evidence. Export structured intelligence.**

Ugroza is an AI-assisted CTI and OSINT research prototype. It organizes public
reporting into threat-actor dossiers with source quotations, automated claim review,
and MITRE ATT&CK context. Built with Python, Streamlit, Amazon Bedrock, and SQLite.

![Ugroza attribution profile and ATT&CK mappings](docs/images/dossier-demo.png)
*Curated saved-result demonstration. MITRE reference mappings and model-reviewed findings retain separate provenance.*

## What you can do

- **Research an actor:** choose public vendor reporting, government/technical media, and MITRE reference data.
- **Inspect the evidence:** examine claim quotations, source links, review decisions, and exclusions.
- **Explore a dossier:** review attribution, motivation, targeting, aliases, and lifecycle findings.
- **Keep research history:** load saved analyses or explicitly refresh and re-analyze.
- **Reuse the output:** download validated draft STIX 2.1 bundles and ATT&CK Navigator layers.

## How it works

```mermaid
flowchart LR
    A[Public source text] --> B[Nova Micro: extract claims]
    B --> C[Evidence and field checks]
    C --> D[Mistral Large 3: review claims]
    D --> E[Review validation]
    E --> F[Actor dossier]
    M[MITRE ATT&CK reference] --> F
    F --> G[SQLite snapshots]
    F --> H[STIX and Navigator exports]
```

The extractor proposes claims; the reviewer checks factual support and analytical
field fit against supplied source context. It does not independently browse the web.
Only supported claims populate the profile. MITRE mappings are resolved separately
from direct group-to-technique relationships.

## Research controls

| Control | Purpose |
| --- | --- |
| Intelligence feeds | Select public-source categories; these are not live telemetry feeds. |
| Coverage | Focused, Balanced, or Extended budgets for collection and processing. Broader coverage can increase time and model cost. |
| Load saved analysis | Reuse a matching snapshot without new collection or model calls. A first unmatched request performs research. |
| Refresh and re-analyze | Collect current sources, run extraction/review again, and save a new snapshot. |

## Run locally

**Requirements:** Python 3.13 and an AWS account with permission to invoke both
configured Bedrock models in the selected region. Dependency versions reflect the
development environment; a clean installation has not been independently verified.

```bash
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp -n .streamlit/secrets.example.toml .streamlit/secrets.toml
```

Configure your AWS region and model IDs in the private secrets file. The selected
pair is **Amazon Nova Micro** for extraction and **Mistral Large 3** for review.
Use your AWS profile, environment, or another supported boto3 credential provider.
Never commit credentials. Fresh analysis incurs Bedrock usage charges.

```bash
streamlit run app.py
```

The application creates its local SQLite database automatically. Existing research
data and model weights are not needed to start.

## Verify offline

```bash
python -m unittest discover -s tests -v
```

Tests cover evidence validation, field classification, model-response failure
handling, snapshots, and export integrity without search or Bedrock calls.

## Scope and limitations

This is a research prototype requiring analyst verification. Quote matching checks
text presence, not truth; automated review can miss or misinterpret information.
Blocked pages and unsupported documents may remain search snippets, and collection
budgets can omit relevant reporting. Missing findings do not prove missing capabilities.

STIX exports are draft research, and Navigator layers represent MITRE-reported group
use—not detection coverage or observations in your environment.

[Read the technical notes](docs/technical-notes.md) for coverage budgets, validation
rules, model recovery, motivation assessments, snapshot behavior, and export details.
