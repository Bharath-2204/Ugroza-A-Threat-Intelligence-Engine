# Ugroza: A Threat Intelligence Engine

Ugroza (named after the Russian word for *threat*) is an AI-assisted Cyber Threat Intelligence (CTI) platform that automates the collection, aggregation, and analysis of open-source intelligence (OSINT).

The platform gathers intelligence from trusted vendor reports and government advisories, maps findings to the MITRE ATT&CK framework, and generates structured threat dossiers using Amazon Bedrock (Llama 3.1). Every generated report is backed by the original source material to provide a verifiable audit trail.

---

## Features

- **Deterministic Threat Intelligence Extraction**
  - Uses Amazon Bedrock (Llama 3.1 8B Instruct)
  - Temperature set to **0.0** for consistent, repeatable outputs
  - Structured JSON generation with fixed schema

- **MITRE ATT&CK Integration**
  - Queries the official ATT&CK dataset
  - Maps aliases, techniques, and tactics automatically

- **Multi-Source Intelligence Collection**
  - Government advisories (CISA)
  - Commercial CTI vendors
  - MITRE ATT&CK
  - Additional trusted OSINT sources

- **SQLite Intelligence Cache**
  - Stores generated threat dossiers
  - Preserves raw source text for verification
  - Reduces repeated API requests and processing costs

- **Interactive Streamlit Dashboard**
  - High-density metrics
  - Kill-chain visualization
  - Threat actor summaries
  - Source verification

- **Secure Credential Management**
  - Uses Streamlit Secrets
  - No hardcoded AWS credentials

---


# Project Structure

```
ugroza/
│
├── app.py
├── scrapers.py
├── llm.py
├── database.py
├── requirements.txt
└── .streamlit/
    └── secrets.toml
```

---

# Module Overview

## `scrapers.py`

Responsible for collecting intelligence from multiple sources.

Features include:

- Parallel vendor searches
- MITRE ATT&CK API integration
- Text sanitization
- Boilerplate removal
- Search scope filtering

---

## `llm.py`

Handles communication with Amazon Bedrock.

Responsibilities:

- Prompt construction
- Structured JSON generation
- Deterministic inference
- JSON validation and repair
- Output parsing

---

## `database.py`

SQLite persistence layer.

Stores:

- Structured threat dossier
- Raw collected source text

Also performs automatic schema migrations during startup.

---

## `app.py`

Streamlit frontend.

Provides:

- Platform configuration
- Search depth controls
- Interactive kill-chain tabs
- Threat actor summaries
- Cached investigation history

---

# Installation

## Requirements

- Python 3.9+
- AWS Account
- Amazon Bedrock access
- Llama 3.1 model enabled

Clone the repository:

```bash
git clone https://github.com/yourusername/ugroza-threat-intelligence-engine.git

cd ugroza-threat-intelligence-engine
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

# Configuration

Create the Streamlit secrets directory.

```bash
mkdir .streamlit

touch .streamlit/secrets.toml
```

Example configuration:

```toml
[aws]
aws_access_key_id="YOUR_KEY"
aws_secret_access_key="YOUR_SECRET"
aws_region="YOUR_REGION"
```

---

# Running

```bash
streamlit run app.py
```

---

# Typical Workflow

1. Configure search scope
   - MITRE ATT&CK
   - Government Advisories
   - Commercial CTI

2. Adjust Search Depth

3. Search a threat actor

```
SCATTERED SPIDER
```

4. Review the generated dossier

- Attribution
- Kill Chain
- MITRE Mapping
- Associated malware
- Source verification

5. Save the investigation to the local SQLite database

---

# Technology Stack

| Component | Technology |
|-----------|------------|
| Frontend | Streamlit |
| LLM | Amazon Bedrock |
| Model | Llama 3.1 8B Instruct |
| Database | SQLite |
| Threat Framework | MITRE ATT&CK |
| Language | Python |

---

# Roadmap

Ugroza is still evolving. The next major milestone is adding native STIX/TAXII export support so intelligence dossiers can be consumed directly by enterprise threat intelligence platforms, SIEMs, and SOAR workflows without manual conversion.

I'm also expanding the collection engine with additional high-quality intelligence sources while improving the enrichment pipeline to provide deeper MITRE ATT&CK mappings, infrastructure relationships, and campaign attribution. The long-term goal is to make Ugroza a practical, analyst-focused CTI platform that reduces research time while keeping every generated insight fully traceable to its original source.

---
