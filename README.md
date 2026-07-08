# SENTINEL

SENTINEL is a tri-agent, dual-pipeline cyber incident response beast: fast enough to triage junk in real time, deep enough to bring an LLM into the loop only when it actually matters.

It takes raw logs, parses whatever garbage format the world throws at it, scores the event with a deterministic fast path, routes only the interesting cases to a slow LLM path, and then lets the Governor arbitrate the final call. If a playbook should exist, it generates one. If the event is boring, it does not waste GPU time pretending otherwise.

## What It Does

- Ingests logs from files, bulk JSON, raw text, and direct API calls
- Normalizes messy telemetry into structured events
- Runs fast detection with rules, anomaly scoring, clustering, and deduplication
- Uses an adaptive router to choose `SKIP`, `SHORT`, or `FULL` LLM analysis
- Uses a Governor to reconcile fast + slow results into one final decision
- Generates NIST-style incident response playbooks
- Stores incident memory and similarity context in ChromaDB
- Mounts a live dashboard on top of the API so the whole system is visible while it runs

## The Architecture

SENTINEL is not one model. It is a stack of specialists with different jobs.

```mermaid
flowchart LR
  A[Raw Logs] --> B[Parser]
  B --> C[Fast Analysis]
  C --> D[Adaptive Router]
  D -->|SKIP| E[Governor]
  D -->|SHORT| F[LLM Analysis]
  D -->|FULL| F
  F --> E
  C --> G[Clustering + Dedup]
  E --> H[Playbook Generator]
  E --> I[Knowledge Store]
  H --> J[Dashboard + API]
  I --> J
```

### The Tri-Agent Bit

- **Fast Analysis**: deterministic first pass, built for speed and reliability
- **Slow Analysis**: LLM-assisted deep analysis, only invoked when the router says the event deserves it
- **Governor**: the arbiter that weighs both signals and decides whether the system can automate or needs a human

### The Dual Pipeline Bit

- **Fast pipeline**: parse, detect, cluster, score, decide
- **Slow pipeline**: route to LLM, validate output, generate reasoning, and produce richer response artifacts

That split is the entire point. Most events should be cheap. The important ones should get the full treatment.

## How It Thinks

1. **Parser** accepts many formats and normalizes them
2. **Fast detection** scores anomaly, rules, severity, and correlation
3. **Router** decides whether the LLM is worth paying for
4. **Slow analysis** adds context, narrative, MITRE mapping, and false-positive judgment
5. **Governor** combines both views into a final decision
6. **Playbook generator** drafts incident response steps when the severity warrants action
7. **Knowledge store** preserves incident memory for future similarity search

## Tech Stack

- **Backend**: FastAPI, Pydantic, Uvicorn
- **Detection**: PyOD, clustering, deduplication, rule matching
- **LLM**: Ollama with a local Mistral model
- **Memory**: ChromaDB for similarity search and feedback retention
- **Frontend**: zero-dependency HTML, CSS, and JavaScript dashboard
- **Optional persistence**: Elasticsearch, with in-memory fallbacks when it is unavailable

## Running It

### 1. Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 2. Start the server

```powershell
python run_frontend.py
```

### 3. Open the app

- Dashboard: http://localhost:8000/
- API Docs: http://localhost:8000/docs

## GPU Notes

SENTINEL is designed to keep the heavy LLM work on the NVIDIA GPU.

- Ollama runs on CUDA when available
- Embeddings for ChromaDB can use CUDA-backed sentence-transformers
- The fast detection path stays lean and does not burn GPU unnecessarily

## Project Layout

- `src/api/main.py` - FastAPI app, ingest endpoint, incident APIs, playbooks, feedback
- `src/agent/` - router, governor, knowledge, audit, degradation, validation
- `src/detection/` - anomaly detection, clustering, deduplication, analysis logic
- `src/ingestion/` - parsing and normalization
- `src/playbook/` - playbook generation logic
- `frontend/` - dashboard and static assets
- `run_frontend.py` - launcher for the full app

## Why It Exists

Because incident response tools usually choose one of two bad options:

- too shallow and noisy
- too smart and too slow

SENTINEL tries to sit in the middle: ruthless on the easy stuff, deliberate on the hard stuff, and honest about when a human needs to step in.

## Status

This repo is built as a working autonomous incident response system with a live dashboard, local LLM integration, knowledge retention, and automated playbook generation.

If you want to understand the system quickly, start with the pipeline in `src/api/main.py`, then follow the router, governor, and playbook generator.
