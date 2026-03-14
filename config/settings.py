"""
SENTINEL Configuration
All settings centralized here.
"""

import os
from pathlib import Path

# ─── Paths ────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
SAMPLE_LOGS_DIR = DATA_DIR / "sample_logs"
SIGMA_RULES_DIR = BASE_DIR / "config" / "sigma_rules"
PLAYBOOK_TEMPLATES_DIR = BASE_DIR / "config" / "playbook_templates"

# ─── Elasticsearch ────────────────────────────────────────
ES_HOST = os.getenv("ES_HOST", "http://localhost:9200")
ES_INDEX_EVENTS = "sentinel-events"
ES_INDEX_INCIDENTS = "sentinel-incidents"
ES_INDEX_PLAYBOOKS = "sentinel-playbooks"

# ─── Ollama (Local LLM) ──────────────────────────────────
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral:7b-instruct-v0.3-q4_K_M")

# ─── ChromaDB (Vector Store) ─────────────────────────────
CHROMA_PERSIST_DIR = str(DATA_DIR / "chromadb")
CHROMA_COLLECTION = "sentinel-knowledge"

# ─── Embeddings ───────────────────────────────────────────
EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"

# ─── Governor Thresholds ─────────────────────────────────
GOVERNOR_AUTO_THRESHOLD = 0.80
GOVERNOR_SUGGEST_THRESHOLD = 0.60

# ─── Analysis ─────────────────────────────────────────────
ANOMALY_CONTAMINATION = 0.1  # Expected proportion of outliers
UEBA_BASELINE_DAYS = 30

# ─── Adaptive Routing ─────────────────────────────────────
# Controls when the LLM (slow analyzer) is invoked.
# SKIP_LLM: fast-only, <1s.  SHORT_LLM: brief prompt.  FULL_LLM: deep analysis.
ROUTING_SKIP_THRESHOLD = 0.30    # anomaly+rules below this → skip LLM
ROUTING_FULL_THRESHOLD = 0.60    # above this → full deep analysis
# Between SKIP and FULL → short LLM pass

# ─── Input Deduplication ──────────────────────────────────
DEDUP_WINDOW_SECONDS = 300  # 5-minute dedup window
DEDUP_MAX_CACHE = 10000     # max entries in dedup cache

# ─── Degradation Tiers ────────────────────────────────────
# Tier 1: full dual-model  Tier 2: fast + short LLM  Tier 3: fast-only  Tier 4: parse + cache
LLM_HEALTH_CHECK_INTERVAL = 30  # seconds between Ollama health pings
LLM_TIMEOUT_SECONDS = 120       # max wait for single LLM call before downgrade
