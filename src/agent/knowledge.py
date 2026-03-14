"""
Knowledge Layer.

ChromaDB-backed vector store for:
1. Storing past incidents with their resolutions
2. Finding similar incidents for new events
3. Capturing analyst feedback for continuous learning
"""

from __future__ import annotations

from typing import Any, Optional

import chromadb
from chromadb.config import Settings as ChromaSettings

from config.settings import CHROMA_PERSIST_DIR, CHROMA_COLLECTION
from src.models.incident import Incident


def _get_gpu_embedding_fn():
    """Create a GPU-accelerated embedding function using sentence-transformers on CUDA."""
    try:
        import torch
        if torch.cuda.is_available():
            from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction
            return SentenceTransformerEmbeddingFunction(
                model_name="all-MiniLM-L6-v2",
                device="cuda",
            )
    except ImportError:
        pass
    return None  # ChromaDB will use its default (CPU) embedding


class KnowledgeStore:
    """
    Vector database for incident memory.
    Stores incident summaries as embeddings for similarity search.
    GPU-accelerated embeddings via sentence-transformers on CUDA when available.
    """

    def __init__(self, persist_dir: str = CHROMA_PERSIST_DIR):
        self.client = chromadb.Client(
            ChromaSettings(
                persist_directory=persist_dir,
                anonymized_telemetry=False,
            )
        )
        self._embedding_fn = _get_gpu_embedding_fn()
        self.collection = self.client.get_or_create_collection(
            name=CHROMA_COLLECTION,
            metadata={"hnsw:space": "cosine"},
            embedding_function=self._embedding_fn,
        )

    def store_incident(self, incident: Incident) -> str:
        """
        Store a resolved incident for future reference.
        The evidence summary becomes the embedding text.
        """
        if not incident.analysis:
            return incident.incident_id

        # Build the document text for embedding
        doc_parts = [
            f"Incident type: {incident.decision.playbook_type}" if incident.decision else "",
            f"Severity: {incident.analysis.severity.value}",
            f"Evidence: {incident.analysis.evidence_summary}",
            f"Rules: {', '.join(r.rule_name for r in incident.analysis.matched_rules)}",
            f"Correlation: {incident.analysis.correlation_summary or 'none'}",
        ]
        if incident.analyst_feedback:
            doc_parts.append(f"Analyst feedback: {incident.analyst_feedback}")
        if incident.analyst_override:
            doc_parts.append(f"Analyst override: {incident.analyst_override}")

        document = " | ".join(p for p in doc_parts if p)

        # Metadata for filtering
        metadata = {
            "severity": incident.analysis.severity.value,
            "status": incident.status,
            "novelty": incident.analysis.novelty.value,
            "has_feedback": incident.analyst_feedback is not None,
        }
        if incident.decision:
            metadata["playbook_type"] = incident.decision.playbook_type or "unknown"
            metadata["automation_level"] = incident.decision.automation_level.value

        self.collection.upsert(
            ids=[incident.incident_id],
            documents=[document],
            metadatas=[metadata],
        )

        return incident.incident_id

    def find_similar(
        self,
        query_text: str,
        n_results: int = 3,
        severity_filter: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """
        Find similar past incidents.

        Args:
            query_text: Description of the current incident
            n_results: Number of results to return
            severity_filter: Optional severity filter

        Returns:
            List of similar incidents with similarity scores
        """
        where_filter = None
        if severity_filter:
            where_filter = {"severity": severity_filter}

        try:
            results = self.collection.query(
                query_texts=[query_text],
                n_results=n_results,
                where=where_filter,
            )
        except Exception:
            return []

        similar = []
        if results and results["ids"] and results["ids"][0]:
            for i, incident_id in enumerate(results["ids"][0]):
                distance = results["distances"][0][i] if results.get("distances") else 0
                similarity = 1.0 - distance  # cosine distance → similarity

                similar.append({
                    "incident_id": incident_id,
                    "similarity": round(similarity, 3),
                    "document": results["documents"][0][i] if results.get("documents") else "",
                    "metadata": results["metadatas"][0][i] if results.get("metadatas") else {},
                })

        return similar

    def store_feedback(
        self,
        incident_id: str,
        feedback: str,
        was_false_positive: bool = False,
    ) -> bool:
        """
        Store analyst feedback for an incident.
        Updates the stored document with the feedback for better future matching.
        """
        try:
            existing = self.collection.get(ids=[incident_id])
            if not existing["ids"]:
                return False

            # Append feedback to document
            doc = existing["documents"][0] if existing["documents"] else ""
            doc += f" | Analyst feedback: {feedback}"
            if was_false_positive:
                doc += " | MARKED AS FALSE POSITIVE"

            metadata = existing["metadatas"][0] if existing["metadatas"] else {}
            metadata["has_feedback"] = True
            if was_false_positive:
                metadata["false_positive"] = True

            self.collection.update(
                ids=[incident_id],
                documents=[doc],
                metadatas=[metadata],
            )
            return True
        except Exception:
            return False

    def get_false_positive_patterns(self) -> list[dict]:
        """Get all stored false positive patterns for proactive filtering."""
        try:
            results = self.collection.get(
                where={"false_positive": True},
            )
            patterns = []
            if results["ids"]:
                for i, id_ in enumerate(results["ids"]):
                    patterns.append({
                        "incident_id": id_,
                        "document": results["documents"][i] if results["documents"] else "",
                        "metadata": results["metadatas"][i] if results["metadatas"] else {},
                    })
            return patterns
        except Exception:
            return []

    def count(self) -> int:
        """Return total number of stored incidents."""
        return self.collection.count()
