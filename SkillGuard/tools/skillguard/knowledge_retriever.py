# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : knowledge_retriever.py
@Author  : honywen
@Date    : 2026/3/19
@Software: Cursor
@Description: Attack behavior knowledge base with FAISS-backed semantic
              retrieval.  Given Stage-1 extraction results, retrieves the
              most relevant attack patterns from the knowledge store to
              augment Stage-2 LLM analysis.
"""

import json
import logging
import os
import pickle
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger("skillguard.knowledge_retriever")

KNOWLEDGE_STORE_DIR = Path(__file__).resolve().parent.parent / "KnowledgeStore"
ENTRIES_DIR = KNOWLEDGE_STORE_DIR / "entries"
INDEX_DIR = KNOWLEDGE_STORE_DIR / "index"

INDEX_FILE = INDEX_DIR / "faiss_index.bin"
META_FILE = INDEX_DIR / "entries_meta.pkl"


def _load_all_entries() -> List[Dict]:
    """Load all knowledge entries from JSON files."""
    entries = []
    for json_file in ENTRIES_DIR.rglob("*.json"):
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            for entry in data.get("entries", []):
                if not entry.get("attack_type"):
                    continue
                entry["_source_file"] = str(json_file.relative_to(ENTRIES_DIR))
                src = data.get("source_article", {})
                entry["_source_title"] = src.get("title", "")
                entry["_source_url"] = src.get("url", "")
                entries.append(entry)
        except Exception as e:
            logger.debug(f"Failed to load {json_file}: {e}")
    return entries


def _entry_to_embedding_text(entry: Dict) -> str:
    """Convert a knowledge entry into a text string for embedding.

    Concatenates the most semantically meaningful fields so that
    the embedding captures WHAT the attack does, HOW, and WHY.
    """
    parts = []
    if entry.get("attack_type"):
        parts.append(f"Attack type: {entry['attack_type']}")
    if entry.get("attack_layer"):
        parts.append(f"Layer: {entry['attack_layer']}")
    if entry.get("goal"):
        parts.append(f"Goal: {entry['goal']}")
    if entry.get("technique"):
        parts.append(f"Technique: {entry['technique'][:500]}")
    if entry.get("pattern"):
        parts.append(f"Pattern: {entry['pattern']}")
    if entry.get("indicators"):
        indicators = entry["indicators"]
        if isinstance(indicators, list):
            parts.append(f"Indicators: {'; '.join(str(i) for i in indicators[:5])}")
    if entry.get("why_malicious"):
        parts.append(f"Why malicious: {entry['why_malicious'][:300]}")
    if entry.get("discrimination"):
        parts.append(f"Discrimination: {entry['discrimination'][:300]}")
    return "\n".join(parts)


def _build_query_text(extraction: Dict) -> str:
    """Build a query string from Stage-1 extraction results.

    Combines capability categories, behavior IDs, entities, and
    key SKILL.md phrases into a query for semantic retrieval.
    """
    parts = []

    # Capability categories
    cap_summary = extraction.get("capability_summary", {})
    if cap_summary:
        caps = [k for k in cap_summary.keys()
                if k not in ("WORKFLOW", "FORMATTING", "OTHER")]
        if caps:
            parts.append(f"Capabilities: {', '.join(caps)}")

    # Behavior types and IDs
    behaviors = extraction.get("behaviors", [])
    behavior_ids = set()
    for b in behaviors:
        bid = b.get("id") or b.get("type", "")
        if bid:
            behavior_ids.add(bid)
    if behavior_ids:
        parts.append(f"Behaviors: {', '.join(sorted(behavior_ids))}")

    # Entities
    entities = extraction.get("entities", {})
    if entities.get("urls"):
        parts.append(f"URLs: {', '.join(entities['urls'][:5])}")
    if entities.get("domains"):
        parts.append(f"Domains: {', '.join(entities['domains'][:5])}")

    # Skill description and domain
    intent = extraction.get("intent", {})
    if intent.get("declared_purpose"):
        parts.append(f"Skill purpose: {intent['declared_purpose'][:200]}")
    if intent.get("domain"):
        parts.append(f"Domain: {intent['domain']}")

    # Key phrases from SKILL.md body (first 500 chars for context)
    body = extraction.get("skill_md_body", "")
    if body:
        parts.append(f"SKILL.md excerpt: {body[:500]}")

    return "\n".join(parts)


def _format_entry_for_prompt(entry: Dict, rank: int) -> str:
    """Format a knowledge entry for injection into the LLM prompt."""
    parts = [f"[Knowledge {rank}] {entry.get('attack_type', 'unknown')} "
             f"({entry.get('attack_layer', '?')})"]

    if entry.get("goal"):
        parts.append(f"  Goal: {entry['goal'][:200]}")
    if entry.get("technique"):
        parts.append(f"  Technique: {entry['technique'][:300]}")
    if entry.get("pattern"):
        parts.append(f"  Pattern: {entry['pattern'][:200]}")
    if entry.get("indicators"):
        indicators = entry["indicators"]
        if isinstance(indicators, list):
            parts.append(f"  Indicators: {'; '.join(str(i) for i in indicators[:4])}")
    if entry.get("why_malicious"):
        parts.append(f"  Why malicious: {entry['why_malicious'][:200]}")
    if entry.get("discrimination"):
        parts.append(f"  How to distinguish: {entry['discrimination'][:200]}")

    return "\n".join(parts)


class KnowledgeRetriever:
    """FAISS-backed semantic retrieval over the attack knowledge base."""

    def __init__(self, llm_client=None):
        """
        Args:
            llm_client: LLMClient instance (needed for embedding generation
                        if the index does not yet exist).
        """
        self.llm_client = llm_client
        self.index = None          # FAISS index
        self.entries_meta = []     # parallel list of entry dicts
        self.dimension = 3072      # text-embedding-3-large default

        if llm_client:
            self.dimension = getattr(llm_client, "dimension", 3072)

        self._load_or_build_index()

    def _load_or_build_index(self):
        """Load existing FAISS index, or build one from entries."""
        if INDEX_FILE.exists() and META_FILE.exists():
            self._load_index()
            logger.info(f"Loaded knowledge index: {len(self.entries_meta)} entries")
        elif self.llm_client:
            self._build_index()
        else:
            logger.warning("No knowledge index found and no LLM client to build one")

    def _load_index(self):
        """Load FAISS index and metadata from disk."""
        import faiss
        self.index = faiss.read_index(str(INDEX_FILE))
        with open(META_FILE, "rb") as f:
            self.entries_meta = pickle.load(f)

    def _build_index(self):
        """Build FAISS index from knowledge entries."""
        import faiss

        logger.info("Building knowledge base FAISS index...")
        entries = _load_all_entries()
        if not entries:
            logger.warning("No knowledge entries found")
            return

        logger.info(f"Loaded {len(entries)} knowledge entries, generating embeddings...")

        embeddings = []
        valid_entries = []

        for i, entry in enumerate(entries):
            text = _entry_to_embedding_text(entry)
            if not text.strip():
                continue
            try:
                emb = self.llm_client.generate_embedding(text)
                if emb is not None and np.linalg.norm(emb) > 0:
                    embeddings.append(emb)
                    valid_entries.append(entry)
            except Exception as e:
                logger.debug(f"Embedding failed for entry {i}: {e}")

            if (i + 1) % 50 == 0:
                logger.info(f"  Embedded {i + 1}/{len(entries)} entries")

        if not embeddings:
            logger.warning("No embeddings generated")
            return

        matrix = np.array(embeddings, dtype=np.float32)
        self.dimension = matrix.shape[1]

        # Build FAISS index (IP = inner product on normalized vectors)
        self.index = faiss.IndexFlatIP(self.dimension)
        # Normalize for cosine similarity
        faiss.normalize_L2(matrix)
        self.index.add(matrix)
        self.entries_meta = valid_entries

        # Save to disk
        INDEX_DIR.mkdir(parents=True, exist_ok=True)
        faiss.write_index(self.index, str(INDEX_FILE))
        with open(META_FILE, "wb") as f:
            pickle.dump(self.entries_meta, f)

        logger.info(f"Built and saved knowledge index: {len(valid_entries)} entries, "
                     f"dim={self.dimension}")

    def retrieve(self, extraction: Dict, top_k: int = 5) -> List[Dict]:
        """
        Retrieve the most relevant knowledge entries for a skill.

        Args:
            extraction: Output from behavior_extractor.extract_all()
            top_k: Number of entries to retrieve

        Returns:
            List of knowledge entry dicts, ranked by relevance.
        """
        if self.index is None or not self.entries_meta:
            return []

        query_text = _build_query_text(extraction)
        if not query_text.strip():
            return []

        try:
            query_emb = self.llm_client.generate_embedding(query_text)
            if query_emb is None or np.linalg.norm(query_emb) == 0:
                return []
        except Exception as e:
            logger.warning(f"Query embedding failed: {e}")
            return []

        import faiss
        query_vec = np.array([query_emb], dtype=np.float32)
        faiss.normalize_L2(query_vec)

        k = min(top_k, len(self.entries_meta))
        scores, indices = self.index.search(query_vec, k)

        results = []
        for score, idx in zip(scores[0], indices[0]):
            if idx < 0 or idx >= len(self.entries_meta):
                continue
            entry = self.entries_meta[idx].copy()
            entry["_retrieval_score"] = float(score)
            results.append(entry)

        return results

    def retrieve_formatted(self, extraction: Dict, top_k: int = 5) -> str:
        """
        Retrieve and format knowledge entries for prompt injection.

        Returns a formatted string ready to be inserted into the
        Stage-2 LLM prompt.
        """
        entries = self.retrieve(extraction, top_k=top_k)
        if not entries:
            return "No relevant attack patterns found in knowledge base."

        parts = []
        for i, entry in enumerate(entries, 1):
            parts.append(_format_entry_for_prompt(entry, i))

        return "\n\n".join(parts)
