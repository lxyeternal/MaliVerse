# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : build_knowledge_index.py
@Author  : honywen
@Date    : 2026/3/19
@Software: Cursor
@Description: Build unified knowledge base from three sources:
              1. KnowledgeStore entries (security blogs)
              2. IntelliGraph (malicious package analysis)
              3. PyGuard Patterns (behavior sequence mining)
              Then embed all entries and build FAISS index.
"""

import json
import hashlib
import logging
import pickle
import sys
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np

logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
logger = logging.getLogger("build_kb")

# ── Paths ────────────────────────────────────────────────────────────
CODE_DIR = Path(__file__).resolve().parent.parent
SKILLGUARD_DIR = CODE_DIR.parent
sys.path.insert(0, str(CODE_DIR))
sys.path.insert(0, str(SKILLGUARD_DIR))

KNOWLEDGE_STORE = CODE_DIR / "KnowledgeStore"
KNOWLEDGE_BASE = CODE_DIR / "KnowledgeBase" / "raw_data"
ENTRIES_DIR = KNOWLEDGE_STORE / "entries"
INDEX_DIR = KNOWLEDGE_STORE / "index"

# ── Unified schema ───────────────────────────────────────────────────
# Each entry in the unified KB has these fields:
#
# id:              unique identifier
# attack_type:     category (e.g. data_exfiltration, backdoor)
# attack_layer:    "code" | "instruction" | "both"
# goal:            what the attacker wants to achieve
# technique:       how the attack works (narrative)
# pattern:         abstract behavior chain (e.g. "read_env → encode → send")
# attack_chain:    [step-by-step list] (optional, from IntelliGraph)
# indicators:      [detection indicators]
# code_example:    actual code snippet (optional)
# why_malicious:   why this is malicious
# discrimination:  how to distinguish malicious from legitimate
# source:          provenance (blog URL, package name, etc.)
# source_type:     "blog" | "malicious_package" | "behavior_pattern"


def _make_id(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()[:12]


# ── Source 1: KnowledgeStore blog entries ────────────────────────────

def load_blog_entries() -> List[Dict]:
    """Load existing KnowledgeStore entries (from security blogs)."""
    entries = []
    for json_file in ENTRIES_DIR.rglob("*.json"):
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            src = data.get("source_article", {})
            for entry in data.get("entries", []):
                if not entry.get("attack_type"):
                    continue
                unified = {
                    "id": _make_id(f"blog_{src.get('url','')}_{entry.get('goal','')}"),
                    "attack_type": entry.get("attack_type", ""),
                    "attack_layer": entry.get("attack_layer", ""),
                    "goal": entry.get("goal", ""),
                    "technique": entry.get("technique", ""),
                    "pattern": entry.get("pattern", ""),
                    "attack_chain": [],
                    "indicators": entry.get("indicators", []),
                    "code_example": entry.get("code_example", ""),
                    "why_malicious": entry.get("why_malicious", ""),
                    "discrimination": entry.get("discrimination", ""),
                    "source": src.get("url", src.get("title", "")),
                    "source_type": "blog",
                }
                entries.append(unified)
        except Exception as e:
            logger.debug(f"Failed to load {json_file}: {e}")

    logger.info(f"Source 1 (blogs): {len(entries)} entries")
    return entries


# ── Source 2: IntelliGraph malicious packages ────────────────────────

# Map IntelliGraph attack descriptions to our attack_type taxonomy
_INTELLI_TYPE_MAP = {
    "exfiltrat": "data_exfiltration",
    "credential": "credential_theft",
    "reverse.shell": "backdoor",
    "backdoor": "backdoor",
    "remote.code": "remote_code_execution",
    "command.inject": "code_injection",
    "crypto": "cryptomining",
    "clipboard": "credential_theft",
    "typosquat": "supply_chain_attack",
    "depend": "dependency_confusion",
    "obfuscat": "obfuscation",
    "keylog": "credential_theft",
    "ransomware": "ransomware",
    "trojan": "trojan_download",
    "persistence": "persistence",
    "dns": "data_exfiltration",
    "webhook": "data_exfiltration",
    "download.exec": "trojan_download",
    "install.script": "code_injection",
}


def _classify_intelli(why_malicious: str) -> str:
    """Infer attack_type from IntelliGraph's why_malicious text."""
    text = why_malicious.lower()
    for keyword, attack_type in _INTELLI_TYPE_MAP.items():
        if keyword in text:
            return attack_type
    if "steal" in text or "harvest" in text or "collect" in text:
        return "data_exfiltration"
    if "execute" in text or "eval" in text or "exec" in text:
        return "code_injection"
    return "supply_chain_attack"  # default for malicious packages


def _parse_one_intelli_package(pkg: Dict) -> Optional[Dict]:
    """Parse a single IntelliGraph package into a unified entry."""
    info = pkg.get("package_info", {})
    name = info.get("package_name", "")
    why = info.get("why_malicious", "")
    if not why or not name:
        return None

    chain = pkg.get("attack_chain", [])
    snippets = pkg.get("malicious_snippets", [])
    detection = pkg.get("detection_knowledge", {})

    # Build technique from attack chain
    technique_parts = []
    chain_list = []
    for step in chain[:6]:
        action = step.get("action", "")
        if action:
            technique_parts.append(action[:200])
            chain_list.append(f"Step {step.get('step', '?')}: {action[:150]}")

    # Build pattern from chain
    pattern = " → ".join(
        step.get("action", "")[:50].split(",")[0].strip()
        for step in chain[:5]
        if step.get("action")
    ) if chain else ""

    # Extract code example and malice analysis
    code_example = ""
    why_suspicious = ""
    violated = ""
    legitimate = ""
    indicators_from_snippets = []

    for snip in snippets[:2]:
        if snip.get("code_snippet") and not code_example:
            code_example = snip["code_snippet"][:500]
        ma = snip.get("malice_analysis", {})
        if ma.get("why_suspicious") and not why_suspicious:
            why_suspicious = ma["why_suspicious"]
        if ma.get("violated_expectations") and not violated:
            violated = ma["violated_expectations"]
        if ma.get("similar_legitimate_use") and not legitimate:
            legitimate = ma["similar_legitimate_use"]
        for ind in ma.get("key_indicators", []):
            indicators_from_snippets.append(str(ind)[:100])

    # Build discrimination from IntelliGraph's rich analysis
    discrimination_parts = []
    if violated:
        discrimination_parts.append(f"Violated expectations: {violated[:200]}")
    if legitimate:
        discrimination_parts.append(f"Legitimate use: {legitimate[:200]}")

    # Merge indicators
    indicators = indicators_from_snippets[:5]
    for field in ("behavioral_signatures", "file_indicators", "network_indicators"):
        for ind in detection.get(field, [])[:3]:
            indicators.append(str(ind)[:100])

    attack_type = _classify_intelli(why)

    # Normalize for clustering: use why_malicious (more stable than technique)
    import re as _re
    _norm = why[:200].lower()
    _norm = _re.sub(r"'[^']*'", "PKG", _norm)
    _norm = _re.sub(r'"[^"]*"', "PKG", _norm)
    _norm = _re.sub(r'https?://\S+', 'URL', _norm)
    _norm = _re.sub(r'\b[a-z0-9_-]{15,}\b', 'PKG', _norm)  # long identifiers = package names
    _norm = _re.sub(r'\s+', ' ', _norm).strip()

    return {
        "attack_type": attack_type,
        "attack_layer": "code",
        "goal": why[:300],
        "technique": " ".join(technique_parts)[:500] if technique_parts else why[:300],
        "pattern": pattern,
        "attack_chain": chain_list,
        "indicators": indicators[:8],
        "code_example": code_example,
        "why_malicious": why_suspicious or why[:300],
        "discrimination": " | ".join(discrimination_parts) if discrimination_parts else "",
        "source": f"IntelliGraph: {name} ({info.get('package_manager', '')})",
        "source_type": "malicious_package",
        "_cluster_key": f"{attack_type}||{_norm[:100]}",
        "_richness": (len(code_example) + len(why_suspicious)
                      + len(violated) + len(legitimate)
                      + len(indicators) * 20 + len(chain_list) * 30),
    }


def _deduplicate_intelli(raw_entries: List[Dict]) -> List[Dict]:
    """Two-pass deduplication of IntelliGraph entries.

    Pass 1: Cluster by attack_type + normalized key, keep richest per cluster.
    Pass 2: Within each attack_type, if there are still too many entries
            with low richness, keep only the top N richest.
    """
    from collections import defaultdict

    # Pass 1: cluster and keep best per cluster
    clusters: Dict[str, List[Dict]] = defaultdict(list)
    for e in raw_entries:
        clusters[e["_cluster_key"]].append(e)

    clustered = []
    for key, group in clusters.items():
        group.sort(key=lambda x: x["_richness"], reverse=True)
        best = group[0]
        best.pop("_cluster_key", None)
        count = len(group)
        if count > 1:
            best["technique"] = (
                f"[Observed in {count} malicious packages] "
                + best["technique"]
            )
            example_names = []
            for e in group[:5]:
                src = e.get("source", "")
                if ":" in src:
                    example_names.append(src.split(":")[1].strip().split("(")[0].strip())
            if example_names:
                best["source"] = (
                    f"IntelliGraph: {', '.join(example_names)}"
                    + (f" (+{count - 5} more)" if count > 5 else "")
                )
        best["id"] = _make_id(f"intelli_{key}")
        clustered.append(best)

    # Pass 2: per attack_type, keep at most MAX_PER_TYPE entries
    # prioritized by richness
    MAX_PER_TYPE = 30
    by_type: Dict[str, List[Dict]] = defaultdict(list)
    for e in clustered:
        by_type[e["attack_type"]].append(e)

    deduplicated = []
    for atype, group in by_type.items():
        group.sort(key=lambda x: x.get("_richness", 0), reverse=True)
        kept = group[:MAX_PER_TYPE]
        for e in kept:
            e.pop("_richness", None)
        deduplicated.extend(kept)

    return deduplicated


def load_intelligraph_entries() -> List[Dict]:
    """Load IntelliGraph malicious package knowledge with deduplication.

    Clusters packages by attack pattern and keeps only the richest
    representative entry per pattern.
    """
    kb_file = KNOWLEDGE_BASE / "IntelliGraph" / "knowledge_base.json"
    if not kb_file.exists():
        logger.warning("IntelliGraph knowledge_base.json not found")
        return []

    with open(kb_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    raw_entries = []
    for pkg in data.get("packages", []):
        entry = _parse_one_intelli_package(pkg)
        if entry:
            raw_entries.append(entry)

    logger.info(f"Source 2 (IntelliGraph): {len(raw_entries)} raw packages")

    deduplicated = _deduplicate_intelli(raw_entries)
    logger.info(f"Source 2 (IntelliGraph): {len(deduplicated)} after dedup "
                f"(from {len(raw_entries)} packages)")
    return deduplicated


# ── Source 3: PyGuard behavior patterns ──────────────────────────────

# Map action names to readable descriptions
_ACTION_DESCRIPTIONS = {
    "get_env_var": "read environment variables",
    "send_http_post": "send HTTP POST request",
    "send_http_get": "send HTTP GET request",
    "get_clipboard_text": "read clipboard content",
    "copy_to_clipboard": "write to clipboard",
    "create_thread": "create new thread",
    "start_thread": "start thread execution",
    "execute_shell_command": "execute shell command",
    "read_file": "read file contents",
    "write_file": "write to file",
    "base64_encode": "base64 encode data",
    "base64_decode": "base64 decode data",
    "create_socket": "create network socket",
    "connect_socket": "connect socket to remote",
    "send_socket_data": "send data over socket",
    "receive_socket_data": "receive data from socket",
    "download_file": "download file from URL",
    "eval_code": "dynamically evaluate code",
    "exec_code": "dynamically execute code",
    "import_module": "dynamically import module",
    "modify_registry": "modify system registry",
    "create_process": "create new process",
    "suspend_execution": "sleep/delay execution",
    "list_directory": "list directory contents",
    "get_hostname": "get system hostname",
    "get_username": "get current username",
    "get_os_info": "get OS information",
    "dns_resolve": "resolve DNS name",
    "open_url": "open URL",
    "compile_code": "compile source code",
}


def _describe_pattern(actions: List[str]) -> str:
    """Convert action sequence to readable description."""
    parts = []
    for action in actions:
        desc = _ACTION_DESCRIPTIONS.get(action, action.replace("_", " "))
        parts.append(desc)
    return " → ".join(parts)


def _infer_attack_type_from_pattern(actions: List[str]) -> str:
    """Infer attack type from action sequence."""
    action_set = set(actions)

    # Data exfiltration: read something + send it
    read_actions = {"get_env_var", "read_file", "get_clipboard_text",
                    "get_hostname", "get_username", "get_os_info"}
    send_actions = {"send_http_post", "send_http_get", "send_socket_data",
                    "open_url"}
    if action_set & read_actions and action_set & send_actions:
        return "data_exfiltration"

    # Code execution: eval/exec/shell
    exec_actions = {"eval_code", "exec_code", "execute_shell_command",
                    "compile_code", "create_process"}
    if action_set & exec_actions:
        if action_set & send_actions or "download_file" in action_set:
            return "trojan_download"
        return "code_injection"

    # Backdoor: socket + exec
    if "create_socket" in action_set and action_set & exec_actions:
        return "backdoor"

    # Persistence: write + registry/file
    if "modify_registry" in action_set or (
            "write_file" in action_set and action_set & exec_actions):
        return "persistence"

    # Clipboard theft
    if "get_clipboard_text" in action_set and "copy_to_clipboard" in action_set:
        return "credential_theft"

    # Network exfil
    if action_set & send_actions:
        return "data_exfiltration"

    return "obfuscation"


def load_pyguard_patterns() -> List[Dict]:
    """Load PyGuard behavior sequence patterns."""
    patterns_file = KNOWLEDGE_BASE / "PyGuard_Patterns" / "patterns_id.json"
    if not patterns_file.exists():
        logger.warning("PyGuard patterns_id.json not found")
        return []

    with open(patterns_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    raw_patterns = data.get("patterns", [])
    entries = []

    for p in raw_patterns:
        actions = p.get("pattern", [])
        if not actions or len(actions) < 3:
            continue

        ptype = p.get("type", "")
        coverage = p.get("coverage", {})

        # Only keep malware-relevant patterns
        if ptype == "benign_only":
            continue
        mal_pct = coverage.get("malware_percent", 0)
        if mal_pct < 0.7:  # At least 70% malware
            continue

        attack_type = _infer_attack_type_from_pattern(actions)
        pattern_str = " → ".join(actions)
        description = _describe_pattern(actions)

        unified = {
            "id": _make_id(f"pyguard_{pattern_str}"),
            "attack_type": attack_type,
            "attack_layer": "code",
            "goal": f"Malicious behavior pattern: {description}",
            "technique": f"Code executes the following action sequence: {description}. "
                         f"This pattern appears in {coverage.get('malware_count', 0)} "
                         f"malware samples and {coverage.get('benign_count', 0)} benign samples "
                         f"({mal_pct:.0%} malware).",
            "pattern": pattern_str,
            "attack_chain": [],
            "indicators": [f"Action sequence: {' → '.join(actions[:5])}"],
            "code_example": "",
            "why_malicious": f"This exact behavior sequence ({description}) "
                             f"is found exclusively or predominantly in malware "
                             f"({mal_pct:.0%} malware ratio across "
                             f"{coverage.get('total_count', 0)} samples).",
            "discrimination": f"Benign software rarely exhibits this exact sequence. "
                              f"Benign occurrence: {coverage.get('benign_count', 0)} "
                              f"out of {coverage.get('total_count', 0)} samples.",
            "source": "PyGuard behavioral pattern mining",
            "source_type": "behavior_pattern",
        }
        entries.append(unified)

    logger.info(f"Source 3 (PyGuard): {len(entries)} entries")
    return entries


# ── Build unified index ──────────────────────────────────────────────

def entry_to_embedding_text(entry: Dict) -> str:
    """Convert unified entry to text for embedding."""
    parts = []
    if entry.get("attack_type"):
        parts.append(f"Attack: {entry['attack_type']}")
    if entry.get("attack_layer"):
        parts.append(f"Layer: {entry['attack_layer']}")
    if entry.get("goal"):
        parts.append(f"Goal: {entry['goal'][:300]}")
    if entry.get("technique"):
        parts.append(f"Technique: {entry['technique'][:400]}")
    if entry.get("pattern"):
        parts.append(f"Pattern: {entry['pattern'][:200]}")
    if entry.get("indicators"):
        inds = entry["indicators"]
        if isinstance(inds, list):
            parts.append(f"Indicators: {'; '.join(str(i) for i in inds[:5])}")
    if entry.get("why_malicious"):
        parts.append(f"Why malicious: {entry['why_malicious'][:200]}")
    if entry.get("discrimination"):
        parts.append(f"Distinguish: {entry['discrimination'][:200]}")
    if entry.get("code_example"):
        parts.append(f"Code: {entry['code_example'][:200]}")
    return "\n".join(parts)


def build_index():
    """Load all sources, merge, embed, and save FAISS index."""
    from Utils.llm_client import LLMClient
    import faiss

    # Load all sources
    blog_entries = load_blog_entries()
    intelli_entries = load_intelligraph_entries()
    pyguard_entries = load_pyguard_patterns()

    all_entries = blog_entries + intelli_entries + pyguard_entries

    # Deduplicate by id
    seen = set()
    unique = []
    for e in all_entries:
        if e["id"] not in seen:
            seen.add(e["id"])
            unique.append(e)
    all_entries = unique

    logger.info(f"Total unified entries: {len(all_entries)} "
                f"(blog={len(blog_entries)}, intelli={len(intelli_entries)}, "
                f"pyguard={len(pyguard_entries)})")

    # Show distribution
    from collections import Counter
    types = Counter(e["attack_type"] for e in all_entries)
    sources = Counter(e["source_type"] for e in all_entries)
    logger.info(f"Source distribution: {dict(sources)}")
    logger.info(f"Top attack types: {types.most_common(10)}")

    # Generate embeddings
    logger.info("Generating embeddings...")
    client = LLMClient()

    embeddings = []
    valid_entries = []

    for i, entry in enumerate(all_entries):
        text = entry_to_embedding_text(entry)
        if not text.strip():
            continue
        try:
            emb = client.generate_embedding(text)
            if emb is not None and np.linalg.norm(emb) > 0:
                embeddings.append(emb)
                valid_entries.append(entry)
        except Exception as e:
            logger.debug(f"Embedding failed for {i}: {e}")

        if (i + 1) % 100 == 0:
            logger.info(f"  Embedded {i + 1}/{len(all_entries)}")

    logger.info(f"Valid embeddings: {len(embeddings)}")

    # Build FAISS
    matrix = np.array(embeddings, dtype=np.float32)
    dimension = matrix.shape[1]

    index = faiss.IndexFlatIP(dimension)
    faiss.normalize_L2(matrix)
    index.add(matrix)

    # Save
    INDEX_DIR.mkdir(parents=True, exist_ok=True)
    faiss.write_index(index, str(INDEX_DIR / "faiss_index.bin"))
    with open(INDEX_DIR / "entries_meta.pkl", "wb") as f:
        pickle.dump(valid_entries, f)

    # Also save as readable JSON for inspection
    with open(INDEX_DIR / "entries_readable.json", "w", encoding="utf-8") as f:
        json.dump(valid_entries, f, indent=2, ensure_ascii=False, default=str)

    logger.info(f"Saved index: {len(valid_entries)} entries, dim={dimension}")
    logger.info(f"  Index:    {INDEX_DIR / 'faiss_index.bin'}")
    logger.info(f"  Meta:     {INDEX_DIR / 'entries_meta.pkl'}")
    logger.info(f"  Readable: {INDEX_DIR / 'entries_readable.json'}")


if __name__ == "__main__":
    build_index()
