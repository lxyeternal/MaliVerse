"""Tier-3 LLM explanation layer.

Runs on packages the pipeline already flagged (BLOCK / REVIEW) — and optionally the gray
zone — to produce a human-readable, file-level explanation: which file is malicious, which
lines, what behaviour, and why. The LLM does NOT change the verdict by default; it explains
and can raise/lower a confidence. Input is the suspicious files the extractor already located
(evidence hits + install-hook files + decoded payloads), not the whole package, to keep the
prompt small and focused.

Config: same JSON shape as NPMAnalysis/Configs/llm_config.json (query_type + provider keys),
or point --llm at any file with {query_type, *_api_base, *_api_model, *_api_key}. Providers:
openai / custom_openai / ollama (OpenAI-compatible chat) and azure.
"""
from __future__ import annotations
import json, os, re, tarfile, zipfile

from . import evidence as _ev

SYSTEM = (
    "You are a software-supply-chain malware analyst. You are given the suspicious files of a "
    "single {eco} package that a static detector flagged, plus the detector's findings. "
    "Decide whether the package is malicious and, crucially, EXPLAIN IT: name the exact file(s) "
    "that contain the malicious code, the line ranges, the behaviour, and the reason. Ground every "
    "claim in the provided code. If the flag looks like a false positive, say so and why. "
    "Respond ONLY with JSON."
)

USER_TEMPLATE = """## Detector findings
verdict: {verdict}   ml_score: {score}
rules_fired: {rules}
capabilities: {caps}
data_flows: {flows}
decoded_payloads: {decoded}

## Suspicious files (truncated)
{files}

## Output JSON schema
{{
  "is_malicious": true/false,
  "confidence": 0.0-1.0,
  "malicious_files": [
    {{"file": "path", "lines": "start-end", "behavior": "<one of: install_hook_exec, data_exfiltration, remote_loader, dropper, reverse_shell, credential_theft, obfuscation, persistence, other>", "why": "concise evidence-grounded reason"}}
  ],
  "summary": "<=40 words: what this package does and the verdict",
  "false_positive_reason": "fill only if is_malicious is false"
}}"""


# ---------------- config / transport ----------------

def load_config(path=None):
    if path and os.path.exists(path):
        return json.load(open(path))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for p in [path, os.environ.get('DETECTOR_LLM_CONFIG'),
              os.path.join(root, 'config', 'llm_config.json'),
              os.path.join(root, 'llm_config.json')]:
        if p and os.path.exists(p):
            return json.load(open(p))
    # env-only fallback (OpenAI-compatible)
    if os.environ.get('OPENAI_API_KEY') or os.environ.get('DETECTOR_LLM_BASE'):
        return {'query_type': 'custom_openai',
                'custom_openai_api_base': os.environ.get('DETECTOR_LLM_BASE', 'https://api.openai.com/v1'),
                'custom_openai_api_key': os.environ.get('OPENAI_API_KEY', ''),
                'custom_openai_api_model': os.environ.get('DETECTOR_LLM_MODEL', 'gpt-4.1-mini')}
    raise FileNotFoundError('No LLM config found. Pass --llm <config.json> or set DETECTOR_LLM_CONFIG / OPENAI_API_KEY.')


def _endpoint(cfg):
    qt = cfg.get('query_type', 'openai')
    if qt == 'openai':
        return 'https://api.openai.com/v1', cfg.get('openai_api_key', ''), cfg.get('openai_api_model', 'gpt-4.1-mini'), 'openai'
    if qt == 'custom_openai':
        return cfg['custom_openai_api_base'].rstrip('/'), cfg.get('custom_openai_api_key', ''), cfg['custom_openai_api_model'], 'openai'
    if qt == 'ollama':
        host = cfg.get('ollama_host', 'localhost'); port = cfg.get('ollama_port', 11434)
        return f'http://{host}:{port}/v1', 'ollama', cfg.get('ollama_model', 'qwen3-coder:30b'), 'openai'
    if qt == 'azure':
        return cfg['azure_api_base'].rstrip('/'), cfg['azure_api_key'], cfg['azure_api_model'], 'azure'
    raise ValueError(f'unknown query_type {qt}')


def chat(system, user, cfg, timeout=300):
    import requests
    base, key, model, kind = _endpoint(cfg)
    temp = cfg.get('default_temperature', 0)
    if 'qwen3' in str(model).lower(): system = system + ' /no_think'
    msgs = [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]
    if kind == 'azure':
        ver = cfg.get('azure_api_version', '2025-01-01-preview')
        url = f'{base}/openai/deployments/{model}/chat/completions?api-version={ver}'
        headers = {'api-key': key, 'Content-Type': 'application/json'}
        body = {'messages': msgs, 'temperature': temp, 'response_format': {'type': 'json_object'}}
    else:
        url = f'{base}/chat/completions'
        headers = {'Authorization': f'Bearer {key}', 'Content-Type': 'application/json'}
        body = {'model': model, 'messages': msgs, 'response_format': {'type': 'json_object'}}
        if not re.match(r'gpt-5', str(model)): body['temperature'] = temp   # gpt-5.x: default temp only
        if cfg.get('query_type')=='ollama': body['options']={'num_ctx':16384}
    r = requests.post(url, headers=headers, json=body, timeout=timeout)
    r.raise_for_status()
    return r.json()['choices'][0]['message']['content']


# ---------------- suspicious-file selection ----------------

def _read_members(path, want, max_bytes=200_000):
    out = {}
    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t.getmembers():
                    if m.isfile() and m.name in want and m.size < max_bytes:
                        out[m.name] = t.extractfile(m).read().decode('utf-8', 'ignore')
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.filename in want and i.file_size < max_bytes:
                        out[i.filename] = z.read(i).decode('utf-8', 'ignore')
    except Exception:
        pass
    return out


def select_files(path, ev, max_files=5, per_file_chars=3500):
    """Rank files by evidence-hit count; also always include setup.py / package.json."""
    by_file = {}
    for e in ev:
        by_file.setdefault(e['file'], []).append(e)
    ranked = sorted(by_file, key=lambda f: -len(by_file[f]))
    # ensure manifests are present
    def _all_names(p):
        try:
            if tarfile.is_tarfile(p):
                with tarfile.open(p) as t: return t.getnames()
            with zipfile.ZipFile(p) as z: return z.namelist()
        except Exception:
            return []
    names = _all_names(path)
    for manifest in ('setup.py', 'package.json'):
        for n in names:
            if os.path.basename(n) == manifest and n.count('/') <= 1 and n not in ranked:
                ranked.append(n); break
    ranked = ranked[:max_files]
    content = _read_members(path, set(ranked))
    blocks = []
    for f in ranked:
        src = content.get(f, '')
        if not src:
            continue
        hits = by_file.get(f, [])
        head = src[:per_file_chars]
        if len(src) > per_file_chars and hits:
            # center on the first evidence line
            ln = hits[0]['line']; lines = src.splitlines()
            lo = max(0, ln - 30); head = '\n'.join(lines[lo:lo + 120])[:per_file_chars]
        tag = f"  (findings: {', '.join(sorted({h['kind'] for h in hits}))})" if hits else ""
        blocks.append(f"### {f}{tag}\n{head}")
    return '\n\n'.join(blocks)


# ---------------- main entry ----------------

def explain(path, eco, verdict, score, rules, feats, cfg, ev=None):
    ev = ev if ev is not None else _ev.collect(path)
    files = select_files(path, ev)
    caps = ', '.join(sorted(k[4:] for k in feats if k.startswith('cap_') and feats.get(k))) or 'none'
    flows = ', '.join(sorted(k for k in feats if k.startswith('flow_') and feats.get(k))) or 'none'
    decoded = '; '.join(str(feats.get(k)) for k in ('rec_susp_kw', 'rec_url', 'rec_webhook', 'rec_download_exec') if feats.get(k)) or 'none'
    user = USER_TEMPLATE.format(verdict=verdict, score=score, rules=rules or [], caps=caps,
                                flows=flows, decoded=decoded, files=files or '(no readable code files)')
    try:
        raw = chat(SYSTEM.format(eco=eco), user, cfg)
        m = re.search(r'\{.*\}', raw, re.S)
        return json.loads(m.group(0)) if m else {'error': 'no json', 'raw': raw[:400]}
    except Exception as e:
        return {'error': type(e).__name__ + ': ' + str(e)[:200]}
