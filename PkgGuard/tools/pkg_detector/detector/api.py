"""Deployment API — one call in, one result out.

    from detector.api import analyze
    result = analyze("/path/to/package-1.0.0.tar.gz")

`result` is a JSON-serializable dict ready to store/show on a platform:

    {
      "package": "tronlast-0.0.1.tar.gz",
      "ecosystem": "pypi",
      "malicious": true,                 # final decision (BLOCK or REVIEW -> true)
      "verdict": "BLOCK|REVIEW|ALLOW|ERROR",
      "score": 0.9991,                   # Tier-2 ML probability
      "detected_by": ["rule:S1_...", "ml", "review_rule:R3_..."],
      "behaviors": ["data_exfiltration", ...],
      "reason": "<LLM natural-language explanation for display>",
      "malicious_files": [{"file","lines","behavior","why"}],
      "evidence": [{"kind","file","line","code"}],
      "llm_confidence": 0.99
    }

EVERY malicious verdict (rule- or ML-detected) is sent through the LLM so `reason` and
`malicious_files` are always populated for the platform. If the LLM is unavailable, `reason`
falls back to a rule/evidence-derived sentence and `reason_source` is set to "static".
"""
from __future__ import annotations
import os

from . import extract as _extract
from . import rules as _rules
from . import evidence as _evidence
from .model import Tier2

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODELS = os.path.join(os.path.dirname(_HERE), 'models')
_THRESHOLDS = {'pypi': 0.90, 'npm': 0.90}
_MODEL_CACHE = {}
_LLM_CACHE = {}


def _model(eco):
    if eco not in _MODEL_CACHE:
        p = os.path.join(_MODELS, f'tier2_{eco}')
        _MODEL_CACHE[eco] = Tier2.load(p) if os.path.exists(p + '.lgb') else None
    return _MODEL_CACHE[eco]


def _static_reason(verdict, rules, review_rules, evidence):
    parts = []
    for r in (rules or []) + (review_rules or []):
        parts.append(_rules.RULE_DESC.get(r, r))
    if not parts and evidence:
        kinds = sorted({e['kind'] for e in evidence})
        parts.append('suspicious indicators: ' + ', '.join(kinds))
    return '; '.join(parts) if parts else 'flagged by the machine-learning model on its behavioural profile'


# LLM filter policy (MaliVerse variant): the analyst may clear BLOCK or REVIEW when it
# judges the package benign with confidence >= filter_confidence. Upstream pkg-detector
# never overturned BLOCK; here the analyst is the legacy PyGuard LLM+RAG pipeline run on
# the suspicious files, and rule/ML false positives are cleared by it. llm_disagrees=True
# is still recorded so a human can see that the static tiers and the analyst differed.


def analyze(package_path, ecosystem=None, threshold=None, llm_config=None, llm=True,
            llm_filter=True, filter_confidence=0.85):
    """Analyze one package. Returns a platform-ready dict (see module docstring)."""
    eco, feats = _extract.extract(package_path, ecosystem)
    out = {'package': feats.get('package') or os.path.basename(package_path),
           'ecosystem': eco, 'path': package_path}
    if feats.get('meta_read_error'):
        out.update(malicious=False, verdict='ERROR', score=None,
                   reason='could not read/parse package: ' + str(feats.get('meta_exc', '')),
                   detected_by=[], behaviors=[], malicious_files=[], evidence=[])
        return out

    thr = threshold if threshold is not None else _THRESHOLDS.get(eco, 0.9)
    fired = _rules.fired(feats, eco)
    detected_by = []
    if fired:
        verdict, score = 'BLOCK', 1.0
        detected_by = ['rule:' + r for r in fired]
        review = []
    else:
        m = _model(eco)
        score = float(m.predict_one(feats)) if m else 0.0
        review = _rules.review_fired(feats, eco)
        if score >= thr:
            verdict = 'REVIEW'; detected_by = ['ml']
            if review:
                detected_by += ['review_rule:' + r for r in review]
        elif review:
            verdict = 'REVIEW'; detected_by = ['review_rule:' + r for r in review]
        else:
            verdict = 'ALLOW'

    malicious = verdict in ('BLOCK', 'REVIEW')
    evidence = _evidence.collect(package_path) if malicious else []
    out.update(malicious=malicious, verdict=verdict, score=round(score, 4),
               detected_by=detected_by, evidence=evidence, behaviors=[],
               malicious_files=[], reason='')

    # Every malicious verdict -> LLM reasoning for the platform.
    if malicious and llm:
        try:
            from . import llm as _llm
            cfg = _LLM_CACHE.get('cfg')
            if cfg is None:
                cfg = _llm.load_config(llm_config)
                _LLM_CACHE['cfg'] = cfg
            lm = _llm.explain(package_path, eco, verdict, score,
                              fired + review, feats, cfg, ev=evidence)
            if lm and not lm.get('error'):
                out['reason'] = lm.get('summary') or _static_reason(verdict, fired, review, evidence)
                out['malicious_files'] = lm.get('malicious_files', [])
                out['behaviors'] = sorted({f.get('behavior') for f in lm.get('malicious_files', []) if f.get('behavior')})
                out['llm_confidence'] = lm.get('confidence')
                out['reason_source'] = 'llm'
                # LLM FILTER (default on): a confident benign verdict clears the flag -> FILTERED.
                # Not allowed when the flag came from an obfuscation/packed-payload rule (LLM can't
                # verify what it cannot decode). Full trail is kept for the platform.
                if lm.get('is_malicious') is False and lm.get('confidence', 0) >= filter_confidence:
                    out['llm_disagrees'] = True
                    # MaliVerse policy (2026-09-09): the analyst may clear BLOCK as well as
                    # REVIEW — rules and the ML model can both false-positive, and the
                    # analyst (legacy PyGuard LLM+RAG) sees the actual code. Upstream
                    # pkg-detector only allowed REVIEW here.
                    if llm_filter and verdict in ('BLOCK', 'REVIEW'):
                        out['verdict_before_llm'] = verdict
                        out['verdict'] = 'FILTERED'
                        out['malicious'] = False
                        out['filtered_reason'] = lm.get('false_positive_reason') or lm.get('summary')
            else:
                out['reason'] = _static_reason(verdict, fired, review, evidence)
                out['reason_source'] = 'static'
                out['llm_error'] = (lm or {}).get('error')
        except Exception as e:
            out['reason'] = _static_reason(verdict, fired, review, evidence)
            out['reason_source'] = 'static'
            out['llm_error'] = type(e).__name__ + ': ' + str(e)[:150]
    elif malicious:
        out['reason'] = _static_reason(verdict, fired, review, evidence)
        out['reason_source'] = 'static'
    else:
        out['reason'] = 'no malicious behaviour detected'
        out['reason_source'] = 'static'
    return out
