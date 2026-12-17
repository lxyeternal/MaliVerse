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

# Routing policy (MaliVerse, 2026-09-20). Tiers 1+2 must give a stable, high-confidence
# answer in BOTH directions and only the genuinely uncertain package should pay for the
# analyst. Every knob is read from settings.detection_tools.pyguard_routing (admin
# console, ~30 s cache) so the trade-offs can be re-weighed without a rebuild.
#
#   high_confidence_rules   block rules trusted outright: final BLOCK, no analyst call
#                           (measured precision: S4_install_time_network_ioc 100%,
#                            S1_hook_cmd_malicious 80%, S8_discord_token 1.0)
#   analyst_may_clear_rules the analyst may still overturn the OTHER block rules
#                           (S2/S6 sit at 66-69%: a third are FPs it does clear, but it
#                            also cleared 23 real OSV-listed positives)
#   review_only_needs_shape a review_rule-only hit (0-5% precision family) goes to the
#                           analyst only when a same-file shape co-occurs; else ALLOW.
#                           Replay: analyst calls -44%, 3 of 146 malicious lost.
#   threshold               tier-2 cut (0.9 -> 0.5 recovers 5/65 misses for +0.62% reviews)
#   analyst                 False = static tiers only (rules + LightGBM): no Tier-3 LLM
#                           call, BLOCK/REVIEW are final (2026-12-07)
_ROUTING_DEFAULTS = {
    'analyst': True,
    'high_confidence_rules': ['S4_install_time_network_ioc', 'S1_hook_cmd_malicious', 'S8_discord_token'],
    'analyst_may_clear_rules': True,
    'review_only_needs_shape': True,
    'threshold': None,
    # provenance x code-shape multiplier: measured 0.58% FP for one recovered package,
    # so OFF until the tier-2 retrain says otherwise
    'provenance_escalate': False,
}


_TYPO_CACHE = {}


def _provenance(feats, eco, name):
    """Provenance signals, recorded on every report and (optionally) used as an
    escalation multiplier.

    Round 2 (2026-09-21) measured archive-only provenance on the 41 packages OSV lists
    that the code tiers still ALLOW: the best conjunction (no repo/homepage + no author +
    no README + tiny) is 1.5% FP on recent traffic, and combined with a same-file code
    shape it is 0.58% FP but recovers exactly one package. Far too loose for a rule, so
    by default this only RECORDS the signals — the data is what the tier-2 retrain and the
    harness need — and `provenance_escalate` (settings) turns the multiplier on.
    """
    g = lambda k: feats.get(k) or 0
    try:
        if eco not in _TYPO_CACHE:
            from .typosquat import Typo
            _TYPO_CACHE[eco] = Typo(eco)
        typo = _TYPO_CACHE[eco].feats(name or '')
    except Exception:
        typo = {}
    if eco == 'npm':
        no_prov = int(not g('meta_has_repo') and not g('meta_has_homepage'))
        no_author = int(not g('meta_has_author'))
        tiny = int(g('meta_n_files') <= 3)
    else:
        no_prov = int(not g('meta_has_url') and not g('meta_pkginfo_has_homepage'))
        no_author = int(not g('meta_has_author_email'))
        tiny = int(g('meta_n_py') <= 2)
    out = {
        'prov_no_provenance': no_prov, 'prov_no_author': no_author,
        'prov_no_readme': int(not g('meta_has_readme')), 'prov_tiny': tiny,
        'prov_version_weird': int(g('meta_version_weird')),
        'prov_typo_le1': int(typo.get('typo_dist_le1') or 0),
        'prov_typo_le2': int(typo.get('typo_dist_le2') or 0),
        'prov_typo_contains_top': int(typo.get('typo_contains_top') or 0),
        'prov_typo_norm_collision': int(typo.get('typo_norm_collision') or 0),
    }
    out['prov_conj_noprov_noauthor_noreadme_tiny'] = int(no_prov and no_author and out['prov_no_readme'] and tiny)
    out['prov_conj_typo_noprov'] = int((out['prov_typo_le2'] or out['prov_typo_contains_top']) and no_prov)
    out['prov_suspicious'] = int(out['prov_conj_noprov_noauthor_noreadme_tiny'] or
                                 (out['prov_typo_le1'] and no_prov))
    return out


def _routing():
    cfg = dict(_ROUTING_DEFAULTS)
    try:
        from runtime_config import get_section  # MaliVerse service helper (PYTHONPATH)
        live = (get_section('detection_tools', {}) or {}).get('pyguard_routing') or {}
        for k in cfg:
            if k in live and live[k] is not None:
                cfg[k] = live[k]
    except Exception:
        pass
    env = os.getenv('PYGUARD_REVIEW_ONLY_NEEDS_SHAPE')
    if env is not None:
        cfg['review_only_needs_shape'] = env not in ('0', 'false', 'False')
    return cfg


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

    routing = _routing()
    # Same-file co-occurrence shape (no IOC list) feeds the rules and is recorded for
    # the evaluation harness; the tier-2 model only reads the columns it was trained on.
    try:
        shape = _evidence.shape(package_path)
    except Exception:
        shape = {}
    feats.update(shape)
    prov = _provenance(feats, eco, feats.get('package') or os.path.basename(package_path))
    feats.update(prov)

    if threshold is None and routing.get('threshold') is not None:
        threshold = float(routing['threshold'])
    thr = threshold if threshold is not None else _THRESHOLDS.get(eco, 0.9)
    fired = _rules.fired(feats, eco)
    detected_by = []
    gate = None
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
            # Pair gate: this family is 0-5% precise on its own. Without a same-file
            # shape it is a benign CLI tool far more often than not -> ALLOW, and
            # record why, so the harness can count what the gate kept back.
            has_shape = any(shape.get(k) for k in ('shape_src_sink_same', 'shape_sink_exec_same',
                                                     'shape_loader_stealth_same'))
            if routing.get('review_only_needs_shape') and not has_shape:
                verdict = 'ALLOW'
                gate = 'review_only_no_shape'
        else:
            verdict = 'ALLOW'
        # Optional multiplier: suspicious provenance AND a same-file code shape -> the
        # analyst looks (never a block on its own).
        if (verdict == 'ALLOW' and routing.get('provenance_escalate') and prov.get('prov_suspicious')
                and any(shape.get(k) for k in ('shape_src_sink_same', 'shape_sink_exec_same',
                                                'shape_loader_stealth_same'))):
            verdict = 'REVIEW'
            detected_by = detected_by + ['prov_rule:P1_provenance_and_shape']
            gate = 'provenance_escalated'

    high_conf = [r for r in fired if r in set(routing.get('high_confidence_rules') or [])]
    malicious = verdict in ('BLOCK', 'REVIEW')
    evidence = _evidence.collect(package_path) if malicious else []
    out.update(malicious=malicious, verdict=verdict, score=round(score, 4),
               detected_by=detected_by, evidence=evidence, behaviors=[],
               malicious_files=[], reason='',
               shape={k: v for k, v in shape.items()},
               provenance=prov,
               routing={'gate': gate, 'high_confidence': high_conf,
                        'analyst_called': bool(malicious and llm and not high_conf)})

    # A high-confidence rule is the final answer: no analyst call (cost, latency, and no
    # prompt surface for the package to argue with — one .pth in the wild already
    # carries text addressed to "the reviewer").
    if high_conf:
        out['reason'] = _static_reason(verdict, fired, review, evidence)
        out['reason_source'] = 'static'
        out['routing']['skipped_analyst'] = 'high_confidence_rule'
        return out

    # Every other malicious verdict -> LLM reasoning for the platform.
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
                    may_clear = llm_filter and (verdict == 'REVIEW' or
                                                (verdict == 'BLOCK' and routing.get('analyst_may_clear_rules')))
                    if may_clear:
                        out['verdict_before_llm'] = verdict
                        out['verdict'] = 'FILTERED'
                        out['malicious'] = False
                        out['filtered_reason'] = lm.get('false_positive_reason') or lm.get('summary')
                    else:
                        out['llm_override_denied'] = True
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
