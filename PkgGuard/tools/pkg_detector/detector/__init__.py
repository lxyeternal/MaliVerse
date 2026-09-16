"""detector — two-tier malicious package detection for PyPI and npm.

Tier 1: high-precision block rules (rules.py) on behaviour-primitive features.
Tier 2: semantic-only LightGBM (model.py) on everything the rules did not block.
"""
__version__ = '0.1.0'


def scan_file(*a, **k):
    from .scan import scan_file as _s
    return _s(*a, **k)
