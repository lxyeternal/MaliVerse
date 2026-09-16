"""Tier-2 semantic-only model: train, persist, load, predict.

Semantic-only = capabilities, trigger contexts, data-flow shapes, IOC strings, obfuscation
*pattern* counts, typosquat distance. It deliberately excludes size/shape/metadata proxies
(total_size, line/call/identifier counts, entropy, has-README/repo, module-import one-hots)
because those are a curation artefact of the benign training set and do not transfer to
random new packages (they made the all-feature model flag ~19% of a random npm holdout).
"""
from __future__ import annotations
import json, os, re
import numpy as np

SEMANTIC_RE = re.compile(
    r'^(cap_|inst_|imp_(?!n_mods)|top_|main_|flow_|hook_|'
    r'str_(?!n_url$|max_len|n_long)|rec_|'
    r'obf_n_(hex_ident|nonascii|getattr|bitshift|chr_join|fromcharcode|empty_catch|'
    r'try_silent|bare_except|reverse_slice|new_function|proto|code_in_string)|'
    r'typo_(dist|contains|norm)|'
    r'meta_(has_install_hook|hook_|setup_cmdclass|n_exe_like|version_))')

_EXCLUDE = {'package', 'version', 'path', 'label', 'ts', 'src', 'meta_exc', 'meta_read_error',
            'typo_exact_top', 'typo_top_rank'}


def semantic_columns(all_cols):
    return [c for c in all_cols if c not in _EXCLUDE and SEMANTIC_RE.match(c)]


class Tier2:
    def __init__(self, cols=None, booster=None):
        self.cols = cols
        self.booster = booster

    def vec(self, feats):
        return np.array([[float(feats.get(c, 0) or 0) for c in self.cols]], dtype=float)

    def predict_one(self, feats):
        import lightgbm  # noqa
        return float(self.booster.predict(self.vec(feats))[0])

    def predict_matrix(self, X):
        return self.booster.predict(X)

    def save(self, path):
        self.booster.save_model(path + '.lgb')
        json.dump({'cols': self.cols}, open(path + '.cols.json', 'w'))

    @classmethod
    def load(cls, path):
        import lightgbm as lgb
        b = lgb.Booster(model_file=path + '.lgb')
        cols = json.load(open(path + '.cols.json'))['cols']
        return cls(cols=cols, booster=b)


def train(df, label_col='label', n_estimators=500, seed=0):
    import lightgbm as lgb
    cols = semantic_columns(list(df.columns))
    X = df[cols].fillna(0).astype(float).values
    y = df[label_col].values.astype(int)
    ds = lgb.Dataset(X, label=y)
    params = dict(objective='binary', learning_rate=0.05, num_leaves=31,
                  feature_fraction=0.8, bagging_fraction=0.8, bagging_freq=1,
                  min_data_in_leaf=20, verbose=-1, num_threads=int(os.environ.get('DET_THREADS', '16')))
    b = lgb.train(params, ds, num_boost_round=n_estimators)
    return Tier2(cols=cols, booster=b)
