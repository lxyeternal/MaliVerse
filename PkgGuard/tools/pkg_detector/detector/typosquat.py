import os
import json, re, sys
from rapidfuzz import process
from rapidfuzz.distance import Levenshtein
def norm(n):
    n = n.lower()
    n = re.sub(r'^@[^/#]+(/|##)', '', n)   # drop npm scope
    return re.sub(r'[-_.]', '', n)
class Typo:
    def __init__(self, eco):
        _here = os.path.dirname(os.path.abspath(__file__))
        names = json.load(open(os.path.join(_here, 'top_npm.json'))) if eco == 'npm' else [r['project'] for r in json.load(open(os.path.join(_here, 'top_pypi.json')))['rows']]
        self.raw = set(n.lower() for n in names)
        self.top = [norm(n) for n in names]
        self.topset = set(self.top)
        self.rank = {n: i for i, n in enumerate(self.top)}
    def feats(self, name):
        n = norm(name); low = name.lower()
        out = {'typo_exact_top': int(low in self.raw), 'typo_norm_collision': int(n in self.topset and low not in self.raw)}
        if len(n) >= 4:
            r = process.extract(n, self.top[:8000], scorer=Levenshtein.distance, limit=1, score_cutoff=2)
            best = r[0] if r else None
            d = best[1] if best and best[0] != n else 3
        else:
            d = 3
        out['typo_dist_le1'] = int(d <= 1); out['typo_dist_le2'] = int(d <= 2)
        out['typo_top_rank'] = self.rank.get(n, -1)
        # contains a popular name as prefix/suffix with extra tokens (e.g. 'requests-darwin-lite', 'noblox.js-proxy-server')
        toks = re.split(r'[-_.]', re.sub(r'^@[^/#]+(/|##)', '', low))
        out['typo_contains_top'] = int(any(len(t) >= 5 and t in self.topset for t in toks) and n not in self.topset)
        return out
if __name__ == '__main__':
    t = Typo(sys.argv[1])
    for n in sys.argv[2:]: print(n, t.feats(n))
