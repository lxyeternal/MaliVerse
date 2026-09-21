// Static backward slicer for JavaScript, used instead of asking an LLM to pick out
// the "interesting" parts of a file.
//
// Input  (stdin JSON): {"file": "<path>", "seedLines": [12, 340], "budget": 60000}
// Output (stdout JSON): {"ok":true, "slices":[{"code","purpose","lines","start","end"}],
//                        "totalLines":N, "seeds":M}
//
// The slice is taken over the AST, not over text, so it works on a minified bundle
// where the whole file is one line: chunks are cut by character offset. For every
// seed statement we keep
//   * data dependencies  - the declarations/assignments that bind the identifiers the
//     seed reads, transitively (require/import included), and
//   * control dependencies - the headers of the enclosing if/for/while/try/function,
//     so a reviewer sees under what condition the code runs.
'use strict';

const fs = require('fs');
const acorn = require('acorn');
const loose = require('acorn-loose');
const walk = require('acorn-walk');

const MAX_DEPTH = 6;          // transitive dependency hops
const DEFAULT_BUDGET = 12000; // characters of source handed to the analyst (per file)
const FRAGMENT_MAX = 5000;     // per fragment: head (declarations) + tail (seed) kept

// Call/member patterns worth slicing when the caller gives us no evidence lines.
const INTERESTING = /^(eval|Function|require|exec|execSync|execFile|execFileSync|spawn|spawnSync|fork|atob|btoa|unescape|decodeURIComponent|fetch|open|write|writeFile|writeFileSync|chmod|connect|createConnection|request|get|post|load|compile|runInNewContext|runInThisContext|deflate|inflate|createDecipheriv|createHash)$/;
const INTERESTING_OBJ = /^(child_process|fs|net|http|https|dns|os|crypto|vm|process|Buffer|WebSocket|XMLHttpRequest)$/;

function parse(src) {
  const opts = {
    ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true,
    allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true,
    allowImportExportEverywhere: true, locations: true,
  };
  try {
    return acorn.parse(src, opts);
  } catch (e) {
    // Minified/TS-ish/broken sources still yield a usable tree here.
    return loose.parse(src, opts);
  }
}

// ---------------------------------------------------------------- tree helpers

function buildParents(ast) {
  const parents = new Map();
  (function visit(node, parent) {
    if (!node || typeof node.type !== 'string') return;
    parents.set(node, parent);
    for (const key of Object.keys(node)) {
      if (key === 'type' || key === 'loc' || key === 'start' || key === 'end') continue;
      const child = node[key];
      if (Array.isArray(child)) child.forEach((c) => c && typeof c.type === 'string' && visit(c, node));
      else if (child && typeof child.type === 'string') visit(child, node);
    }
  })(ast, null);
  return parents;
}

const STATEMENT = /Statement$|Declaration$/;

function enclosingStatement(node, parents) {
  let cur = node;
  while (cur && !STATEMENT.test(cur.type)) cur = parents.get(cur);
  return cur || null;
}

/** Identifiers read inside a subtree (declaration names excluded). */
function freeIdentifiers(node) {
  const names = new Set();
  const bound = new Set();
  walk.full(node, (n) => {
    if (n.type === 'Identifier') names.add(n.name);
    else if (n.type === 'VariableDeclarator' && n.id && n.id.type === 'Identifier') bound.add(n.id.name);
    else if ((n.type === 'FunctionDeclaration' || n.type === 'ClassDeclaration') && n.id) bound.add(n.id.name);
    else if (n.type === 'MemberExpression' && !n.computed && n.property && n.property.type === 'Identifier') {
      names.delete(n.property.name);   // obj.foo -> we care about obj, not foo
    }
  });
  for (const b of bound) names.delete(b);
  return names;
}

/** Statements that bind `name` anywhere in the file. */
function bindingStatements(ast, parents, name) {
  const out = [];
  walk.full(ast, (n) => {
    let binds = false;
    if (n.type === 'VariableDeclarator' && n.id && n.id.type === 'Identifier' && n.id.name === name) binds = true;
    else if ((n.type === 'FunctionDeclaration' || n.type === 'ClassDeclaration') && n.id && n.id.name === name) binds = true;
    else if (n.type === 'AssignmentExpression' && n.left && n.left.type === 'Identifier' && n.left.name === name) binds = true;
    else if (n.type === 'ImportDeclaration') {
      binds = (n.specifiers || []).some((s) => s.local && s.local.name === name);
    }
    if (binds) {
      const st = enclosingStatement(n, parents);
      if (st) out.push(st);
    }
  });
  return out;
}

function isInteresting(node) {
  if (node.type !== 'CallExpression' && node.type !== 'NewExpression') return false;
  const c = node.callee;
  if (!c) return false;
  if (c.type === 'Identifier') return INTERESTING.test(c.name);
  if (c.type === 'MemberExpression') {
    const prop = c.property && c.property.name;
    const obj = c.object && (c.object.name || (c.object.callee && c.object.callee.name));
    return (prop && INTERESTING.test(prop)) || (obj && INTERESTING_OBJ.test(obj));
  }
  return false;
}

// ---------------------------------------------------------------- slicing

function sliceFile(src, seedLines, budget, maxFragments, fragmentMax) {
  const ast = parse(src);
  const parents = buildParents(ast);

  // 1. seeds
  const seeds = new Set();
  if (seedLines && seedLines.length) {
    const wanted = new Set(seedLines);
    walk.full(ast, (n) => {
      if (n.loc && wanted.has(n.loc.start.line)) {
        const st = enclosingStatement(n, parents);
        if (st) seeds.add(st);
      }
    });
  }
  if (!seeds.size) {
    walk.full(ast, (n) => {
      if (isInteresting(n)) {
        const st = enclosingStatement(n, parents);
        if (st) seeds.add(st);
      }
    });
  }
  if (!seeds.size) return { ok: true, slices: [], totalLines: src.split('\n').length, seeds: 0 };

  // 2. transitive data dependencies.
  // Control-flow headers are seeded too: `if (os.platform() === 'linux')` guarding the
  // seed means `os` is part of what a reviewer must see, even though the seed statement
  // itself never names it.
  const CONTROL = /^(IfStatement|ForStatement|ForInStatement|ForOfStatement|WhileStatement|DoWhileStatement|TryStatement|SwitchStatement|FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ClassDeclaration|ClassExpression|CatchClause)$/;
  const headerNodes = [];
  for (const seed of seeds) {
    let cur = parents.get(seed);
    while (cur) {
      if (CONTROL.test(cur.type)) {
        for (const part of [cur.test, cur.discriminant, cur.init, cur.update, cur.right, cur.param]) {
          if (part && typeof part.type === 'string') headerNodes.push(part);
        }
      }
      cur = parents.get(cur);
    }
  }

  const kept = new Set(seeds);
  let frontier = [...seeds, ...headerNodes];
  const resolved = new Set();
  for (let depth = 0; depth < MAX_DEPTH && frontier.length; depth += 1) {
    const next = [];
    for (const stmt of frontier) {
      for (const name of freeIdentifiers(stmt)) {
        if (resolved.has(name)) continue;
        resolved.add(name);
        for (const def of bindingStatements(ast, parents, name)) {
          if (!kept.has(def)) { kept.add(def); next.push(def); }
        }
      }
    }
    frontier = next;
  }

  // 3. control dependencies: headers of every enclosing construct
  const ranges = [];
  for (const stmt of kept) {
    ranges.push([stmt.start, stmt.end]);
    let cur = parents.get(stmt);
    while (cur) {
      if (/^(IfStatement|ForStatement|ForInStatement|ForOfStatement|WhileStatement|DoWhileStatement|TryStatement|SwitchStatement|FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ClassDeclaration|ClassExpression|CatchClause)$/.test(cur.type)) {
        // header only: from the construct's start to the start of its body
        const body = cur.body || cur.consequent || cur.block;
        const headEnd = body && typeof body.start === 'number' ? body.start : Math.min(cur.end, cur.start + 200);
        ranges.push([cur.start, headEnd]);
      }
      cur = parents.get(cur);
    }
  }

  // 4. merge and emit within budget.
  // Each emitted fragment costs one API-modelling call and one RAG-judge call
  // downstream, so nearby ranges are bridged and a file yields at most MAX_FRAGMENTS:
  // the closest pairs are merged (bridging real code between them) until under the cap.
  const BRIDGE_GAP = 1500;   // chars
  const MAX_FRAGMENTS = Math.max(1, maxFragments || 3);
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [s, e] of ranges) {
    if (merged.length && s <= merged[merged.length - 1][1] + BRIDGE_GAP) {
      merged[merged.length - 1][1] = Math.max(merged[merged.length - 1][1], e);
    } else merged.push([s, e]);
  }
  while (merged.length > MAX_FRAGMENTS) {
    let best = 0, bestGap = Infinity;
    for (let i = 0; i < merged.length - 1; i += 1) {
      const gap = merged[i + 1][0] - merged[i][1];
      if (gap < bestGap) { bestGap = gap; best = i; }
    }
    merged[best][1] = Math.max(merged[best][1], merged[best + 1][1]);
    merged.splice(best + 1, 1);
  }

  const lineOf = (offset) => src.slice(0, offset).split('\n').length;
  const slices = [];
  let used = 0;
  for (const [s, e] of merged) {
    if (used >= budget) break;
    const end = Math.min(e, s + (budget - used));
    let code = src.slice(s, end);
    const fragMax = fragmentMax || FRAGMENT_MAX;
    if (code.length > fragMax) {
      const half = Math.max(200, Math.floor((fragMax - 60) / 2));
      code = code.slice(0, half).trimEnd() + `\n/* ... ${code.length - 2 * half} chars omitted ... */\n` + code.slice(-half).trimStart();
    }
    if (!code.trim()) continue;
    slices.push({
      code,
      purpose: 'static backward slice (data + control dependencies) around detector evidence',
      lines: [lineOf(s), lineOf(end)],
      start: s,
      end,
    });
    used += code.length;
  }
  return { ok: true, slices, totalLines: src.split('\n').length, seeds: seeds.size };
}

// ---------------------------------------------------------------- entry

let input = '';
process.stdin.on('data', (d) => { input += d; });
process.stdin.on('end', () => {
  try {
    const req = JSON.parse(input);
    const src = fs.readFileSync(req.file, 'utf8');
    const out = sliceFile(src, req.seedLines || [], req.budget || DEFAULT_BUDGET, req.maxFragments, req.fragmentMax);
    process.stdout.write(JSON.stringify(out));
  } catch (e) {
    process.stdout.write(JSON.stringify({ ok: false, error: String(e && e.message || e).slice(0, 300) }));
  }
});
