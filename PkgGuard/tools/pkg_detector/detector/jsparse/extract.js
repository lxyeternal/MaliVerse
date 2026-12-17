// Behavior-primitive extractor for NPM packages. Usage: node extract.js <dir-with-package>  -> JSON on stdout
const fs = require('fs'), path = require('path');
const acorn = require('acorn'), loose = require('acorn-loose'), walk = require('acorn-walk');
const PAT = Object.fromEntries(Object.entries(JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'patterns.json'), 'utf8')))
  .map(([k, v]) => { let flags = 'g'; if (v.startsWith('(?i)')) { v = v.slice(4); flags += 'i'; } return [k, new RegExp(v, flags)]; }));
const count = (re, s) => { re.lastIndex = 0; let n = 0; while (re.exec(s)) { n++; if (n > 5000) break; } return n; };
const entropy = s => { if (!s.length) return 0; const c = {}; for (const ch of s) c[ch] = (c[ch] || 0) + 1; let e = 0; for (const k in c) { const p = c[k] / s.length; e -= p * Math.log2(p); } return e; };

const MOD_CAP = { child_process: 'PROC_EXEC', http: 'NET', https: 'NET', net: 'NET', dns: 'NET', dgram: 'NET', tls: 'NET', axios: 'NET', 'node-fetch': 'NET', 'sync-fetch': 'NET', phin: 'NET', got: 'NET', request: 'NET', 'form-data': 'NET_UTIL', superagent: 'NET', ws: 'NET', 'socket.io-client': 'NET', undici: 'NET', needle: 'NET',
  fs: 'FS', 'fs/promises': 'FS', 'fs-extra': 'FS', os: 'SYSINFO', vm: 'DYN_EXEC', vm2: 'DYN_EXEC', crypto: 'CRYPTO', zlib: 'DECODE', clipboardy: 'CLIPBOARD', 'node-key-sender': 'KEYLOG', iohook: 'KEYLOG', screenshot: 'KEYLOG', 'screenshot-desktop': 'KEYLOG', puppeteer: 'BROWSER', sqlite3: 'SQLITE', 'better-sqlite3': 'SQLITE', 'discord.js': 'DISCORD', 'node-powershell': 'PROC_EXEC', shelljs: 'PROC_EXEC', execa: 'PROC_EXEC', 'cross-spawn': 'PROC_EXEC', 'sudo-prompt': 'PRIV', 'node-cmd': 'PROC_EXEC', 'systeminformation': 'SYSINFO', 'macaddress': 'SYSINFO', 'public-ip': 'SYSINFO', 'ip': 'SYSINFO', 'winreg': 'REG', 'node-schedule': 'PERSIST', 'auto-launch': 'PERSIST', 'node-windows': 'PERSIST', 'child-process-promise': 'PROC_EXEC', 'worker_threads': 'THREAD', 'cluster': 'THREAD', 'readline': 'IO', 'process': 'SYSINFO', 'querystring': 'NET_UTIL', 'url': 'NET_UTIL', 'buffer': 'DECODE', 'tar': 'ARCHIVE', 'adm-zip': 'ARCHIVE', 'unzipper': 'ARCHIVE', 'pkg': 'ARCHIVE', 'electron': 'BROWSER', 'robotjs': 'KEYLOG', 'node-global-key-listener': 'KEYLOG', 'jimp': 'MEDIA', 'sharp': 'MEDIA', 'punycode': 'DECODE' };
const CALL_CAP = [
  ['PROC_EXEC', /^(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork|execa|shell|run)$/, /^(child_process|cp|proc|childProcess|child|shelljs|execa|exec|sh|shell|spawn|process|require)$/],
  ['DYN_EXEC', /^(eval|Function|runInThisContext|runInNewContext|runInContext|compileFunction|createContext|Script)$/, null],
  ['NET', /^(request|get|post|put|fetch|connect|createConnection|lookup|resolve|resolve4|resolveTxt|resolveAny|send|write|createSocket|WebSocket|open|axios|got|createServer|listen)$/, /^(http|https|net|dns|dgram|tls|axios|fetch|got|request|superagent|needle|undici|WebSocket|ws|socket|client|sock|req|conn|resolver|dnsPromises|Resolver|globalThis|window|self)$/],
  ['FS_WRITE', /^(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync|mkdir|mkdirSync|mkdirp|rename|renameSync|chmod|chmodSync|writeSync|outputFile|outputFileSync|ensureDir|copy|copySync|symlink|symlinkSync|utimes|writeJson)$/, /^(fs|fsp|fse|fsExtra|promises|require|fsPromises|f)$/],
  ['FS_READ', /^(readFile|readFileSync|readdir|readdirSync|createReadStream|readSync|existsSync|statSync|stat|access|accessSync|lstat|readJson|readdirp)$/, /^(fs|fsp|fse|fsExtra|promises|require|fsPromises|f)$/],
  ['FS_DELETE', /^(unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|remove|removeSync|rimraf|rimrafSync|emptyDir)$/, /^(fs|fsp|fse|fsExtra|promises|rimraf|require|fsPromises)$/],
  ['SYSINFO', /^(hostname|userInfo|homedir|platform|networkInterfaces|cpus|totalmem|freemem|arch|release|type|uptime|tmpdir|cwd|getuid|getgid|version|endianness|loadavg|machine|EOL|env)$/, /^(os|process|require|si|systeminformation)$/],
  ['DECODE', /^(from|atob|fromCharCode|inflateSync|inflate|gunzipSync|gunzip|brotliDecompressSync|brotliDecompress|unescape|decodeURIComponent|decode|toString|createDecipheriv|createDecipher|unzipSync|parse)$/, /^(Buffer|window|global|globalThis|String|zlib|crypto|punycode|require|JSON|self|buffer)$/],
  ['ENCODE', /^(btoa|toString|encodeURIComponent|escape|createCipheriv|createCipher|createHash|update|digest|randomBytes|stringify)$/, /^(Buffer|window|global|globalThis|crypto|querystring|JSON|require|qs|buf|buffer)$/],
  ['PROC_CTL', /^(exit|kill|abort|on|nextTick|setUncaughtExceptionCaptureCallback|chdir|umask)$/, /^(process)$/],
  ['THREAD', /^(Worker|fork|setInterval|setTimeout|setImmediate|unref)$/, null],
  ['REQUIRE_DYN', /^(require|import|createRequire)$/, null],
];
// Only these run for CONSUMERS on 'npm install <pkg>' from the registry. prepare/prepack/prepublish run
// only for the author or a git/local install, so they must NOT drive an auto-block signal.
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];
const AUTHOR_HOOKS = ['prepare', 'prepack', 'prepublish', 'prepublishOnly'];

function analyzeJs(src) {
  const r = { caps: {}, top: {}, reach: {}, fn_caps: [], _callees: Object.create(null), _fncaps: Object.create(null), n_code_in_string: 0, mods: new Set(), dynreq: 0, strings: [], recovered: [], n_call: 0, n_empty_catch: 0, n_hex_ident: 0, n_bracket_str: 0, n_fromcharcode: 0, n_ident_short: 0, n_ident: 0, n_string_concat: 0, n_computed_member: 0, parse_ok: 1, n_try: 0, n_new_function: 0, n_proto_pollute: 0, n_global_assign: 0, n_iife: 0, n_string_array_rotate: 0, n_ternary_deep: 0, n_comma_seq: 0, n_void0: 0 };
  let ast;
  try { ast = acorn.parse(src, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowImportExportEverywhere: true }); }
  catch (e) { try { ast = loose.parse(src, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true }); r.parse_ok = 0; } catch (e2) { r.parse_ok = -1; return r; } }
  const alias = {}; // var -> module
  const addCap = (cap, fnStack) => { r.caps[cap] = (r.caps[cap] || 0) + 1; if (fnStack.length === 0) r.top[cap] = (r.top[cap] || 0) + 1; const key = fnStack.length ? fnStack[fnStack.length - 1] : '<top>'; (r._fn = r._fn || Object.create(null))[key] = r._fn[key] || new Set(); r._fn[key].add(cap); (r._fncaps[key] = r._fncaps[key] || {})[cap] = (r._fncaps[key][cap] || 0) + 1; };
  const chain = n => { const parts = []; let cur = n; while (cur && cur.type === 'MemberExpression') { if (cur.computed) { r.n_computed_member++; if (cur.property.type === 'Literal' && typeof cur.property.value === 'string') { parts.push(cur.property.value); r.n_bracket_str++; } else parts.push('<c>'); } else parts.push(cur.property.name); cur = cur.object; }
    let base = '<expr>'; if (!cur) base = '<expr>'; else if (cur.type === 'Identifier') base = cur.id || cur.name; else if (cur.type === 'CallExpression') { base = '<call:' + chain(cur.callee).last + '>'; } else if (cur.type === 'ThisExpression') base = 'this'; else if (cur.type === 'Literal') base = '<lit>';
    parts.reverse(); return { base, parts, last: parts.length ? parts[parts.length - 1] : base }; };
  // mark IIFE function nodes so their body executes at load (== top-level)
  const iife = new Set();
  walk.simple(ast, {
    CallExpression(n){ let cal=n.callee; if(cal&&(cal.type==='FunctionExpression'||cal.type==='ArrowFunctionExpression')) iife.add(cal);
      if(cal&&cal.type==='MemberExpression'&&cal.object&&(cal.object.type==='FunctionExpression'||cal.object.type==='ArrowFunctionExpression')&&(cal.property&&(cal.property.name==='call'||cal.property.name==='apply'))) iife.add(cal.object); },
    UnaryExpression(n){ if(n.argument&&n.argument.type==='CallExpression'){ const cal=n.argument.callee; if(cal&&(cal.type==='FunctionExpression'||cal.type==='ArrowFunctionExpression')) iife.add(cal);} }
  });
  const fnStack = [];
  const tryB64 = s => { try { if (!/^[A-Za-z0-9+/=\s]{16,}$/.test(s)) return; const d = Buffer.from(s, 'base64').toString('utf8'); let pr = 0; for (const ch of d) if (ch >= ' ' && ch <= '~' || ch === '\n' || ch === '\t') pr++; if (pr > 0.85 * d.length && d.length > 8) r.recovered.push(d); } catch (e) { } };
  const visitors = {
    CallExpression(node, st, c) {
      r.n_call++;
      const { base, parts, last } = chain(node.callee);
      if (node.callee.type === 'Identifier') { const key = fnStack.length ? fnStack[fnStack.length - 1] : '<top>'; (r._callees[key] = r._callees[key] || new Set()).add(node.callee.name); }
      const root = alias[base] || base;
      // require('x')
      if (node.callee.type === 'Identifier' && node.callee.name === 'require') {
        const a = node.arguments[0];
        if (a && a.type === 'Literal' && typeof a.value === 'string') { const m = a.value.replace(/^node:/, ''); r.mods.add(m); const cap = MOD_CAP[m]; if (cap && ['PROC_EXEC', 'DYN_EXEC', 'KEYLOG', 'CLIPBOARD', 'PRIV', 'REG', 'PERSIST', 'DISCORD', 'SQLITE'].includes(cap)) addCap('MOD_' + cap, fnStack); }
        else { r.dynreq++; addCap('REQUIRE_DYN', fnStack); }
      }
      if (last === 'Function' && node.callee.type === 'Identifier') { r.n_new_function++; addCap('DYN_EXEC', fnStack); }
      if (last === 'fromCharCode') r.n_fromcharcode++;
      if ((last === 'from' && root === 'Buffer') || last === 'atob') { const a = node.arguments[0]; if (a && a.type === 'Literal' && typeof a.value === 'string') tryB64(a.value); }
      for (const [cap, nameRe, baseRe] of CALL_CAP) {
        if (nameRe.test(last)) {
          if (baseRe === null || baseRe.test(root) || base.startsWith('<call')) {
            if (cap === 'DYN_EXEC' && last === 'Function' && node.callee.type !== 'Identifier') continue;
            if (cap === 'NET' && last === 'write' && !/^(req|request|socket|sock|client|conn|ws)$/.test(root)) continue;
            if (cap === 'NET' && (last === 'open' || last === 'send') && !/^(xhr|XMLHttpRequest|req|request|ws|socket|sock|client)$/.test(root)) continue;
            if (cap === 'NET' && last === 'get' && !/^(http|https|axios|got|superagent|needle|request|client)$/.test(root)) continue;
            if (cap === 'NET' && last === 'post' && !/^(http|https|axios|got|superagent|needle|request|client)$/.test(root)) continue;
            if (cap === 'NET' && (last === 'fetch' || last === 'axios' || last === 'got') && !(node.callee.type === 'Identifier' || /^(globalThis|window|self|global)$/.test(root))) continue;
            if (cap === 'DECODE' && last === 'toString' && !(node.arguments[0] && node.arguments[0].type === 'Literal' && /^(base64|hex|utf-?8|binary|latin1|ascii)$/i.test(String(node.arguments[0].value)))) continue;
            if (cap === 'DECODE' && last === 'from' && !(node.arguments[1] && node.arguments[1].type === 'Literal' && /^(base64|hex|binary)$/i.test(String(node.arguments[1].value)))) continue;
            if (cap === 'DECODE' && (last === 'parse' || last === 'decode')) continue;
            if (cap === 'ENCODE' && last === 'toString' && !(node.arguments[0] && node.arguments[0].type === 'Literal' && /^(base64|hex)$/i.test(String(node.arguments[0].value)))) continue;
            if (cap === 'ENCODE' && (last === 'stringify' || last === 'update' || last === 'digest' || last === 'randomBytes' || last === 'createHash')) continue;
            if (cap === 'SYSINFO' && !/^(os|process|si|systeminformation)$/.test(root) && !base.startsWith('<call')) continue;
            if (cap === 'PROC_EXEC' && (last === 'run' || last === 'shell') && !/^(shelljs|execa|sh|shell)$/.test(root)) continue;
            if (cap === 'PROC_EXEC' && last === 'exec' && /^(regex|re|RegExp|r|pattern|rx)$/.test(root)) continue;
            if (cap === 'THREAD' && (last === 'setTimeout' || last === 'setInterval' || last === 'setImmediate') && node.arguments[0] && node.arguments[0].type === 'Literal') { addCap('DYN_EXEC', fnStack); }
            if (cap === 'REQUIRE_DYN') continue;
            addCap(cap, fnStack);
          }
        }
      }
      // exfil-shaped: JSON.stringify(process.env) etc
      if (last === 'stringify' && node.arguments[0]) { const a = node.arguments[0]; const ch = a.type === 'MemberExpression' || a.type === 'Identifier' ? chain(a) : null; if (ch && (ch.base === 'process' && ch.parts[0] === 'env')) addCap('ENV_SERIALIZE', fnStack); }
      c(node.callee, st); for (const a of node.arguments) c(a, st);
    },
    NewExpression(node, st, c) { const { last, base } = chain(node.callee); if (last === 'Function') { r.n_new_function++; addCap('DYN_EXEC', fnStack); } if (/^(WebSocket|XMLHttpRequest|Socket|Agent)$/.test(last)) addCap('NET', fnStack); if (last === 'Worker') addCap('THREAD', fnStack); if (last === 'Script' && (base === 'vm' || alias[base] === 'vm')) addCap('DYN_EXEC', fnStack); c(node.callee, st); for (const a of node.arguments) c(a, st); },
    MemberExpression(node, st, c) {
      const { base, parts } = chain(node); const root = alias[base] || base;
      if (root === 'process' && parts[0] === 'env') addCap('ENV', fnStack);
      if (root === 'process' && /^(platform|arch|argv|pid|cwd|execPath|version|versions|title|ppid)$/.test(parts[0])) addCap('SYSINFO', fnStack);
      if ((root === 'os') && /^(hostname|userInfo|homedir|platform|networkInterfaces|cpus|totalmem|arch|release|type|tmpdir)$/.test(parts[0]) && node.parent_is_call !== true) { /* handled in call */ }
      if (parts.includes('__proto__') || parts.includes('prototype') && parts.includes('constructor')) r.n_proto_pollute++;
      c(node.object, st); if (node.computed) c(node.property, st);
    },
    VariableDeclarator(node, st, c) {
      if (node.init && node.init.type === 'CallExpression' && node.init.callee.type === 'Identifier' && node.init.callee.name === 'require' && node.init.arguments[0] && node.init.arguments[0].type === 'Literal') {
        const m = String(node.init.arguments[0].value).replace(/^node:/, '');
        if (node.id.type === 'Identifier') alias[node.id.name] = m;
        else if (node.id.type === 'ObjectPattern') for (const p of node.id.properties) if (p.value && p.value.type === 'Identifier') alias[p.value.name] = m;
      }
      if (node.init && node.init.type === 'AwaitExpression' && node.init.argument.type === 'ImportExpression') { }
      c(node.id, st); if (node.init) c(node.init, st);
    },
    ImportDeclaration(node, st, c) { const m = String(node.source.value).replace(/^node:/, ''); r.mods.add(m); for (const s of node.specifiers) alias[s.local.name] = m; const cap = MOD_CAP[m]; if (cap && ['PROC_EXEC', 'DYN_EXEC', 'KEYLOG', 'CLIPBOARD', 'PRIV', 'REG', 'PERSIST', 'DISCORD', 'SQLITE'].includes(cap)) addCap('MOD_' + cap, fnStack); },
    ImportExpression(node, st, c) { addCap('REQUIRE_DYN', fnStack); r.dynreq++; c(node.source, st); },
    Function(node, st, c) { const isIife = iife.has(node) && fnStack.length === 0; const nm = isIife ? '<top>' : (node.id ? node.id.name : 'anon' + fnStack.length); if(!isIife) fnStack.push(nm); if (node.params) for (const p of node.params) c(p, st); c(node.body, st); if(!isIife) fnStack.pop(); },
    TryStatement(node, st, c) { r.n_try++; if (node.handler && node.handler.body.body.length === 0) r.n_empty_catch++; c(node.block, st); if (node.handler) c(node.handler, st); if (node.finalizer) c(node.finalizer, st); },
    Identifier(node) { r.n_ident++; if (/^_0x[0-9a-f]{4,}$/i.test(node.name)) r.n_hex_ident++; if (node.name.length <= 2) r.n_ident_short++; },
    Literal(node) { if (typeof node.value === 'string' && node.value.length >= 4) { r.strings.push(node.value); if (node.value.length >= 24) tryB64(node.value); if (node.value.length > 20 && PAT.code_in_string.test(node.value)) { r.n_code_in_string++; PAT.code_in_string.lastIndex = 0; } } },
    TemplateElement(node) { if (node.value.cooked && node.value.cooked.length >= 4) r.strings.push(node.value.cooked); },
    BinaryExpression(node, st, c) { if (node.operator === '+' && node.left.type === 'BinaryExpression' && node.left.operator === '+') r.n_string_concat++; c(node.left, st); c(node.right, st); },
    AssignmentExpression(node, st, c) { if (node.left.type === 'MemberExpression') { const { base, parts } = chain(node.left); if (/^(global|globalThis|window|module|exports|process|Object|Array|String|Function)$/.test(base) && parts.length) r.n_global_assign++; } c(node.left, st); c(node.right, st); },
    SequenceExpression(node, st, c) { r.n_comma_seq++; for (const e of node.expressions) c(e, st); },
    UnaryExpression(node, st, c) { if (node.operator === 'void' && node.argument.type === 'Literal') r.n_void0++; c(node.argument, st); },
  };
  try { walk.recursive(ast, {}, visitors, Object.assign({}, walk.base, { Function: visitors.Function })); } catch (e) { r.walk_err = String(e).slice(0, 100); }
  if (r._fn) { for (const [k, v] of Object.entries(r._fn)) r.fn_caps.push([...v]); delete r._fn; }
  // reachability from top-level: functions called (directly/transitively) from top-level statements
  { const seen = new Set(['<top>']); const stack = ['<top>']; while (stack.length) { const k = stack.pop(); for (const cal of (r._callees[k] || [])) { if (!seen.has(cal) && (r._fncaps[cal] || r._callees[cal])) { seen.add(cal); stack.push(cal); } } }
    for (const k of seen) { if (k === '<top>') continue; for (const [cap, n] of Object.entries(r._fncaps[k] || {})) r.reach[cap] = (r.reach[cap] || 0) + n; } }
  delete r._callees; delete r._fncaps;
  r.mods = [...r.mods];
  return r;
}

function strFeatures(strings, srcAll, recovered) {
  const f = {}; const joined = strings.join('\n');
  for (const k of ['sensitive_path', 'persistence', 'hide_window', 'reverse_shell', 'anti_analysis', 'download_exec', 'shell_tools', 'webhook_domains', 'ip_url', 'raw_ip', 'discord_token', 'sysinfo_words', 'code_in_string']) f['str_' + k] = count(PAT[k], joined);
  PAT.url.lastIndex = 0; const urls = srcAll.match(PAT.url) || []; f.str_n_url = urls.length;
  f.str_n_url_nonstd = urls.filter(u => !/(github\.com|githubusercontent|readthedocs|python\.org|pypi\.org|npmjs\.(com|org)|apache\.org|opensource\.org|w3\.org|localhost|example\.com|gnu\.org|mozilla\.org|google\.com|microsoft\.com|wikipedia|creativecommons|json-schema|schema\.org|w3schools|stackoverflow|nodejs\.org|yarnpkg|unpkg|jsdelivr|cdnjs|sentry|facebook\.com|twitter\.com|reactjs|vuejs|angular|babeljs|webpack|eslint|typescriptlang|jquery|momentjs|lodash|sindresorhus|jsr\.io|deno\.land|es\.js|ecma-international|whatwg|ietf\.org|rfc-editor|xml\.org|iana\.org|unicode\.org|gitlab\.com|bitbucket\.org|sourceforge)/i.test(u)).length;
  f.str_n_b64_like = count(PAT.b64_like, joined); f.str_n_hex_like = count(PAT.hex_like, joined);
  const longs = strings.filter(s => s.length >= 100); f.str_n_long = longs.length; f.str_max_len = strings.reduce((m, s) => Math.max(m, s.length), 0); f.str_max_entropy_long = longs.reduce((m, s) => Math.max(m, entropy(s.slice(0, 5000))), 0);
  f.str_n_hexescape = (srcAll.match(/\\x[0-9a-fA-F]{2}/g) || []).length; f.str_n_unicode_escape = (srcAll.match(/\\u[0-9a-fA-F]{4}/g) || []).length;
  const rec = recovered.join('\n'); f.rec_n = recovered.length; f.rec_susp_kw = count(PAT.susp_keywords, rec); f.rec_url = count(PAT.url, rec); f.rec_webhook = count(PAT.webhook_domains, rec); f.rec_download_exec = count(PAT.download_exec, rec);
  return f;
}

function listFiles(dir, out = [], depth = 0) { if (depth > 12) return out; let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return out; } for (const e of ents) { const p = path.join(dir, e.name); if (e.isDirectory()) { if (e.name === 'node_modules' || e.name === 'vendor' || e.name === 'vendored' || e.name === 'third_party') continue; listFiles(p, out, depth + 1); } else if (e.isFile()) out.push(p); } return out; }

function main(dir) {
  const files = listFiles(dir); const feats = {};
  feats.meta_n_files = files.length; let total = 0; const exts = {};
  for (const f of files) { let s = 0; try { s = fs.statSync(f).size; } catch (e) { } total += s; const e = path.extname(f).toLowerCase(); exts[e] = (exts[e] || 0) + 1; }
  feats.meta_total_size = total;
  feats.meta_n_exe_like = ['.exe', '.dll', '.so', '.bat', '.ps1', '.vbs', '.scr', '.bin', '.dat', '.node', '.msi', '.sh', '.cmd', '.jar', '.pyc', '.py', '.wasm', '.dylib'].reduce((a, e) => a + (exts[e] || 0), 0);
  feats.meta_n_media = ['.png', '.jpg', '.jpeg', '.gif', '.pem', '.crt', '.svg', '.ico'].reduce((a, e) => a + (exts[e] || 0), 0);
  feats.meta_has_readme = files.some(f => /readme/i.test(path.basename(f))) ? 1 : 0; feats.meta_has_license = files.some(f => /licen[cs]e/i.test(path.basename(f))) ? 1 : 0;
  feats.meta_has_tests = files.some(f => /(^|\/)(test|tests|__tests__|spec)\//i.test(f.slice(dir.length))) ? 1 : 0;
  feats.meta_has_ts = (exts['.ts'] || 0) + (exts['.d.ts'] || 0) > 0 ? 1 : 0; feats.meta_n_json = exts['.json'] || 0; feats.meta_has_lock = files.some(f => /package-lock\.json|yarn\.lock/.test(f)) ? 1 : 0;
  // package.json
  const pj = files.find(f => path.basename(f) === 'package.json' && f.split(path.sep).length - dir.split(path.sep).length <= 2) || files.find(f => path.basename(f) === 'package.json');
  let pkg = {}; try { pkg = JSON.parse(fs.readFileSync(pj, 'utf8')); } catch (e) { feats.meta_pkgjson_bad = 1; }
  const scripts = pkg.scripts || {};
  const hookCmds = INSTALL_HOOKS.filter(h => scripts[h]).map(h => [h, String(scripts[h])]);
  feats.meta_has_install_hook = hookCmds.length ? 1 : 0; feats.meta_n_install_hooks = hookCmds.length;
  feats.meta_hook_preinstall = scripts.preinstall ? 1 : 0; feats.meta_hook_postinstall = scripts.postinstall ? 1 : 0; feats.meta_hook_install = scripts.install ? 1 : 0; feats.meta_hook_prepare = scripts.prepare ? 1 : 0;
  // Fold in the content of shell scripts the install hooks run (install.sh / *.bat / *.cmd / *.ps1).
  // Malware often puts the payload in a shell script the hook calls, which node-AST analysis misses.
  let shellHookSrc = '';
  const shellRefs = new Set();
  for (const [, cmd] of hookCmds) {
    const m = cmd.match(/[\w./-]+\.(sh|bat|cmd|ps1)\b/g) || [];
    for (const x of m) shellRefs.add(x.replace(/^\.\//, ''));
    if (/\b(sh|bash)\b/.test(cmd)) { const m2 = cmd.match(/\b(?:sh|bash)\s+(\.?\/?[\w./-]+)/g) || []; for (const x of m2) shellRefs.add(x.replace(/^(sh|bash)\s+\.?\/?/, '')); }
  }
  for (const f of files) {
    const rel = f.slice(dir.length + 1).replace(/^package\//, '');
    const base = path.basename(f);
    const isShell = /\.(sh|bat|cmd|ps1)$/.test(base);
    const referenced = [...shellRefs].some(r => rel === r || rel.endsWith('/' + r) || base === path.basename(r));
    if (isShell && referenced) {
      try { if (fs.statSync(f).size < 100000) shellHookSrc += '\n' + fs.readFileSync(f, 'utf8'); } catch (e) {}
    }
  }
  feats.meta_has_shell_hook = shellHookSrc ? 1 : 0;
  const hookStr = hookCmds.map(x => x[1]).join(' ; ') + shellHookSrc;
  feats.hook_len = hookStr.length;
  feats.hook_node_file = /\bnode\s+[\w./-]+\.[cm]?js\b|\bnode\s+\.?\/?[\w-]+\b/.test(hookStr) ? 1 : 0;
  feats.hook_node_e = /\bnode\s+(-e|--eval)\b/.test(hookStr) ? 1 : 0;
  feats.hook_shell = /\b(curl|wget|bash|sh\b|powershell|cmd|\/dev\/tcp|nc\b|ncat|python|perl|ruby|php|chmod|start\b|mshta|certutil|bitsadmin|rundll32|osascript)\b/i.test(hookStr) ? 1 : 0;
  feats.hook_url = count(PAT.url, hookStr); feats.hook_pipe_exec = /\|\s*(sh|bash|node|python|zsh)\b/.test(hookStr) ? 1 : 0;
  feats.hook_b64 = /base64|-EncodedCommand|-enc\b|\batob\b|Buffer\.from/i.test(hookStr) ? 1 : 0;
  feats.hook_env = /\$\{?[A-Z_]{3,}\}?|%[A-Z_]+%|\$\(|`/.test(hookStr) ? 1 : 0;
  feats.hook_benign_tool = /\b(node-gyp|prebuild-install|node-pre-gyp|husky|patch-package|tsc|npm run build|rollup|webpack|opencollective|electron-builder|cmake-js|napi|ngcc|lerna|bootstrap|neon|cargo|prisma generate|playwright install|is-ci|node-gyp-build|esbuild|vite build|nx |gulp|grunt|sass|postinstall-build|core-js|del-cli|rimraf|mkdirp|cross-env|dotenv|nuxt|next build|bower)\b/i.test(hookStr) ? 1 : 0;
  feats.hook_webhook = count(PAT.webhook_domains, hookStr); feats.hook_sysinfo = count(PAT.sysinfo_words, hookStr) + (/\$\(?(whoami|hostname|id|pwd|uname|ifconfig|ipconfig|cat |ls )/.test(hookStr) ? 1 : 0);
  feats.hook_ip = count(PAT.raw_ip, hookStr);
  for (const k of ['sensitive_path','persistence','hide_window','reverse_shell','anti_analysis','download_exec']) feats['hook_pat_' + k] = count(PAT[k], hookStr);
  // referenced files
  const hookFiles = new Set(); for (const [, cmd] of hookCmds) { const m = cmd.match(/\bnode\s+(?:--[\w-]+\s+)*(\.?\/?[\w./@-]+)/g) || []; for (const x of m) { const fn = x.replace(/^node\s+(?:--[\w-]+\s+)*/, ''); hookFiles.add(fn); if (!/\.[cm]?js$/.test(fn)) { hookFiles.add(fn + '.js'); hookFiles.add(fn + '/index.js'); } } }
  const mainFile = pkg.main ? String(pkg.main) : 'index.js';
  feats.meta_version_weird = /^(9+(\.9+)*|0(\.0)*|\d{2,}(\.\d+)*)$/.test(String(pkg.version || '')) || ['', '1.0.0', '0.0.1', '0.0.0', '1.0.1'].includes(String(pkg.version || '')) ? 1 : 0;
  feats.meta_version_big = /^\d{2,}\./.test(String(pkg.version || '')) ? 1 : 0;
  feats.meta_desc_len = String(pkg.description || '').length; feats.meta_has_repo = pkg.repository ? 1 : 0; feats.meta_has_author = pkg.author ? 1 : 0; feats.meta_has_homepage = pkg.homepage ? 1 : 0; feats.meta_has_keywords = (pkg.keywords || []).length; feats.meta_n_deps = Object.keys(pkg.dependencies || {}).length; feats.meta_n_devdeps = Object.keys(pkg.devDependencies || {}).length; feats.meta_scoped = String(pkg.name || '').startsWith('@') ? 1 : 0; feats.meta_has_bin = pkg.bin ? 1 : 0; feats.meta_n_scripts = Object.keys(scripts).length; feats.meta_has_test_script = scripts.test && !/no test specified/.test(scripts.test) ? 1 : 0; feats.meta_license = pkg.license ? 1 : 0; feats.meta_private = pkg.private ? 1 : 0; feats.meta_has_types = pkg.types || pkg.typings ? 1 : 0; feats.meta_has_files_field = pkg.files ? 1 : 0; feats.meta_has_engines = pkg.engines ? 1 : 0; feats.meta_has_exports = pkg.exports ? 1 : 0;
  // JS analysis
  const jsFiles = files.filter(f => /\.([cm]?js|jsx|ts)$/.test(f) && !/\.d\.ts$/.test(f) && !/\.min\.js$/.test(f)).slice(0, 400);
  const minFiles = files.filter(f => /\.min\.js$/.test(f)); feats.meta_n_min_js = minFiles.length; feats.meta_n_js = jsFiles.length;
  const caps = {}, top = {}, hook = {}, main = {}, reach = {}, mods = new Set(); const flows = {}; const strings = []; const recovered = []; const srcAll = [];
  const agg = { n_code_in_string: 0, n_call: 0, n_empty_catch: 0, n_hex_ident: 0, n_bracket_str: 0, n_fromcharcode: 0, n_ident_short: 0, n_ident: 0, n_string_concat: 0, n_computed_member: 0, n_try: 0, n_new_function: 0, n_proto_pollute: 0, n_global_assign: 0, n_comma_seq: 0, n_void0: 0, parse_fail: 0, dynreq: 0 };
  let maxLine = 0, nLines = 0, nComment = 0;
  for (const f of jsFiles) {
    let src; try { if (fs.statSync(f).size > 2000000) continue; src = fs.readFileSync(f, 'utf8'); } catch (e) { continue; }
    const rel = f.slice(dir.length + 1).replace(/^package\//, '');
    const isHook = [...hookFiles].some(h => rel === h.replace(/^\.\//, '') || rel.endsWith('/' + h.replace(/^\.\//, '')));
    const isMain = rel === mainFile.replace(/^\.\//, '') || rel === mainFile.replace(/^\.\//, '') + '.js' || (mainFile.replace(/^\.\//, '').replace(/\.js$/, '') + '/index.js') === rel;
    const r = analyzeJs(src);
    if (r.parse_ok <= 0) agg.parse_fail++;
    for (const [k, v] of Object.entries(r.caps)) { caps[k] = (caps[k] || 0) + v; if (isHook) hook[k] = (hook[k] || 0) + v; if (isMain) main[k] = (main[k] || 0) + v; }
    for (const [k, v] of Object.entries(r.top)) top[k] = (top[k] || 0) + v;
    for (const [k, v] of Object.entries(r.reach)) reach[k] = (reach[k] || 0) + v;
    for (const m of r.mods) mods.add(m);
    for (const cs of r.fn_caps) { const has = (...xs) => xs.some(x => cs.includes(x)); if (has('SYSINFO', 'ENV') && has('NET')) flows.flow_sysinfo_to_net = (flows.flow_sysinfo_to_net || 0) + 1; if (has('DECODE') && has('DYN_EXEC')) flows.flow_decode_to_exec = (flows.flow_decode_to_exec || 0) + 1; if (has('NET') && has('DYN_EXEC')) flows.flow_net_to_exec = (flows.flow_net_to_exec || 0) + 1; if (has('NET') && has('FS_WRITE') && has('PROC_EXEC')) flows.flow_download_write_exec = (flows.flow_download_write_exec || 0) + 1; if (has('NET') && has('PROC_EXEC')) flows.flow_net_and_exec = (flows.flow_net_and_exec || 0) + 1; if (has('DECODE') && has('PROC_EXEC')) flows.flow_decode_to_proc = (flows.flow_decode_to_proc || 0) + 1; if (has('ENV', 'SYSINFO') && has('ENCODE') && has('NET')) flows.flow_encode_exfil = (flows.flow_encode_exfil || 0) + 1; if (has('FS_READ') && has('NET')) flows.flow_fsread_to_net = (flows.flow_fsread_to_net || 0) + 1; if (has('ENV_SERIALIZE') && has('NET')) flows.flow_envserialize_to_net = (flows.flow_envserialize_to_net || 0) + 1; }
    for (const k of Object.keys(agg)) if (k in r) agg[k] += r[k];
    strings.push(...r.strings.slice(0, 5000)); recovered.push(...r.recovered); srcAll.push(src.slice(0, 500000));
    const lines = src.split('\n'); nLines += lines.length; for (const l of lines) { if (l.length > maxLine) maxLine = l.length; if (/^\s*(\/\/|\*|\/\*)/.test(l)) nComment++; }
  }
  const CAPS = ['PROC_EXEC', 'DYN_EXEC', 'NET', 'FS_WRITE', 'FS_READ', 'FS_DELETE', 'SYSINFO', 'DECODE', 'ENCODE', 'ENV', 'ENV_SERIALIZE', 'PROC_CTL', 'THREAD', 'REQUIRE_DYN', 'MOD_PROC_EXEC', 'MOD_DYN_EXEC', 'MOD_KEYLOG', 'MOD_CLIPBOARD', 'MOD_PRIV', 'MOD_REG', 'MOD_PERSIST', 'MOD_DISCORD', 'MOD_SQLITE'];
  for (const c of CAPS) { feats['cap_' + c] = caps[c] || 0; feats['top_' + c] = (top[c] || 0) + (reach[c] || 0); feats['inst_' + c] = hook[c] || 0; feats['main_' + c] = main[c] || 0; }
  const SUSP = ['PROC_EXEC', 'DYN_EXEC', 'NET', 'FS_WRITE', 'DECODE', 'ENV', 'SYSINFO', 'MOD_PROC_EXEC', 'REQUIRE_DYN'];
  feats.inst_any_susp = SUSP.reduce((a, c) => a + (hook[c] || 0), 0); feats.top_any_susp = SUSP.reduce((a, c) => a + (top[c] || 0), 0); feats.main_any_susp = SUSP.reduce((a, c) => a + (main[c] || 0), 0);
  feats.inst_file_found = hookFiles.size && jsFiles.some(f => [...hookFiles].some(h => f.slice(dir.length + 1).replace(/^package\//, '').endsWith(h.replace(/^\.\//, '')))) ? 1 : 0;
  feats.inst_file_missing = hookFiles.size && !feats.inst_file_found ? 1 : 0;
  for (const k of ['flow_sysinfo_to_net', 'flow_decode_to_exec', 'flow_net_to_exec', 'flow_download_write_exec', 'flow_net_and_exec', 'flow_decode_to_proc', 'flow_encode_exfil', 'flow_fsread_to_net', 'flow_envserialize_to_net']) feats[k] = flows[k] || 0;
  const SUSP_MODS = ['child_process', 'http', 'https', 'net', 'dns', 'dgram', 'os', 'fs', 'vm', 'crypto', 'zlib', 'axios', 'node-fetch', 'got', 'request', 'ws', 'querystring', 'readline', 'sqlite3', 'better-sqlite3', 'discord.js', 'clipboardy', 'systeminformation', 'tls', 'worker_threads', 'cluster', 'buffer', 'path', 'url', 'util', 'events', 'stream', 'punycode', 'tar', 'adm-zip', 'puppeteer', 'electron', 'winreg', 'sudo-prompt'];
  for (const m of SUSP_MODS) feats['imp_mod_' + m.replace(/[^a-z0-9]/gi, '_')] = mods.has(m) ? 1 : 0;
  feats.imp_n_mods = mods.size; feats.imp_n_susp_mods = SUSP_MODS.filter(m => mods.has(m)).length; feats.imp_n_local = [...mods].filter(m => m.startsWith('.')).length;
  for (const [k, v] of Object.entries(agg)) feats['obf_' + k] = v;
  feats.obf_max_line = maxLine; feats.obf_n_lines = nLines; feats.obf_comment_ratio = nComment / Math.max(1, nLines);
  const all = srcAll.join('\n'); feats.obf_entropy = entropy(all.slice(0, 200000)); feats.obf_hex_ident_ratio = agg.n_hex_ident / Math.max(1, agg.n_ident); feats.obf_short_ident_ratio = agg.n_ident_short / Math.max(1, agg.n_ident);
  Object.assign(feats, strFeatures(strings, all, recovered));
  return feats;
}
// The AST walk recurses once per nesting level. Generated code and TypeScript
// read by the tolerant parser can nest thousands of levels deep (4,110 in
// tornapi-typescript's dist/index.ts), which overflows Node's default ~1 MB
// stack and used to make the whole package an ERROR. The analysis therefore
// runs in a worker thread with its own large stack: every file is walked in
// full, nothing is skipped. Only pages actually used are committed.
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');
const STACK_MB = Number(process.env.JSPARSE_STACK_MB || 512);
if (isMainThread) {
  const w = new Worker(__filename, { workerData: process.argv[2], resourceLimits: { stackSizeMb: STACK_MB } });
  w.on('message', out => process.stdout.write(out));
  w.on('error', e => { process.stderr.write(String(e && e.stack || e)); process.exitCode = 1; });
} else {
  parentPort.postMessage(JSON.stringify(main(workerData)));
}
