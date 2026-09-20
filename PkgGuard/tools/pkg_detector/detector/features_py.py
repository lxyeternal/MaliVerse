"""Behavior-primitive extractor for Python packages (sdist tar.gz / wheel / zip).

Output: one flat dict per artifact. Feature families:
  cap_*      capability counts over all .py files
  inst_*     same capabilities but only in install-time context (setup.py module level / cmdclass)
  imp_*      only in import-time context (module-level of non-setup .py)
  flow_*     coarse intra-function data-flow co-occurrences
  obf_*      obfuscation indicators
  str_*      string/URL indicators
  meta_*     package metadata / structure
"""
import ast, io, json, math, os, re, sys, tarfile, zipfile, collections, base64, binascii

HERE = os.path.dirname(os.path.abspath(__file__))
PAT = {k: re.compile(v) for k, v in json.load(open(os.path.join(HERE, 'patterns.json'))).items()}

# callee suffix -> capability
CAP_CALLS = {
    'PROC_EXEC': {'system', 'popen', 'Popen', 'run', 'call', 'check_output', 'check_call', 'getoutput', 'getstatusoutput',
                  'spawn', 'spawnl', 'spawnv', 'spawnlp', 'spawnvp', 'execv', 'execl', 'execvp', 'execve', 'execlp', 'startfile',
                  'ShellExecuteW', 'ShellExecute', 'WinExec', 'CreateProcess'},
    'DYN_EXEC': {'exec', 'eval', 'compile', '__import__', 'import_module', 'exec_module', 'load_module', 'execfile', 'runpy', 'run_path'},
    'NET': {'urlopen', 'urlretrieve', 'get', 'post', 'put', 'request', 'Request', 'connect', 'sendto', 'send', 'sendall',
            'recv', 'HTTPConnection', 'HTTPSConnection', 'create_connection', 'gethostbyname', 'getaddrinfo', 'socket',
            'Session', 'ClientSession', 'urlencode', 'FTP', 'SMTP', 'WebSocket', 'ws_connect', 'resolve', 'query'},
    'FS_WRITE': {'write', 'writelines', 'write_text', 'write_bytes', 'copy', 'copyfile', 'copy2', 'copytree', 'move', 'makedirs', 'mkdir', 'chmod', 'rename', 'replace'},
    'FS_DELETE': {'remove', 'unlink', 'rmtree', 'rmdir'},
    'ENV': {'getenv', 'putenv'},
    'SYSINFO': {'gethostname', 'getuser', 'getlogin', 'getnode', 'uname', 'node', 'machine', 'processor', 'system', 'release', 'version', 'getpid', 'getcwd', 'cpu_count', 'getfqdn', 'getpass'},
    'DECODE': {'b64decode', 'b32decode', 'b16decode', 'a85decode', 'b85decode', 'urlsafe_b64decode', 'fromhex', 'unhexlify', 'decompress', 'loads', 'unpack', 'decode', 'decrypt', 'rot13', 'decodebytes', 'a2b_base64', 'a2b_hex'},
    'ENCODE': {'b64encode', 'hexlify', 'encode', 'urlsafe_b64encode', 'encrypt'},
    'CRYPTO': {'Fernet', 'AES', 'Cipher', 'new', 'PBKDF2', 'ChaCha20', 'RSA'},
    'PIP': {'main', 'pip'},
    'CLIPBOARD': {'paste', 'copy', 'GetClipboardData', 'OpenClipboard', 'clipboard_get'},
    'KEYLOG_SCREEN': {'Listener', 'on_press', 'grab', 'screenshot', 'hook', 'add_hotkey'},
    'THREAD': {'Thread', 'Process', 'fork', 'daemon', 'start_new_thread'},
    'SLEEP': {'sleep'},
    'CTYPES': {'windll', 'cdll', 'WinDLL', 'CDLL', 'LoadLibrary'},
    'REG': {'OpenKey', 'SetValueEx', 'CreateKey', 'QueryValueEx'},
    'DUP2': {'dup2'},
    'PTY': {'spawn', 'openpty'},
}
# a callee belongs to a capability only if its base module hints agree (reduces 'get'/'write' noise). None => any base.
CAP_MODULE_HINT = {
    'PROC_EXEC': {'os', 'subprocess', 'commands', 'ctypes', 'windll', 'shell32', 'kernel32', 'win32api', 'win32process', None},
    'DYN_EXEC': {None},
    'NET': {'requests', 'urllib', 'urllib2', 'urllib3', 'httplib', 'http', 'socket', 'aiohttp', 'httpx', 'websocket', 'websockets', 'ftplib', 'smtplib', 'telnetlib', 'pycurl', 'dns', 'session', 'sock', 's', 'client', 'conn', 'req', 'request', 'r', 'ws', 'urlopen', 'resolver'},
    'FS_WRITE': {'os', 'shutil', 'f', 'file', 'fp', 'fd', 'out', 'path', 'Path', 'p', 'pathlib', 'open', 'fh', 'w', 'fo', 'fw', 'outfile', 'destination', 'dst'},
    'FS_DELETE': {'os', 'shutil', 'path', 'Path', 'p', 'pathlib', None},
    'ENV': {'os', None},
    'SYSINFO': {'socket', 'getpass', 'os', 'platform', 'uuid', 'sys', 'multiprocessing', 'psutil'},
    'DECODE': {'base64', 'binascii', 'codecs', 'zlib', 'bz2', 'lzma', 'gzip', 'marshal', 'pickle', 'bytes', 'struct', 'json', 'b64', 'fernet', 'cipher', 'f', None},
    'ENCODE': {'base64', 'binascii', None},
    'CRYPTO': {'Fernet', 'AES', 'Cipher', 'cryptography', 'Crypto', 'fernet', 'aes', 'DES', 'RSA', 'PBKDF2', 'ChaCha20'},
    'PIP': {'pip', 'pip._internal', None},
    'CLIPBOARD': {'pyperclip', 'win32clipboard', 'clipboard', 'pyclip', 'root', 'tk', 'Tk'},
    'KEYLOG_SCREEN': {'keyboard', 'pynput', 'mouse', 'ImageGrab', 'pyautogui', 'mss', 'sct', 'pyscreenshot', None},
    'THREAD': {'threading', 'multiprocessing', 'os', '_thread', 'thread', None},
    'SLEEP': {'time', None},
    'CTYPES': {'ctypes', None},
    'REG': {'winreg', '_winreg', 'reg', None},
    'DUP2': {'os', None},
    'PTY': {'pty', None},
}
SUSP_IMPORTS = {'subprocess', 'socket', 'requests', 'urllib', 'urllib2', 'httplib', 'http', 'base64', 'ctypes', 'winreg', '_winreg', 'pynput', 'keyboard',
                'pyperclip', 'win32clipboard', 'win32api', 'win32con', 'win32crypt', 'Crypto', 'cryptography', 'zlib', 'marshal', 'pickle', 'getpass', 'platform',
                'uuid', 'psutil', 'discord', 'telebot', 'telegram', 'pyautogui', 'PIL', 'mss', 'browser_cookie3', 'sqlite3', 'shutil', 'tempfile', 'threading',
                'importlib', 'pip', 'setuptools', 'distutils', 'binascii', 'codecs', 'websocket', 'paramiko', 'ftplib', 'smtplib', 'dns', 'scapy', 'pty', 'fernet', 'wmi', 'winshell'}
INSTALL_BASES = {'install', 'develop', 'egg_info', 'build_py', 'bdist_egg', 'sdist', 'build', 'build_ext', 'Command', 'test', 'PyTest'}


def entropy(s):
    if not s:
        return 0.0
    c = collections.Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def safe_const_int(node, depth=0):
    """Evaluate a pure-integer arithmetic AST expression (used by bit-shift obfuscators)."""
    if depth > 60:
        raise ValueError
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.Invert, ast.UAdd)):
        v = safe_const_int(node.operand, depth + 1)
        return -v if isinstance(node.op, ast.USub) else (~v if isinstance(node.op, ast.Invert) else v)
    if isinstance(node, ast.BinOp):
        a = safe_const_int(node.left, depth + 1); b = safe_const_int(node.right, depth + 1)
        op = node.op
        if isinstance(op, ast.Add): return a + b
        if isinstance(op, ast.Sub): return a - b
        if isinstance(op, ast.Mult): return a * b if abs(a) < 1 << 40 and abs(b) < 1 << 40 else 0
        if isinstance(op, ast.FloorDiv): return a // b if b else 0
        if isinstance(op, ast.Mod): return a % b if b else 0
        if isinstance(op, ast.LShift): return a << b if 0 <= b < 64 else 0
        if isinstance(op, ast.RShift): return a >> b if 0 <= b < 4096 else 0
        if isinstance(op, ast.BitOr): return a | b
        if isinstance(op, ast.BitAnd): return a & b
        if isinstance(op, ast.BitXor): return a ^ b
    raise ValueError


def cmd_is_build(node, v):
    a0 = node.args[0] if node.args else None
    cmd = None
    if isinstance(a0, ast.Constant) and isinstance(a0.value, str): cmd = a0.value
    elif isinstance(a0, (ast.List, ast.Tuple)) and a0.elts and all(isinstance(e, ast.Constant) for e in a0.elts): cmd = ' '.join(str(e.value) for e in a0.elts)
    elif isinstance(a0, ast.JoinedStr): cmd = ''.join(x.value for x in a0.values if isinstance(x, ast.Constant))
    return cmd is not None and bool(PAT['build_tool_cmd'].match(cmd))


def callee_chain(node):
    """Return (base, [attrs...], last) for a call's func expression; base may be '<call>' / '<subscript>'."""
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        base = cur.id
    elif isinstance(cur, ast.Call):
        # e.g. __import__('os').system  /  getattr(x,'y')()  / requests.get(...).json()
        inner = callee_chain(cur.func)
        base = '<call:' + inner[2] + '>'
    elif isinstance(cur, ast.Subscript):
        base = '<subscript>'
    elif isinstance(cur, ast.Constant) and isinstance(cur.value, str):
        base = '<str>'
    else:
        base = '<expr>'
    parts.reverse()
    last = parts[-1] if parts else base
    return base, parts, last


class Visitor(ast.NodeVisitor):
    def __init__(self, is_setup, src):
        self.is_setup = is_setup
        self.src = src
        self.scope = []          # stack of ('def'|'class'|'install_class', name)
        self.aliases = {}        # local name -> module
        self.alias_orig = {}     # local name -> original imported attribute name (from os import system as _s)
        self.file_vars = {}      # variable -> source text of the open()/NamedTemporaryFile() call
        self.defined_funcs = set()
        self.callees = collections.defaultdict(set)   # scope key -> set of local function names called
        self.scope_kind = {}     # scope key -> 'inst' | 'imp' | 'run' (static context of the scope itself)
        self.n_version_idiom = 0
        self.n_proc_build = 0
        self.n_proc_dynarg = 0
        self.n_code_in_string = 0
        self.caps = collections.Counter()          # all-context capability counts
        self.ctx_caps = {'inst': collections.Counter(), 'imp': collections.Counter(), 'run': collections.Counter()}
        self.func_caps = collections.defaultdict(set)   # scope key -> set(caps)  (for flow features)
        self.direct_flows = collections.Counter()   # flows detected within a single expression
        self.imports = set()
        self.strings = []
        self.recovered = []      # strings recovered from chr/bitshift/base64 obfuscation
        self.n_call = 0
        self.n_try_silent = 0
        self.n_bare_except = 0
        self.n_getattr_builtins = 0
        self.n_bitshift = 0
        self.n_chr_join = 0
        self.n_nonascii_ident = 0
        self.n_lambda = 0
        self.n_reverse_slice = 0
        self.n_str_concat_chain = 0
        self.n_setup_call = 0
        self.setup_kwargs = {}
        self.install_class_names = set()
        self.max_depth = 0

    # ---- context helpers
    def context(self):
        if self.is_setup:
            if any(s[0] == 'install_class' for s in self.scope):
                return 'inst'
            if not any(s[0] == 'def' for s in self.scope):
                return 'inst'   # setup.py module-level runs at install time
            return 'run'
        if not any(s[0] == 'def' for s in self.scope):
            return 'imp'
        return 'run'

    def scope_key(self):
        return '/'.join(n for _, n in self.scope) or '<module>'

    def add_cap(self, cap, n=1):
        self.caps[cap] += n
        self.ctx_caps[self.context()][cap] += n
        self.func_caps[self.scope_key()].add(cap)

    def add_flow(self, name):
        self.direct_flows[name] += 1

    # ---- visitors
    def visit_Import(self, node):
        for a in node.names:
            root = a.name.split('.')[0]
            self.imports.add(root)
            self.aliases[a.asname or root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            root = node.module.split('.')[0]
            self.imports.add(root)
            for a in node.names:
                self.aliases[a.asname or a.name] = root
                self.alias_orig[a.asname or a.name] = a.name
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        bases = set()
        for b in node.bases:
            _, parts, last = callee_chain(b) if not isinstance(b, ast.Name) else (b.id, [], b.id)
            bases.add(self.alias_orig.get(last, last))
        kind = 'install_class' if (bases & INSTALL_BASES) else 'class'
        if kind == 'install_class':
            self.install_class_names.add(node.name)
        self.scope.append((kind, node.name))
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node):
        if not self.scope:
            self.defined_funcs.add(node.name)
        self.scope.append(('def', node.name))
        self.scope_kind[self.scope_key()] = self.context()
        self.max_depth = max(self.max_depth, len(self.scope))
        self.generic_visit(node)
        self.scope.pop()
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        v = node.value
        if isinstance(v, ast.Call):
            _, _, last = callee_chain(v.func)
            if self.alias_orig.get(last, last) in ('open', 'NamedTemporaryFile', 'TemporaryFile', 'mkstemp', 'SpooledTemporaryFile'):
                for t in node.targets:
                    if isinstance(t, ast.Name): self.file_vars[t.id] = ast.dump(v).lower()
        self.generic_visit(node)

    def visit_With(self, node):
        for it in node.items:
            if isinstance(it.context_expr, ast.Call) and isinstance(it.optional_vars, ast.Name):
                _, _, last = callee_chain(it.context_expr.func)
                if self.alias_orig.get(last, last) in ('open', 'NamedTemporaryFile', 'TemporaryFile'):
                    self.file_vars[it.optional_vars.id] = ast.dump(it.context_expr).lower()
        self.generic_visit(node)

    def visit_Lambda(self, node):
        self.n_lambda += 1
        self.generic_visit(node)

    def visit_Try(self, node):
        for h in node.handlers:
            if h.type is None:
                self.n_bare_except += 1
            body = h.body
            if len(body) == 1 and isinstance(body[0], (ast.Pass, ast.Continue)) or (len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)):
                self.n_try_silent += 1
        self.generic_visit(node)

    def visit_Name(self, node):
        if any(ord(ch) > 127 for ch in node.id):
            self.n_nonascii_ident += 1
        self.generic_visit(node)

    def visit_Subscript(self, node):
        if isinstance(node.slice, ast.Slice) and node.slice.step is not None:
            try:
                if safe_const_int(node.slice.step) == -1:
                    self.n_reverse_slice += 1
            except ValueError:
                pass
        self.generic_visit(node)

    def visit_BinOp(self, node):
        if isinstance(node.op, (ast.LShift, ast.RShift)):
            self.n_bitshift += 1
        if isinstance(node.op, ast.Add) and isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.Add):
            self.n_str_concat_chain += 1
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str) and len(node.value) >= 4:
            self.strings.append(node.value)
            if len(node.value) > 20 and PAT['code_in_string'].search(node.value): self.n_code_in_string += 1
        elif isinstance(node.value, bytes) and len(node.value) >= 4:
            txt = node.value.decode('latin-1'); self.strings.append(txt)
            if len(txt) > 20 and PAT['code_in_string'].search(txt): self.n_code_in_string += 1
        self.generic_visit(node)

    def visit_JoinedStr(self, node):
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                self.strings.append(v.value)
        self.generic_visit(node)

    def visit_Call(self, node):
        self.n_call += 1
        base, parts, last = callee_chain(node.func)
        bare = isinstance(node.func, ast.Name)
        if bare and base in self.alias_orig:          # from os import system as _s ; _s(...)
            last = self.alias_orig[base]
            base = self.aliases.get(base, base)
        root_mod = self.aliases.get(base, base)
        if bare and last in self.defined_funcs:
            self.callees[self.scope_key()].add(last)
        if base == 'self' and len(parts) == 1:
            self.callees[self.scope_key()].add(parts[0])
        # writes to a tracked file object
        if last == 'write' and base in self.file_vars:
            self.add_cap('FS_WRITE')
        # dynamic code execution: only the real builtins (exec/eval/compile/__import__), not re.compile / model.eval
        if last in ('exec', 'eval', 'compile', '__import__', 'execfile') and (bare or root_mod in ('builtins', '__builtin__')):
            argsrc = ast.dump(node).lower()
            a0 = node.args[0] if node.args else None
            if isinstance(a0, ast.Call) and isinstance(a0.func, ast.Attribute) and a0.func.attr == 'read' and isinstance(a0.func.value, ast.Name) and a0.func.value.id in self.file_vars:
                argsrc += ' ' + self.file_vars[a0.func.value.id]
            if last in ('exec', 'compile') and any(w in argsrc for w in ('version', '__init__', 'about', '_meta', 'release', 'pkg_info', 'metadata')) and ('open' in argsrc or 'read' in argsrc):
                self.n_version_idiom += 1
            else:
                self.add_cap('DYN_EXEC')
                # loader flow: the code being exec'd comes from a network call or a decode, in one expression
                # (e.g. exec(__import__('requests').get(url).text), exec(base64.b64decode(x)))
                if 'urlopen' in argsrc or 'requests' in argsrc or 'urlretrieve' in argsrc or 'get(' in argsrc and 'http' in argsrc:
                    self.add_flow('flow_net_to_exec')
                if 'b64decode' in argsrc or 'b32decode' in argsrc or 'fromhex' in argsrc or 'unhexlify' in argsrc or 'decompress' in argsrc or 'marshal' in argsrc:
                    self.add_flow('flow_decode_to_exec')
        # process execution argument classification
        if last in CAP_CALLS['PROC_EXEC'] and (root_mod.split('.')[0] in ('os', 'subprocess', 'commands') or base.startswith('<call')):
            a0 = node.args[0] if node.args else None
            cmd = None
            if isinstance(a0, ast.Constant) and isinstance(a0.value, str): cmd = a0.value
            elif isinstance(a0, (ast.List, ast.Tuple)) and a0.elts and all(isinstance(e, ast.Constant) for e in a0.elts): cmd = ' '.join(str(e.value) for e in a0.elts)
            elif isinstance(a0, ast.JoinedStr): cmd = ''.join(v.value for v in a0.values if isinstance(v, ast.Constant))
            if cmd is not None and PAT['build_tool_cmd'].match(cmd):
                self.n_proc_build += 1
            elif a0 is not None and cmd is None:
                self.n_proc_dynarg += 1
                self.add_cap('PROC_EXEC_DYNARG')
        # ---- setup(...) metadata
        if last == 'setup' and self.is_setup and not parts[:-1]:
            self.n_setup_call += 1
            for kw in node.keywords:
                if isinstance(kw.value, ast.Constant):
                    self.setup_kwargs[kw.arg] = kw.value.value
                elif kw.arg == 'cmdclass':
                    self.setup_kwargs['cmdclass'] = True
                elif kw.arg in ('packages', 'install_requires') and isinstance(kw.value, (ast.List, ast.Tuple)):
                    self.setup_kwargs[kw.arg] = len(kw.value.elts)
        # ---- getattr(__builtins__, ...) style obfuscation
        if last == 'getattr' and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in ('__builtins__', 'builtins'):
            self.n_getattr_builtins += 1
            self.add_cap('DYN_EXEC')
        # ---- ''.join(map(chr, [...])) / chr(..)+chr(..)
        if last == 'join' and node.args:
            a = node.args[0]
            if isinstance(a, ast.Call):
                ab, ap, al = callee_chain(a.func)
                if al == 'map' and len(a.args) >= 2:
                    self.n_chr_join += 1
                    self._recover_chr_list(a.args[1])
            elif isinstance(a, (ast.List, ast.Tuple, ast.GeneratorExp, ast.ListComp)):
                pass
        if last == 'chr':
            self.n_chr_join += 1
        # ---- open(..., 'w')
        if last == 'open':
            mode = None
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                mode = node.args[1].value
            for kw in node.keywords:
                if kw.arg == 'mode' and isinstance(kw.value, ast.Constant):
                    mode = kw.value.value
            if isinstance(mode, str) and any(m in mode for m in 'wa+x'):
                self.add_cap('FS_WRITE')
        # ---- decode(...) of a literal: try to decode base64 payloads
        if last in ('b64decode', 'urlsafe_b64decode', 'a2b_base64') and node.args and isinstance(node.args[0], ast.Constant):
            self._recover_b64(node.args[0].value)
        if last == 'fromhex' and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            try:
                self.recovered.append(bytes.fromhex(node.args[0].value).decode('utf-8', 'ignore'))
            except Exception:
                pass
        # ---- capability classification by callee suffix + base hint
        for cap, names in CAP_CALLS.items():
            if cap == 'DYN_EXEC':
                if last in ('import_module', 'exec_module', 'load_module', 'run_path') and root_mod.split('.')[0] in ('importlib', 'runpy'):
                    self.add_cap('DYN_IMPORT')
                continue
            if cap == 'PROC_EXEC' and cmd_is_build(node, self):
                continue
            if last in names:
                hints = CAP_MODULE_HINT[cap]
                base_root = root_mod.split('.')[0] if isinstance(root_mod, str) else root_mod
                dyn_mod = base.startswith('<call:__import__') or base.startswith('<call:import_module')
                if None in hints or base_root in hints or (parts and parts[0] in hints) or base.startswith('<call'):
                    # extra noise guards
                    if cap == 'SYSINFO' and last in ('system', 'version', 'release', 'node', 'machine') and base_root != 'platform':
                        continue
                    if cap == 'PROC_EXEC' and last == 'run' and base_root not in ('subprocess', 'sp', 'sub'):
                        continue
                    if cap == 'PROC_EXEC' and last == 'call' and base_root not in ('subprocess', 'sp', 'sub'):
                        continue
                    if cap == 'DECODE' and last == 'decode' and base_root not in ('base64', 'codecs', 'b64', 'binascii'):
                        continue
                    if cap == 'DECODE' and last == 'loads' and base_root not in ('marshal', 'pickle'):
                        continue
                    if cap == 'ENCODE' and last == 'encode' and base_root not in ('base64', 'codecs', 'binascii'):
                        continue
                    if cap == 'CRYPTO' and last == 'new' and base_root not in ('AES', 'DES', 'ChaCha20', 'RSA', 'Cipher'):
                        continue
                    if cap == 'NET' and last in ('get', 'post', 'put', 'send', 'recv', 'connect', 'request', 'query', 'resolve') and base_root not in CAP_MODULE_HINT['NET'] and not dyn_mod:
                        continue
                    if cap == 'FS_WRITE' and last in ('write', 'copy', 'move', 'replace', 'rename', 'mkdir', 'chmod') and base_root not in CAP_MODULE_HINT['FS_WRITE']:
                        continue
                    if cap == 'PIP' and last == 'main' and base_root != 'pip':
                        continue
                    if cap == 'THREAD' and last in ('daemon', 'start_new_thread', 'fork') and base_root not in ('threading', '_thread', 'thread', 'os'):
                        continue
                    if cap == 'KEYLOG_SCREEN' and last in ('hook', 'grab') and base_root not in CAP_MODULE_HINT['KEYLOG_SCREEN'] - {None}:
                        continue
                    if cap == 'CLIPBOARD' and last in ('copy', 'paste') and base_root not in ('pyperclip', 'clipboard', 'pyclip'):
                        continue
                    self.add_cap(cap)
        if base.startswith('<call:__import__') or base.startswith('<call:import_module') or base.startswith('<call:getattr'):
            self.add_cap('DYN_ATTR_CHAIN')
        self.generic_visit(node)

    def _recover_chr_list(self, node):
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= 400:
            out = []
            for e in node.elts:
                try:
                    v = safe_const_int(e)
                    if 0 <= v < 0x110000:
                        out.append(chr(v))
                except ValueError:
                    return
            if out:
                self.recovered.append(''.join(out))

    def _recover_b64(self, val):
        try:
            if isinstance(val, str):
                val = val.encode()
            dec = base64.b64decode(val + b'=' * (-len(val) % 4), validate=False)
            txt = dec.decode('utf-8', 'ignore')
            if sum(ch.isprintable() for ch in txt) > 0.8 * max(1, len(txt)):
                self.recovered.append(txt)
        except Exception:
            pass


def regex_only_scan(src):
    """Fallback for unparsable files."""
    v = Visitor(False, src)
    for k, r in PAT.items():
        pass
    return v


def propagate(v):
    """Attribute capabilities of functions that are *reachable* from install-time / import-time roots to that context."""
    # scope key for module-level function f is 'f'; methods 'Cls/f'
    by_name = collections.defaultdict(list)
    for k in list(v.func_caps) + list(v.callees):
        by_name[k.split('/')[-1]].append(k)
    for ctx in ('inst', 'imp'):
        roots = [k for k, kind in v.scope_kind.items() if kind == ctx] + (['<module>'] if (ctx == 'inst') == v.is_setup else [])
        seen = set(roots); stack = list(roots)
        while stack:
            k = stack.pop()
            for callee in v.callees.get(k, ()):
                for kk in by_name.get(callee, ()):
                    if kk not in seen:
                        seen.add(kk); stack.append(kk)
        for k in seen:
            if v.scope_kind.get(k, 'run') == 'run' and k != '<module>':      # newly reached function
                for cap in v.func_caps.get(k, ()):
                    v.ctx_caps[ctx][cap] += 1
                    v.reach_flags.add((ctx, k))


def analyze_source(src, is_setup):
    v = Visitor(is_setup, src)
    v.reach_flags = set()
    parsed = True
    try:
        tree = ast.parse(src)
        v.visit(tree)
        propagate(v)
    except Exception:
        parsed = False
        v.strings = re.findall(r'["\']([^"\'\n]{4,})["\']', src)
        ctx = 'inst' if is_setup else 'imp'
        for cap, rx in (('PROC_EXEC', r'\b(os\.system|subprocess\.\w+|os\.popen|Popen)\s*\('), ('NET', r'\b(urlopen|requests\.\w+|socket\.socket|urlretrieve)\s*\('), ('DYN_EXEC', r'(?<![\w.])(exec|eval)\s*\('), ('DECODE', r'\b(b64decode|fromhex|unhexlify)\s*\('), ('PIP', r'pip\.main|pip install')):
            n = len(re.findall(rx, src))
            if n:
                v.caps[cap] += n; v.ctx_caps[ctx][cap] += n; v.func_caps['<module>'].add(cap)
    return v, parsed


def string_features(strings, src_all, recovered):
    f = collections.Counter()
    joined = '\n'.join(strings)
    for k in ('sensitive_path', 'persistence', 'hide_window', 'reverse_shell', 'anti_analysis', 'download_exec', 'shell_tools', 'webhook_domains', 'ip_url', 'raw_ip', 'discord_token', 'sysinfo_words', 'code_in_string'):
        f['str_' + k] = len(PAT[k].findall(joined))
    urls = PAT['url'].findall(src_all)
    f['str_n_url'] = len(urls)
    f['str_n_url_nonstd'] = sum(1 for u in urls if not re.search(r'(github\.com|githubusercontent|readthedocs|python\.org|pypi\.org|npmjs\.com|apache\.org|opensource\.org|w3\.org|localhost|example\.com|gnu\.org|mozilla\.org|google\.com|microsoft\.com|wikipedia|creativecommons|json-schema|schema\.org|w3schools|stackoverflow)', u))
    f['str_n_b64_like'] = len(PAT['b64_like'].findall(joined))
    f['str_n_hex_like'] = len(PAT['hex_like'].findall(joined))
    longs = [s for s in strings if len(s) >= 100]
    f['str_n_long'] = len(longs)
    f['str_max_len'] = max((len(s) for s in strings), default=0)
    f['str_max_entropy_long'] = max((entropy(s) for s in longs), default=0.0)
    f['str_n_hexescape'] = src_all.count('\\x')
    f['str_n_unicode_escape'] = src_all.count('\\u')
    rec = '\n'.join(recovered)
    f['rec_n'] = len(recovered)
    f['rec_susp_kw'] = len(PAT['susp_keywords'].findall(rec))
    f['rec_url'] = len(PAT['url'].findall(rec))
    f['rec_webhook'] = len(PAT['webhook_domains'].findall(rec))
    f['rec_download_exec'] = len(PAT['download_exec'].findall(rec))
    return f


def _pth_as_python(text):
    """The executable part of a .pth: site.py exec()s every line that starts with
    "import". Everything else is a path entry and is dropped, so the AST analysis sees
    exactly what the interpreter will run at start-up."""
    return '\n'.join(l for l in text.splitlines() if l.startswith('import'))


def read_artifact(path, max_bytes=3_000_000):
    """Return dict name->source for .py files and a dict of other metadata files."""
    py, other = {}, {}
    total_size = 0; n_files = 0; exts = collections.Counter()
    try:
        if path.endswith(('.tar.gz', '.tgz', '.tar.bz2', '.tar')) and tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t.getmembers():
                    if not m.isfile():
                        continue
                    if re.search(r'(^|/)(vendor|_vendor|vendored|third_party|node_modules|site-packages)/|\.dist-info/', m.name):
                        continue
                    n_files += 1; total_size += m.size
                    exts[os.path.splitext(m.name)[1].lower()] += 1
                    if m.size > max_bytes:
                        continue
                    base = os.path.basename(m.name)
                    if m.name.endswith('.py'):
                        py[m.name] = t.extractfile(m).read().decode('utf-8', 'ignore')
                    elif m.name.endswith('.pth'):
                        py[m.name] = _pth_as_python(t.extractfile(m).read().decode('utf-8', 'ignore'))
                    elif base in ('PKG-INFO', 'setup.cfg', 'pyproject.toml', 'METADATA', 'MANIFEST.in', 'requires.txt', 'top_level.txt', 'SOURCES.txt', 'entry_points.txt') or base.lower().startswith('readme'):
                        other[m.name] = t.extractfile(m).read().decode('utf-8', 'ignore')
        else:
            with zipfile.ZipFile(path) as z:
                for i in z.infolist():
                    if i.is_dir():
                        continue
                    n_files += 1; total_size += i.file_size
                    exts[os.path.splitext(i.filename)[1].lower()] += 1
                    if i.file_size > max_bytes:
                        continue
                    base = os.path.basename(i.filename)
                    if i.filename.endswith('.py'):
                        py[i.filename] = z.read(i).decode('utf-8', 'ignore')
                    elif i.filename.endswith('.pth'):
                        py[i.filename] = _pth_as_python(z.read(i).decode('utf-8', 'ignore'))
                    elif base in ('PKG-INFO', 'setup.cfg', 'pyproject.toml', 'METADATA', 'MANIFEST.in', 'requires.txt', 'top_level.txt', 'entry_points.txt') or base.lower().startswith('readme'):
                        other[i.filename] = z.read(i).decode('utf-8', 'ignore')
    except Exception as e:
        return None, None, {'error': type(e).__name__}
    return py, other, {'n_files': n_files, 'total_size': total_size, 'exts': exts}


def extract(path):
    py, other, info = read_artifact(path)
    feats = collections.OrderedDict()
    feats['meta_read_error'] = 1 if py is None else 0
    if py is None:
        return feats
    feats['meta_n_files'] = info['n_files']
    feats['meta_total_size'] = info['total_size']
    feats['meta_n_py'] = len(py)
    feats['meta_py_bytes'] = sum(len(s) for s in py.values())
    ex = info['exts']
    feats['meta_n_exe_like'] = sum(ex[e] for e in ('.exe', '.dll', '.so', '.bat', '.ps1', '.vbs', '.scr', '.bin', '.dat', '.pyd', '.node', '.msi', '.sh'))
    feats['meta_n_media'] = sum(ex[e] for e in ('.png', '.jpg', '.jpeg', '.gif', '.pem', '.crt'))
    feats['meta_has_readme'] = int(any(os.path.basename(n).lower().startswith('readme') for n in other))
    feats['meta_has_license'] = int(any('license' in n.lower() for n in list(other) + list(py)) or ex['.txt'] > 0 and any('LICENSE' in n for n in other))
    feats['meta_has_tests'] = int(any('/test' in n.lower() for n in py))
    feats['meta_has_pyproject'] = int(any(n.endswith('pyproject.toml') for n in other))
    feats['meta_has_setup_py'] = int(any(os.path.basename(n) == 'setup.py' and n.count('/') <= 1 for n in py))
    feats['meta_parse_fail'] = 0

    caps = collections.Counter(); ctx = {'inst': collections.Counter(), 'imp': collections.Counter(), 'run': collections.Counter()}
    imports = set(); strings = []; recovered = []; flows = collections.Counter()
    agg = collections.Counter()
    setup_kwargs = {}
    src_all = []
    max_line = 0; n_lines = 0; n_comment = 0
    for name, src in py.items():
        base = os.path.basename(name)
        # setup.py runs at install; a .pth runs at every interpreter start — both are
        # "install-time" context for the inst_* features and the S-rules built on them.
        is_setup = (base == 'setup.py' and name.count('/') <= 1) or name.endswith('.pth')
        v, parsed = analyze_source(src, is_setup)
        if not parsed:
            feats['meta_parse_fail'] += 1
        caps.update(v.caps)
        for k in ctx:
            ctx[k].update(v.ctx_caps[k])
        imports |= v.imports
        strings += v.strings
        recovered += v.recovered
        src_all.append(src)
        if is_setup:
            setup_kwargs = v.setup_kwargs
            agg['setup_n_call'] += v.n_call
            agg['setup_has_install_class'] = max(agg['setup_has_install_class'], int(bool(v.install_class_names)))
        agg['n_reach_inst'] += sum(1 for c, _ in v.reach_flags if c == 'inst'); agg['n_reach_imp'] += sum(1 for c, _ in v.reach_flags if c == 'imp')
        for k in ('n_try_silent', 'n_bare_except', 'n_getattr_builtins', 'n_bitshift', 'n_chr_join', 'n_nonascii_ident', 'n_lambda', 'n_reverse_slice', 'n_str_concat_chain', 'n_call', 'n_version_idiom', 'n_proc_build', 'n_proc_dynarg', 'n_code_in_string'):
            agg[k] += getattr(v, k)
        for fk, fv in v.direct_flows.items():
            flows[fk] += fv
        for scope, cs in v.func_caps.items():
            has = lambda *xs: any(x in cs for x in xs)
            if has('SYSINFO', 'ENV') and has('NET'): flows['flow_sysinfo_to_net'] += 1
            if has('DECODE') and has('DYN_EXEC'): flows['flow_decode_to_exec'] += 1
            if has('NET') and has('DYN_EXEC'): flows['flow_net_to_exec'] += 1
            if has('NET') and has('FS_WRITE') and has('PROC_EXEC'): flows['flow_download_write_exec'] += 1
            if has('NET') and has('PROC_EXEC'): flows['flow_net_and_exec'] += 1
            if has('DECODE') and has('PROC_EXEC'): flows['flow_decode_to_proc'] += 1
            if has('ENV', 'SYSINFO') and has('ENCODE') and has('NET'): flows['flow_encode_exfil'] += 1
        lines = src.splitlines()
        n_lines += len(lines)
        max_line = max(max_line, max((len(l) for l in lines), default=0))
        n_comment += sum(1 for l in lines if l.lstrip().startswith('#'))

    for cap in CAP_CALLS.keys() | {'DYN_ATTR_CHAIN', 'DYN_IMPORT', 'PROC_EXEC_DYNARG'}:
        feats['cap_' + cap] = caps[cap]
        feats['inst_' + cap] = ctx['inst'][cap]
        feats['imp_' + cap] = ctx['imp'][cap]
    feats['inst_any_susp'] = sum(ctx['inst'][c] for c in ('PROC_EXEC', 'DYN_EXEC', 'NET', 'DECODE', 'FS_WRITE', 'PIP', 'ENV', 'SYSINFO', 'THREAD', 'PROC_EXEC_DYNARG'))
    feats['imp_any_susp'] = sum(ctx['imp'][c] for c in ('PROC_EXEC', 'DYN_EXEC', 'NET', 'DECODE', 'FS_WRITE', 'PIP', 'ENV', 'SYSINFO', 'THREAD', 'PROC_EXEC_DYNARG'))
    feats.update(flows)
    for k in ('flow_sysinfo_to_net', 'flow_decode_to_exec', 'flow_net_to_exec', 'flow_download_write_exec', 'flow_net_and_exec', 'flow_decode_to_proc', 'flow_encode_exfil'):
        feats.setdefault(k, 0)
    for imp in sorted(SUSP_IMPORTS):
        feats['imp_mod_' + imp] = int(imp in imports)
    feats['imp_n_susp_mods'] = sum(1 for i in imports if i in SUSP_IMPORTS)
    feats['imp_n_mods'] = len(imports)
    for k, vv in agg.items():
        feats['obf_' + k if k.startswith('n_') else 'meta_' + k] = vv
    feats['obf_max_line'] = max_line
    feats['obf_n_lines'] = n_lines
    feats['obf_comment_ratio'] = n_comment / max(1, n_lines)
    src_join = '\n'.join(src_all)
    feats['obf_entropy'] = entropy(src_join[:200000])
    feats.update(string_features(strings, src_join, recovered))
    # setup metadata
    feats['meta_setup_cmdclass'] = int(bool(setup_kwargs.get('cmdclass')))
    feats['meta_setup_n_packages'] = setup_kwargs.get('packages', -1) if isinstance(setup_kwargs.get('packages'), int) else -1
    feats['meta_setup_n_requires'] = setup_kwargs.get('install_requires', -1) if isinstance(setup_kwargs.get('install_requires'), int) else -1
    desc = str(setup_kwargs.get('description', '') or '')
    feats['meta_desc_len'] = len(desc)
    feats['meta_has_url'] = int(bool(setup_kwargs.get('url')))
    feats['meta_has_author_email'] = int(bool(setup_kwargs.get('author_email')))
    ver = str(setup_kwargs.get('version', '') or '')
    feats['meta_version_weird'] = int(bool(re.match(r'^(9+(\.9+)*|0(\.0)*|\d{2,}(\.\d+)*)$', ver)) or ver in ('', '0.0.1', '0.1', '1.0', '1.0.0', '0.0.0'))
    feats['meta_version_big'] = int(bool(re.match(r'^\d{2,}\.', ver)))
    # PKG-INFO based
    pkginfo = next((s for n, s in other.items() if os.path.basename(n) in ('PKG-INFO', 'METADATA')), '')
    feats['meta_pkginfo_len'] = len(pkginfo)
    feats['meta_pkginfo_has_homepage'] = int(bool(re.search(r'^(Home-page|Project-URL): \S+', pkginfo, re.M)))
    feats['meta_pkginfo_has_classifiers'] = len(re.findall(r'^Classifier:', pkginfo, re.M))
    feats['meta_pkginfo_summary_unknown'] = int(bool(re.search(r'^Summary: (UNKNOWN)?\s*$', pkginfo, re.M)))
    return feats


if __name__ == '__main__':
    for p in sys.argv[1:]:
        f = extract(p)
        print(p)
        print({k: v for k, v in f.items() if v})
