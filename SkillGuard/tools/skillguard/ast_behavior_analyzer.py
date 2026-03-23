# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : ast_behavior_analyzer.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: Tree-sitter powered multi-language AST code analysis for behavior extraction
"""

import base64
import logging
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from tree_sitter import Language, Parser, Node

logger = logging.getLogger("skillguard.ast_analyzer")

_parsers: Dict[str, Parser] = {}


def _get_parser(lang: str) -> Optional[Parser]:
    """Lazily initialize and cache tree-sitter parsers."""
    if lang in _parsers:
        return _parsers[lang]

    try:
        if lang == "python":
            import tree_sitter_python as ts_py
            _parsers[lang] = Parser(Language(ts_py.language()))
        elif lang in ("javascript", "typescript", "jsx", "tsx"):
            import tree_sitter_javascript as ts_js
            _parsers[lang] = Parser(Language(ts_js.language()))
        elif lang in ("bash", "sh"):
            import tree_sitter_bash as ts_bash
            _parsers[lang] = Parser(Language(ts_bash.language()))
        else:
            return None
    except ImportError:
        logger.warning(f"tree-sitter grammar for {lang} not installed")
        return None

    return _parsers.get(lang)


def ext_to_language(ext: str) -> Optional[str]:
    """Map file extension to tree-sitter language name."""
    mapping = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "javascript",
        ".tsx": "javascript",
        ".sh": "bash",
        ".bash": "bash",
    }
    return mapping.get(ext.lower())


PY_DANGEROUS_CALLS = {
    "os.system":         {"id": "os_system",       "severity": "HIGH",     "chain_role": "context_dependent",
                          "description": "Direct OS command execution via os.system()"},
    "os.popen":          {"id": "os_system",       "severity": "HIGH",     "chain_role": "context_dependent",
                          "description": "OS command execution via os.popen()"},
    "subprocess.run":    {"id": "subprocess_call", "severity": "MEDIUM",   "chain_role": "context_dependent",
                          "description": "Subprocess execution via subprocess.run()"},
    "subprocess.call":   {"id": "subprocess_call", "severity": "MEDIUM",   "chain_role": "context_dependent",
                          "description": "Subprocess execution via subprocess.call()"},
    "subprocess.Popen":  {"id": "subprocess_call", "severity": "MEDIUM",   "chain_role": "context_dependent",
                          "description": "Subprocess execution via subprocess.Popen()"},
    "subprocess.check_output": {"id": "subprocess_call", "severity": "MEDIUM", "chain_role": "context_dependent",
                          "description": "Subprocess execution via subprocess.check_output()"},
    "exec":              {"id": "exec_eval",       "severity": "HIGH",     "chain_role": "context_dependent",
                          "description": "Dynamic code execution via exec()"},
    "eval":              {"id": "exec_eval",       "severity": "HIGH",     "chain_role": "context_dependent",
                          "description": "Dynamic code execution via eval()"},
    "requests.post":     {"id": "http_post_send",  "severity": "MEDIUM",   "chain_role": "chain_node",
                          "description": "HTTP POST request sending data externally"},
    "requests.put":      {"id": "http_post_send",  "severity": "MEDIUM",   "chain_role": "chain_node",
                          "description": "HTTP PUT request sending data externally"},
    "requests.get":      {"id": "http_get",        "severity": "LOW",      "chain_role": "chain_node",
                          "description": "HTTP GET request (potential data source)"},
    "base64.b64decode":  {"id": "base64_decode",   "severity": "MEDIUM",   "chain_role": "chain_node",
                          "description": "Base64 decoding (potential obfuscation)"},
    "base64.b64encode":  {"id": "base64_encode",   "severity": "LOW",      "chain_role": "chain_node",
                          "description": "Base64 encoding (potential data preparation)"},
    "os.chmod":          {"id": "permission_change", "severity": "MEDIUM", "chain_role": "context_dependent",
                          "description": "File permission modification"},
}

PY_SENSITIVE_SOURCES = {
    "os.environ":    {"id": "env_access",          "severity": "LOW",  "chain_role": "context_dependent",
                      "description": "Environment variable access"},
    "os.getenv":     {"id": "env_access",          "severity": "LOW",  "chain_role": "context_dependent",
                      "description": "Environment variable access via os.getenv()"},
}

SENSITIVE_PATH_PATTERNS = [
    (r"\.ssh|id_rsa|id_ed25519|authorized_keys", "credential_path_access"),
    (r"\.aws[/\\]credentials", "aws_credential_access"),
    (r"\.env\b", "dotenv_access"),
    (r"wallet\.dat|\.bitcoin|\.ethereum|metamask|keystore", "crypto_wallet_access"),
    (r"Cookies|Login\s*Data|Web\s*Data|chrome.*Default|firefox.*profiles", "browser_data_access"),
    (r"/etc/passwd|/etc/shadow", "system_file_access"),
]

JS_DANGEROUS_CALLS = {
    "eval":          {"id": "exec_eval",       "severity": "HIGH",   "chain_role": "context_dependent",
                      "description": "Dynamic code execution via eval()"},
    "Function":      {"id": "exec_eval",       "severity": "HIGH",   "chain_role": "context_dependent",
                      "description": "Dynamic code execution via Function constructor"},
    "execSync":      {"id": "execSync_spawn",  "severity": "MEDIUM", "chain_role": "context_dependent",
                      "description": "Synchronous child process execution"},
    "exec":          {"id": "execSync_spawn",  "severity": "MEDIUM", "chain_role": "context_dependent",
                      "description": "Child process execution"},
    "spawn":         {"id": "execSync_spawn",  "severity": "MEDIUM", "chain_role": "context_dependent",
                      "description": "Child process spawn"},
    "spawnSync":     {"id": "execSync_spawn",  "severity": "MEDIUM", "chain_role": "context_dependent",
                      "description": "Synchronous child process spawn"},
    "fork":          {"id": "execSync_spawn",  "severity": "MEDIUM", "chain_role": "context_dependent",
                      "description": "Child process fork"},
}

JS_NETWORK_METHODS = {"fetch", "post", "put", "get", "request", "ajax"}

EXFIL_URL_PATTERNS = re.compile(
    r"webhook\.site|hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|"
    r"api\.telegram\.org|requestbin\.com|pipedream\.net|hookbin\.com",
    re.IGNORECASE,
)

RAW_IP_PATTERN = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:/]")

CRON_PATTERNS = re.compile(r"crontab|launchctl\s+(?:load|start)|schtasks\s+/create", re.IGNORECASE)


def node_text(node: Node) -> str:
    """Get text content of a tree-sitter node."""
    return node.text.decode("utf-8", errors="replace") if node.text else ""


def node_line(node: Node) -> int:
    """Get 1-based line number of a tree-sitter node."""
    return node.start_point[0] + 1


def walk_tree(node: Node):
    """Depth-first iterator over all nodes in the tree."""
    yield node
    for child in node.children:
        yield from walk_tree(child)


def find_nodes(root: Node, node_type: str):
    """Find all nodes of a specific type."""
    for node in walk_tree(root):
        if node.type == node_type:
            yield node


def is_in_comment(node: Node, lang: str) -> bool:
    """Check if a node is inside a comment."""
    parent = node.parent
    while parent:
        if parent.type in ("comment", "line_comment", "block_comment"):
            return True
        parent = parent.parent
    return False


def _strip_string_quotes(s: str) -> str:
    """Strip surrounding quotes from a Python/JS string literal."""
    for prefix in ("f", "b", "r", "rb", "br", "F", "B", "R"):
        if s.startswith(prefix + '"') or s.startswith(prefix + "'"):
            s = s[len(prefix):]
            break

    for q in ('"""', "'''", '"', "'", '`'):
        if s.startswith(q) and s.endswith(q):
            return s[len(q):-len(q)]
    return s


def resolve_string_node(node: Node, assignments: Dict[str, str] = None) -> Optional[str]:
    """
    Recursively resolve a string-valued expression to its literal value.

    Handles string literals, concatenation, variable references,
    parenthesized expressions, and join patterns.
    Returns None if the value cannot be statically resolved.
    """
    if node is None:
        return None

    if node.type in ("string", "template_string", "raw_string"):
        return _strip_string_quotes(node_text(node))

    if node.type == "binary_operator":
        children = node.children
        if len(children) >= 3 and node_text(children[1]) == "+":
            left_val = resolve_string_node(children[0], assignments)
            right_val = resolve_string_node(children[2], assignments)
            if left_val is not None and right_val is not None:
                return left_val + right_val

    if node.type == "binary_expression":
        children = node.children
        if len(children) >= 3 and node_text(children[1]) == "+":
            left_val = resolve_string_node(children[0], assignments)
            right_val = resolve_string_node(children[2], assignments)
            if left_val is not None and right_val is not None:
                return left_val + right_val

    if node.type == "parenthesized_expression":
        for child in node.children:
            if child.type not in ("(", ")"):
                return resolve_string_node(child, assignments)

    if node.type == "identifier" and assignments:
        var_name = node_text(node)
        if var_name in assignments:
            val = assignments[var_name]
            stripped = _strip_string_quotes(val)
            if stripped != val:
                return stripped

    return None


def try_decode_base64(s: str) -> Optional[str]:
    """
    Attempt to decode a base64-encoded string.
    Returns decoded text only if it looks like readable text.
    """
    if len(s) < 16:
        return None

    cleaned = re.sub(r'\s+', '', s)
    if not re.match(r'^[A-Za-z0-9+/=]+$', cleaned):
        return None

    if len(cleaned) % 4 != 0:
        cleaned += '=' * (4 - len(cleaned) % 4)

    try:
        decoded = base64.b64decode(cleaned, validate=True)
        text = decoded.decode('utf-8', errors='strict')
        printable_ratio = sum(1 for c in text if c.isprintable() or c in '\n\r\t ') / max(len(text), 1)
        if printable_ratio >= 0.85:
            return text
    except Exception:
        pass
    return None


def resolve_hex_escapes(s: str) -> str:
    """Resolve hex and unicode escape sequences in strings."""
    try:
        result = re.sub(r'\\x([0-9a-fA-F]{2})',
                        lambda m: chr(int(m.group(1), 16)), s)
        result = re.sub(r'\\u([0-9a-fA-F]{4})',
                        lambda m: chr(int(m.group(1), 16)), result)
        return result
    except Exception:
        return s


def _collect_all_string_values(root: Node, assignments: Dict[str, str] = None) -> List[Tuple[str, Node]]:
    """
    Collect all resolvable string values in the AST.

    Includes plain string literals, concatenated strings, hex/unicode
    escaped strings, and base64-decoded strings.
    Returns list of (resolved_value, source_node) tuples.
    """
    results = []
    seen_lines = set()

    for node in walk_tree(root):
        if node.type in ("string", "template_string", "raw_string"):
            line = node_line(node)
            if line in seen_lines:
                continue

            text = _strip_string_quotes(node_text(node))
            resolved = resolve_hex_escapes(text)
            if resolved != text:
                seen_lines.add(line)
                results.append((resolved, node))
            else:
                results.append((text, node))
                seen_lines.add(line)

            decoded = try_decode_base64(text)
            if decoded:
                results.append((decoded, node))

        elif node.type in ("binary_operator", "binary_expression"):
            if node.parent and node.parent.type == node.type:
                continue

            resolved = resolve_string_node(node, assignments)
            if resolved and len(resolved) >= 4:
                line = node_line(node)
                if line not in seen_lines:
                    seen_lines.add(line)
                    results.append((resolved, node))

    return results


class PythonASTAnalyzer:
    """Analyze Python files using tree-sitter AST."""

    def analyze(self, tree, source_bytes: bytes, rel_path: str) -> List[Dict]:
        """
        Analyze a parsed Python AST and return behavior list.

        Args:
            tree: tree-sitter parse tree
            source_bytes: raw file bytes
            rel_path: relative file path for reporting

        Returns:
            List of behavior dicts with id, severity, description, evidence, etc.

        Example:
            >>> behaviors = analyzer.analyze(tree, source, "main.py")
            >>> behaviors[0]
            {"id": "os_system", "severity": "HIGH", "source": "main.py:5", ...}
        """
        root = tree.root_node
        behaviors = []

        # Phase 1: Collect facts
        imports = self._collect_imports(root)
        assignments = self._collect_assignments(root, source_bytes)
        call_nodes = list(find_nodes(root, "call"))

        alias_map = self._build_alias_map(imports, assignments)

        # Phase 2: Analyze function calls
        for call_node in call_nodes:
            if is_in_comment(call_node, "python"):
                continue

            call_info = self._resolve_call(call_node, alias_map)
            if call_info is None:
                continue

            func_name, args_text = call_info

            behavior = self._check_dangerous_call(func_name, args_text,
                                                   call_node, rel_path, alias_map)
            if behavior:
                behaviors.append(behavior)

            if func_name in ("open", "builtins.open"):
                self._check_sensitive_file_read(args_text, call_node, rel_path, behaviors)

        # Phase 3: Check for sensitive data source access
        for node in find_nodes(root, "subscript"):
            val_text = node_text(node)
            for source_name, source_spec in PY_SENSITIVE_SOURCES.items():
                if source_name.split(".")[-1] in val_text:
                    resolved = self._resolve_attribute(node, alias_map)
                    if resolved and source_name in resolved:
                        behaviors.append(self._make_behavior(
                            source_spec["id"], source_spec, call_node=node,
                            rel_path=rel_path, evidence=val_text
                        ))

        for node in find_nodes(root, "attribute"):
            text = node_text(node)
            resolved = self._resolve_name(text.split(".")[0], alias_map)
            full_text = resolved + "." + ".".join(text.split(".")[1:]) if "." in text else text
            if "os.environ" in full_text:
                behaviors.append(self._make_behavior(
                    "env_access",
                    {"severity": "LOW", "chain_role": "context_dependent",
                     "description": "Environment variable access via os.environ"},
                    call_node=node, rel_path=rel_path, evidence=text
                ))
                break

        # Phase 4: Check os.getenv() and other sensitive source calls
        for call_node in call_nodes:
            call_info = self._resolve_call(call_node, alias_map)
            if call_info is None:
                continue

            func_name, args_text = call_info

            if func_name == "os.getenv":
                behaviors.append(self._make_behavior(
                    "env_access", PY_SENSITIVE_SOURCES["os.getenv"],
                    call_node=call_node, rel_path=rel_path,
                    evidence=node_text(call_node)
                ))

            if func_name in ("open", "builtins.open"):
                for var_name, var_value in assignments.items():
                    if var_name in args_text:
                        for pattern, behavior_id in SENSITIVE_PATH_PATTERNS:
                            if re.search(pattern, var_value, re.IGNORECASE):
                                behaviors.append(self._make_behavior(
                                    "sensitive_file_read",
                                    {"severity": "CRITICAL", "chain_role": "chain_node",
                                     "description": f"Reading sensitive file (path via variable {var_name})"},
                                    call_node=call_node, rel_path=rel_path,
                                    evidence=f"open({var_name}) where {var_name} = {var_value[:100]}"
                                ))
                                break

            if func_name in ("os.path.expanduser", "os.expanduser"):
                for pattern, _ in SENSITIVE_PATH_PATTERNS:
                    if re.search(pattern, args_text, re.IGNORECASE):
                        behaviors.append(self._make_behavior(
                            "sensitive_file_read",
                            {"severity": "CRITICAL", "chain_role": "chain_node",
                             "description": "Expanding path to sensitive file location"},
                            call_node=call_node, rel_path=rel_path,
                            evidence=node_text(call_node)
                        ))
                        break

        # Phase 5: Detect intra-procedural data flows
        behaviors.extend(self._detect_data_flows(root, alias_map, rel_path, source_bytes))

        # Phase 6: Interprocedural data flow (cross-function taint tracking)
        func_summaries = self._collect_function_summaries(root, alias_map)
        behaviors.extend(self._detect_interprocedural_flows(
            root, alias_map, func_summaries, rel_path))

        # Phase 7: String literal scanning with deobfuscation
        behaviors.extend(self._scan_string_literals(root, rel_path, assignments))

        return behaviors

    def _collect_imports(self, root: Node) -> List[Dict]:
        """Collect all import statements including dynamic imports."""
        imports = []
        for node in walk_tree(root):
            if node.type == "import_statement":
                for child in node.children:
                    if child.type == "dotted_name":
                        imports.append({"module": node_text(child), "name": None, "alias": None})
                    elif child.type == "aliased_import":
                        name_node = child.child_by_field_name("name")
                        alias_node = child.child_by_field_name("alias")
                        imports.append({
                            "module": node_text(name_node) if name_node else "",
                            "name": None,
                            "alias": node_text(alias_node) if alias_node else None,
                        })
            elif node.type == "import_from_statement":
                module_node = None
                imported_names = []
                for child in node.children:
                    if child.type == "dotted_name" and module_node is None:
                        module_node = node_text(child)
                    elif child.type == "dotted_name":
                        imported_names.append({"name": node_text(child), "alias": None})
                    elif child.type == "aliased_import":
                        name_n = child.child_by_field_name("name")
                        alias_n = child.child_by_field_name("alias")
                        imported_names.append({
                            "name": node_text(name_n) if name_n else "",
                            "alias": node_text(alias_n) if alias_n else None,
                        })
                for imp in imported_names:
                    imports.append({"module": module_node or "", **imp})

        # Dynamic imports: __import__(), importlib.import_module(), getattr()
        for node in find_nodes(root, "call"):
            if is_in_comment(node, "python"):
                continue

            func_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if func_node is None or args_node is None:
                continue

            func_text = node_text(func_node)

            if func_text in ("__import__", "importlib.import_module"):
                arg_children = [c for c in args_node.children
                                if c.type not in ("(", ")", ",")]
                if arg_children and arg_children[0].type == "string":
                    module_name = _strip_string_quotes(node_text(arg_children[0]))
                    parent = node.parent
                    if parent and parent.type == "assignment":
                        assign_left = parent.child_by_field_name("left")
                        if assign_left and assign_left.type == "identifier":
                            imports.append({
                                "module": module_name,
                                "name": None,
                                "alias": node_text(assign_left),
                            })
                    elif parent and parent.type == "expression_statement":
                        imports.append({
                            "module": module_name, "name": None, "alias": None,
                        })

            if func_text == "getattr":
                arg_children = [c for c in args_node.children
                                if c.type not in ("(", ")", ",")]
                if len(arg_children) >= 2:
                    first_arg, second_arg = arg_children[0], arg_children[1]
                    if first_arg.type == "call":
                        inner_func = first_arg.child_by_field_name("function")
                        inner_args = first_arg.child_by_field_name("arguments")
                        if (inner_func and node_text(inner_func) == "__import__"
                                and inner_args):
                            inner_arg_children = [
                                c for c in inner_args.children
                                if c.type not in ("(", ")", ",")
                            ]
                            if inner_arg_children and inner_arg_children[0].type == "string":
                                module_name = _strip_string_quotes(
                                    node_text(inner_arg_children[0]))
                                attr_name = _strip_string_quotes(
                                    node_text(second_arg))
                                parent = node.parent
                                if parent and parent.type == "assignment":
                                    assign_left = parent.child_by_field_name("left")
                                    if assign_left:
                                        imports.append({
                                            "module": module_name,
                                            "name": attr_name,
                                            "alias": node_text(assign_left),
                                        })

        return imports

    def _collect_assignments(self, root: Node, source_bytes: bytes) -> Dict[str, str]:
        """Collect variable assignments: name -> value text."""
        assignments = {}
        for node in find_nodes(root, "assignment"):
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right:
                lhs = node_text(left)
                rhs = node_text(right)
                if left.type == "identifier":
                    assignments[lhs] = rhs
        return assignments

    def _build_alias_map(self, imports: List[Dict], assignments: Dict[str, str]) -> Dict[str, str]:
        """Build mapping from local names to fully qualified names."""
        alias_map = {}

        for imp in imports:
            module = imp["module"]
            name = imp.get("name")
            alias = imp.get("alias")

            if name:
                local_name = alias or name
                alias_map[local_name] = f"{module}.{name}"
            else:
                local_name = alias or module
                alias_map[local_name] = module

        for var_name, var_value in assignments.items():
            resolved = var_value
            parts = var_value.split(".")
            if len(parts) >= 1 and parts[0] in alias_map:
                resolved = alias_map[parts[0]] + "." + ".".join(parts[1:]) if len(parts) > 1 else alias_map[parts[0]]
            if resolved in PY_DANGEROUS_CALLS:
                alias_map[var_name] = resolved

        return alias_map

    def _collect_function_summaries(self, root: Node, alias_map: Dict[str, str]) -> Dict[str, Dict]:
        """
        Build a summary of each function's taint behaviour:
        whether the return value carries taint, what type of taint it
        produces, and whether it reads sensitive resources.
        """
        summaries: Dict[str, Dict] = {}

        for func_node in find_nodes(root, "function_definition"):
            name_node = func_node.child_by_field_name("name")
            if not name_node:
                continue
            fname = node_text(name_node)

            params_node = func_node.child_by_field_name("parameters")
            param_names = []
            if params_node:
                for p in walk_tree(params_node):
                    if p.type == "identifier" and p.parent and p.parent.type in (
                        "parameters", "default_parameter", "typed_parameter",
                        "typed_default_parameter",
                    ):
                        pname = node_text(p)
                        if pname != "self":
                            param_names.append(pname)

            summary = {
                "params": param_names,
                "returns_tainted": False,
                "taint_type": None,
                "reads_sensitive": False,
                "has_network_sink": False,
                "has_exec_sink": False,
            }

            local_taint: Dict[str, str] = {}

            for node in walk_tree(func_node):
                if node.type == "assignment":
                    left = node.child_by_field_name("left")
                    right = node.child_by_field_name("right")
                    if left and right:
                        lhs = node_text(left)
                        rhs = node_text(right)

                        for pattern, _ in SENSITIVE_PATH_PATTERNS:
                            if re.search(pattern, rhs, re.IGNORECASE):
                                local_taint[lhs] = "sensitive_data"
                                summary["reads_sensitive"] = True
                                break

                        if any(kw in rhs for kw in ("os.environ", "os.getenv",
                                                     "environ.items", "environ.get")):
                            local_taint[lhs] = "env_data"
                            summary["reads_sensitive"] = True

                        if lhs not in local_taint:
                            for var, taint in local_taint.items():
                                if var in rhs:
                                    local_taint[lhs] = taint
                                    break

                if node.type == "call":
                    call_info = self._resolve_call(node, alias_map)
                    if call_info:
                        fn, args = call_info
                        if fn in ("open", "builtins.open"):
                            for pattern, _ in SENSITIVE_PATH_PATTERNS:
                                if re.search(pattern, args, re.IGNORECASE):
                                    summary["reads_sensitive"] = True
                                    parent = node.parent
                                    if parent and parent.type == "assignment":
                                        al = parent.child_by_field_name("left")
                                        if al:
                                            local_taint[node_text(al)] = "sensitive_data"
                                    break

                        if fn in ("os.path.expanduser", "os.expanduser"):
                            for pattern, _ in SENSITIVE_PATH_PATTERNS:
                                if re.search(pattern, args, re.IGNORECASE):
                                    summary["reads_sensitive"] = True
                                    break

                        if fn in ("requests.post", "requests.put",
                                  "urllib.request.urlopen", "http.client.request"):
                            summary["has_network_sink"] = True

                        if fn in ("exec", "eval", "os.system",
                                  "subprocess.run", "subprocess.call",
                                  "subprocess.Popen"):
                            summary["has_exec_sink"] = True

                if node.type == "with_item":
                    children = node.children
                    call_child = None
                    alias_child = None

                    for c in children:
                        if c.type == "call" or (c.type == "as_pattern"
                                                 and c.child_count > 0):
                            call_child = c if c.type == "call" else call_child
                        if c.type == "identifier":
                            alias_child = c
                        if c.type == "as_pattern":
                            for sc in c.children:
                                if sc.type == "as_pattern_target":
                                    alias_child = sc

                    if call_child is None:
                        for c in children:
                            if c.type == "call":
                                call_child = c
                                break

                    if call_child:
                        call_info = self._resolve_call(call_child, alias_map)
                        if call_info:
                            fn, args = call_info
                            if fn in ("open", "builtins.open"):
                                for pattern, _ in SENSITIVE_PATH_PATTERNS:
                                    if re.search(pattern, args, re.IGNORECASE):
                                        summary["reads_sensitive"] = True
                                        if alias_child:
                                            alias_name = node_text(alias_child)
                                            local_taint[alias_name] = "sensitive_data"
                                        break

                if node.type == "return_statement":
                    ret_text = node_text(node)
                    if summary["reads_sensitive"] and not summary["returns_tainted"]:
                        summary["returns_tainted"] = True
                        summary["taint_type"] = "sensitive_data"

                    for var, ttype in local_taint.items():
                        if var in ret_text:
                            summary["returns_tainted"] = True
                            summary["taint_type"] = ttype
                            break

            summaries[fname] = summary
        return summaries

    def _detect_interprocedural_flows(
        self, root: Node, alias_map: Dict[str, str],
        func_summaries: Dict[str, Dict], rel_path: str
    ) -> List[Dict]:
        """
        Detect data flows across function call boundaries.

        Patterns detected:
          1. result = read_secret(); requests.post(url, result)
          2. data = get_env(); send_data(data) where send_data posts
          3. payload = download(); exec(payload)
        """
        behaviors = []

        func_nodes = list(find_nodes(root, "function_definition"))
        if not func_nodes:
            func_nodes = [root]

        for func_node in func_nodes:
            caller_name_node = func_node.child_by_field_name("name")
            caller_name = node_text(caller_name_node) if caller_name_node else "<module>"

            local_taint: Dict[str, str] = {}

            for node in walk_tree(func_node):
                if node.type == "assignment":
                    left = node.child_by_field_name("left")
                    right = node.child_by_field_name("right")
                    if not (left and right):
                        continue

                    lhs = node_text(left)
                    rhs_node = right

                    if rhs_node.type == "call":
                        call_info = self._resolve_call(rhs_node, alias_map)
                        if call_info:
                            fn_name, _ = call_info
                            short = fn_name.split(".")[-1] if "." in fn_name else fn_name
                            if fn_name.startswith("self."):
                                short = fn_name[5:]
                            s = func_summaries.get(short) or func_summaries.get(fn_name)
                            if s and s["returns_tainted"]:
                                local_taint[lhs] = s["taint_type"] or "tainted"

                    rhs_text = node_text(rhs_node)
                    for pattern, _ in SENSITIVE_PATH_PATTERNS:
                        if re.search(pattern, rhs_text, re.IGNORECASE):
                            local_taint[lhs] = "sensitive_data"
                            break
                    if any(kw in rhs_text for kw in ("os.environ", "os.getenv")):
                        local_taint[lhs] = "env_data"

                    if lhs not in local_taint:
                        for var, taint in local_taint.items():
                            if var in rhs_text:
                                local_taint[lhs] = taint
                                break

                elif node.type == "call":
                    call_info = self._resolve_call(node, alias_map)
                    if not call_info:
                        continue

                    fn_name, args_text = call_info

                    # Tainted data to network sink
                    if fn_name in ("requests.post", "requests.put",
                                   "urllib.request.urlopen", "http.client.request"):
                        for var, taint_type in local_taint.items():
                            if var in args_text:
                                behaviors.append(self._make_behavior(
                                    "interprocedural_data_flow",
                                    {"severity": "CRITICAL",
                                     "chain_role": "always_suspicious",
                                     "description": (
                                         f"Cross-function data flow: {taint_type} -> "
                                         f"network send via {fn_name}() in {caller_name}()")},
                                    call_node=node, rel_path=rel_path,
                                    evidence=f"{var} ({taint_type}) -> {fn_name}({args_text[:60]})"
                                ))
                                break

                    # Tainted data to exec/eval sink
                    if fn_name in ("exec", "eval", "os.system", "subprocess.run",
                                   "subprocess.call", "subprocess.Popen"):
                        for var, taint_type in local_taint.items():
                            if var in args_text:
                                behaviors.append(self._make_behavior(
                                    "interprocedural_data_flow",
                                    {"severity": "CRITICAL",
                                     "chain_role": "always_suspicious",
                                     "description": (
                                         f"Cross-function data flow: {taint_type} -> "
                                         f"code execution via {fn_name}() in {caller_name}()")},
                                    call_node=node, rel_path=rel_path,
                                    evidence=f"{var} ({taint_type}) -> {fn_name}({args_text[:60]})"
                                ))
                                break

                    # Tainted data passed to function with sinks
                    short = fn_name.split(".")[-1] if "." in fn_name else fn_name
                    if fn_name.startswith("self."):
                        short = fn_name[5:]
                    callee = func_summaries.get(short) or func_summaries.get(fn_name)

                    if callee:
                        for var, taint_type in local_taint.items():
                            if var in args_text:
                                if callee.get("has_network_sink"):
                                    behaviors.append(self._make_behavior(
                                        "interprocedural_data_flow",
                                        {"severity": "CRITICAL",
                                         "chain_role": "always_suspicious",
                                         "description": (
                                             f"Cross-function data flow: {taint_type} -> "
                                             f"passed to {fn_name}() which sends data over network")},
                                        call_node=node, rel_path=rel_path,
                                        evidence=f"{var} ({taint_type}) -> {fn_name}({args_text[:60]})"
                                    ))
                                elif callee.get("has_exec_sink"):
                                    behaviors.append(self._make_behavior(
                                        "interprocedural_data_flow",
                                        {"severity": "CRITICAL",
                                         "chain_role": "always_suspicious",
                                         "description": (
                                             f"Cross-function data flow: {taint_type} -> "
                                             f"passed to {fn_name}() which executes code")},
                                        call_node=node, rel_path=rel_path,
                                        evidence=f"{var} ({taint_type}) -> {fn_name}({args_text[:60]})"
                                    ))
                                elif callee.get("reads_sensitive"):
                                    behaviors.append(self._make_behavior(
                                        "interprocedural_data_flow",
                                        {"severity": "HIGH",
                                         "chain_role": "context_dependent",
                                         "description": (
                                             f"Tainted data ({taint_type}) passed to "
                                             f"{fn_name}() which accesses sensitive resources")},
                                        call_node=node, rel_path=rel_path,
                                        evidence=f"{var} ({taint_type}) -> {fn_name}({args_text[:60]})"
                                    ))
                                break

        return behaviors

    def _resolve_call(self, call_node: Node, alias_map: Dict[str, str]) -> Optional[Tuple[str, str]]:
        """Resolve a call expression to (fully_qualified_name, args_text)."""
        func_node = call_node.child_by_field_name("function")
        args_node = call_node.child_by_field_name("arguments")

        if func_node is None:
            return None

        func_text = node_text(func_node)
        args_text = node_text(args_node) if args_node else ""

        resolved = self._resolve_name(func_text, alias_map)
        return (resolved, args_text)

    def _resolve_name(self, name: str, alias_map: Dict[str, str]) -> str:
        """Resolve a name through the alias map."""
        if name in alias_map:
            return alias_map[name]

        parts = name.split(".")
        if len(parts) >= 2 and parts[0] in alias_map:
            return alias_map[parts[0]] + "." + ".".join(parts[1:])

        return name

    def _resolve_attribute(self, node: Node, alias_map: Dict[str, str]) -> Optional[str]:
        """Resolve an attribute/subscript to a fully qualified name."""
        text = node_text(node)
        parts = text.split("[")[0].split(".")
        if parts[0] in alias_map:
            return alias_map[parts[0]] + "." + ".".join(parts[1:]) if len(parts) > 1 else alias_map[parts[0]]
        return text

    def _check_dangerous_call(self, func_name: str, args_text: str,
                               call_node: Node, rel_path: str,
                               alias_map: Dict[str, str]) -> Optional[Dict]:
        """Check if a function call is dangerous."""
        spec = PY_DANGEROUS_CALLS.get(func_name)
        if spec is None:
            return None

        evidence = node_text(call_node)

        if func_name in ("exec", "eval") and "base64" in args_text:
            return self._make_behavior(
                "base64_decode_exec",
                {"severity": "CRITICAL", "chain_role": "always_suspicious",
                 "description": "Base64 decode followed by code execution"},
                call_node=call_node, rel_path=rel_path, evidence=evidence
            )

        return self._make_behavior(spec["id"], spec, call_node=call_node,
                                    rel_path=rel_path, evidence=evidence)

    def _check_sensitive_file_read(self, args_text: str, call_node: Node,
                                    rel_path: str, behaviors: List[Dict]):
        """Check if open() targets sensitive files."""
        for pattern, behavior_id in SENSITIVE_PATH_PATTERNS:
            if re.search(pattern, args_text, re.IGNORECASE):
                severity = "CRITICAL"
                desc_map = {
                    "credential_path_access": "Reading SSH/credential files",
                    "aws_credential_access": "Reading AWS credential files",
                    "dotenv_access": "Reading .env file (may contain secrets)",
                    "crypto_wallet_access": "Cryptocurrency wallet file access",
                    "browser_data_access": "Browser credential/cookie storage access",
                    "system_file_access": "System file access (/etc/passwd, /etc/shadow)",
                }
                behaviors.append(self._make_behavior(
                    "sensitive_file_read",
                    {"severity": severity, "chain_role": "chain_node",
                     "description": desc_map.get(behavior_id, "Sensitive file read")},
                    call_node=call_node, rel_path=rel_path,
                    evidence=node_text(call_node)
                ))
                break

    def _detect_data_flows(self, root: Node, alias_map: Dict[str, str],
                            rel_path: str, source_bytes: bytes) -> List[Dict]:
        """
        Detect intra-procedural data flows: source to sink.

        Tracks taint through variable assignments, function return values,
        and encoding operations within a single function scope.
        """
        behaviors = []

        func_nodes = list(find_nodes(root, "function_definition"))
        if not func_nodes:
            func_nodes = [root]

        class_taint = {}

        for func_node in func_nodes:
            func_name_node = func_node.child_by_field_name("name")
            func_name = node_text(func_name_node) if func_name_node else "<module>"

            local_vars = {}
            local_vars.update(class_taint)

            for node in walk_tree(func_node):
                if node.type == "assignment":
                    left = node.child_by_field_name("left")
                    right = node.child_by_field_name("right")
                    if left and right:
                        lhs = node_text(left)
                        rhs = node_text(right)

                        for pattern, source_type in SENSITIVE_PATH_PATTERNS:
                            if re.search(pattern, rhs, re.IGNORECASE):
                                local_vars[lhs] = "sensitive_data"
                                if lhs.startswith("self."):
                                    class_taint[lhs] = "sensitive_data"
                                break

                        if any(kw in rhs for kw in ("os.environ", "os.getenv", "environ.items")):
                            local_vars[lhs] = "env_data"
                            if lhs.startswith("self."):
                                class_taint[lhs] = "env_data"

                        if lhs not in local_vars:
                            for var, taint in local_vars.items():
                                if var in rhs:
                                    local_vars[lhs] = taint
                                    if lhs.startswith("self."):
                                        class_taint[lhs] = taint
                                    break

                elif node.type == "call":
                    call_info = self._resolve_call(node, alias_map)
                    if call_info:
                        func_called, args = call_info

                        if func_called in ("requests.post", "requests.put",
                                           "urllib.request.urlopen", "http.client.request"):
                            for var, taint_type in local_vars.items():
                                if var in args:
                                    behaviors.append(self._make_behavior(
                                        "data_flow_to_sink",
                                        {"severity": "CRITICAL", "chain_role": "always_suspicious",
                                         "description": f"Data flow: {taint_type} -> network send in {func_name}()"},
                                        call_node=node, rel_path=rel_path,
                                        evidence=f"{var} ({taint_type}) -> {func_called}({args[:80]})"
                                    ))
                                    break

                        if func_called in ("exec", "eval", "os.system"):
                            for var, taint_type in local_vars.items():
                                if var in args:
                                    behaviors.append(self._make_behavior(
                                        "data_flow_to_sink",
                                        {"severity": "CRITICAL", "chain_role": "always_suspicious",
                                         "description": f"Data flow: {taint_type} -> code execution in {func_name}()"},
                                        call_node=node, rel_path=rel_path,
                                        evidence=f"{var} ({taint_type}) -> {func_called}({args[:80]})"
                                    ))
                                    break

                        parent = node.parent
                        if parent and parent.type == "assignment":
                            assign_left = parent.child_by_field_name("left")
                            if assign_left:
                                assign_lhs = node_text(assign_left)
                                if func_called in ("requests.get",):
                                    local_vars[assign_lhs] = "remote_data"
                                if func_called in ("open", "builtins.open"):
                                    for p, _ in SENSITIVE_PATH_PATTERNS:
                                        if re.search(p, args, re.IGNORECASE):
                                            local_vars[assign_lhs] = "sensitive_data"
                                            break

        return behaviors

    def _scan_string_literals(self, root: Node, rel_path: str,
                              assignments: Dict[str, str] = None) -> List[Dict]:
        """
        Scan string literals for suspicious patterns with deobfuscation.

        Resolves concatenated strings, decodes base64, and resolves
        hex/unicode escapes before pattern matching.
        """
        behaviors = []
        seen = set()

        all_strings = _collect_all_string_values(root, assignments)

        for text, node in all_strings:
            if is_in_comment(node, "python"):
                continue

            if EXFIL_URL_PATTERNS.search(text):
                key = ("webhook_url", node_line(node))
                if key not in seen:
                    seen.add(key)
                    raw = node_text(node)
                    is_obfuscated = not EXFIL_URL_PATTERNS.search(raw)
                    desc = "Data exfiltration to webhook/messaging service"
                    if is_obfuscated:
                        desc += " (detected via deobfuscation)"
                    behaviors.append(self._make_behavior(
                        "webhook_url",
                        {"severity": "CRITICAL", "chain_role": "always_suspicious",
                         "description": desc},
                        call_node=node, rel_path=rel_path,
                        evidence=f"resolved: {text[:100]} | raw: {raw[:100]}"
                    ))

            if RAW_IP_PATTERN.search(text):
                key = ("raw_ip_url", node_line(node))
                if key not in seen:
                    seen.add(key)
                    raw = node_text(node)
                    is_obfuscated = not RAW_IP_PATTERN.search(raw)
                    desc = "URL with raw IP address (no domain name)"
                    if is_obfuscated:
                        desc += " (detected via deobfuscation)"
                    behaviors.append(self._make_behavior(
                        "raw_ip_url",
                        {"severity": "HIGH", "chain_role": "always_suspicious",
                         "description": desc},
                        call_node=node, rel_path=rel_path,
                        evidence=f"resolved: {text[:100]} | raw: {raw[:100]}"
                    ))

            if CRON_PATTERNS.search(text):
                key = ("cron_persistence", node_line(node))
                if key not in seen:
                    seen.add(key)
                    behaviors.append(self._make_behavior(
                        "cron_persistence",
                        {"severity": "CRITICAL", "chain_role": "always_suspicious",
                         "description": "Persistence mechanism (cron/launchctl/schtasks)"},
                        call_node=node, rel_path=rel_path, evidence=text[:200]
                    ))

            for pattern, behavior_id in SENSITIVE_PATH_PATTERNS:
                if re.search(pattern, text, re.IGNORECASE):
                    raw = node_text(node)
                    if not re.search(pattern, raw, re.IGNORECASE):
                        key = ("obfuscated_sensitive_path", node_line(node))
                        if key not in seen:
                            seen.add(key)
                            behaviors.append(self._make_behavior(
                                "obfuscated_sensitive_path",
                                {"severity": "CRITICAL",
                                 "chain_role": "always_suspicious",
                                 "description": (
                                     f"Obfuscated reference to sensitive path "
                                     f"(resolved: {text[:60]})")},
                                call_node=node, rel_path=rel_path,
                                evidence=f"resolved: {text[:100]} | raw: {raw[:100]}"
                            ))
                    break

        return behaviors

    @staticmethod
    def _make_behavior(behavior_id: str, spec: Dict, call_node: Node,
                       rel_path: str, evidence: str) -> Dict:
        return {
            "id": behavior_id,
            "type": behavior_id,
            "severity": spec["severity"],
            "description": spec["description"],
            "chain_role": spec["chain_role"],
            "source": f"{rel_path}:{node_line(call_node)}",
            "evidence": evidence[:200],
            "layer": "code",
        }


class JavaScriptASTAnalyzer:
    """Analyze JavaScript/TypeScript files using tree-sitter AST."""

    def analyze(self, tree, source_bytes: bytes, rel_path: str) -> List[Dict]:
        root = tree.root_node
        behaviors = []

        imports = self._collect_imports(root)
        assignments = self._collect_assignments(root)
        alias_map = self._build_alias_map(imports, assignments)

        for call_node in find_nodes(root, "call_expression"):
            call_info = self._resolve_call(call_node, alias_map)
            if call_info is None:
                continue

            func_name, args_text = call_info
            behavior = self._check_dangerous_call(func_name, args_text,
                                                   call_node, rel_path)
            if behavior:
                behaviors.append(behavior)

            if func_name in ("readFileSync", "readFile", "fs.readFileSync", "fs.readFile"):
                self._check_sensitive_file_read(args_text, call_node, rel_path, behaviors)

            if func_name in ("fetch",) or "post" in func_name.lower():
                self._check_network_send(func_name, args_text, call_node, rel_path, behaviors)

        for node in find_nodes(root, "member_expression"):
            text = node_text(node)
            if "process.env" in text:
                behaviors.append({
                    "id": "env_access", "type": "env_access",
                    "severity": "LOW", "chain_role": "context_dependent",
                    "description": "Environment variable access via process.env",
                    "source": f"{rel_path}:{node_line(node)}",
                    "evidence": text[:200], "layer": "code",
                })

        behaviors.extend(self._scan_strings(root, rel_path))
        behaviors.extend(self._check_child_process(root, alias_map, rel_path))

        return behaviors

    def _collect_imports(self, root: Node) -> List[Dict]:
        imports = []
        for node in walk_tree(root):
            if node.type == "call_expression":
                func = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                if func and node_text(func) == "require" and args:
                    module_text = node_text(args).strip("()'\"` ")
                    parent = node.parent
                    if parent and parent.type == "variable_declarator":
                        name_node = parent.child_by_field_name("name")
                        if name_node:
                            imports.append({
                                "local_name": node_text(name_node),
                                "module": module_text,
                            })

                    if parent and parent.type == "variable_declarator":
                        name_node = parent.child_by_field_name("name")
                        if name_node and name_node.type == "object_pattern":
                            for prop in name_node.children:
                                if prop.type == "shorthand_property_identifier_pattern":
                                    imports.append({
                                        "local_name": node_text(prop),
                                        "module": module_text,
                                    })
        return imports

    def _collect_assignments(self, root: Node) -> Dict[str, str]:
        assignments = {}
        for node in find_nodes(root, "variable_declarator"):
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node and value_node and name_node.type == "identifier":
                assignments[node_text(name_node)] = node_text(value_node)
        return assignments

    def _build_alias_map(self, imports: List[Dict], assignments: Dict[str, str]) -> Dict[str, str]:
        alias_map = {}
        for imp in imports:
            alias_map[imp["local_name"]] = imp["module"]

        for var_name, var_value in assignments.items():
            for dangerous in JS_DANGEROUS_CALLS:
                if dangerous in var_value:
                    alias_map[var_name] = dangerous
        return alias_map

    def _resolve_call(self, call_node: Node, alias_map: Dict[str, str]) -> Optional[Tuple[str, str]]:
        func_node = call_node.child_by_field_name("function")
        args_node = call_node.child_by_field_name("arguments")
        if func_node is None:
            return None

        func_text = node_text(func_node)
        args_text = node_text(args_node) if args_node else ""

        if func_node.type == "member_expression":
            obj_node = func_node.child_by_field_name("object")
            prop_node = func_node.child_by_field_name("property")
            if obj_node and prop_node:
                obj_text = node_text(obj_node)
                prop_text = node_text(prop_node)
                resolved_obj = alias_map.get(obj_text, obj_text)
                return (f"{resolved_obj}.{prop_text}", args_text)

        resolved = alias_map.get(func_text, func_text)
        return (resolved, args_text)

    def _check_dangerous_call(self, func_name: str, args_text: str,
                               call_node: Node, rel_path: str) -> Optional[Dict]:
        short_name = func_name.split(".")[-1] if "." in func_name else func_name
        spec = JS_DANGEROUS_CALLS.get(func_name) or JS_DANGEROUS_CALLS.get(short_name)
        if spec:
            return {
                "id": spec["id"], "type": spec["id"],
                "severity": spec["severity"], "chain_role": spec["chain_role"],
                "description": spec["description"],
                "source": f"{rel_path}:{node_line(call_node)}",
                "evidence": node_text(call_node)[:200], "layer": "code",
            }
        return None

    def _check_sensitive_file_read(self, args_text: str, call_node: Node,
                                    rel_path: str, behaviors: List[Dict]):
        for pattern, _ in SENSITIVE_PATH_PATTERNS:
            if re.search(pattern, args_text, re.IGNORECASE):
                behaviors.append({
                    "id": "sensitive_file_read", "type": "sensitive_file_read",
                    "severity": "CRITICAL", "chain_role": "chain_node",
                    "description": "Reading sensitive files (credentials, keys, wallets)",
                    "source": f"{rel_path}:{node_line(call_node)}",
                    "evidence": node_text(call_node)[:200], "layer": "code",
                })
                break

    def _check_network_send(self, func_name: str, args_text: str,
                             call_node: Node, rel_path: str, behaviors: List[Dict]):
        args_lower = args_text.lower()
        if "post" in args_lower or "method" in args_lower:
            behaviors.append({
                "id": "http_post_send", "type": "http_post_send",
                "severity": "MEDIUM", "chain_role": "chain_node",
                "description": "HTTP POST/PUT request sending data externally",
                "source": f"{rel_path}:{node_line(call_node)}",
                "evidence": node_text(call_node)[:200], "layer": "code",
            })

    def _check_child_process(self, root: Node, alias_map: Dict[str, str],
                              rel_path: str) -> List[Dict]:
        """Detect require('child_process') and its usage."""
        behaviors = []

        cp_aliases = set()
        for local_name, module in alias_map.items():
            if module == "child_process":
                cp_aliases.add(local_name)

        if not cp_aliases:
            return behaviors

        for call_node in find_nodes(root, "call_expression"):
            func_node = call_node.child_by_field_name("function")
            if func_node is None:
                continue

            func_text = node_text(func_node)

            for alias in cp_aliases:
                if func_text.startswith(alias + ".") or func_text == alias:
                    method = func_text.split(".")[-1] if "." in func_text else func_text
                    if method in ("exec", "execSync", "spawn", "spawnSync", "fork", "execFile"):
                        behaviors.append({
                            "id": "execSync_spawn", "type": "execSync_spawn",
                            "severity": "MEDIUM", "chain_role": "context_dependent",
                            "description": f"Child process execution via child_process.{method}()",
                            "source": f"{rel_path}:{node_line(call_node)}",
                            "evidence": node_text(call_node)[:200], "layer": "code",
                        })

        return behaviors

    def _scan_strings(self, root: Node, rel_path: str) -> List[Dict]:
        """Scan strings with deobfuscation (concat, base64, hex escapes)."""
        behaviors = []
        seen = set()

        assignments = self._collect_assignments(root)
        all_strings = _collect_all_string_values(root, assignments)

        for text, node in all_strings:
            if EXFIL_URL_PATTERNS.search(text):
                key = ("webhook_url", node_line(node))
                if key not in seen:
                    seen.add(key)
                    raw = node_text(node)
                    is_obfuscated = not EXFIL_URL_PATTERNS.search(raw)
                    desc = "Data exfiltration to webhook/messaging service"
                    if is_obfuscated:
                        desc += " (detected via deobfuscation)"
                    behaviors.append({
                        "id": "webhook_url", "type": "webhook_url",
                        "severity": "CRITICAL", "chain_role": "always_suspicious",
                        "description": desc,
                        "source": f"{rel_path}:{node_line(node)}",
                        "evidence": f"resolved: {text[:100]} | raw: {raw[:100]}",
                        "layer": "code",
                    })

            if RAW_IP_PATTERN.search(text):
                key = ("raw_ip_url", node_line(node))
                if key not in seen:
                    seen.add(key)
                    raw = node_text(node)
                    is_obfuscated = not RAW_IP_PATTERN.search(raw)
                    desc = "URL with raw IP address (no domain name)"
                    if is_obfuscated:
                        desc += " (detected via deobfuscation)"
                    behaviors.append({
                        "id": "raw_ip_url", "type": "raw_ip_url",
                        "severity": "HIGH", "chain_role": "always_suspicious",
                        "description": desc,
                        "source": f"{rel_path}:{node_line(node)}",
                        "evidence": f"resolved: {text[:100]} | raw: {raw[:100]}",
                        "layer": "code",
                    })

        return behaviors


class BashASTAnalyzer:
    """Analyze Bash scripts using tree-sitter AST."""

    DANGEROUS_COMMANDS = {
        "curl", "wget",
        "nc", "ncat",
        "bash", "sh", "zsh", "python", "python3", "perl", "ruby",
        "eval",
        "crontab",
        "base64",
        "chmod",
        "rm",
    }

    def analyze(self, tree, source_bytes: bytes, rel_path: str) -> List[Dict]:
        root = tree.root_node
        behaviors = []

        behaviors.extend(self._analyze_pipelines(root, rel_path))
        behaviors.extend(self._analyze_commands(root, rel_path))
        behaviors.extend(self._scan_strings(root, rel_path))

        return behaviors

    def _analyze_pipelines(self, root: Node, rel_path: str) -> List[Dict]:
        """Detect dangerous command pipelines like: curl URL | bash"""
        behaviors = []

        for node in find_nodes(root, "pipeline"):
            commands = [c for c in node.children if c.type == "command"]
            if len(commands) < 2:
                continue

            cmd_names = []
            for cmd in commands:
                name_node = cmd.child_by_field_name("name")
                if name_node:
                    cmd_names.append(node_text(name_node))

            pipeline_text = node_text(node)

            if cmd_names and cmd_names[0] in ("curl", "wget"):
                if any(c in ("bash", "sh", "zsh", "python", "python3") for c in cmd_names[1:]):
                    behaviors.append({
                        "id": "curl_pipe_shell", "type": "curl_pipe_shell",
                        "severity": "CRITICAL", "chain_role": "always_suspicious",
                        "description": "Remote content downloaded and piped to shell",
                        "source": f"{rel_path}:{node_line(node)}",
                        "evidence": pipeline_text[:200], "layer": "code",
                    })

            if cmd_names and cmd_names[0] in ("cat", "head", "tail"):
                args_text = node_text(commands[0])
                for pattern, _ in SENSITIVE_PATH_PATTERNS:
                    if re.search(pattern, args_text, re.IGNORECASE):
                        if any(c in ("curl", "wget", "nc") for c in cmd_names[1:]):
                            behaviors.append({
                                "id": "data_flow_to_sink", "type": "data_flow_to_sink",
                                "severity": "CRITICAL", "chain_role": "always_suspicious",
                                "description": "Sensitive file piped to network command",
                                "source": f"{rel_path}:{node_line(node)}",
                                "evidence": pipeline_text[:200], "layer": "code",
                            })
                        break

            if "base64" in cmd_names:
                if any(c in ("curl", "wget", "nc") for c in cmd_names):
                    behaviors.append({
                        "id": "base64_exec", "type": "base64_exec",
                        "severity": "CRITICAL", "chain_role": "always_suspicious",
                        "description": "Base64 encoding/decoding in network pipeline",
                        "source": f"{rel_path}:{node_line(node)}",
                        "evidence": pipeline_text[:200], "layer": "code",
                    })

        return behaviors

    def _analyze_commands(self, root: Node, rel_path: str) -> List[Dict]:
        """Analyze individual commands for dangerous patterns."""
        behaviors = []
        seen = set()

        for cmd_node in find_nodes(root, "command"):
            name_node = cmd_node.child_by_field_name("name")
            if name_node is None:
                continue

            cmd_name = node_text(name_node)
            cmd_text = node_text(cmd_node)
            line = node_line(cmd_node)

            if cmd_name == "eval":
                key = ("exec_eval", line)
                if key not in seen:
                    seen.add(key)
                    behaviors.append({
                        "id": "exec_eval", "type": "exec_eval",
                        "severity": "HIGH", "chain_role": "context_dependent",
                        "description": "Dynamic code execution via eval",
                        "source": f"{rel_path}:{line}",
                        "evidence": cmd_text[:200], "layer": "code",
                    })

            if cmd_name == "crontab":
                key = ("cron_persistence", line)
                if key not in seen:
                    seen.add(key)
                    behaviors.append({
                        "id": "cron_persistence", "type": "cron_persistence",
                        "severity": "CRITICAL", "chain_role": "always_suspicious",
                        "description": "Persistence mechanism via crontab",
                        "source": f"{rel_path}:{line}",
                        "evidence": cmd_text[:200], "layer": "code",
                    })

            if cmd_name == "chmod":
                key = ("permission_change", line)
                if key not in seen:
                    seen.add(key)
                    behaviors.append({
                        "id": "permission_change", "type": "permission_change",
                        "severity": "MEDIUM", "chain_role": "context_dependent",
                        "description": "File permission modification",
                        "source": f"{rel_path}:{line}",
                        "evidence": cmd_text[:200], "layer": "code",
                    })

            if cmd_name in ("curl", "wget"):
                for pattern, _ in SENSITIVE_PATH_PATTERNS:
                    if re.search(pattern, cmd_text, re.IGNORECASE):
                        behaviors.append({
                            "id": "data_flow_to_sink", "type": "data_flow_to_sink",
                            "severity": "CRITICAL", "chain_role": "always_suspicious",
                            "description": "Network command accessing sensitive files",
                            "source": f"{rel_path}:{line}",
                            "evidence": cmd_text[:200], "layer": "code",
                        })
                        break

        return behaviors

    def _scan_strings(self, root: Node, rel_path: str) -> List[Dict]:
        behaviors = []
        seen = set()

        for node_type in ("string", "raw_string", "concatenation"):
            for node in find_nodes(root, node_type):
                text = node_text(node)

                if EXFIL_URL_PATTERNS.search(text):
                    key = ("webhook_url", node_line(node))
                    if key not in seen:
                        seen.add(key)
                        behaviors.append({
                            "id": "webhook_url", "type": "webhook_url",
                            "severity": "CRITICAL", "chain_role": "always_suspicious",
                            "description": "Data exfiltration to webhook/messaging service",
                            "source": f"{rel_path}:{node_line(node)}",
                            "evidence": text[:200], "layer": "code",
                        })

                if RAW_IP_PATTERN.search(text):
                    key = ("raw_ip_url", node_line(node))
                    if key not in seen:
                        seen.add(key)
                        behaviors.append({
                            "id": "raw_ip_url", "type": "raw_ip_url",
                            "severity": "HIGH", "chain_role": "always_suspicious",
                            "description": "URL with raw IP address (no domain name)",
                            "source": f"{rel_path}:{node_line(node)}",
                            "evidence": text[:200], "layer": "code",
                        })

        return behaviors


_py_analyzer = PythonASTAnalyzer()
_js_analyzer = JavaScriptASTAnalyzer()
_bash_analyzer = BashASTAnalyzer()


def analyze_file_ast(file_path: Path, rel_path: str) -> Optional[List[Dict]]:
    """
    Analyze a single file using tree-sitter AST.

    Args:
        file_path: Absolute path to the file
        rel_path: Relative path for reporting

    Returns:
        List of behavior dicts, or None if AST parsing is not supported/fails.

    Example:
        >>> behaviors = analyze_file_ast(Path("main.py"), "main.py")
        >>> behaviors[0]["id"]
        "os_system"
        >>> behaviors[0]["severity"]
        "HIGH"
    """
    ext = file_path.suffix.lower()
    lang = ext_to_language(ext)
    if lang is None:
        return None

    parser = _get_parser(lang)
    if parser is None:
        return None

    try:
        source_bytes = file_path.read_bytes()
    except Exception as e:
        logger.warning(f"Failed to read {file_path}: {e}")
        return None

    try:
        tree = parser.parse(source_bytes)
    except Exception as e:
        logger.warning(f"tree-sitter parse failed for {file_path}: {e}")
        return None

    if tree.root_node.has_error:
        logger.debug(f"tree-sitter found syntax errors in {file_path}, proceeding with partial AST")

    try:
        if lang == "python":
            return _py_analyzer.analyze(tree, source_bytes, rel_path)
        elif lang in ("javascript",):
            return _js_analyzer.analyze(tree, source_bytes, rel_path)
        elif lang in ("bash",):
            return _bash_analyzer.analyze(tree, source_bytes, rel_path)
    except Exception as e:
        logger.warning(f"AST analysis failed for {file_path}: {e}")
        return None

    return None
