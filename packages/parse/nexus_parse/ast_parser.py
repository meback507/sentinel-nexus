"""Language-aware AST parser, normalizer, and function chunker.

Uses Python's built-in `ast` for Python, optional `tree-sitter` if installed,
and a deterministic structural tokenizer/chunker for JS/TS/Java/Go/C/C++.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field


@dataclass
class FunctionChunk:
    file_path: str
    symbol: str
    line_start: int
    line_end: int
    language: str
    code: str
    normalized_tokens: list[str] = field(default_factory=list)
    ast_hash: str = ""
    call_names: list[str] = field(default_factory=list)


_CALL_KEEP = {
    "execute",
    "executemany",
    "raw",
    "query",
    "cursor",
    "system",
    "popen",
    "eval",
    "exec",
    "loads",
    "load",
    "open",
    "readFile",
    "readFileSync",
    "innerHTML",
    "outerHTML",
    "get",
    "post",
    "request",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "strcpy",
    "sprintf",
    "gets",
    "strcat",
    "snprintf",
    "md5",
    "sha1",
    "createHash",
    "sanitize",
    "escape",
}

_KEYWORDS = {
    "def",
    "class",
    "return",
    "if",
    "elif",
    "else",
    "for",
    "while",
    "try",
    "except",
    "with",
    "as",
    "import",
    "from",
    "async",
    "await",
    "function",
    "const",
    "let",
    "var",
    "new",
    "public",
    "private",
    "protected",
    "static",
    "void",
    "int",
    "char",
    "float",
    "double",
    "func",
    "package",
    "throw",
    "throws",
}


class _PythonAstNormalizer(ast.NodeVisitor):
    def __init__(self) -> None:
        self.tokens: list[str] = []
        self.calls: list[str] = []

    def generic_visit(self, node: ast.AST) -> None:
        self.tokens.append(type(node).__name__)
        super().generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        self.tokens.append("ID")

    def visit_arg(self, node: ast.arg) -> None:
        self.tokens.append("ARG")

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            self.tokens.append("LIT_STR")
        elif isinstance(node.value, (int, float)):
            self.tokens.append("LIT_NUM")
        else:
            self.tokens.append("LIT")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.visit(node.value)
        if node.attr in _CALL_KEEP:
            self.tokens.append(f"ATTR:{node.attr}")
            self.calls.append(node.attr)
        else:
            self.tokens.append("ATTR:ID")

    def visit_Call(self, node: ast.Call) -> None:
        self.tokens.append("Call")
        if isinstance(node.func, ast.Name):
            if node.func.id in _CALL_KEEP:
                self.tokens.append(f"CALL:{node.func.id}")
                self.calls.append(node.func.id)
            else:
                self.tokens.append("CALL:ID")
        elif isinstance(node.func, ast.Attribute):
            if node.func.attr in _CALL_KEEP:
                self.calls.append(node.func.attr)
            self.visit(node.func)
        else:
            self.visit(node.func)
        for arg in node.args:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw.value)


_TOKEN_RE = re.compile(
    r"""
    (?P<STR>'[^'\\]*(?:\\.[^'\\]*)*'|"[^"\\]*(?:\\.[^"\\]*)*"|`[^`\\]*(?:\\.[^`\\]*)*`)
    |(?P<NUM>\b\d+(?:\.\d+)?\b)
    |(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<OP>==|!=|<=|>=|=>|->|\+=|-=|\*=|/=|[+\-*/%=<>!&|^~]+|[(){}\[\].,:;])
    """,
    re.VERBOSE,
)


def _strip_comments(code: str, language: str) -> str:
    if language in {"python", "shell", "ruby", "yaml"}:
        lines = []
        for ln in code.splitlines():
            # Strip trailing # comments outside obvious quotes cleanly enough for normalization
            stripped = re.sub(r"(?<!['\"])\s+#.*$", "", ln)
            if stripped.lstrip().startswith("#"):
                continue
            lines.append(stripped)
        return "\n".join(lines)
    # C-style comments
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", code)
    no_line = re.sub(r"//.*$", "", no_block, flags=re.MULTILINE)
    return no_line


def tree_sitter_ast_available() -> bool:
    """Return True if optional `tree_sitter` native parser package is installed."""
    try:
        import tree_sitter  # noqa: F401
        return True
    except ImportError:
        return False


def _normalize_tree_sitter_tokens(code: str, language: str) -> tuple[list[str], list[str]] | None:
    """Attempt native Tree-sitter tokenization when tree_sitter + language bindings are installed."""
    try:
        import importlib
        import tree_sitter  # type: ignore[import-not-found]

        lang_mod_map = {
            "javascript": "tree_sitter_javascript",
            "typescript": "tree_sitter_typescript",
            "java": "tree_sitter_java",
            "go": "tree_sitter_go",
            "c": "tree_sitter_c",
            "cpp": "tree_sitter_cpp",
        }
        mod_name = lang_mod_map.get(language)
        if not mod_name:
            return None
        mod = importlib.import_module(mod_name)
        lang_ptr = mod.language() if hasattr(mod, "language") else None
        if lang_ptr is None:
            return None
        parser = tree_sitter.Parser(tree_sitter.Language(lang_ptr))
        tree = parser.parse(code.encode("utf-8", errors="ignore"))
        tokens: list[str] = []
        calls: list[str] = []
        stack = [tree.root_node]
        while stack:
            cur = stack.pop()
            if cur.type in {"identifier", "property_identifier"}:
                txt = code.encode("utf-8", errors="ignore")[cur.start_byte:cur.end_byte].decode("utf-8", errors="ignore")
                if txt in _CALL_KEEP:
                    tokens.append(f"CALL:{txt}")
                    calls.append(txt)
                else:
                    tokens.append("ID")
            elif cur.type in {"string", "string_literal", "number", "integer"}:
                tokens.append("LIT")
            else:
                tokens.append(cur.type)
            for ch in reversed(cur.children):
                stack.append(ch)
        return tokens, list(dict.fromkeys(calls))
    except Exception:
        return None


def normalize_ast_tokens(code: str, language: str = "python") -> tuple[list[str], list[str]]:
    """Normalizes source code into AST/syntactic tokens with identifiers -> ID and literals -> LIT."""
    if language == "python":
        try:
            tree = ast.parse(code)
            visitor = _PythonAstNormalizer()
            visitor.visit(tree)
            return visitor.tokens, list(dict.fromkeys(visitor.calls))
        except SyntaxError:
            pass
    else:
        ts_res = _normalize_tree_sitter_tokens(code, language)
        if ts_res is not None:
            return ts_res

    cleaned = _strip_comments(code, language)
    tokens: list[str] = []
    calls: list[str] = []
    for m in _TOKEN_RE.finditer(cleaned):
        kind = m.lastgroup
        val = m.group(0)
        if kind == "STR":
            tokens.append("LIT_STR")
        elif kind == "NUM":
            tokens.append("LIT_NUM")
        elif kind == "IDENT":
            if val in _KEYWORDS:
                tokens.append(f"KW:{val}")
            elif val in _CALL_KEEP:
                tokens.append(f"CALL:{val}")
                calls.append(val)
            else:
                tokens.append("ID")
        elif kind == "OP":
            tokens.append(val)
    return tokens, list(dict.fromkeys(calls))


def normalized_statement_hash(code: str, line_start: int, line_end: int, language: str = "python") -> str:
    """Computes a reformat-invariant normalized AST hash of the enclosing statement/block."""
    lines = code.splitlines()
    if language == "python":
        try:
            tree = ast.parse(code)
            best_node: ast.AST | None = None
            best_span = 10**9
            for node in ast.walk(tree):
                if isinstance(node, ast.stmt) and hasattr(node, "lineno"):
                    n_start = getattr(node, "lineno", 1)
                    n_end = getattr(node, "end_lineno", n_start) or n_start
                    if n_start <= line_start <= n_end:
                        span = n_end - n_start
                        # Prefer the tightest non-trivial statement (or enclosing function if module-level)
                        if span <= best_span and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            best_node = node
                            best_span = span
            if best_node is not None:
                visitor = _PythonAstNormalizer()
                visitor.visit(best_node)
                joined = " ".join(visitor.tokens)
                return hashlib.sha256(joined.encode("utf-8")).hexdigest()
        except SyntaxError:
            pass

    idx0 = max(0, line_start - 1)
    idx1 = min(len(lines), max(line_end, line_start))
    stmt_text = "\n".join(lines[idx0:idx1]) if lines else code
    tokens, _ = normalize_ast_tokens(stmt_text, language)
    joined = " ".join(tokens)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def chunk_functions(code: str, file_path: str, language: str = "python") -> list[FunctionChunk]:
    """Splits a source file into FunctionChunk objects with normalized tokens & AST hashes."""
    lines = code.splitlines()
    chunks: list[FunctionChunk] = []

    if language == "python":
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    l_start = node.lineno
                    l_end = node.end_lineno or l_start
                    snippet = "\n".join(lines[max(0, l_start - 1):l_end])
                    tokens, calls = normalize_ast_tokens(snippet, "python")
                    ast_h = hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:24]
                    chunks.append(
                        FunctionChunk(
                            file_path=file_path,
                            symbol=node.name,
                            line_start=l_start,
                            line_end=l_end,
                            language="python",
                            code=snippet,
                            normalized_tokens=tokens,
                            ast_hash=ast_h,
                            call_names=calls,
                        )
                    )
            if chunks:
                return sorted(chunks, key=lambda c: c.line_start)
        except SyntaxError:
            pass

    # Brace-based / fallback function extraction for JS/TS/Java/Go/C/C++
    fn_pat = re.compile(
        r"^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_]\w*)|"
        r"(?:public|private|protected|static|func)\s+(?:[A-Za-z0-9_<>\[\]\*]+\s+)?([A-Za-z_]\w*)\s*\(|"
        r"([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)"
    )
    i = 0
    while i < len(lines):
        m = fn_pat.match(lines[i])
        if m:
            sym = next((g for g in m.groups() if g), f"fn_{i+1}")
            start = i + 1
            brace_depth = 0
            saw_brace = False
            end = start
            for j in range(i, min(len(lines), i + 250)):
                brace_depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    saw_brace = True
                end = j + 1
                if saw_brace and brace_depth <= 0:
                    break
            snippet = "\n".join(lines[i:end])
            tokens, calls = normalize_ast_tokens(snippet, language)
            ast_h = hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:24]
            chunks.append(
                FunctionChunk(
                    file_path=file_path,
                    symbol=sym,
                    line_start=start,
                    line_end=end,
                    language=language,
                    code=snippet,
                    normalized_tokens=tokens,
                    ast_hash=ast_h,
                    call_names=calls,
                )
            )
            i = max(i + 1, end)
            continue
        i += 1

    if not chunks and code.strip():
        tokens, calls = normalize_ast_tokens(code, language)
        ast_h = hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:24]
        chunks.append(
            FunctionChunk(
                file_path=file_path,
                symbol="<module>",
                line_start=1,
                line_end=max(1, len(lines)),
                language=language,
                code=code,
                normalized_tokens=tokens,
                ast_hash=ast_h,
                call_names=calls,
            )
        )
    return chunks
