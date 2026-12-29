"""AST/Tree-sitter multi-language code unit extraction and Python import context resolution."""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

DEFAULT_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    "bin",
    "obj",
    "target",
    ".mypy_cache",
    ".pytest_cache",
}

SUPPORTED_CODE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".cs": "csharp",
    ".java": "java",
    ".go": "go",
}

_TS_PARSERS: dict[str, Any] = {}
_TS_LOAD_FAILED: set[str] = set()

_CONTAINER_NODE_TYPES = {
    "class_declaration",
    "class_expression",
    "abstract_class_declaration",
    "struct_declaration",
    "record_declaration",
    "interface_declaration",
    "namespace_declaration",
    "file_scoped_namespace_declaration",
}

_FUNCTION_NODE_TYPES: dict[str, set[str]] = {
    "typescript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "tsx": {"function_declaration", "generator_function_declaration", "method_definition"},
    "javascript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "csharp": {"method_declaration", "constructor_declaration"},
    "java": {"method_declaration", "constructor_declaration"},
    "go": {"function_declaration", "method_declaration"},
}

_IMPORT_NODE_TYPES = {
    "import_statement",
    "import_declaration",
    "using_directive",
    "package_clause",
}


@dataclass(frozen=True)
class ExtractedUnit:
    """Represents a logical function/method code unit extracted via AST or Tree-sitter."""

    name: str
    line: int
    end_line: int
    code: str
    language: str = "python"


def detect_language(path: Path) -> Optional[str]:
    """Return the normalized language key for a source file path, or None if unsupported."""
    return SUPPORTED_CODE_EXTENSIONS.get(path.suffix.lower())


def prompt_language_name(lang: str) -> str:
    """Map internal parser language name to prompt language name."""
    return "typescript" if lang == "tsx" else lang


def get_tree_sitter_parser(lang: str) -> Any:
    """Lazily initialize and cache a Tree-sitter parser for ``lang``."""
    if lang in _TS_PARSERS:
        return _TS_PARSERS[lang]
    if lang in _TS_LOAD_FAILED:
        return None
    try:
        from tree_sitter import Parser
        import tree_sitter_language_pack as tslp

        ts_lang = tslp.get_language(lang)
        if ts_lang is None:
            _TS_LOAD_FAILED.add(lang)
            return None
        parser = Parser()
        parser.language = ts_lang
        _TS_PARSERS[lang] = parser
        return parser
    except Exception:
        _TS_LOAD_FAILED.add(lang)
        return None


def tree_sitter_available() -> bool:
    """Return True if Tree-sitter and tree-sitter-language-pack are available."""
    return get_tree_sitter_parser("typescript") is not None


def _node_start_line(node: ast.AST) -> int:
    decorators = getattr(node, "decorator_list", [])
    return min([node.lineno] + [d.lineno for d in decorators])


def _segment(lines: list[str], node: ast.AST) -> tuple[int, int, str]:
    start = _node_start_line(node)
    end = getattr(node, "end_lineno", None) or node.lineno
    snippet = textwrap.dedent("\n".join(lines[start - 1 : end]))
    return start, end, snippet


def extract_units(code: str) -> tuple[str, list[ExtractedUnit]]:
    """Extract module imports and function/method AST units from Python source.

    Class-level loose fields/headers (e.g., NamedTuple annotations or class
    attributes) are omitted so they are not emitted as ``<nivel superior>``.
    Top-level loose statements outside classes are grouped under ``<nivel superior>``.
    """
    tree = ast.parse(code)
    lines = code.splitlines()

    imports = "\n".join(
        _segment(lines, n)[2]
        for n in tree.body
        if isinstance(n, (ast.Import, ast.ImportFrom))
    )
    units: list[ExtractedUnit] = []

    def walk_body(body: list[ast.stmt], prefix: str, in_class: bool = False) -> None:
        loose: list[tuple[int, int, str]] = []
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start, end, text = _segment(lines, node)
                units.append(
                    ExtractedUnit(
                        name=prefix + node.name,
                        line=start,
                        end_line=end,
                        code=text,
                        language="python",
                    )
                )
            elif isinstance(node, ast.ClassDef):
                walk_body(node.body, f"{prefix}{node.name}.", in_class=True)
            elif isinstance(node, ast.AnnAssign) and node.value is None:
                continue
            elif not isinstance(node, (ast.Import, ast.ImportFrom)):
                if not in_class:
                    loose.append(_segment(lines, node))

        if loose and not in_class:
            units.append(
                ExtractedUnit(
                    name=f"{prefix}<nivel superior>",
                    line=loose[0][0],
                    end_line=loose[-1][1],
                    code="\n".join(text for _, _, text in loose),
                    language="python",
                )
            )

    walk_body(tree.body, "", in_class=False)
    return imports, units


def _ts_node_text(source_bytes: bytes, node: Any) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _ts_child_name(source_bytes: bytes, node: Any) -> str:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _ts_node_text(source_bytes, name_node).strip()
    for child in node.children:
        if child.type in {"identifier", "property_identifier", "type_identifier", "field_identifier"}:
            return _ts_node_text(source_bytes, child).strip()
    return "<anonymous>"


def _ts_go_receiver_name(source_bytes: bytes, node: Any) -> str:
    recv = node.child_by_field_name("receiver")
    if recv is None:
        return ""
    for child in recv.children:
        if child.type == "parameter_declaration":
            type_node = child.child_by_field_name("type")
            if type_node is not None:
                raw = _ts_node_text(source_bytes, type_node).lstrip("*").strip()
                if raw:
                    return f"{raw}."
    return ""


def _ts_slice_lines(lines: list[str], start_node: Any, end_node: Any) -> tuple[int, int, str]:
    start = start_node.start_point.row + 1
    end = end_node.end_point.row + 1
    snippet = textwrap.dedent("\n".join(lines[start - 1 : end]))
    return start, end, snippet


def _extract_tree_sitter_units(code: str, lang: str) -> tuple[str, list[ExtractedUnit]]:
    parser = get_tree_sitter_parser(lang)
    if parser is None:
        raise RuntimeError(
            f"Tree-sitter parser no disponible para '{lang}'. "
            "Instala 'tree-sitter' y 'tree-sitter-language-pack'."
        )

    source_bytes = code.encode("utf-8", errors="ignore")
    tree = parser.parse(source_bytes)
    lines = code.splitlines()
    fn_types = _FUNCTION_NODE_TYPES.get(lang, set())
    display_lang = prompt_language_name(lang)

    imports_list: list[str] = []
    units: list[ExtractedUnit] = []

    def walk(node: Any, prefix: str = "", export_parent: Any = None) -> None:
        ntype = node.type

        if ntype in _IMPORT_NODE_TYPES:
            imports_list.append(_ts_node_text(source_bytes, node).strip())
            return

        if ntype == "export_statement":
            for child in node.named_children:
                walk(child, prefix=prefix, export_parent=node)
            return

        if ntype in fn_types:
            span_node = export_parent if export_parent is not None else node
            name = _ts_child_name(source_bytes, node)
            if lang == "go" and ntype == "method_declaration":
                recv_prefix = _ts_go_receiver_name(source_bytes, node)
                full_name = f"{prefix}{recv_prefix}{name}"
            else:
                full_name = f"{prefix}{name}"
            start, end, snippet = _ts_slice_lines(lines, span_node, span_node)
            if snippet.strip():
                units.append(
                    ExtractedUnit(
                        name=full_name,
                        line=start,
                        end_line=end,
                        code=snippet,
                        language=display_lang,
                    )
                )
            return

        if lang in {"typescript", "tsx", "javascript"} and ntype in {
            "lexical_declaration",
            "variable_declaration",
        }:
            found_fn_decl = False
            for child in node.named_children:
                if child.type == "variable_declarator":
                    val = child.child_by_field_name("value")
                    if val is not None and val.type in {"arrow_function", "function_expression", "function"}:
                        found_fn_decl = True
                        span_node = export_parent if export_parent is not None else node
                        name = _ts_child_name(source_bytes, child)
                        start, end, snippet = _ts_slice_lines(lines, span_node, span_node)
                        if snippet.strip():
                            units.append(
                                ExtractedUnit(
                                    name=f"{prefix}{name}",
                                    line=start,
                                    end_line=end,
                                    code=snippet,
                                    language=display_lang,
                                )
                            )
            if found_fn_decl:
                return

        if ntype in _CONTAINER_NODE_TYPES:
            container_name = _ts_child_name(source_bytes, node)
            next_prefix = f"{prefix}{container_name}." if container_name != "<anonymous>" else prefix
            for child in node.named_children:
                walk(child, prefix=next_prefix, export_parent=None)
            return

        for child in node.named_children:
            walk(child, prefix=prefix, export_parent=None)

    walk(tree.root_node, prefix="", export_parent=None)
    return "\n".join(imports_list), units


def extract_units_for_language(code: str, lang: str) -> tuple[str, list[ExtractedUnit]]:
    """Extract imports and function/method units for any supported language."""
    if lang == "python":
        return extract_units(code)
    return _extract_tree_sitter_units(code, lang)


def filter_units_by_lines(
    units: list[ExtractedUnit], changed_lines: Optional[set[int]]
) -> list[ExtractedUnit]:
    """Return only units overlapping ``changed_lines`` when provided."""
    if changed_lines is None:
        return units
    if not changed_lines:
        return []
    selected: list[ExtractedUnit] = []
    for unit in units:
        if any(unit.line <= ln <= unit.end_line for ln in changed_lines):
            selected.append(unit)
    return selected


def iter_source_files(
    target: Path,
    only: Optional[Iterable[str]] = None,
    ignored_dirs: Optional[set[str]] = None,
    extensions: Optional[set[str]] = None,
) -> list[Path]:
    """Return sorted supported source files under ``target`` (Python, TS/JS, C#, Java, Go)."""
    ignored = ignored_dirs if ignored_dirs is not None else DEFAULT_IGNORED_DIRS
    only_filters = [s for s in (only or []) if s]
    allowed_exts = extensions if extensions is not None else set(SUPPORTED_CODE_EXTENSIONS)

    if target.is_file():
        files = [target] if target.suffix.lower() in allowed_exts else []
    elif target.is_dir():
        files = sorted(
            p
            for p in target.rglob("*")
            if p.is_file()
            and p.suffix.lower() in allowed_exts
            and not any(part in ignored for part in p.parts)
        )
    else:
        return []

    if only_filters:
        files = [f for f in files if any(k in f.as_posix() for k in only_filters)]
    return files


def iter_python_files(
    target: Path,
    only: Optional[Iterable[str]] = None,
    ignored_dirs: Optional[set[str]] = None,
) -> list[Path]:
    """Return sorted Python files under ``target`` (supports single file or directory)."""
    return iter_source_files(
        target,
        only=only,
        ignored_dirs=ignored_dirs,
        extensions={".py"},
    )


def _find_module(parts: list[str], base: Path) -> Optional[Path]:
    target = base.joinpath(*parts)
    candidates = [target.with_suffix(".py") if parts else None, target / "__init__.py"]
    for candidate in candidates:
        if candidate and candidate.is_file():
            return candidate
    return None


def build_import_map(
    tree: ast.AST, current_file: Path, root_dir: Path
) -> dict[str, tuple[Path, Optional[str]]]:
    """Map imported local symbols/modules to workspace Python files."""
    import_map: dict[str, tuple[Path, Optional[str]]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            base = root_dir
            if node.level:
                parents = current_file.parents
                idx = min(node.level - 1, len(parents) - 1)
                base = parents[idx]
            parts = node.module.split(".") if node.module else []
            for alias in node.names:
                name = alias.asname or alias.name
                submodule = _find_module(parts + [alias.name], base)
                if submodule:
                    import_map[name] = (submodule, None)
                else:
                    module = _find_module(parts, base)
                    if module:
                        import_map[name] = (module, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                module = _find_module(alias.name.split("."), root_dir)
                if module:
                    import_map[alias.asname or alias.name] = (module, None)
    return import_map


def _extract_symbol_definition(
    module: Path, symbol: str, attributes: set[str]
) -> Optional[str]:
    text = module.read_text(encoding="utf-8-sig", errors="ignore")
    lines = text.splitlines()

    def slice_lines(start: int, end: int) -> str:
        return "\n".join(lines[start - 1 : end])

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == symbol:
            return slice_lines(_node_start_line(node), node.end_lineno or node.lineno)
        if isinstance(node, ast.ClassDef) and node.name == symbol:
            methods = [
                slice_lines(_node_start_line(m), m.end_lineno or m.lineno)
                for m in node.body
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in attributes
            ]
            if not methods:
                return None
            header = slice_lines(_node_start_line(node), node.lineno)
            return header + "\n" + "\n\n".join(methods)
    return None


def resolve_imported_context(
    unit_code: str,
    import_map: dict[str, tuple[Path, Optional[str]]],
    root_dir: Path,
    max_context_chars: int = 4000,
) -> tuple[str, list[str]]:
    """Resolve definitions of locally imported functions/classes called in ``unit_code``."""
    try:
        tree = ast.parse(unit_code)
    except SyntaxError:
        return "", []

    calls = [n.func for n in ast.walk(tree) if isinstance(n, ast.Call)]
    names = {f.id for f in calls if isinstance(f, ast.Name)}
    attr_calls = [f for f in calls if isinstance(f, ast.Attribute)]
    names |= {a.value.id for a in attr_calls if isinstance(a.value, ast.Name)}
    attributes = {a.attr for a in attr_calls}

    requests_list: list[tuple[Path, str]] = []
    for name, (module, symbol) in import_map.items():
        if name not in names:
            continue
        if symbol:
            requests_list.append((module, symbol))
        else:
            requests_list.extend(
                (module, a.attr)
                for a in attr_calls
                if isinstance(a.value, ast.Name) and a.value.id == name
            )

    blocks: list[str] = []
    used: list[str] = []
    total_chars = 0
    for module, symbol in dict.fromkeys(requests_list):
        code = _extract_symbol_definition(module, symbol, attributes)
        if not code:
            continue
        try:
            rel_path = module.relative_to(root_dir).as_posix()
        except ValueError:
            rel_path = module.as_posix()
        block = f"# {rel_path}\n{code}"
        if total_chars + len(block) > max_context_chars:
            used.append(f"{rel_path}:{symbol} (omitido)")
            continue
        blocks.append(block)
        used.append(f"{rel_path}:{symbol}")
        total_chars += len(block)

    return "\n\n".join(blocks), used
