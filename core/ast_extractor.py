"""AST-based Python unit extraction and optional imported context resolution."""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

DEFAULT_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
}


@dataclass(frozen=True)
class ExtractedUnit:
    """Represents a logical Python code unit extracted via AST."""

    name: str
    line: int
    end_line: int
    code: str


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
                )
            )

    walk_body(tree.body, "", in_class=False)
    return imports, units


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


def iter_python_files(
    target: Path,
    only: Optional[Iterable[str]] = None,
    ignored_dirs: Optional[set[str]] = None,
) -> list[Path]:
    """Return sorted Python files under ``target`` (supports single file or directory)."""
    ignored = ignored_dirs if ignored_dirs is not None else DEFAULT_IGNORED_DIRS
    only_filters = [s for s in (only or []) if s]

    if target.is_file():
        files = [target] if target.suffix.lower() == ".py" else []
    elif target.is_dir():
        files = sorted(
            p
            for p in target.rglob("*.py")
            if p.is_file() and not any(part in ignored for part in p.parts)
        )
    else:
        return []

    if only_filters:
        files = [f for f in files if any(k in f.as_posix() for k in only_filters)]
    return files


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
