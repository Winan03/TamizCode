"""Core analysis modules for TamizCode CLI."""

from tamizcode_cli.core.ast_extractor import (
    ExtractedUnit,
    build_import_map,
    extract_units,
    iter_python_files,
    resolve_imported_context,
)
from tamizcode_cli.core.deterministic import (
    scan_bandit_target,
    scan_deterministic_config,
    scan_semgrep_target,
    tool_availability,
)
from tamizcode_cli.core.gatekeeper import (
    GatekeeperResult,
    check_syntax,
    clean_patched_code,
    evaluate_patch,
    is_noop_patch,
)
from tamizcode_cli.core.ollama_client import (
    REQUIRED_KEYS,
    OllamaClient,
    OllamaConfig,
    extract_json_block,
)

__all__ = [
    "ExtractedUnit",
    "GatekeeperResult",
    "OllamaClient",
    "OllamaConfig",
    "REQUIRED_KEYS",
    "build_import_map",
    "check_syntax",
    "clean_patched_code",
    "evaluate_patch",
    "extract_json_block",
    "extract_units",
    "is_noop_patch",
    "iter_python_files",
    "resolve_imported_context",
    "scan_bandit_target",
    "scan_deterministic_config",
    "scan_semgrep_target",
    "tool_availability",
]
