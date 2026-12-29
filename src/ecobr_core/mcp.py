"""Helpers opcionais para servidores MCP read-only Zero-PII (extra ``ecobr-core[mcp]``)."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

from pydantic import ValidationError

try:
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.shared.exceptions import MCPError
    from mcp.types import INVALID_PARAMS, ToolAnnotations
except ImportError as exc:
    raise ImportError(
        "Suporte MCP requer o extra opcional 'mcp'. Instale com: pip install 'ecobr-core[mcp]'"
    ) from exc

from ecobr_core.zero_pii import BASE_ZERO_PII_POLICY, ZeroPIIPolicy, detect_pii_in_string

_SCRUB_RE = re.compile(
    r"(?P<url>https?://[^\s\"'<>)]+)"
    r"|(?P<path>"
    r"\"\\\\[A-Za-z0-9._-]+\\[^\"\r\n]+\""
    r"|'\\\\[A-Za-z0-9._-]+\\[^'\r\n]+'"
    r"|\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._$\\-]+"
    r"|\"[A-Za-z]:\\[^\"\r\n]+\""
    r"|'[A-Za-z]:\\[^'\r\n]+'"
    r"|[A-Za-z]:\\(?:[^\\\"'<>:\r\n|?*\s]+\\)*[^\\\"'<>:\r\n|?*\s]+"
    r"|\"(?:local:|cache:|download:)?(?:/[^\"/\r\n]+){2,}/?\""
    r"|'(?:local:|cache:|download:)?(?:/[^'/\r\n]+){2,}/?'"
    r"|(?:local:|cache:|download:)?(?:/[A-Za-z0-9._-]+){2,}/?"
    r"|(?<![A-Za-z0-9._-])(?:local:|cache:|download:)?/(?:tmp|etc|var|home|root|opt|usr|Users)\b/?"
    r")"
)

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def _scrub_match(match: re.Match[str]) -> str:
    if match.group("url") is not None:
        return match.group("url")
    return "<caminho-omitido>"


def scrub_host_paths(message: str) -> str:
    """Remove caminhos absolutos Unix/Windows/UNC preservando URLs HTTP(S)."""
    return _SCRUB_RE.sub(_scrub_match, message)


def sanitize_error_text(
    message: str,
    *,
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
    sanitizer: Callable[[str], str] | None = None,
) -> str:
    """Impede eco de PII e vazamento de caminhos do host em mensagens de erro."""
    reason = detect_pii_in_string(message, policy=policy)
    if reason is not None:
        return f"Entrada rejeitada pela política Zero-PII: {reason}"
    if sanitizer is not None:
        cleaned = sanitizer(message)
        post_reason = detect_pii_in_string(cleaned, policy=policy)
        if post_reason is not None:
            return f"Entrada rejeitada pela política Zero-PII: {post_reason}"
        return scrub_host_paths(cleaned)
    return scrub_host_paths(message)


def format_validation_error(
    exc: ValidationError,
    *,
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
    sanitizer: Callable[[str], str] | None = None,
) -> str:
    """Formata erros Pydantic sem expor ``input_value`` nem URLs de documentação."""
    parts: list[str] = []
    for err in exc.errors(include_input=False, include_url=False):
        loc_parts = [
            "<chave-omitida>"
            if detect_pii_in_string(str(item), policy=policy) is not None
            else scrub_host_paths(str(item))
            for item in err.get("loc", ())
        ]
        loc = ".".join(loc_parts)
        err_type = str(err.get("type", ""))
        if err_type == "extra_forbidden":
            parts.append("Campo extra não permitido (política Zero-PII / extra='forbid').")
            continue
        msg = sanitize_error_text(
            str(err.get("msg", "Valor inválido.")),
            policy=policy,
            sanitizer=sanitizer,
        )
        parts.append(f"{loc}: {msg}" if loc else msg)
    if not parts:
        return "Entrada inválida."
    return "; ".join(parts)


def to_safe_tool_error(
    exc: Exception,
    *,
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
    sanitizer: Callable[[str], str] | None = None,
) -> ToolError:
    """Converte exceções em ``ToolError`` sanitizado (Zero-PII e sem paths do host)."""
    if isinstance(exc, ToolError):
        return ToolError(sanitize_error_text(str(exc), policy=policy, sanitizer=sanitizer))
    if isinstance(exc, ValidationError):
        return ToolError(format_validation_error(exc, policy=policy, sanitizer=sanitizer))
    if isinstance(exc, KeyError):
        return ToolError("Registro solicitado não encontrado na base local.")
    if isinstance(exc, OSError):
        return ToolError("Falha de leitura local ao acessar dados offline.")
    return ToolError(sanitize_error_text(str(exc), policy=policy, sanitizer=sanitizer))


def ensure_zero_pii_tool_arg(
    name: str,
    value: str,
    *,
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
) -> None:
    """Rejeita argumento de tool MCP contendo padrões PII com ``ToolError``."""
    reason = detect_pii_in_string(value, policy=policy)
    if reason is not None:
        raise ToolError(f"Parâmetro '{name}' rejeitado pela política Zero-PII: {reason}")


def ensure_zero_pii_prompt_arg(
    name: str,
    value: str,
    *,
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
) -> None:
    """Rejeita argumento de prompt MCP contendo padrões PII com ``MCPError(INVALID_PARAMS)``."""
    reason = detect_pii_in_string(value, policy=policy)
    if reason is not None:
        raise MCPError(
            INVALID_PARAMS,
            f"Parâmetro '{name}' rejeitado pela política Zero-PII: {reason}",
        )


def run_stdio_server(server: MCPServer, *, log_level: int = logging.WARNING) -> None:
    """Configura logging e inicia o servidor MCP no transporte ``stdio``."""
    logging.basicConfig(level=log_level)
    server.run(transport="stdio")


__all__ = [
    "READ_ONLY_ANNOTATIONS",
    "ensure_zero_pii_prompt_arg",
    "ensure_zero_pii_tool_arg",
    "format_validation_error",
    "run_stdio_server",
    "sanitize_error_text",
    "scrub_host_paths",
    "to_safe_tool_error",
]
