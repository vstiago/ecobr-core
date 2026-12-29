"""Testes dos helpers MCP opcionais e do import guard sem ``ecobr-core[mcp]``."""

from __future__ import annotations

import logging
import subprocess
import sys

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS
from pydantic import BaseModel, ValidationError

from ecobr_core.mcp import (
    READ_ONLY_ANNOTATIONS,
    ensure_zero_pii_prompt_arg,
    ensure_zero_pii_tool_arg,
    format_validation_error,
    run_stdio_server,
    sanitize_error_text,
    scrub_host_paths,
    to_safe_tool_error,
)
from ecobr_core.zero_pii import AGRO_PII_PACK, BASE_ZERO_PII_POLICY, StrictZeroPIIModel


def test_read_only_annotations_and_path_scrubbing() -> None:
    assert READ_ONLY_ANNOTATIONS.read_only_hint is True
    assert READ_ONLY_ANNOTATIONS.destructive_hint is False
    assert READ_ONLY_ANNOTATIONS.idempotent_hint is True
    assert READ_ONLY_ANNOTATIONS.open_world_hint is False

    scrubbed = scrub_host_paths("Erro ao abrir /home/alice/dados.sqlite e C:\\Users\\alice\\x.db")
    assert "/home/alice" not in scrubbed
    assert "C:\\Users\\alice" not in scrubbed
    assert "<caminho-omitido>" in scrubbed


def test_sanitize_and_validation_error_never_echo_pii() -> None:
    raw_cpf = "123.456.789-01"
    msg = sanitize_error_text(f"Falha com {raw_cpf} em /tmp/foo/bar.txt")
    assert raw_cpf not in msg
    assert "Zero-PII" in msg

    agro_policy = BASE_ZERO_PII_POLICY.merge(AGRO_PII_PACK)
    raw_car = "MT-5107909-1234567890ABCDEF1234567890ABCDEF"
    assert raw_car not in sanitize_error_text(f"recibo {raw_car}", policy=agro_policy)

    class _Sample(StrictZeroPIIModel):
        nota: str = ""

    with pytest.raises(ValidationError) as exc_info:
        _Sample.model_validate({"nota": raw_cpf, "campo_extra": "x"})
    formatted = format_validation_error(exc_info.value)
    assert raw_cpf not in formatted
    assert "campo_extra" not in formatted
    assert "extra_forbidden" not in formatted
    assert "Zero-PII" in formatted

    class _MappingModel(StrictZeroPIIModel):
        dados: dict[str, int]

    with pytest.raises(ValidationError) as map_exc:
        _MappingModel.model_validate({"dados": {raw_cpf: "nao_int"}})
    map_formatted = format_validation_error(map_exc.value)
    assert raw_cpf not in map_formatted
    assert "<chave-omitida>" in map_formatted

    class _RawMap(BaseModel):
        dados: dict[str, int]

    with pytest.raises(ValidationError) as raw_map_exc:
        _RawMap.model_validate({"dados": {raw_cpf: "not-an-int", "/home/alice/secret": "bad"}})
    raw_map_formatted = format_validation_error(raw_map_exc.value)
    assert raw_cpf not in raw_map_formatted
    assert "/home/alice" not in raw_map_formatted
    assert "<chave-omitida>" in raw_map_formatted
    assert "<caminho-omitido>" in raw_map_formatted


def test_to_safe_tool_error_and_arg_guards() -> None:
    raw_email = "pessoa@exemplo.com.br"
    err_key = to_safe_tool_error(KeyError(raw_email))
    assert isinstance(err_key, ToolError)
    assert raw_email not in str(err_key)

    err_os = to_safe_tool_error(OSError("/var/secret/path/file.db missing"))
    assert "/var/secret" not in str(err_os)

    err_tool = to_safe_tool_error(ToolError(f"bad {raw_email}"))
    assert raw_email not in str(err_tool)

    err_generic = to_safe_tool_error(RuntimeError("/opt/internal/secret.bin falhou"))
    assert "/opt/internal" not in str(err_generic)

    ensure_zero_pii_tool_arg("consulta", "consulta limpa")
    with pytest.raises(ToolError) as exc_tool:
        ensure_zero_pii_tool_arg("consulta", raw_email)
    assert raw_email not in str(exc_tool.value)

    ensure_zero_pii_prompt_arg("tema", "tema limpo")
    with pytest.raises(MCPError) as exc_prompt:
        ensure_zero_pii_prompt_arg("tema", raw_email)
    assert exc_prompt.value.error.code == INVALID_PARAMS
    assert raw_email not in str(exc_prompt.value)


def test_run_stdio_server_calls_server_run() -> None:
    calls: list[str] = []

    class _FakeServer:
        def run(self, *, transport: str) -> None:
            calls.append(transport)

    run_stdio_server(_FakeServer(), log_level=logging.ERROR)  # type: ignore[arg-type]
    assert calls == ["stdio"]


def test_core_imports_cleanly_and_mcp_raises_helpful_error_when_missing() -> None:
    code = """
import sys
sys.modules["mcp"] = None
sys.modules["mcp.server"] = None
sys.modules["mcp.server.mcpserver"] = None
sys.modules["mcp.server.mcpserver.exceptions"] = None
sys.modules["mcp.shared"] = None
sys.modules["mcp.shared.exceptions"] = None
sys.modules["mcp.types"] = None

import ecobr_core
assert "ecobr_core.mcp" not in sys.modules

try:
    import ecobr_core.mcp  # noqa: F401
except ImportError as exc:
    assert "ecobr-core[mcp]" in str(exc), str(exc)
    print("OK")
else:
    raise AssertionError("Expected ImportError")
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "OK"


def test_mcp_custom_sanitizer_callback_and_pii_isolation() -> None:
    seen: list[str] = []

    def _domain_sanitizer(msg: str) -> str:
        seen.append(msg)
        return msg.replace("DETALHE_INTERNO", "MENSAGEM_LIMPA")

    class _M(BaseModel):
        codigo: str

        @classmethod
        def _raise_err(cls, text: str) -> None:
            from pydantic import field_validator

            class _Inner(BaseModel):
                v: str

                @field_validator("v")
                @classmethod
                def _check(cls, val: str) -> str:
                    raise ValueError(val)

            _Inner.model_validate({"v": text})

    with pytest.raises(ValidationError) as exc_clean:
        _M._raise_err("DETALHE_INTERNO; parte2")
    out_clean = format_validation_error(exc_clean.value, sanitizer=_domain_sanitizer)
    assert "MENSAGEM_LIMPA; parte2" in out_clean
    assert "DETALHE_INTERNO" not in out_clean
    assert len(seen) == 1

    seen.clear()
    raw_cpf = "123.456.789-00"
    with pytest.raises(ValidationError) as exc_pii:
        _M._raise_err(f"erro {raw_cpf}")
    out_pii = format_validation_error(exc_pii.value, sanitizer=_domain_sanitizer)
    assert raw_cpf not in out_pii
    assert seen == []

    tool_err = to_safe_tool_error(RuntimeError("DETALHE_INTERNO; ctx"), sanitizer=_domain_sanitizer)
    assert "MENSAGEM_LIMPA; ctx" in str(tool_err)
    assert "DETALHE_INTERNO" not in str(tool_err)

    tool_pii = to_safe_tool_error(RuntimeError(f"leak {raw_cpf}"), sanitizer=_domain_sanitizer)
    assert raw_cpf not in str(tool_pii)
    assert len(seen) == 1


def test_scrub_host_paths_preserves_urls_and_scrubs_edge_paths() -> None:
    # URLs HTTP(S) preservadas intactas (sem falso positivo)
    assert (
        scrub_host_paths("Consulte https://example.com/a/b e http://example.com/x/y")
        == "Consulte https://example.com/a/b e http://example.com/x/y"
    )
    assert scrub_host_paths('Veja ("https://example.com/tmp/page")') == (
        'Veja ("https://example.com/tmp/page")'
    )
    # URL preservada junto com path real
    mixed = scrub_host_paths("Ver https://example.com/a/b após falha em /etc/passwd")
    assert "https://example.com/a/b" in mixed
    assert "/etc/passwd" not in mixed
    assert "<caminho-omitido>" in mixed

    # UNC paths (unquoted e quoted com espaços)
    for unc in (
        "Erro em \\\\server\\share\\sub\\dados.db",
        "Erro em \\\\server\\share",
        'Erro em "\\\\server\\share\\My Folder\\dados.db"',
        "Erro em '\\\\server\\share\\My Folder\\dados.db'",
    ):
        scrubbed = scrub_host_paths(unc)
        assert "\\\\server" not in scrubbed, unc
        assert "<caminho-omitido>" in scrubbed, unc

    # Windows paths (unquoted e quoted com espaços)
    for win in (
        "Erro em C:\\Users\\alice\\x.db",
        'Erro em "C:\\Users\\Alice Smith\\dados.db"',
        "Erro em 'D:\\Program Files\\App\\db.sqlite'",
    ):
        scrubbed = scrub_host_paths(win)
        assert "Users" not in scrubbed and "Program Files" not in scrubbed, win
        assert "<caminho-omitido>" in scrubbed, win

    # Multi-segment Unix paths com espaços entre aspas
    for unix_quoted in (
        'Erro em "/home/alice/Meus Documentos/dados.db"',
        "Erro em '/Users/alice/My Files/a.sqlite'",
    ):
        scrubbed = scrub_host_paths(unix_quoted)
        assert "alice" not in scrubbed, unix_quoted
        assert "<caminho-omitido>" in scrubbed, unix_quoted

    # Single-segment system paths (com/sem barra final e prefixo local:)
    for root_path in ("/tmp", "/tmp/", "/etc", "/var", "/home", "/root", "/opt", "/usr", "/Users"):
        scrubbed = scrub_host_paths(f"Falha em {root_path}")
        assert scrubbed == "Falha em <caminho-omitido>", root_path
    assert scrub_host_paths("Falha em local:/tmp") == "Falha em <caminho-omitido>"
    assert scrub_host_paths("Referência foo/tmp mantida") == "Referência foo/tmp mantida"


def test_sanitize_error_text_post_sanitizer_pii_and_single_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ecobr_core.mcp as mcp_mod

    raw_cpf = "123.456.789-01"

    def _injecting_sanitizer(_msg: str) -> str:
        return f"vazamento pós-callback {raw_cpf}"

    out = sanitize_error_text("mensagem limpa inicial", sanitizer=_injecting_sanitizer)
    assert raw_cpf not in out
    assert "Entrada rejeitada pela política Zero-PII" in out

    # Sem sanitizer: varredura Zero-PII ocorre apenas uma vez
    from ecobr_core.zero_pii import ZeroPIIPolicy
    from ecobr_core.zero_pii import detect_pii_in_string as orig_detect

    calls = 0

    def _counting_detect(value: str, policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY) -> str | None:
        nonlocal calls
        calls += 1
        return orig_detect(value, policy=policy)

    monkeypatch.setattr(mcp_mod, "detect_pii_in_string", _counting_detect)

    assert sanitize_error_text("erro simples em /tmp/a.db") == "erro simples em <caminho-omitido>"
    assert calls == 1

    calls = 0
    assert sanitize_error_text("erro simples", sanitizer=lambda m: f"{m} ok") == "erro simples ok"
    assert calls == 2
