"""Modelos estruturados de citações legais, prazos estatutários, etapas e cross-links."""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")


def validate_https_url(value: str | None, *, field_name: str = "url_oficial") -> str | None:
    """Valida URL HTTPS estrita sem credenciais, IP literal, porta != 443 ou controle."""
    if value is None:
        return None
    if _CONTROL_RE.search(value):
        raise ValueError(
            f"{field_name} não pode conter espaços internos ou caracteres de controle."
        )
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} não pode ser vazia; omita ou informe None.")
    if _CONTROL_OR_WS_RE.search(cleaned):
        raise ValueError(
            f"{field_name} não pode conter espaços internos ou caracteres de controle."
        )
    if "\\" in cleaned:
        raise ValueError(f"{field_name} não pode conter barra invertida ('\\\\').")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"{field_name} deve usar exclusivamente o esquema https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} não pode conter credenciais embutidas.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} contém porta inválida.") from exc
    if port is not None and port != 443:
        raise ValueError(f"{field_name} permite apenas a porta padrão HTTPS (443).")
    host = (parsed.hostname or "").strip("[]").lower().rstrip(".")
    if not host:
        raise ValueError(f"{field_name} deve informar um host válido.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"{field_name} não permite endereço IP literal: {host!r}.")
    return cleaned


class LegalCitation(BaseModel):
    """Citação normativa estruturada a fonte oficial primária."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    norma: str = Field(min_length=1, description="Identificação oficial da norma ou lei.")
    dispositivo: str = Field(
        min_length=1,
        description="Artigo, parágrafo, inciso, resolução ou anexo específico.",
    )
    url_oficial: str | None = Field(
        default=None,
        description="URL oficial em HTTPS.",
    )
    resumo: str | None = Field(
        default=None,
        description="Síntese objetiva do comando normativo aplicável.",
    )
    provisional: bool = Field(
        default=False,
        description="Indica se a norma ou parâmetro ainda aguarda ato regulamentar definitivo.",
    )

    @field_validator("url_oficial")
    @classmethod
    def _check_url_oficial(cls, value: str | None) -> str | None:
        return validate_https_url(value, field_name="url_oficial")


class StatutoryDeadline(BaseModel):
    """Prazo legal ou regulatório determinístico."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    descricao: str = Field(min_length=1, description="Descrição do prazo aplicável.")
    prazo_quantidade: int = Field(ge=0, description="Quantidade numérica na unidade legal.")
    unidade: Literal["horas", "dias_corridos", "dias_uteis", "meses", "anos"]
    data_limite: date | None = Field(
        default=None,
        description="Data-limite calculada quando aplicável.",
    )
    base_legal: str = Field(min_length=1, description="Base legal ou regulatória do prazo.")
    provisional: bool = Field(
        default=False,
        description="Indica se o prazo depende de confirmação normativa complementar.",
    )


class ActionStep(BaseModel):
    """Passo prático e acionável em canal oficial."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ordem: int = Field(ge=1, description="Ordem sequencial recomendada da etapa.")
    canal: str = Field(min_length=1, description="Canal oficial recomendado.")
    acao: str = Field(min_length=1, description="Ação objetiva a realizar nessa etapa.")
    documentos_sugeridos: list[str] = Field(
        default_factory=list,
        description="Documentos ou comprovantes habitualmente solicitados.",
    )
    url_oficial: str | None = Field(
        default=None,
        description="Link oficial do canal de atendimento (HTTPS).",
    )

    @field_validator("url_oficial")
    @classmethod
    def _check_url_oficial(cls, value: str | None) -> str | None:
        return validate_https_url(value, field_name="url_oficial")


class CrossLink(BaseModel):
    """Link cruzado seguro entre portais do Ecossistema Aberto BR."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    app_id: str = Field(min_length=1, description="Identificador do app irmão.")
    titulo: str = Field(min_length=1, description="Título exibido no link.")
    url: str = Field(min_length=1, description="URL HTTPS obrigatória do recurso relacionado.")
    motivo: str | None = Field(
        default=None,
        description="Contexto curto explicando por que o link é relevante.",
    )

    @field_validator("url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        validated = validate_https_url(value, field_name="url")
        if validated is None:
            raise ValueError("url é obrigatória em CrossLink.")
        return validated


__all__ = [
    "ActionStep",
    "CrossLink",
    "LegalCitation",
    "StatutoryDeadline",
    "validate_https_url",
]
