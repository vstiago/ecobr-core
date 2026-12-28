"""Carregador genérico de tabelas TOML versionadas por data de vigência."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Sequence
from datetime import date
from importlib.resources import files
from typing import Protocol

from pydantic import BaseModel, ConfigDict

_COMPETENCIA_TOML_RE = re.compile(r"^\d{4}-\d{2}\.toml$")
_VERSION_RE = re.compile(r"^\d{4}-\d{2}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class DomainParamsMeta(BaseModel):
    """Metadados padrão de uma tabela normativa versionada."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str
    effective_from: date
    provisional: bool = False
    description: str
    legal_sources: list[str] = []


class ParameterVersionSummary(BaseModel):
    """Resumo cronológico de uma versão de parâmetros disponível no pacote."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str
    effective_from: date
    provisional: bool = False
    description: str


class MetaLike(Protocol):
    """Protocolo estrutural para leitura de metadados de versão normativa."""

    @property
    def version(self) -> str: ...

    @property
    def effective_from(self) -> date: ...

    @property
    def provisional(self) -> bool: ...

    @property
    def description(self) -> str: ...


def is_competencia_toml(name: str) -> bool:
    """Retorna ``True`` para nomes no formato ``YYYY-MM.toml``."""
    return bool(_COMPETENCIA_TOML_RE.fullmatch(name))


def load_toml_versions[ParamsT: BaseModel](
    package: str,
    model_cls: type[ParamsT],
    *,
    get_effective_from: Callable[[ParamsT], date],
    filename_filter: Callable[[str], bool] | None = None,
) -> tuple[ParamsT, ...]:
    """Carrega e valida arquivos ``.toml`` de um pacote, ordenados por vigência.

    Rejeita datas ``effective_from`` duplicadas para manter seleção determinística.
    """
    data_dir = files(package)
    loaded: list[ParamsT] = []
    seen_dates: set[date] = set()
    predicate = filename_filter if filename_filter is not None else lambda n: n.endswith(".toml")

    for entry in sorted(data_dir.iterdir(), key=lambda item: item.name):
        if not entry.name.endswith(".toml") or not predicate(entry.name):
            continue
        parsed = tomllib.loads(entry.read_bytes().decode("utf-8"))
        validated = model_cls.model_validate(parsed)
        eff = get_effective_from(validated)
        if eff in seen_dates:
            raise ValueError(
                f"Data de vigência duplicada ({eff.isoformat()}) encontrada em '{entry.name}' "
                f"no pacote '{package}'."
            )
        seen_dates.add(eff)
        loaded.append(validated)

    loaded.sort(key=get_effective_from)
    if not loaded:
        raise RuntimeError(f"Nenhuma tabela de parâmetros (.toml) encontrada em '{package}'.")
    return tuple(loaded)


def select_params_for_date[ParamsT](
    versions: Sequence[ParamsT],
    reference_date: date | None = None,
    *,
    get_effective_from: Callable[[ParamsT], date],
) -> ParamsT:
    """Seleciona a tabela normativa vigente na data de referência informada."""
    if not versions:
        raise RuntimeError("Lista de versões de parâmetros vazia.")
    ref_date = reference_date if reference_date is not None else date.today()
    applicable = [item for item in versions if get_effective_from(item) <= ref_date]
    if not applicable:
        earliest = get_effective_from(versions[0]).isoformat()
        raise ValueError(
            f"Data de referência {ref_date.isoformat()} é anterior à primeira tabela "
            f"vigente disponível ({earliest})."
        )
    return applicable[-1]


def select_params_by_version_or_date[ParamsT](
    versions: Sequence[ParamsT],
    version_or_date: str | date | None = None,
    *,
    get_version: Callable[[ParamsT], str],
    get_effective_from: Callable[[ParamsT], date],
) -> ParamsT:
    """Seleciona tabela por versão (``YYYY-MM``), data ISO (``YYYY-MM-DD``) ou ``date``."""
    if not versions:
        raise RuntimeError("Lista de versões de parâmetros vazia.")
    if version_or_date is None:
        return select_params_for_date(versions, None, get_effective_from=get_effective_from)
    if isinstance(version_or_date, date):
        return select_params_for_date(
            versions,
            version_or_date,
            get_effective_from=get_effective_from,
        )
    cleaned = version_or_date.strip()
    if _VERSION_RE.fullmatch(cleaned):
        for item in versions:
            if get_version(item) == cleaned:
                return item
        available = ", ".join(get_version(item) for item in versions)
        raise ValueError(
            f"Versão normativa inválida '{cleaned}'. Versões disponíveis: {available}."
        )
    if _ISO_DATE_RE.fullmatch(cleaned):
        try:
            ref_date = date.fromisoformat(cleaned)
        except ValueError as exc:
            raise ValueError(f"Data normativa inválida '{cleaned}'.") from exc
        return select_params_for_date(
            versions,
            ref_date,
            get_effective_from=get_effective_from,
        )
    available = ", ".join(get_version(item) for item in versions)
    raise ValueError(
        f"Versão ou data normativa inválida '{cleaned}'. "
        f"Use YYYY-MM ou YYYY-MM-DD. Versões disponíveis: {available}."
    )


def summarize_versions[ParamsT](
    versions: Sequence[ParamsT],
    *,
    get_meta: Callable[[ParamsT], MetaLike],
) -> list[ParameterVersionSummary]:
    """Gera resumos cronológicos das versões normativas carregadas."""
    return [
        ParameterVersionSummary(
            version=meta.version,
            effective_from=meta.effective_from,
            provisional=meta.provisional,
            description=meta.description,
        )
        for meta in (get_meta(item) for item in versions)
    ]


__all__ = [
    "DomainParamsMeta",
    "MetaLike",
    "ParameterVersionSummary",
    "is_competencia_toml",
    "load_toml_versions",
    "select_params_by_version_or_date",
    "select_params_for_date",
    "summarize_versions",
]
