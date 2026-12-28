"""Tabelas normativas federais (SM, INSS, IRPF, CadÚnico/BF) e ICMS/FECP das 27 UFs."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from datetime import date
from decimal import Decimal
from functools import lru_cache
from importlib.resources import files
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ecobr_core.params import (
    DomainParamsMeta,
    is_competencia_toml,
    load_toml_versions,
    select_params_by_version_or_date,
)
from ecobr_core.zero_pii import ALL_UFS, UfBrasil

_CEM = Decimal("100")


class SalarioMinimoParams(BaseModel):
    """Salário mínimo nacional e divisores legais."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valor: Decimal
    diario: Decimal
    horario: Decimal
    horario_pos_2027_12_16: Decimal | None = None
    provisional: bool = False
    legal_basis: str


class InssFaixa(BaseModel):
    """Faixa progressiva de contribuição do RGPS."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    limite: Decimal
    aliquota: Decimal


class InssParams(BaseModel):
    """Parâmetros previdenciários RGPS e escalonamento EC nº 103/2019."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    piso: Decimal
    teto: Decimal
    teto_baixa_renda_auxilio_reclusao: Decimal
    pontos_mulher: int = Field(ge=0)
    pontos_homem: int = Field(ge=0)
    idade_progressiva_mulher_meses: int = Field(ge=0)
    idade_progressiva_homem_meses: int = Field(ge=0)
    provisional: bool = False
    faixas: tuple[InssFaixa, ...]
    legal_basis: str


class IrpfFaixa(BaseModel):
    """Faixa progressiva da tabela mensal ou anual do IRPF."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    limite: Decimal
    aliquota: Decimal
    deducao: Decimal


class IrpfParams(BaseModel):
    """Tabelas e redutores de IRPF (Lei nº 15.191/2025 e Lei nº 15.270/2025)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    deducao_mensal_dependente: Decimal
    desconto_simplificado_mensal: Decimal
    reducao_mensal_isencao_limite: Decimal
    reducao_mensal_isencao_max: Decimal
    reducao_mensal_transicao_limite: Decimal
    reducao_mensal_transicao_constante: Decimal
    reducao_mensal_transicao_fator: Decimal
    deducao_anual_dependente: Decimal
    desconto_simplificado_anual_pct: Decimal
    desconto_simplificado_anual_max: Decimal
    reducao_anual_isencao_limite: Decimal
    reducao_anual_isencao_max: Decimal
    reducao_anual_transicao_limite: Decimal
    reducao_anual_transicao_constante: Decimal
    reducao_anual_transicao_fator: Decimal
    faixas_mensais: tuple[IrpfFaixa, ...]
    faixas_anuais: tuple[IrpfFaixa, ...]
    legal_basis: str


class CadUnicoBolsaFamiliaParams(BaseModel):
    """Parâmetros federais de CadÚnico e Bolsa Família."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    limite_entrada_per_capita: Decimal
    brc_por_pessoa: Decimal
    piso_familiar: Decimal
    bpi_menor_7_anos: Decimal
    bvf_7_a_17_gestante_nutriz: Decimal
    regra_protecao_atual_limite_per_capita: Decimal
    regra_protecao_atual_meses: int = Field(ge=0)
    regra_protecao_legada_limite_per_capita: Decimal
    regra_protecao_legada_meses: int = Field(ge=0)
    retorno_garantido_meses: int = Field(ge=0)
    provisional: bool = False
    legal_basis: str


class FederalNormativa(BaseModel):
    """Conjunto consolidado de tabelas normativas federais por competência."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    meta: DomainParamsMeta
    salario_minimo: SalarioMinimoParams
    inss: InssParams
    irpf: IrpfParams
    cadunico_bolsa_familia: CadUnicoBolsaFamiliaParams


class IcmsUfMeta(BaseModel):
    """Metadados da tabela de alíquotas internas de ICMS/FECP."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    referencia: str
    descricao: str
    fonte: str


class IcmsUfEntry(BaseModel):
    """Alíquota modal interna de ICMS e FECP de uma UF."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    nome: str
    aliquota_modal_pct: Decimal
    fecp_pct: Decimal = Decimal("0.0")
    observacao: str = ""

    @property
    def aliquota_efetiva_pct(self) -> Decimal:
        """Soma percentual da alíquota modal interna com o FECP."""
        return self.aliquota_modal_pct + self.fecp_pct

    @property
    def aliquota_modal_decimal(self) -> Decimal:
        """Alíquota modal em fração decimal (ex.: ``0.20`` para 20%)."""
        return self.aliquota_modal_pct / _CEM

    @property
    def fecp_decimal(self) -> Decimal:
        """FECP em fração decimal (ex.: ``0.02`` para 2%)."""
        return self.fecp_pct / _CEM

    @property
    def aliquota_efetiva_decimal(self) -> Decimal:
        """Alíquota efetiva (modal + FECP) em fração decimal."""
        return self.aliquota_efetiva_pct / _CEM

    @property
    def cmed_aliquota_coluna(self) -> str:
        """Rótulo de coluna PMC na tabela CMED/ANVISA (ex.: ``'22'``, ``'20.5'``)."""
        norm = self.aliquota_efetiva_pct.normalize()
        if norm == norm.to_integral_value():
            return str(int(norm))
        return format(norm, "f")


class IcmsUfTable(BaseModel):
    """Tabela completa de alíquotas modais de ICMS/FECP das 27 UFs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    meta: IcmsUfMeta
    ufs: dict[UfBrasil, IcmsUfEntry]


def _deep_merge(base: dict[str, Any], overrides: Mapping[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = dict(base)
    for key, val in overrides.items():
        if isinstance(val, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = _deep_merge(dict(merged[key]), val)
        else:
            merged[key] = val
    return merged


@lru_cache(maxsize=1)
def load_all_federal_normativa() -> tuple[FederalNormativa, ...]:
    """Carrega todas as competências ``YYYY-MM.toml`` embutidas, ordenadas por vigência."""
    return load_toml_versions(
        "ecobr_core.normativa.data",
        FederalNormativa,
        get_effective_from=lambda item: item.meta.effective_from,
        filename_filter=is_competencia_toml,
    )


def load_federal_normativa(
    version_or_date: str | date | None = None,
    *,
    overrides: Mapping[str, Any] | None = None,
) -> FederalNormativa:
    """Seleciona competência federal e aplica ``overrides`` opcionais revalidando via Pydantic."""
    selected = select_params_by_version_or_date(
        load_all_federal_normativa(),
        version_or_date,
        get_version=lambda item: item.meta.version,
        get_effective_from=lambda item: item.meta.effective_from,
    )
    if overrides is None:
        return selected
    merged = _deep_merge(selected.model_dump(mode="python"), overrides)
    return FederalNormativa.model_validate(merged)


@lru_cache(maxsize=1)
def load_icms_uf() -> IcmsUfTable:
    """Carrega e valida a tabela compartilhada de ICMS/FECP das 27 UFs."""
    raw = files("ecobr_core.normativa.data").joinpath("icms_uf.toml").read_bytes()
    parsed = tomllib.loads(raw.decode("utf-8"))
    table = IcmsUfTable.model_validate(parsed)
    missing = set(ALL_UFS) - set(table.ufs.keys())
    if missing:
        raise ValueError(f"UFs ausentes em icms_uf.toml: {sorted(missing)}.")
    return table


def get_icms_uf(uf: str) -> IcmsUfEntry:
    """Retorna a alíquota modal interna e FECP da UF informada."""
    uf_norm = uf.strip().upper()
    table = load_icms_uf()
    if uf_norm not in table.ufs:
        raise ValueError(f"UF inválida '{uf}'. Informe sigla brasileira (AC..TO).")
    return table.ufs[uf_norm]


__all__ = [
    "CadUnicoBolsaFamiliaParams",
    "FederalNormativa",
    "IcmsUfEntry",
    "IcmsUfMeta",
    "IcmsUfTable",
    "InssFaixa",
    "InssParams",
    "IrpfFaixa",
    "IrpfParams",
    "SalarioMinimoParams",
    "get_icms_uf",
    "load_all_federal_normativa",
    "load_federal_normativa",
    "load_icms_uf",
]
