"""Testes de carregamento versionado TOML, normativa federal e ICMS/FECP 27 UFs."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest
from pydantic import ValidationError

from ecobr_core.normativa import (
    get_icms_uf,
    load_all_federal_normativa,
    load_federal_normativa,
    load_icms_uf,
)
from ecobr_core.params import (
    is_competencia_toml,
    select_params_by_version_or_date,
    select_params_for_date,
    summarize_versions,
)
from ecobr_core.zero_pii import ALL_UFS


def test_is_competencia_toml_and_versions() -> None:
    assert is_competencia_toml("2026-01.toml") is True
    assert is_competencia_toml("2027-01.toml") is True
    assert is_competencia_toml("icms_uf.toml") is False
    assert is_competencia_toml("2026-1.toml") is False

    versions = load_all_federal_normativa()
    assert [v.meta.version for v in versions] == ["2026-01", "2026-10", "2027-01"]

    summaries = summarize_versions(versions, get_meta=lambda item: item.meta)
    assert [s.version for s in summaries] == ["2026-01", "2026-10", "2027-01"]
    assert summaries[0].provisional is False
    assert summaries[1].provisional is False
    assert summaries[2].provisional is True


def test_federal_normativa_values_and_transitions() -> None:
    n_jan26 = load_federal_normativa("2026-01")
    n_oct26 = load_federal_normativa(date(2026, 10, 15))
    n_jan27 = load_federal_normativa("2027-01-15")

    # Salário mínimo
    assert n_jan26.salario_minimo.valor == Decimal("1621.00")
    assert n_jan26.salario_minimo.diario == Decimal("54.04")
    assert n_jan26.salario_minimo.horario == Decimal("7.37")
    assert n_jan26.salario_minimo.provisional is False

    assert n_jan27.salario_minimo.valor == Decimal("1743.00")
    assert n_jan27.salario_minimo.diario == Decimal("58.10")
    assert n_jan27.salario_minimo.horario == Decimal("8.30")
    assert n_jan27.salario_minimo.horario_pos_2027_12_16 == Decimal("8.72")
    assert n_jan27.salario_minimo.provisional is False

    # INSS/RGPS
    assert n_jan26.inss.piso == Decimal("1621.00")
    assert n_jan26.inss.teto == Decimal("8475.55")
    assert n_jan26.inss.teto_baixa_renda_auxilio_reclusao == Decimal("1980.38")
    assert (n_jan26.inss.pontos_mulher, n_jan26.inss.pontos_homem) == (93, 103)
    assert (
        n_jan26.inss.idade_progressiva_mulher_meses,
        n_jan26.inss.idade_progressiva_homem_meses,
    ) == (714, 774)
    assert n_jan26.inss.provisional is False
    assert len(n_jan26.inss.faixas) == 4

    assert n_jan27.inss.piso == Decimal("1743.00")
    assert (n_jan27.inss.pontos_mulher, n_jan27.inss.pontos_homem) == (94, 104)
    assert (
        n_jan27.inss.idade_progressiva_mulher_meses,
        n_jan27.inss.idade_progressiva_homem_meses,
    ) == (720, 780)
    assert n_jan27.inss.provisional is True

    # IRPF (Lei 15.270/2025)
    assert n_jan26.irpf.deducao_mensal_dependente == Decimal("189.59")
    assert n_jan26.irpf.deducao_anual_dependente == Decimal("2275.08")
    assert n_jan26.irpf.desconto_simplificado_mensal == Decimal("607.20")
    assert n_jan26.irpf.desconto_simplificado_anual_max == Decimal("17640.00")
    assert n_jan26.irpf.reducao_mensal_isencao_limite == Decimal("5000.00")
    assert n_jan26.irpf.reducao_mensal_transicao_limite == Decimal("7350.00")
    assert n_jan26.irpf.reducao_anual_isencao_limite == Decimal("60000.00")
    assert n_jan26.irpf.reducao_anual_transicao_limite == Decimal("88200.00")
    assert len(n_jan26.irpf.faixas_mensais) == 5
    assert len(n_jan26.irpf.faixas_anuais) == 5

    # CadÚnico / Bolsa Família pré vs. pós-reajuste Decreto 13.120/2026
    assert n_jan26.cadunico_bolsa_familia.brc_por_pessoa == Decimal("142.00")
    assert n_jan26.cadunico_bolsa_familia.piso_familiar == Decimal("600.00")
    assert n_jan26.cadunico_bolsa_familia.bpi_menor_7_anos == Decimal("150.00")
    assert n_jan26.cadunico_bolsa_familia.bvf_7_a_17_gestante_nutriz == Decimal("50.00")

    assert n_oct26.cadunico_bolsa_familia.brc_por_pessoa == Decimal("164.00")
    assert n_oct26.cadunico_bolsa_familia.piso_familiar == Decimal("691.00")
    assert n_oct26.cadunico_bolsa_familia.bpi_menor_7_anos == Decimal("173.00")
    assert n_oct26.cadunico_bolsa_familia.bvf_7_a_17_gestante_nutriz == Decimal("58.00")
    assert n_jan27.cadunico_bolsa_familia.piso_familiar == Decimal("691.00")


def test_overrides_and_invalid_selectors() -> None:
    overridden = load_federal_normativa(
        "2027-01",
        overrides={"inss": {"teto": "9000.00", "provisional": False}},
    )
    assert overridden.inss.teto == Decimal("9000.00")
    assert overridden.inss.provisional is False
    assert overridden.salario_minimo.valor == Decimal("1743.00")

    with pytest.raises(ValidationError):
        load_federal_normativa("2027-01", overrides={"campo_inexistente": 123})

    versions = load_all_federal_normativa()
    with pytest.raises(ValueError, match="anterior"):
        select_params_for_date(
            versions,
            date(2025, 12, 31),
            get_effective_from=lambda item: item.meta.effective_from,
        )
    with pytest.raises(ValueError, match="Versão normativa inválida"):
        select_params_by_version_or_date(
            versions,
            "2099-01",
            get_version=lambda item: item.meta.version,
            get_effective_from=lambda item: item.meta.effective_from,
        )
    with pytest.raises(ValueError, match="YYYY-MM"):
        load_federal_normativa("invalido")


def test_icms_uf_27_ufs_and_properties() -> None:
    table = load_icms_uf()
    assert set(table.ufs.keys()) == set(ALL_UFS)

    rj = get_icms_uf("rj")
    assert rj.aliquota_modal_pct == Decimal("20.0")
    assert rj.fecp_pct == Decimal("2.0")
    assert rj.aliquota_efetiva_pct == Decimal("22.0")
    assert rj.aliquota_modal_decimal == Decimal("0.2")
    assert rj.fecp_decimal == Decimal("0.02")
    assert rj.aliquota_efetiva_decimal == Decimal("0.22")
    assert rj.cmed_aliquota_coluna == "22"

    al = get_icms_uf("AL")
    assert al.aliquota_efetiva_pct == Decimal("20.5")
    assert al.cmed_aliquota_coluna == "20.5"

    with pytest.raises(ValueError, match="UF inválida"):
        get_icms_uf("XX")
