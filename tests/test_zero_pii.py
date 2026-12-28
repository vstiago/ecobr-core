"""Testes da política declarativa Zero-PII e não-regressão cross-domain."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from ecobr_core.zero_pii import (
    AGRO_PII_PACK,
    ALL_UFS,
    BASE_ZERO_PII_POLICY,
    DIREITOS_PII_PACK,
    EDUCACAO_PII_PACK,
    MAX_SCAN_DEPTH,
    SAUDE_PII_PACK,
    StrictOutputModel,
    StrictZeroPIIModel,
    assert_no_pii_in_mapping,
    detect_pii_in_string,
    is_prohibited_key,
    make_zero_pii_base,
    normalize_key,
    scan_payload_zero_pii,
)


def test_cross_domain_ean13_and_coords_and_enem() -> None:
    agro_policy = BASE_ZERO_PII_POLICY.merge(AGRO_PII_PACK)
    saude_policy = BASE_ZERO_PII_POLICY.merge(SAUDE_PII_PACK)
    educacao_policy = BASE_ZERO_PII_POLICY.merge(EDUCACAO_PII_PACK)

    # ANVISA/EAN-13 passa em BASE e SAUDE, falha em AGRO
    assert detect_pii_in_string("7891234567890", BASE_ZERO_PII_POLICY) is None
    assert detect_pii_in_string("7891234567890", saude_policy) is None
    assert detect_pii_in_string("7891234567890", agro_policy) is not None

    # Coordenadas exatas passam em BASE, falham em AGRO
    assert detect_pii_in_string("-23.5505, -46.6333", BASE_ZERO_PII_POLICY) is None
    assert detect_pii_in_string("-23.5505, -46.6333", agro_policy) is not None

    # Inscrição ENEM (12 dígitos) passa em BASE e AGRO, falha em EDUCACAO
    assert detect_pii_in_string("241012345678", BASE_ZERO_PII_POLICY) is None
    assert detect_pii_in_string("241012345678", agro_policy) is None
    assert detect_pii_in_string("241012345678", educacao_policy) is not None

    # CNS (15 dígitos) passa em BASE, falha em SAUDE
    assert detect_pii_in_string("700001234567890", BASE_ZERO_PII_POLICY) is None
    assert detect_pii_in_string("700001234567890", saude_policy) is not None

    # Palavras comuns como "cargo" ou "carta" não geram falso positivo em AGRO
    assert not is_prohibited_key("cargo", agro_policy)
    assert not is_prohibited_key("carta_credito", agro_policy)


def test_allowed_keys_still_scan_values_and_no_pii_echo() -> None:
    saude_policy = BASE_ZERO_PII_POLICY.merge(SAUDE_PII_PACK)
    agro_policy = BASE_ZERO_PII_POLICY.merge(AGRO_PII_PACK)

    assert_no_pii_in_mapping({"cpf_regular": True}, saude_policy)
    with pytest.raises(ValueError) as exc_info:
        assert_no_pii_in_mapping({"cpf_regular": "123.456.789-01"}, saude_policy)
    assert "123.456.789-01" not in str(exc_info.value)

    raw_car = "MT-5107909-1234567890ABCDEF1234567890ABCDEF"
    with pytest.raises(ValueError) as exc_car:
        assert_no_pii_in_mapping({"observacao": raw_car}, agro_policy)
    assert raw_car not in str(exc_car.value)

    raw_email = "produtor@fazenda.com.br"
    with pytest.raises(ValueError) as exc_email:
        assert_no_pii_in_mapping({"nota": raw_email}, BASE_ZERO_PII_POLICY)
    assert raw_email not in str(exc_email.value)

    raw_cnpj = "12.ABC.345/01DE-35"
    with pytest.raises(ValueError) as exc_cnpj:
        assert_no_pii_in_mapping({"nota": raw_cnpj}, BASE_ZERO_PII_POLICY)
    assert raw_cnpj not in str(exc_cnpj.value)

    # Compact alphanumeric CNPJ (IN RFB 2.229/2024)
    assert detect_pii_in_string("12ABC34501DE35", BASE_ZERO_PII_POLICY) is not None
    # Year/safra labeled strings and word+year don't false-positive
    assert detect_pii_in_string("SAFRA20262027", BASE_ZERO_PII_POLICY) is None
    assert detect_pii_in_string("CAF 2026/2027", agro_policy) is None


def test_typed_allowlists_and_recursion_guard() -> None:
    agro_policy = BASE_ZERO_PII_POLICY.merge(AGRO_PII_PACK)

    assert_no_pii_in_mapping(
        {
            "possui_caf_ativo": True,
            "imovel_em_poligono_secas": None,
            "numero_agricultores_caf": 25,
            "centroid_lat": -15.79,
        },
        agro_policy,
    )
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"possui_caf_ativo": "sim"}, agro_policy)
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"imovel_em_poligono_secas": 1}, agro_policy)
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"numero_agricultores_caf": True}, agro_policy)
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"numero_agricultores_caf": 0}, agro_policy)
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"numero_agricultores_caf": 10001}, agro_policy)

    nested: Any = "ok"
    for _ in range(MAX_SCAN_DEPTH + 2):
        nested = [nested]
    with pytest.raises(ValueError, match="Profundidade máxima"):
        scan_payload_zero_pii(nested)


def test_models_direitos_pack_and_normalize_key() -> None:
    assert len(ALL_UFS) == 27
    assert normalize_key("NomeCompleto!") == "nome_completo"
    assert normalize_key("Número_DITR") == "numero_ditr"

    direitos_policy = BASE_ZERO_PII_POLICY.merge(DIREITOS_PII_PACK)
    assert is_prohibited_key("localizador_pnr", direitos_policy)
    assert is_prohibited_key("numero_ciptea", direitos_policy)
    assert is_prohibited_key("e2e_id", direitos_policy)
    assert is_prohibited_key("chave_nfse", BASE_ZERO_PII_POLICY)
    assert is_prohibited_key("codigo_acesso_simples", BASE_ZERO_PII_POLICY)

    class SampleIn(StrictZeroPIIModel):
        descricao: str = ""

    assert SampleIn(descricao="simulacao ok").descricao == "simulacao ok"
    with pytest.raises(ValidationError):
        SampleIn.model_validate({"cpf": "123.456.789-01"})
    with pytest.raises(ValidationError):
        SampleIn.model_validate({"extra": 1})

    SaudeBase = make_zero_pii_base(
        BASE_ZERO_PII_POLICY.merge(SAUDE_PII_PACK),
        name="SaudeZeroPIIBase",
    )
    assert SaudeBase.__name__ == "SaudeZeroPIIBase"

    class SaudeIn(SaudeBase):  # type: ignore[valid-type,misc]
        cpf_regular: bool = True
        texto: str = ""

    assert SaudeIn(cpf_regular=True, texto="7891234567890").cpf_regular is True
    with pytest.raises(ValidationError):
        SaudeIn.model_validate({"cpf_regular": True, "texto": "CID-10: E11.9"})
    with pytest.raises(ValidationError):
        SaudeIn.model_validate({"prontuario_id": "abc"})

    class Out(StrictOutputModel):
        ok: bool = True

    out = Out()
    with pytest.raises(ValidationError):
        out.ok = False  # type: ignore[misc]
