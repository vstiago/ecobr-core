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


def test_email_redos_fast_path_and_bounds() -> None:
    import time

    for payload in ("a" * 50_000, "a." * 25_000 + "@b", "x" * 25_000 + "@" + "y." * 12_500):
        t0 = time.perf_counter()
        assert detect_pii_in_string(payload, BASE_ZERO_PII_POLICY) is None
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"Regex demorou {elapsed:.4f}s para payload de len={len(payload)}"
    assert detect_pii_in_string("contato@exemplo.com.br", BASE_ZERO_PII_POLICY) is not None


def test_mapping_key_pii_is_never_echoed() -> None:
    raw_cpf = "123.456.789-00"
    for payload in ({raw_cpf: "ok"}, {raw_cpf: raw_cpf}):
        with pytest.raises(ValueError) as exc_info:
            scan_payload_zero_pii(payload)
        assert raw_cpf not in str(exc_info.value)
        assert "<chave-omitida>" in str(exc_info.value)


def test_acronym_camelcase_extend_flag_and_saude_phone() -> None:
    agro_policy = BASE_ZERO_PII_POLICY.merge(AGRO_PII_PACK)
    saude_policy = BASE_ZERO_PII_POLICY.merge(SAUDE_PII_PACK)

    for key in ("CPFUsuario", "NISNumero", "CNPJEmpresa", "CEPOficial"):
        assert is_prohibited_key(key, BASE_ZERO_PII_POLICY), key
    assert is_prohibited_key("CARCodigo", agro_policy)
    assert is_prohibited_key("CNSNumero", saude_policy)

    assert BASE_ZERO_PII_POLICY.extend(match_collapsed_keys=False).match_collapsed_keys is False
    assert BASE_ZERO_PII_POLICY.extend(match_collapsed_keys=None).match_collapsed_keys is True

    for phone in ("(11) 91234 5678", "11 91234 5678"):
        assert detect_pii_in_string(phone, BASE_ZERO_PII_POLICY) is None
        assert detect_pii_in_string(phone, saude_policy) is not None


def test_policy_extend_merges_all_fields_without_mutation() -> None:
    import re

    custom_re = re.compile(r"\bSEC-\d{3,}\b")

    def _detect_custom(value: str) -> str | None:
        return "Token secreto detectado." if custom_re.search(value) else None

    custom = BASE_ZERO_PII_POLICY.extend(
        prohibited_keys=frozenset({"matricula_custom"}),
        prohibited_key_tokens=frozenset({"tokensecreto"}),
        prohibited_key_prefixes=("interno_",),
        prohibited_key_phrases=("codigo_interno",),
        allowed_keys=frozenset({"pis_flag_meta"}),
        allowed_boolean_keys=frozenset({"cpf_valido_flag"}),
        allowed_optional_boolean_keys=frozenset({"nis_opcional_flag"}),
        allowed_integer_keys={"qtd_lotes": (1, 100)},
        string_detectors=(_detect_custom,),
        key_error_hint="Hint customizado.",
    )
    # Extra forbidden keys/tokens/prefixes/phrases sem mutar BASE_ZERO_PII_POLICY
    assert is_prohibited_key("matricula_custom", custom)
    assert not is_prohibited_key("matricula_custom", BASE_ZERO_PII_POLICY)
    assert is_prohibited_key("campo_tokensecreto_x", custom)
    assert not is_prohibited_key("campo_tokensecreto_x", BASE_ZERO_PII_POLICY)
    assert is_prohibited_key("interno_abc", custom)
    assert not is_prohibited_key("interno_abc", BASE_ZERO_PII_POLICY)
    assert is_prohibited_key("meu_codigo_interno_x", custom)
    assert not is_prohibited_key("meu_codigo_interno_x", BASE_ZERO_PII_POLICY)

    # Allowed keys e allowlists tipadas
    assert not is_prohibited_key("pis_flag_meta", custom)
    assert is_prohibited_key("pis_flag_meta", BASE_ZERO_PII_POLICY)
    assert_no_pii_in_mapping(
        {
            "pis_flag_meta": "ok",
            "cpf_valido_flag": True,
            "nis_opcional_flag": None,
            "qtd_lotes": 10,
        },
        custom,
    )
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"cpf_valido_flag": "sim"}, custom)
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"nis_opcional_flag": 1}, custom)
    with pytest.raises(ValueError):
        assert_no_pii_in_mapping({"qtd_lotes": 101}, custom)

    # Extra regex detector (base não é mutada)
    assert detect_pii_in_string("valor SEC-1234", custom) == "Token secreto detectado."
    assert detect_pii_in_string("valor SEC-12", custom) is None
    assert detect_pii_in_string("valor SEC-1234", BASE_ZERO_PII_POLICY) is None

    # Hint customizado propagado
    with pytest.raises(ValueError, match="Hint customizado"):
        scan_payload_zero_pii({"matricula_custom": "x"}, custom)
    assert BASE_ZERO_PII_POLICY.key_error_hint != "Hint customizado."

    # Comportamento intencional sem split cego letra/dígito
    assert normalize_key("CNPJ123Empresa") == "cnpj123_empresa"
    assert normalize_key("cid10") == "cid10"
