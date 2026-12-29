"""Testes dos modelos de citação, prazos, etapas e validação de URL HTTPS."""

from __future__ import annotations

from datetime import date

import pytest
from pydantic import ValidationError

from ecobr_core.citations import (
    ActionStep,
    CrossLink,
    LegalCitation,
    StatutoryDeadline,
    validate_https_url,
)


def test_validate_https_url_accepts_valid_and_none() -> None:
    assert validate_https_url(None) is None
    assert (
        validate_https_url("  https://www.planalto.gov.br/ccivil_03/leis/l8078compilado.htm  ")
        == "https://www.planalto.gov.br/ccivil_03/leis/l8078compilado.htm"
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://www.gov.br/",
        "javascript:alert(1)",
        "https://user:pass@www.gov.br/",
        "https://www.gov.br/path with spaces",
        "https://www.gov.br/\r\nX-Injected: 1",
        "https://www.gov.br\\evil",
    ],
)
def test_validate_https_url_rejects_unsafe(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_https_url(bad_url)


def test_citation_models_frozen_and_strict() -> None:
    cit = LegalCitation(
        norma="Decreto nº 13.219/2026",
        dispositivo="art. 1º",
        url_oficial="https://www.planalto.gov.br/ccivil_03/_ato2023-2026/2026/decreto/d13219.htm",
        resumo="Fixa o salário mínimo de 2027 em R$ 1.743,00.",
    )
    assert cit.provisional is False
    with pytest.raises(ValidationError):
        cit.norma = "outro"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        LegalCitation.model_validate({"norma": "Lei", "dispositivo": "1", "extra": 1})

    deadline = StatutoryDeadline(
        descricao="Resposta OuvSUS",
        prazo_quantidade=24,
        unidade="horas",
        data_limite=date(2027, 1, 2),
        base_legal="RN ANS nº 566/2022",
    )
    assert deadline.unidade == "horas"
    with pytest.raises(ValidationError):
        StatutoryDeadline(
            descricao="Invalido",
            prazo_quantidade=-1,
            unidade="dias_corridos",
            base_legal="Lei",
        )

    step = ActionStep(
        ordem=1,
        canal="Gov.br",
        acao="Protocolar pedido",
        url_oficial="https://www.gov.br/",
    )
    assert step.documentos_sugeridos == []
    with pytest.raises(ValidationError):
        ActionStep(ordem=0, canal="Gov.br", acao="Inválido")

    link = CrossLink(
        app_id="direitos",
        titulo="Direitos BR",
        url="https://vstiago.github.io/direitos-br/",
        motivo="Conferir elegibilidade ao CadÚnico.",
    )
    assert link.app_id == "direitos"
    with pytest.raises(ValidationError):
        CrossLink(app_id="direitos", titulo="Ruim", url="http://vstiago.github.io/")


def test_validate_https_url_rejects_edge_control_chars() -> None:
    assert validate_https_url(" https://www.gov.br/ ") == "https://www.gov.br/"
    for bad in ("https://www.gov.br/\n", "\thttps://www.gov.br/", "https://www.gov.br/\r"):
        with pytest.raises(ValueError):
            validate_https_url(bad)


def test_validate_https_url_ports_and_ip_literals() -> None:
    assert validate_https_url("https://www.gov.br:443/portal") == "https://www.gov.br:443/portal"
    assert validate_https_url("https://www.gov.br:0443/portal") == "https://www.gov.br:0443/portal"
    for bad in (
        "https://www.gov.br:8443/portal",
        "https://www.gov.br:80/portal",
        "https://www.gov.br:abc/portal",
        "https://127.0.0.1/secret",
        "https://127.0.0.1./secret",
        "https://192.168.0.10/x",
        "https://[::1]/secret",
        "https://[2001:db8::1]/secret",
    ):
        with pytest.raises(ValueError):
            validate_https_url(bad)
