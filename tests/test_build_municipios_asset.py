"""Testes offline para scripts/build_municipios_asset.py (data-municipios-YYYY.MM)."""

from __future__ import annotations

import gzip
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from ecobr_core.snapshots import (
    compute_bytes_sha256,
    read_regular_file_nofollow,
    verify_bytes_sha256,
)

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "build_municipios_asset.py"


def _load_builder_module() -> Any:
    spec = importlib.util.spec_from_file_location("build_municipios_asset", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_SAMPLE_IBGE_API: list[dict[str, Any]] = [
    {
        "id": 3550308,
        "nome": "São Paulo",
        "microrregiao": {
            "nome": "São Paulo",
            "mesorregiao": {
                "nome": "Metropolitana de São Paulo",
                "UF": {"sigla": "SP", "regiao": {"nome": "Sudeste"}},
            },
        },
    },
    {
        # Simula município recente (ex.: Boa Esperança do Norte/MT) com microrregiao nula.
        "id": 5101837,
        "nome": "Boa Esperança do Norte",
        "microrregiao": None,
        "regiao-imediata": {
            "regiao-intermediaria": {
                "UF": {"sigla": "MT", "regiao": {"nome": "Centro-Oeste"}},
            }
        },
    },
    {
        "id": 1100015,
        "nome": "Alta Floresta D'Oeste",
        "microrregiao": {
            "nome": "Cacoal",
            "mesorregiao": {
                "nome": "Leste Rondoniense",
                "UF": {"sigla": "RO", "regiao": {"nome": "Norte"}},
            },
        },
    },
]


def test_build_artifacts_deterministic_sorted_and_ibge_fallback() -> None:
    mod = _load_builder_module()
    gz_name_1, gz_1, man_name_1, man_txt_1, sums_1 = mod.build_municipios_artifacts(
        _SAMPLE_IBGE_API,
        vigencia="2026.12",
        expected_count=3,
    )
    gz_name_2, gz_2, man_name_2, man_txt_2, sums_2 = mod.build_municipios_artifacts(
        list(reversed(_SAMPLE_IBGE_API)),
        vigencia="2026.12",
        expected_count=3,
    )

    assert gz_name_1 == gz_name_2 == "br-municipios-2026.json.gz"
    assert man_name_1 == man_name_2 == "br-municipios-2026-manifest.json"
    assert gz_1 == gz_2
    assert man_txt_1 == man_txt_2
    assert sums_1 == sums_2

    payload = json.loads(gzip.decompress(gz_1).decode("utf-8"))
    assert payload["count"] == 3
    assert [m["codigo_ibge"] for m in payload["municipios"]] == [
        "1100015",
        "3550308",
        "5101837",
    ]
    assert payload["municipios"][2]["uf"] == "MT"
    assert payload["municipios"][2]["regiao"] == "Centro-Oeste"

    manifest = json.loads(man_txt_1)
    assert manifest["release_tag"] == "data-municipios-2026.12"
    assert manifest["size_bytes"] == len(gz_1)
    assert verify_bytes_sha256(gz_1, manifest["sha256"]) is True


def test_rejects_duplicates_invalid_code_invalid_uf_and_count_mismatch() -> None:
    mod = _load_builder_module()

    with pytest.raises(ValueError, match="duplicado"):
        mod.build_municipios_artifacts(
            [
                {"codigo_ibge": "3550308", "nome": "São Paulo", "uf": "SP", "regiao": "Sudeste"},
                {"codigo_ibge": "3550308", "nome": "São Paulo", "uf": "SP", "regiao": "Sudeste"},
            ],
            vigencia="2026.12",
            expected_count=2,
        )

    with pytest.raises(ValueError, match="7 dígitos"):
        mod.build_municipios_artifacts(
            [{"codigo_ibge": "35503", "nome": "Curto", "uf": "SP", "regiao": "Sudeste"}],
            vigencia="2026.12",
            expected_count=1,
        )

    with pytest.raises(ValueError, match="UF inválida"):
        mod.build_municipios_artifacts(
            [{"codigo_ibge": "3550308", "nome": "Inválido", "uf": "XX", "regiao": "Sudeste"}],
            vigencia="2026.12",
            expected_count=1,
        )

    with pytest.raises(ValueError, match="Contagem de municípios divergente"):
        mod.build_municipios_artifacts(
            _SAMPLE_IBGE_API,
            vigencia="2026.12",
            expected_count=5571,
        )


def test_rejects_embedded_pii_in_municipality_name() -> None:
    mod = _load_builder_module()
    with pytest.raises(ValueError, match=r"(?i)zero-pii"):
        mod.build_municipios_artifacts(
            [
                {
                    "codigo_ibge": "3550308",
                    "nome": "Cidade 123.456.789-01",
                    "uf": "SP",
                    "regiao": "Sudeste",
                }
            ],
            vigencia="2026.12",
            expected_count=1,
        )


def test_cli_offline_input_json_end_to_end(tmp_path: Path) -> None:
    mod = _load_builder_module()
    in_file = tmp_path / "ibge_sample.json"
    in_file.write_text(json.dumps(_SAMPLE_IBGE_API), encoding="utf-8")
    out_dir = tmp_path / "release_assets"

    rc = mod.main(
        [
            "--vigencia",
            "2026.12",
            "--input-json",
            str(in_file),
            "--output-dir",
            str(out_dir),
            "--allow-count-mismatch",
        ]
    )
    assert rc == 0

    gz_path = out_dir / "br-municipios-2026.json.gz"
    man_path = out_dir / "br-municipios-2026-manifest.json"
    sums_path = out_dir / "SHA256SUMS"
    assert gz_path.is_file()
    assert man_path.is_file()
    assert sums_path.is_file()

    gz_bytes = read_regular_file_nofollow(gz_path, 1024 * 1024)
    man_bytes = read_regular_file_nofollow(man_path, 1024 * 1024)
    manifest = json.loads(man_bytes.decode("utf-8"))
    assert verify_bytes_sha256(gz_bytes, manifest["sha256"]) is True
    assert manifest["size_bytes"] == len(gz_bytes)
    assert manifest["count"] == 3

    expected_sums = (
        f"{compute_bytes_sha256(gz_bytes)}  br-municipios-2026.json.gz\n"
        f"{compute_bytes_sha256(man_bytes)}  br-municipios-2026-manifest.json\n"
    )
    assert sums_path.read_text(encoding="utf-8") == expected_sums


def test_rejects_invalid_vigencia_month() -> None:
    mod = _load_builder_module()
    for bad_vig in ("2026.00", "2026.13", "2026-12", "26.12"):
        with pytest.raises(ValueError, match="Vigência inválida"):
            mod.build_municipios_artifacts(
                _SAMPLE_IBGE_API,
                vigencia=bad_vig,
                expected_count=3,
            )
    for good_vig in ("2026.01", "2026.12"):
        _, _, _, man_txt, _ = mod.build_municipios_artifacts(
            _SAMPLE_IBGE_API,
            vigencia=good_vig,
            expected_count=3,
        )
        assert json.loads(man_txt)["vigencia"] == good_vig
