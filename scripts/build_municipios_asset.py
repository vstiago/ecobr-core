#!/usr/bin/env python3
"""Constrói o ativo determinístico ``br-municipios-YYYY.json.gz`` + manifesto SHA-256.

Fonte oficial padrão: API de Localidades do IBGE
(``https://servicodados.ibge.gov.br/api/v1/localidades/municipios``).
Suporta também ``--input-json <arquivo>`` para builds reprodutíveis 100% offline.

O artefato gerado é destinado a releases de dados dedicadas (``data-municipios-YYYY.MM``)
no GitHub Releases de ``vstiago/ecobr-core`` — nunca embutido na wheel PyPI.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ecobr_core.snapshots import (
    atomic_write_bytes,
    atomic_write_text,
    compute_bytes_sha256,
    http_get_bytes,
    read_regular_file_nofollow,
)
from ecobr_core.zero_pii import ALL_UFS, BASE_ZERO_PII_POLICY, scan_payload_zero_pii

IBGE_MUNICIPIOS_URL = "https://servicodados.ibge.gov.br/api/v1/localidades/municipios"
IBGE_ALLOWED_HOSTS: tuple[str, ...] = ("servicodados.ibge.gov.br",)
DEFAULT_EXPECTED_COUNT = 5571
SCHEMA_VERSION = "1.0.0"
MAX_INPUT_BYTES = 64 * 1024 * 1024
_IBGE_CODE_RE = re.compile(r"^\d{7}$")
_VIGENCIA_RE = re.compile(r"^\d{4}\.(?:0[1-9]|1[0-2])$")
_DECIMAL_4_RE = re.compile(r"^-?\d+(?:\.\d{1,4})?$")
_CATALOG_PII_POLICY = BASE_ZERO_PII_POLICY.extend(allowed_keys=frozenset({"nome"}))


class MunicipioRecord(BaseModel):
    """Registro canônico mínimo de município brasileiro (IBGE 7 dígitos, Zero-PII)."""

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)

    codigo_ibge: str
    nome: str = Field(min_length=1)
    uf: str
    regiao: str = Field(min_length=1)
    microrregiao: str | None = None
    mesorregiao: str | None = None
    centroide_lat: str | None = None
    centroide_lon: str | None = None

    @field_validator("codigo_ibge")
    @classmethod
    def _validate_codigo_ibge(cls, value: str) -> str:
        if not _IBGE_CODE_RE.fullmatch(value):
            raise ValueError(f"codigo_ibge inválido (esperado 7 dígitos): {value!r}.")
        return value

    @field_validator("uf")
    @classmethod
    def _validate_uf(cls, value: str) -> str:
        upper = value.upper()
        if upper not in ALL_UFS:
            raise ValueError(f"UF inválida: {value!r}.")
        return upper

    @field_validator("centroide_lat", "centroide_lon")
    @classmethod
    def _validate_coord(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _DECIMAL_4_RE.fullmatch(value):
            raise ValueError(f"Coordenada decimal inválida (máx. 4 casas): {value!r}.")
        return value


class MunicipiosManifest(BaseModel):
    """Manifesto SHA-256 do ativo compartilhado ``br-municipios-YYYY.json.gz``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str
    release_tag: str
    filename: str
    sha256: str
    size_bytes: int = Field(gt=0)
    uncompressed_size_bytes: int = Field(gt=0)
    count: int = Field(gt=0)
    source_url: str
    vigencia: str
    license: str = "Dados Abertos IBGE (uso público)"


def _parse_ibge_api_item(item: dict[str, Any]) -> MunicipioRecord:
    raw_id = item.get("id")
    if isinstance(raw_id, bool) or not isinstance(raw_id, (int, str)):
        raise ValueError(f"Item IBGE sem 'id' válido: {item!r}.")
    codigo = f"{int(raw_id):07d}" if isinstance(raw_id, int) else str(raw_id).strip()
    nome = str(item.get("nome") or "").strip()

    micro = item.get("microrregiao")
    meso = micro.get("mesorregiao") if isinstance(micro, dict) else None
    uf_obj = meso.get("UF") if isinstance(meso, dict) else None
    micro_name = (
        str(micro.get("nome")).strip() if isinstance(micro, dict) and micro.get("nome") else None
    )
    meso_name = (
        str(meso.get("nome")).strip() if isinstance(meso, dict) and meso.get("nome") else None
    )

    # Fallback para municípios recentes (ex.: 5101837) onde microrregiao pode vir nula na API IBGE.
    if not isinstance(uf_obj, dict):
        reg_imed = item.get("regiao-imediata")
        reg_inter = reg_imed.get("regiao-intermediaria") if isinstance(reg_imed, dict) else None
        uf_obj = reg_inter.get("UF") if isinstance(reg_inter, dict) else None
    if not isinstance(uf_obj, dict):
        raise ValueError(f"Item IBGE {codigo} sem metadados de UF.")

    uf = str(uf_obj.get("sigla") or "").strip().upper()
    regiao_obj = uf_obj.get("regiao")
    regiao = str(regiao_obj.get("nome") or "").strip() if isinstance(regiao_obj, dict) else ""
    if not regiao:
        raise ValueError(f"Item IBGE {codigo} sem metadados de região.")

    return MunicipioRecord(
        codigo_ibge=codigo,
        nome=nome,
        uf=uf,
        regiao=regiao,
        microrregiao=micro_name,
        mesorregiao=meso_name,
    )


def normalize_municipios_payload(
    raw_data: Any,
    *,
    expected_count: int = DEFAULT_EXPECTED_COUNT,
    allow_count_mismatch: bool = False,
) -> list[MunicipioRecord]:
    """Valida, normaliza, deduplica e ordena municípios a partir da API IBGE ou JSON canônico."""
    if isinstance(raw_data, dict):
        items = raw_data.get("municipios")
        if not isinstance(items, list):
            raise ValueError("Payload dict deve conter lista 'municipios'.")
    elif isinstance(raw_data, list):
        items = raw_data
    else:
        raise ValueError("Payload de municípios deve ser lista ou objeto com chave 'municipios'.")

    records: list[MunicipioRecord] = []
    seen_codes: set[str] = set()
    for entry in items:
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada de município inválida (esperado dict): {entry!r}.")
        record = (
            MunicipioRecord.model_validate(entry)
            if "codigo_ibge" in entry
            else _parse_ibge_api_item(entry)
        )
        if record.codigo_ibge in seen_codes:
            raise ValueError(f"codigo_ibge duplicado: {record.codigo_ibge}.")
        seen_codes.add(record.codigo_ibge)
        records.append(record)

    records.sort(key=lambda r: r.codigo_ibge)

    if not allow_count_mismatch and len(records) != expected_count:
        raise ValueError(
            f"Contagem de municípios divergente: esperado {expected_count}, obtido {len(records)}."
        )

    return records


def build_municipios_artifacts(
    raw_data: Any,
    *,
    vigencia: str,
    source_url: str = IBGE_MUNICIPIOS_URL,
    expected_count: int = DEFAULT_EXPECTED_COUNT,
    allow_count_mismatch: bool = False,
) -> tuple[str, bytes, str, str, str]:
    """Gera bytes gzip determinísticos, manifesto JSON e texto ``SHA256SUMS``."""
    if not _VIGENCIA_RE.fullmatch(vigencia):
        raise ValueError(f"Vigência inválida (esperado YYYY.MM): {vigencia!r}.")

    year = vigencia.split(".", 1)[0]
    release_tag = f"data-municipios-{vigencia}"
    gz_filename = f"br-municipios-{year}.json.gz"
    manifest_filename = f"br-municipios-{year}-manifest.json"

    records = normalize_municipios_payload(
        raw_data,
        expected_count=expected_count,
        allow_count_mismatch=allow_count_mismatch,
    )
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "vigencia": vigencia,
        "source_url": source_url,
        "count": len(records),
        "municipios": [r.model_dump(mode="json", exclude_none=True) for r in records],
    }

    # Valida valores (permitindo a chave de catálogo 'nome', mas rejeitando qualquer PII embutido).
    scan_payload_zero_pii(payload, policy=_CATALOG_PII_POLICY)

    raw_json_bytes = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0, compresslevel=9) as gz:
        gz.write(raw_json_bytes)
    gz_bytes = gz_buf.getvalue()
    gz_sha256 = compute_bytes_sha256(gz_bytes)

    manifest = MunicipiosManifest(
        schema_version=SCHEMA_VERSION,
        release_tag=release_tag,
        filename=gz_filename,
        sha256=gz_sha256,
        size_bytes=len(gz_bytes),
        uncompressed_size_bytes=len(raw_json_bytes),
        count=len(records),
        source_url=source_url,
        vigencia=vigencia,
    )
    manifest_text = (
        json.dumps(manifest.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n"
    )
    manifest_sha256 = compute_bytes_sha256(manifest_text.encode("utf-8"))
    sha256sums_text = f"{gz_sha256}  {gz_filename}\n{manifest_sha256}  {manifest_filename}\n"
    return gz_filename, gz_bytes, manifest_filename, manifest_text, sha256sums_text


def _fetch_ibge_json(source_url: str, *, timeout: float) -> Any:
    _, body = http_get_bytes(
        source_url,
        headers={
            "Accept": "application/json",
            "User-Agent": "ecobr-core-data-municipios-builder/1.0",
        },
        timeout=timeout,
        max_bytes=MAX_INPUT_BYTES,
        allowed_hosts=IBGE_ALLOWED_HOSTS,
        redirect_policy="no_redirect",
    )
    return json.loads(body.decode("utf-8"))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Gera br-municipios-YYYY.json.gz, manifesto JSON e SHA256SUMS (IBGE)."
    )
    parser.add_argument(
        "--vigencia",
        required=True,
        help="Competência da release de dados no formato YYYY.MM (ex.: 2026.12).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Diretório de saída para os artefatos gerados (fora de src/ecobr_core).",
    )
    parser.add_argument(
        "--input-json",
        type=Path,
        default=None,
        help="Caminho local de JSON IBGE ou canônico para build 100%% offline.",
    )
    parser.add_argument(
        "--source-url",
        default=IBGE_MUNICIPIOS_URL,
        help="URL oficial HTTPS da fonte (padrão: API de Localidades do IBGE).",
    )
    parser.add_argument(
        "--expected-count",
        type=int,
        default=DEFAULT_EXPECTED_COUNT,
        help=f"Contagem exata esperada de municípios (padrão: {DEFAULT_EXPECTED_COUNT}).",
    )
    parser.add_argument(
        "--allow-count-mismatch",
        action="store_true",
        help="Permite contagem diferente de --expected-count (ex.: fixtures de teste).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Timeout HTTP em segundos ao consultar o IBGE.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.input_json is not None:
        raw_bytes = read_regular_file_nofollow(args.input_json, MAX_INPUT_BYTES)
        raw_data = json.loads(raw_bytes.decode("utf-8"))
    else:
        raw_data = _fetch_ibge_json(args.source_url, timeout=args.timeout)

    gz_name, gz_bytes, man_name, man_text, sums_text = build_municipios_artifacts(
        raw_data,
        vigencia=args.vigencia,
        source_url=args.source_url,
        expected_count=args.expected_count,
        allow_count_mismatch=args.allow_count_mismatch,
    )

    out_dir: Path = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(out_dir / gz_name, gz_bytes)
    atomic_write_text(out_dir / man_name, man_text)
    atomic_write_text(out_dir / "SHA256SUMS", sums_text)
    print(f"OK: escritos {gz_name} ({len(gz_bytes)} bytes), {man_name} e SHA256SUMS em {out_dir}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
