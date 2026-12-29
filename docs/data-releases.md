# Releases de Dados (`data-municipios-YYYY.MM`)

O repositório `vstiago/ecobr-core` hospeda a base compartilhada de municípios brasileiros (IBGE) como **ativos de dados imutáveis em GitHub Releases**, separados das tags SemVer de código (`v0.x.y`) e **nunca embutidos na wheel PyPI**.

## Convenção de Tags e Artefatos

- **Tag dedicada:** `data-municipios-YYYY.MM` (ex.: `data-municipios-2026.12`).
- **Artefatos da release:**
  - `br-municipios-YYYY.json.gz` — JSON determinístico (`sort_keys=True`, `mtime=0`, gzip nível 9), ordenado por `codigo_ibge` (7 dígitos).
  - `br-municipios-YYYY-manifest.json` — metadados (`schema_version`, `release_tag`, `filename`, `sha256`, `size_bytes`, `uncompressed_size_bytes`, `count`, `source_url`, `vigencia`, `license`).
  - `SHA256SUMS` — checksums SHA-256 dos artefatos acima.

## Schema Canônico Mínimo

Cada item em `municipios` contém:

- `codigo_ibge`: string numérica de exatamente 7 dígitos (ex.: `"3550308"`).
- `nome`: nome oficial do município (validado contra padrões PII embutidos).
- `uf`: sigla de 2 letras maiúsculas (`ALL_UFS`).
- `regiao`: nome da grande região IBGE (`Norte`, `Nordeste`, `Centro-Oeste`, `Sudeste`, `Sul`).
- Campos opcionais (omitidos quando `null`): `microrregiao`, `mesorregiao`, `centroide_lat`, `centroide_lon` (strings decimais com até 4 casas).

> **Nota sobre contagem IBGE:** O padrão de `scripts/build_municipios_asset.py` é `--expected-count 5571` (5.570 municípios históricos + Boa Esperança do Norte/MT `5101837`, instalado em 01/01/2025). Os repositórios `atlas-risco-br` e `campo-br` adicionam 2 áreas operacionais aquáticas do IBGE (`4300001` Lagoa Mirim/RS e `4300002` Lagoa dos Patos/RS), totalizando `5.573` registros territoriais.

## Como Gerar e Publicar

```bash
# Build online a partir da API oficial de Localidades do IBGE:
uv run python scripts/build_municipios_asset.py \
  --vigencia 2026.12 \
  --output-dir dist-data

# Ou build 100% offline a partir de JSON salvo localmente:
uv run python scripts/build_municipios_asset.py \
  --vigencia 2026.12 \
  --input-json municipios-ibge.json \
  --output-dir dist-data

# Publicação via GitHub Actions (recomendado, imutável com --latest=false):
#   - push de tag `data-municipios-2026.12`, ou
#   - workflow_dispatch em `.github/workflows/data-release-municipios.yml` com input `vigencia=2026.12`
#
# Ou publicação manual (apenas após revisão e aprovação):
gh release create data-municipios-2026.12 \
  dist-data/br-municipios-2026.json.gz \
  dist-data/br-municipios-2026-manifest.json \
  dist-data/SHA256SUMS \
  --latest=false \
  --title "data-municipios-2026.12 (IBGE)" \
  --notes "Ativo compartilhado de municípios IBGE (determinístico, SHA-256 verificado)."
```

## Consumo via `ecobr_core.snapshots`

Os ETLs de `campo-br`, `atlas-risco-br`, `saude-br` e `estudante-br` podem descobrir e baixar a release mais recente com `discover_github_release_assets("vstiago/ecobr-core", None, tag_prefix="data-municipios-", filenames=[...])` e validar `br-municipios-YYYY.json.gz` com `read_regular_file_nofollow`, `verify_bytes_sha256` e `decompress_gzip_bytes_bounded` antes da leitura JSON.

## Releases Publicadas

| Tag | Municípios | Artefatos | SHA-256 (`br-municipios-YYYY.json.gz`) | Publicação |
| --- | ---: | --- | --- | --- |
| [`data-municipios-2026.12`](https://github.com/vstiago/ecobr-core/releases/tag/data-municipios-2026.12) | 5.571 | `br-municipios-2026.json.gz` (76.859 bytes), `br-municipios-2026-manifest.json` (434 bytes), `SHA256SUMS` | `650773de217b1f663e832cb46080793b2de5dd09df5ec2fb32416635f37cbbe7` | `.github/workflows/data-release-municipios.yml` (`--latest=false`) |

