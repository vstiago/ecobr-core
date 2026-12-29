# ecobr-core

Núcleo Python compartilhado do **Ecossistema Aberto BR** — primitivos determinísticos, Zero-PII, 100% stdlib + `pydantic>=2.10,<3`, com paridade byte-a-byte com o runtime JS de [`ecobr-kit`](https://github.com/vstiago/ecobr-kit).

*Shared deterministic Python runtime package for Brazilian civic-tech engines (`direitos-br`, `mei-br`, `estudante-br`, `saude-br`, `campo-br`, `atlas-risco-br`). Core runtime dependency is strictly `pydantic>=2.10,<3`; MCP helpers live behind the optional `ecobr-core[mcp]` extra.*

## Instalação / Installation

```bash
pip install ecobr-core            # núcleo enxuto (apenas pydantic>=2.10,<3)
pip install "ecobr-core[mcp]"     # inclui helpers para mcp>=2.3.0,<3
```

## Módulos

- `ecobr_core.money` — Aritmética exata `Decimal` (`ROUND_HALF_UP`), rejeição de `float`/`bool`, parsing BR/ISO, centavos inteiros, formatação `R$` e rolagem de dias úteis (fins de semana).
- `ecobr_core.zero_pii` — Política declarativa `ZeroPIIPolicy` (`BASE_ZERO_PII_POLICY` + packs opt-in `AGRO_PII_PACK`, `SAUDE_PII_PACK`, `EDUCACAO_PII_PACK`, `DIREITOS_PII_PACK`), `make_zero_pii_base`, `StrictZeroPIIModel`, `StrictOutputModel`, `UfBrasil` e `ALL_UFS`.
- `ecobr_core.citations` — `validate_https_url`, `LegalCitation`, `StatutoryDeadline`, `ActionStep` e `CrossLink`.
- `ecobr_core.params` — Carregador genérico de tabelas TOML versionadas por data de vigência (`DomainParamsMeta`, `load_toml_versions`, `select_params_for_date`, `select_params_by_version_or_date`, `summarize_versions`).
- `ecobr_core.normativa` — Tabelas federais compartilhadas (`2026-01`, `2026-10`, `2027-01` com SM Decreto nº 13.219/2026, INSS/RGPS, IRPF Lei nº 15.270/2025, CadÚnico/Bolsa Família) e `icms_uf.toml` (27 UFs).
- `ecobr_core.snapshots` — I/O seguro (`O_NOFOLLOW`, `atomic_write_*`), SHA-256 (`hmac.compare_digest`), extração limitada de `.gz`/`.zip` (anti zip-slip, symlinks e bombs), HTTPS `urllib` (`no_redirect` / `https_allowlisted_redirects`) e descoberta de assets em GitHub Releases (REST + fallback Atom).
- `ecobr_core.ics` — Geração `.ics` RFC 5545 (folding UTF-8, `RRULE`, `CATEGORIES`, `VALARM`, CRLF) com paridade byte-a-byte com `ecobr-kit/report-core.js`.
- `ecobr_core.mcp` *(extra opcional `ecobr-core[mcp]`)* — `READ_ONLY_ANNOTATIONS`, sanitização Zero-PII/paths de erros Pydantic e MCP, guards de argumentos e `run_stdio_server`.

## Garantias de Dependências e SemVer

- **Core:** exclusivamente `pydantic>=2.10,<3` + stdlib Python `>=3.12`. Sem `httpx`, `pillow`, `click`, `mcp`, `duckdb` ou deps de ETL.
- **`import ecobr_core`:** nunca importa `ecobr_core.mcp` eagerly.
- **Testes:** 100% offline (sem chamadas de rede em testes unitários).
- **SemVer:** API pública estável em `0.x` com notas de migração por minor; licença MIT.

## Notas de Adoção

- **Zero-PII pack-first:** Ao compor um pack de domínio com a política base, prefira `PACK.merge(BASE_ZERO_PII_POLICY).extend(key_error_hint=PACK.key_error_hint)` para que detectores específicos (CAR, NIRF/CIB, CNS, CID, ENEM) executem antes de regras genéricas (`14 dígitos`, `RG`).
- **Paridade JS de citações (`provisional`):** `LegalCitation` e `StatutoryDeadline` expõem `provisional: bool = False`. Adotantes com testes `deepStrictEqual` contra JS legado podem emitir `provisional: false` no JS ou omitir o campo quando `False` via `@model_serializer(mode="wrap")`.
- **Contratos `money.to_cents` / `money.from_cents`:** levantam `TypeError` (e não `ValueError`, como em implementações legadas) quando recebem `bool` ou `float`, preservando aritmética decimal exata.
- **Nomes e mensagens canônicos:**
  - Salário mínimo nacional em `ecobr_core.normativa`: `SalarioMinimoParams.valor`.
  - Limite negativo de leitura/descompressão/download em `ecobr_core.snapshots`: levanta `ValueError("max_bytes deve ser não negativo.")`.
  - Versão normativa inexistente em `ecobr_core.params.select_params_by_version_or_date`: levanta `ValueError` com prefixo `"Versão normativa inválida"`.
- **URLs em `citations.validate_https_url`:** paridade com `snapshots.assert_safe_https_url` — exige `https://`, rejeita credenciais, caracteres de controle, barras invertidas, portas diferentes de `443` e endereços IP literais (IPv4/IPv6).

## Releases de Dados

- Veja [docs/data-releases.md](docs/data-releases.md) para a convenção de ativos compartilhados `data-municipios-YYYY.MM` (gerados por `scripts/build_municipios_asset.py` e publicados apenas em GitHub Releases, nunca na wheel PyPI).

