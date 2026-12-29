"""Política declarativa Zero-PII compartilhada com packs opt-in por domínio."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

type StringDetector = Callable[[str], str | None]

type UfBrasil = Literal[
    "AC",
    "AL",
    "AM",
    "AP",
    "BA",
    "CE",
    "DF",
    "ES",
    "GO",
    "MA",
    "MG",
    "MS",
    "MT",
    "PA",
    "PB",
    "PE",
    "PI",
    "PR",
    "RJ",
    "RN",
    "RO",
    "RR",
    "RS",
    "SC",
    "SE",
    "SP",
    "TO",
]

ALL_UFS: tuple[UfBrasil, ...] = (
    "AC",
    "AL",
    "AM",
    "AP",
    "BA",
    "CE",
    "DF",
    "ES",
    "GO",
    "MA",
    "MG",
    "MS",
    "MT",
    "PA",
    "PB",
    "PE",
    "PI",
    "PR",
    "RJ",
    "RN",
    "RO",
    "RR",
    "RS",
    "SC",
    "SE",
    "SP",
    "TO",
)

MAX_SCAN_DEPTH = 32

_UF_PATTERN = (
    r"(?:AC|AL|AM|AP|BA|CE|DF|ES|GO|MA|MG|MS|MT|PA|PB|PE|PI|PR|RJ|RN|RO|RR|RS|SC|SE|SP|TO)"
)
_YEAR_OR_SAFRA_RE = re.compile(r"^(?:19|20)\d{2}(?:/(?:19|20)?\d{2})?$")
_WORD_PLUS_YEAR_RE = re.compile(r"^[A-Za-z]+(?:19|20)\d{2,}$")

# --- Detectores universais (base) ---
_FORMATTED_CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_SPACED_CPF_RE = re.compile(r"(?<!\d)\d{3}\s\d{3}\s\d{3}\s\d{2}(?!\d)")
_FORMATTED_CNPJ_RE = re.compile(
    r"\b[0-9A-Za-z]{2}\.[0-9A-Za-z]{3}\.[0-9A-Za-z]{3}/[0-9A-Za-z]{4}-\d{2}\b"
)
_LABELED_CNPJ_RE = re.compile(
    r"\bCNPJ\s*(?:n[°º.]?\s*)?[:#-]?\s*[0-9A-Za-z]{12}\d{2}\b",
    re.IGNORECASE,
)
_ALNUM_CNPJ_COMPACT_RE = re.compile(r"(?<![0-9A-Za-z_-])[0-9A-Za-z]{12}\d{2}(?![0-9A-Za-z_-])")
_FORMATTED_NIS_RE = re.compile(r"\b\d{3}\.\d{5}\.\d{2}-\d\b")
_FORMATTED_RG_RE = re.compile(r"\b\d{1,2}\.\d{3}\.\d{3}-[\dxX]\b")
_NFE_KEY_RE = re.compile(r"(?<!\d)\d{44}(?!\d)")
_SPACED_NFE_KEY_RE = re.compile(r"(?<!\d)(?:\d{4}[\s.-]){10}\d{4}(?!\d)")
_FOURTEEN_DIGITS_RE = re.compile(r"(?<!\d)\d{14}(?!\d)")
_ELEVEN_DIGITS_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")
_FORMATTED_CEP_RE = re.compile(r"(?<!\d)\d{5}-\d{3}(?!\d)")
_FORMATTED_PHONE_RE = re.compile(r"(?<!\d)(?:\+55\s*)?\(?\d{2}\)?\s*9?\d{4}-\d{4}(?!\d)")
_UUID_PIX_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b"
)
# Limite RFC 5321 ({1,64} no local-part) garante complexidade linear O(n) contra ReDoS.
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}"
)

# --- Detectores específicos de domínio (opt-in) ---
_FORMATTED_CAR_RE = re.compile(
    rf"\b{_UF_PATTERN}-\d{{7}}-(?:[0-9A-Fa-f]{{32}}|(?:[0-9A-Fa-f]{{4}}[\s.-]){{7}}[0-9A-Fa-f]{{4}})\b",
    re.IGNORECASE,
)
_FORMATTED_CCIR_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}\.\d{3}-\d\b|(?<!\d)\d{12}-\d(?!\d)")
_LABELED_CCIR_RE = re.compile(
    r"\bCCIR\s*(?P<marker>n[°º.]?\s*|[:#-]\s*)?(?P<token>(?=[\d./-]*\d)\d[\d./-]{3,18})\b",
    re.IGNORECASE,
)
_FORMATTED_NIRF_CIB_RE = re.compile(r"\b\d\.\d{3}\.\d{3}-\d\b")
_LABELED_NIRF_CIB_RE = re.compile(
    r"\b(?:NIRF|CIB)\s*(?P<marker>n[°º.]?\s*|[:#-]\s*)?"
    r"(?P<token>(?=[0-9A-Za-z./-]*\d)[0-9A-Za-z][0-9A-Za-z./-]{3,14})\b",
    re.IGNORECASE,
)
_LABELED_CAF_DAP_RE = re.compile(
    r"\b(?:CAF|DAP|UFPA)\s*(?P<marker>n[°º.]?\s*|[:#/-]\s*)?"
    r"(?P<token>(?=[A-Z0-9./-]*\d)[A-Z0-9][A-Z0-9./-]{3,28})\b",
    re.IGNORECASE,
)
_STANDALONE_DAP_RE = re.compile(
    r"\b(?:SDW|DFA|DFV|MDA)\d{8,14}[A-Z0-9-]{0,6}\b",
    re.IGNORECASE,
)
_LABELED_MATRICULA_RE = re.compile(
    r"\bmatr[ií]cula\s*(?:do\s+im[oó]vel\s*)?(?P<marker>n[°º.]?\s*|[:#-]\s*)?"
    r"(?P<token>(?=[\d.-]*\d)\d[\d.-]{1,12})\b",
    re.IGNORECASE,
)
_THIRTEEN_DIGITS_RE = re.compile(r"(?<!\d)\d{13}(?!\d)")
_EXACT_COORD_PAIR_RE = re.compile(
    r"(?<![\d.,+-])(?P<a>[-+]?\d{1,3}[.,]\d{4,})\s*(?:[,;/]|\s+)\s*"
    r"(?P<b>[-+]?\d{1,3}[.,]\d{4,})(?![\d.,])"
)
_LABELED_EXACT_COORD_RE = re.compile(
    r"\b(?:lat(?:itude)?|lon(?:gitude)?|lng)(?:\s*[:=]\s*|\s+)[-+]?\d{1,3}[.,]\d{4,}\b",
    re.IGNORECASE,
)
_WKT_GEOM_RE = re.compile(
    r"\b(?:POINT|MULTIPOINT|LINESTRING|MULTILINESTRING|POLYGON|MULTIPOLYGON)"
    r"(?:\s+(?:ZM|Z|M))?\s*(?:\(\s*){1,3}[-+]?\d{1,3}(?:\.\d+)?\s+[-+]?\d{1,3}(?:\.\d+)?",
    re.IGNORECASE,
)
_DMS_COORD_RE = re.compile(
    r"\d{1,3}\s*°\s*\d{1,2}\s*['\u2032]\s*\d{1,2}(?:[.,]\d+)?\s*[\"\u2033]\s*[NSEWO]",
    re.IGNORECASE,
)
_UTM_COORD_RE = re.compile(
    r"\b\d{1,2}[C-HJ-NP-X]\s+\d{6}(?:[.,]\d+)?\s+\d{7}(?:[.,]\d+)?\b",
)
_CNS_RE = re.compile(r"\b\d{3}\s?\d{4}\s?\d{4}\s?\d{4}\b")
_CID_RE = re.compile(r"\bCID[-_\s]?(?:10|11)?\s*:?\s*[A-Z]\d{2}(?:\.\d{1,2})?\b", re.IGNORECASE)
_SAUDE_PHONE_RE = re.compile(r"\b(?:\+?55\s?)?\(?\d{2}\)?[-\s]{0,3}9?\d{4}[-\s]?\d{4}\b")
_ENEM_12_DIGITS_RE = re.compile(r"\b2\d{11}\b")


def _has_email(value: str) -> bool:
    if "@" not in value:
        return False
    return _EMAIL_RE.search(value) is not None


def _has_compact_alnum_cnpj(value: str) -> bool:
    if _LABELED_CNPJ_RE.search(value):
        return True
    for match in _ALNUM_CNPJ_COMPACT_RE.finditer(value):
        token = match.group(0)
        prefix = token[:12]
        if prefix.isdigit() or prefix.isalpha():
            continue
        if _WORD_PLUS_YEAR_RE.fullmatch(token):
            continue
        if any(ch.isdigit() for ch in prefix) and any(ch.isalpha() for ch in prefix):
            return True
    return False


def _matches_labeled_id(pattern: re.Pattern[str], value: str) -> bool:
    for match in pattern.finditer(value):
        marker = (match.group("marker") or "").strip()
        token = match.group("token").strip().rstrip(".,;")
        if not marker and _YEAR_OR_SAFRA_RE.fullmatch(token):
            continue
        return True
    return False


def _has_exact_coord_pair(value: str) -> bool:
    for match in _EXACT_COORD_PAIR_RE.finditer(value):
        try:
            first = Decimal(match.group("a").replace(",", "."))
            second = Decimal(match.group("b").replace(",", "."))
        except InvalidOperation:
            continue
        valid_lat_lon = abs(first) <= 90 and abs(second) <= 180
        valid_lon_lat = abs(second) <= 90 and abs(first) <= 180
        if (valid_lat_lon or valid_lon_lat) and (first < 0 or second < 0):
            return True
    return False


def _detect_base_pii(value: str) -> str | None:
    if _FORMATTED_CPF_RE.search(value):
        return "Possível CPF formatado detectado no texto."
    if _SPACED_CPF_RE.search(value):
        return "Possível CPF com espaços detectado no texto."
    if _FORMATTED_CNPJ_RE.search(value):
        return "Possível CNPJ formatado detectado no texto."
    if _FORMATTED_NIS_RE.search(value):
        return "Possível NIS/PIS/PASEP formatado detectado no texto."
    if _FORMATTED_RG_RE.search(value):
        return "Possível RG formatado detectado no texto."
    if _NFE_KEY_RE.search(value) or _SPACED_NFE_KEY_RE.search(value):
        return "Sequência de 44 dígitos (possível chave NF-e/NFC-e/NFS-e) detectada no texto."
    if _FORMATTED_CEP_RE.search(value):
        return "Possível CEP formatado detectado no texto."
    if _FORMATTED_PHONE_RE.search(value):
        return "Possível telefone formatado detectado no texto."
    if _FOURTEEN_DIGITS_RE.search(value):
        return "Sequência de 14 dígitos (possível CNPJ/chave) detectada no texto."
    if _has_compact_alnum_cnpj(value):
        return "Possível CNPJ alfanumérico detectado no texto."
    if _ELEVEN_DIGITS_RE.search(value):
        return "Sequência de 11 dígitos (possível CPF/NIS/telefone) detectada no texto."
    if _UUID_PIX_RE.search(value):
        return "Possível chave aleatória Pix (UUID) detectada no texto."
    if _has_email(value):
        return "Possível endereço de e-mail detectado no texto."
    return None


def _detect_agro_pii(value: str) -> str | None:
    if _FORMATTED_CAR_RE.search(value):
        return "Possível código de recibo do CAR detectado no texto."
    if _FORMATTED_CCIR_RE.search(value) or _matches_labeled_id(_LABELED_CCIR_RE, value):
        return "Possível número de CCIR/INCRA detectado no texto."
    if _FORMATTED_NIRF_CIB_RE.search(value) or _matches_labeled_id(_LABELED_NIRF_CIB_RE, value):
        return "Possível número de NIRF/CIB detectado no texto."
    if _STANDALONE_DAP_RE.search(value) or _matches_labeled_id(_LABELED_CAF_DAP_RE, value):
        return "Possível número de CAF/DAP detectado no texto."
    if _matches_labeled_id(_LABELED_MATRICULA_RE, value):
        return "Possível número de matrícula de imóvel detectado no texto."
    if _THIRTEEN_DIGITS_RE.search(value):
        return "Sequência de 13 dígitos (possível CCIR/código INCRA) detectada no texto."
    if (
        _WKT_GEOM_RE.search(value)
        or _has_exact_coord_pair(value)
        or _LABELED_EXACT_COORD_RE.search(value)
        or _DMS_COORD_RE.search(value)
        or _UTM_COORD_RE.search(value)
    ):
        return "Possíveis coordenadas exatas de propriedade privada detectadas no texto."
    return None


def _detect_saude_pii(value: str) -> str | None:
    if _CNS_RE.search(value):
        return "Possível CNS (15 dígitos) detectado no texto."
    if _CID_RE.search(value):
        return "Possível código CID detectado no texto."
    if _SAUDE_PHONE_RE.search(value):
        return "Possível telefone/celular detectado no texto."
    return None


def _detect_educacao_pii(value: str) -> str | None:
    if _ENEM_12_DIGITS_RE.search(value):
        return "Possível número de inscrição ENEM (12 dígitos) detectado no texto."
    if _CID_RE.search(value):
        return "Possível código CID detectado no texto."
    return None


def _dedupe_tuple[T](items: tuple[T, ...]) -> tuple[T, ...]:
    seen: list[T] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return tuple(seen)


@dataclass(frozen=True, slots=True)
class ZeroPIIPolicy:
    """Política declarativa e composível de bloqueio Zero-PII."""

    prohibited_keys: frozenset[str] = field(default_factory=frozenset)
    prohibited_key_tokens: frozenset[str] = field(default_factory=frozenset)
    prohibited_key_prefixes: tuple[str, ...] = ()
    prohibited_key_phrases: tuple[str, ...] = ()
    allowed_keys: frozenset[str] = field(default_factory=frozenset)
    allowed_boolean_keys: frozenset[str] = field(default_factory=frozenset)
    allowed_optional_boolean_keys: frozenset[str] = field(default_factory=frozenset)
    allowed_integer_keys: Mapping[str, tuple[int, int]] = field(default_factory=dict)
    string_detectors: tuple[StringDetector, ...] = ()
    key_error_hint: str = "Nunca informe CPF, CNPJ, NIS, nome, telefone, e-mail ou endereço."
    match_collapsed_keys: bool = True

    def merge(self, *others: ZeroPIIPolicy) -> ZeroPIIPolicy:
        """Combina esta política com outras políticas/packs preservando ordem dos detectores."""
        prohibited_keys = set(self.prohibited_keys)
        prohibited_key_tokens = set(self.prohibited_key_tokens)
        prefixes = list(self.prohibited_key_prefixes)
        phrases = list(self.prohibited_key_phrases)
        allowed_keys = set(self.allowed_keys)
        allowed_bools = set(self.allowed_boolean_keys)
        allowed_opt_bools = set(self.allowed_optional_boolean_keys)
        allowed_ints: dict[str, tuple[int, int]] = dict(self.allowed_integer_keys)
        detectors = list(self.string_detectors)
        hint = self.key_error_hint
        match_collapsed = self.match_collapsed_keys

        for other in others:
            prohibited_keys.update(other.prohibited_keys)
            prohibited_key_tokens.update(other.prohibited_key_tokens)
            prefixes.extend(other.prohibited_key_prefixes)
            phrases.extend(other.prohibited_key_phrases)
            allowed_keys.update(other.allowed_keys)
            allowed_bools.update(other.allowed_boolean_keys)
            allowed_opt_bools.update(other.allowed_optional_boolean_keys)
            allowed_ints.update(other.allowed_integer_keys)
            detectors.extend(other.string_detectors)
            if other.key_error_hint:
                hint = other.key_error_hint
            match_collapsed = match_collapsed or other.match_collapsed_keys

        return ZeroPIIPolicy(
            prohibited_keys=frozenset(prohibited_keys),
            prohibited_key_tokens=frozenset(prohibited_key_tokens),
            prohibited_key_prefixes=_dedupe_tuple(tuple(prefixes)),
            prohibited_key_phrases=_dedupe_tuple(tuple(phrases)),
            allowed_keys=frozenset(allowed_keys),
            allowed_boolean_keys=frozenset(allowed_bools),
            allowed_optional_boolean_keys=frozenset(allowed_opt_bools),
            allowed_integer_keys=allowed_ints,
            string_detectors=_dedupe_tuple(tuple(detectors)),
            key_error_hint=hint,
            match_collapsed_keys=match_collapsed,
        )

    def extend(
        self,
        *,
        prohibited_keys: frozenset[str] = frozenset(),
        prohibited_key_tokens: frozenset[str] = frozenset(),
        prohibited_key_prefixes: tuple[str, ...] = (),
        prohibited_key_phrases: tuple[str, ...] = (),
        allowed_keys: frozenset[str] = frozenset(),
        allowed_boolean_keys: frozenset[str] = frozenset(),
        allowed_optional_boolean_keys: frozenset[str] = frozenset(),
        allowed_integer_keys: Mapping[str, tuple[int, int]] | None = None,
        string_detectors: tuple[StringDetector, ...] = (),
        key_error_hint: str = "",
        match_collapsed_keys: bool | None = None,
    ) -> ZeroPIIPolicy:
        """Cria nova política estendendo campos pontuais sem mutar a política base."""
        merged = self.merge(
            ZeroPIIPolicy(
                prohibited_keys=prohibited_keys,
                prohibited_key_tokens=prohibited_key_tokens,
                prohibited_key_prefixes=prohibited_key_prefixes,
                prohibited_key_phrases=prohibited_key_phrases,
                allowed_keys=allowed_keys,
                allowed_boolean_keys=allowed_boolean_keys,
                allowed_optional_boolean_keys=allowed_optional_boolean_keys,
                allowed_integer_keys=dict(allowed_integer_keys or {}),
                string_detectors=string_detectors,
                key_error_hint=key_error_hint or self.key_error_hint,
                match_collapsed_keys=(
                    self.match_collapsed_keys
                    if match_collapsed_keys is None
                    else match_collapsed_keys
                ),
            )
        )
        if match_collapsed_keys is not None:
            merged = replace(merged, match_collapsed_keys=match_collapsed_keys)
        return merged


BASE_ZERO_PII_POLICY = ZeroPIIPolicy(
    prohibited_keys=frozenset(
        {
            "cpf",
            "cnpj",
            "rg",
            "nis",
            "pis",
            "pasep",
            "nit",
            "cnh",
            "ctps",
            "numero_ctps",
            "serie_ctps",
            "cei",
            "caepf",
            "titulo_eleitor",
            "titulo_eleitoral",
            "passaporte",
            "ie",
            "inscricao_estadual",
            "im",
            "inscricao_municipal",
            "nome",
            "name",
            "nome_completo",
            "full_name",
            "primeiro_nome",
            "sobrenome",
            "razao_social",
            "nome_fantasia",
            "mae",
            "nome_mae",
            "pai",
            "nome_pai",
            "data_nascimento",
            "birth_date",
            "endereco",
            "address",
            "logradouro",
            "cep",
            "email",
            "e_mail",
            "telefone",
            "celular",
            "phone",
            "whatsapp",
            "chave_pix",
            "pix",
            "conta_bancaria",
            "numero_conta",
            "agencia",
            "numero_cartao",
            "cartao_credito",
            "cvv",
            "senha",
            "token",
            "codigo_acesso",
            "codigo_acesso_simples",
            "codigo_acesso_esocial",
            "esocial_codigo",
            "chave_nfe",
            "numero_nfe",
            "chave_nfse",
            "numero_nfse",
            "numero_recibo_dasn",
            "numero_dae",
            "nis_empregado",
            "codigo_barras",
            "linha_digitavel",
            "numero_protocolo",
            "numero_contrato",
            "laudo_numero",
            "numero_autos",
            "processo_judicial",
        }
    ),
    prohibited_key_tokens=frozenset(
        {
            "cpf",
            "cnpj",
            "nis",
            "pis",
            "pasep",
            "nit",
            "cnh",
            "ctps",
            "cei",
            "caepf",
            "email",
            "telefone",
            "celular",
            "whatsapp",
            "pix",
            "cvv",
            "senha",
            "token",
            "cep",
            "endereco",
            "address",
            "logradouro",
            "nfe",
            "nfse",
        }
    ),
    string_detectors=(_detect_base_pii,),
    key_error_hint=(
        "Nunca informe CPF, CNPJ, NIS, nome, razão social, telefone, e-mail, "
        "endereço, chave Pix ou documentos fiscais."
    ),
)

AGRO_PII_PACK = ZeroPIIPolicy(
    prohibited_keys=frozenset(
        {
            "ie_produtor",
            "produtor_nome",
            "nome_produtor",
            "nome_trabalhador",
            "trabalhador_nome",
            "nome_empregador",
            "empregador_nome",
            "proprietario",
            "titular",
            "arrendatario",
            "meeiro",
            "parceiro",
            "conjuge",
            "chave_nfpe",
            "numero_nfpe",
            "nota_produtor",
            "talao_produtor",
            "placa",
            "placa_veiculo",
            "placa_caminhao",
            "motorista",
            "nome_motorista",
            "cerealista",
            "nome_cerealista",
            "armazem_cnpj",
            "cnpj_armazem",
            "romaneio_numero",
            "numero_romaneio",
            "fazenda",
            "nome_fazenda",
            "sisbov",
            "numero_sisbov",
            "codigo_sisbov",
            "brinco",
            "numero_brinco",
            "gta",
            "numero_gta",
            # Anti-receituário agronômico (Lei nº 14.785/2023)
            "defensivo",
            "defensivos",
            "agrotoxico",
            "agrotoxicos",
            "principio_ativo",
            "principios_ativos",
            "ingrediente_ativo",
            "ingredientes_ativos",
            "receita_agronomica",
            "receituario",
            "receituario_agronomico",
            "produto_comercial",
            "marca_comercial",
            "dose_produto",
            "dose_ia",
            "dose_defensivo",
            "dose_agrotoxico",
            "laudo_pdf",
            "nome_comercial",
            "calda_receita",
            "herbicida",
            "herbicidas",
            "inseticida",
            "inseticidas",
            "fungicida",
            "fungicidas",
            # Energia elétrica rural / UC
            "unidade_consumidora",
            "numero_uc",
            "codigo_uc",
            "codigo_instalacao",
            "numero_instalacao",
            "numero_medidor",
            "conta_luz_pdf",
            "fatura_pdf",
            # Identificadores fundiários e cadastrais rurais
            "car",
            "codigo_car",
            "car_code",
            "numero_car",
            "recibo_car",
            "sicar",
            "codigo_sicar",
            "ccir",
            "numero_ccir",
            "codigo_incra",
            "codigo_imovel_incra",
            "sncr",
            "nirf",
            "numero_nirf",
            "codigo_nirf",
            "cib",
            "numero_cib",
            "codigo_cib",
            "numero_ditr",
            "itr_recibo",
            "caf",
            "numero_caf",
            "codigo_caf",
            "dap",
            "numero_dap",
            "codigo_dap",
            "pronaf_dap",
            "ufpa",
            "matricula",
            "numero_matricula",
            "matricula_imovel",
            "cartorio",
            "registro_imovel",
            "numero_cri",
            "transcricao",
            "comarca_registro",
            "processo_car",
            # Coordenadas exatas e geometrias de propriedade privada
            "lat",
            "lon",
            "lng",
            "latitude",
            "longitude",
            "coords",
            "coordenadas",
            "coordenada_exata",
            "coordenadas_imovel",
            "coordenadas_propriedade",
            "lat_imovel",
            "lon_imovel",
            "lat_propriedade",
            "lon_propriedade",
            "latitude_propriedade",
            "longitude_propriedade",
            "ponto_gps",
            "gps",
            "utm",
            "poligono",
            "shapefile",
            "geojson",
            "kml",
            "wkt",
            "memorial_descritivo",
        }
    ),
    prohibited_key_tokens=frozenset(
        {
            "car",
            "sicar",
            "ccir",
            "sncr",
            "nirf",
            "cib",
            "ditr",
            "caf",
            "dap",
            "ufpa",
            "matricula",
            "cartorio",
            "cri",
            "lat",
            "lon",
            "lng",
            "latitude",
            "longitude",
            "coord",
            "coords",
            "coordenada",
            "coordenadas",
            "gps",
            "utm",
            "poligono",
            "shapefile",
            "geojson",
            "kml",
            "wkt",
            "nfpe",
            "proprietario",
            "titular",
            "arrendatario",
            "conjuge",
            "placa",
            "motorista",
            "cerealista",
            "fazenda",
            "sisbov",
            "brinco",
            "gta",
            "defensivo",
            "defensivos",
            "agrotoxico",
            "agrotoxicos",
            "receituario",
            "herbicida",
            "herbicidas",
            "inseticida",
            "inseticidas",
            "fungicida",
            "fungicidas",
        }
    ),
    prohibited_key_phrases=(
        "principio_ativo",
        "principios_ativos",
        "ingrediente_ativo",
        "ingredientes_ativos",
        "receita_agronomica",
        "receituario_agronomico",
        "produto_comercial",
        "marca_comercial",
        "dose_produto",
        "dose_ia",
        "dose_defensivo",
        "dose_agrotoxico",
        "laudo_pdf",
        "nome_comercial",
        "calda_receita",
        "unidade_consumidora",
        "numero_uc",
        "codigo_uc",
        "codigo_instalacao",
        "numero_instalacao",
        "numero_medidor",
        "conta_luz_pdf",
        "fatura_pdf",
    ),
    allowed_keys=frozenset(
        {
            "centroid_lat",
            "centroid_lon",
            "lat_centroide",
            "lon_centroide",
            "centroide_lat",
            "centroide_lon",
        }
    ),
    allowed_boolean_keys=frozenset(
        {
            "exploracao_proprietario_ou_familia",
            "possui_caf_ativo",
            "possui_car_validado",
            "possui_caf_ativa",
            "possui_cnpj_ou_empresa",
            "aliquota_zero_pis_cofins",
        }
    ),
    allowed_optional_boolean_keys=frozenset({"imovel_em_poligono_secas"}),
    allowed_integer_keys={"numero_agricultores_caf": (1, 10000)},
    string_detectors=(_detect_agro_pii,),
    key_error_hint=(
        "Nunca informe CPF, CNPJ, CAR, CCIR, NIRF/CIB, CAF/DAP, matrícula, "
        "receituário agronômico ou coordenadas exatas de propriedade privada."
    ),
)

SAUDE_PII_PACK = ZeroPIIPolicy(
    prohibited_keys=frozenset(
        {
            "cns",
            "cartao_sus",
            "numero_cns",
            "numero_carteirinha",
            "carteirinha",
            "prontuario",
            "cid",
            "cid10",
            "cid11",
            "numero_receita",
            "numero_lme",
            "crm",
            "cro",
            "coren",
            "nome_paciente",
        }
    ),
    prohibited_key_prefixes=(
        "cpf_",
        "cns_",
        "cid_",
        "rg_",
        "prontuario_",
        "carteirinha_",
    ),
    allowed_keys=frozenset({"cpf_regular"}),
    string_detectors=(_detect_saude_pii,),
    key_error_hint=(
        "Nunca informe CPF, CNS, carteirinha, prontuário, CID, receita, LME, "
        "CRM/CRO/COREN, nome, telefone, endereço ou data de nascimento."
    ),
)

EDUCACAO_PII_PACK = ZeroPIIPolicy(
    prohibited_keys=frozenset(
        {
            "nome_estudante",
            "nome_aluno",
            "numero_inscricao_enem",
            "inscricao_enem",
            "numero_enem",
            "nu_inscricao",
            "nu_sequencial",
            "co_escola",
            "matricula",
            "numero_matricula",
            "ra",
            "registro_academico",
            "numero_tce",
            "numero_cie",
            "numero_dne",
            "id_jovem_codigo",
            "numero_cadunico",
            "codigo_familiar",
            "contrato_fies",
            "cid",
            "cid10",
            "cid11",
        }
    ),
    string_detectors=(_detect_educacao_pii,),
    key_error_hint=(
        "Nunca informe CPF, NIS, inscrição do ENEM, RA, matrícula, CIE/DNE, "
        "CadÚnico, contrato FIES, CID, nome, RG ou endereço."
    ),
)

DIREITOS_PII_PACK = ZeroPIIPolicy(
    prohibited_keys=frozenset(
        {
            "cns",
            "cartao_sus",
            "numero_cns",
            "numero_carteirinha",
            "carteirinha",
            "codigo_reserva",
            "localizador",
            "localizador_pnr",
            "pnr",
            "numero_bilhete",
            "unidade_consumidora",
            "numero_uc",
            "codigo_cliente",
            "prontuario",
            "numero_lme",
            "numero_receita",
            "cid",
            "cid10",
            "cid11",
            "placa",
            "chassi",
            "renavam",
            "numero_cnh",
            "registro_cnh",
            "crm",
            "numero_processo",
            "e2e_id",
            "id_transacao",
            "numero_bo",
            "boletim_ocorrencia",
            "numero_recibo_irpf",
            "recibo_irpf",
            "numero_vara",
            "oab",
            "numero_oab",
            "certidao_nascimento",
            "certidao_casamento",
            "nome_alimentando",
            "nome_alimentante",
            "nome_filho",
            "nome_ex_conjuge",
            "matricula_imovel",
            "inscricao_imobiliaria",
            "iptu_numero",
            "nome_locador",
            "nome_locatario",
            "nome_fiador",
            "creci",
            "numero_creci",
            "ait",
            "auto_infracao",
            "numero_ait",
            "bilhete_onibus",
            "localizador_onibus",
            "numero_cie",
            "numero_ciptea",
            "comprovante_doacao_numero",
        }
    ),
    key_error_hint=(
        "Nunca informe CPF, NIS, PNR, UC, placa/RENAVAM/AIT, OAB, número de processo, "
        "E2E Pix, matrícula de imóvel, certidões, CRECI, CIPTEA, nome ou endereço."
    ),
)


def normalize_key(key: object) -> str:
    """Normaliza chave removendo acentos, separando camelCase e convertendo para snake_case.

    Limitações intencionais:
    - ``NFKD`` + ``ascii/ignore`` remove diacríticos latinos, mas descarta homóglifos não latinos
      (ex.: cirílico/grego), que devem ser tratados na borda quando aplicável.
    - Não há split cego entre letra e dígito (``CNPJ123Empresa`` -> ``'cnpj123_empresa'``) para
      preservar identificadores canônicos como ``cid10`` e ``cid11``.
    """
    raw = unicodedata.normalize("NFKD", str(key)).encode("ascii", "ignore").decode("ascii")
    acronym_split = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", raw)
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", acronym_split)
    return re.sub(r"[^a-zA-Z0-9]+", "_", camel_split).strip("_").lower()


def is_prohibited_key(key: object, policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY) -> bool:
    """Verifica se uma chave é proibida pela política (respeitando allowlists)."""
    normalized = normalize_key(key)
    if (
        normalized in policy.allowed_keys
        or normalized in policy.allowed_boolean_keys
        or normalized in policy.allowed_optional_boolean_keys
        or normalized in policy.allowed_integer_keys
    ):
        return False
    if normalized in policy.prohibited_keys:
        return True
    if policy.match_collapsed_keys:
        collapsed = normalized.replace("_", "")
        if collapsed in policy.prohibited_keys:
            return True
    tokens = set(normalized.split("_"))
    if tokens & policy.prohibited_key_tokens:
        return True
    if policy.prohibited_key_prefixes and normalized.startswith(policy.prohibited_key_prefixes):
        return True
    if policy.prohibited_key_phrases:
        padded = f"_{normalized}_"
        if any(f"_{phrase}_" in padded for phrase in policy.prohibited_key_phrases):
            return True
    return False


def detect_pii_in_string(value: str, policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY) -> str | None:
    """Executa todos os detectores de string da política (nunca retorna o valor bruto)."""
    for detector in policy.string_detectors:
        reason = detector(value)
        if reason is not None:
            return reason
    return None


def _safe_key_label(
    raw_key: object, policy: ZeroPIIPolicy, *, pii_checked_clean: bool = False
) -> str:
    key_str = str(raw_key)
    if (
        len(key_str) > 64
        or (not pii_checked_clean and detect_pii_in_string(key_str, policy=policy) is not None)
        or is_prohibited_key(raw_key, policy=policy)
    ):
        return "<chave-omitida>"
    return key_str


def _scan_value(
    value: Any,
    policy: ZeroPIIPolicy,
    *,
    path: str,
    depth: int,
) -> None:
    if depth > MAX_SCAN_DEPTH:
        raise ValueError(
            f"Profundidade máxima de validação Zero-PII ({MAX_SCAN_DEPTH}) excedida em '{path}'."
        )
    if isinstance(value, str):
        reason = detect_pii_in_string(value, policy=policy)
        if reason is not None:
            raise ValueError(
                f"Dado pessoal/identificador rejeitado pela política Zero-PII no campo '{path}': "
                f"{reason}"
            )
        return
    if isinstance(value, BaseModel):
        _scan_value(value.model_dump(), policy, path=path, depth=depth + 1)
        return
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key_str = str(raw_key)
            key_reason = detect_pii_in_string(key_str, policy=policy)
            if key_reason is not None:
                raise ValueError(
                    "Chave de mapeamento rejeitada pela política Zero-PII "
                    f"('<chave-omitida>'): {key_reason}"
                )
            normalized_key = normalize_key(key_str)
            safe_label = _safe_key_label(key_str, policy, pii_checked_clean=True)
            item_path = f"{path}.{safe_label}"
            if normalized_key in policy.allowed_boolean_keys:
                if not isinstance(item, bool):
                    raise ValueError(
                        f"Campo booleano rejeitado pela política Zero-PII: '{safe_label}' "
                        "aceita exclusivamente True ou False (nunca número ou código)."
                    )
                continue
            if normalized_key in policy.allowed_optional_boolean_keys:
                if item is not None and not isinstance(item, bool):
                    raise ValueError(
                        f"Campo booleano rejeitado pela política Zero-PII: '{safe_label}' "
                        "aceita exclusivamente True, False ou None."
                    )
                continue
            if normalized_key in policy.allowed_integer_keys:
                min_v, max_v = policy.allowed_integer_keys[normalized_key]
                if (
                    isinstance(item, bool)
                    or not isinstance(item, int)
                    or not (min_v <= item <= max_v)
                ):
                    raise ValueError(
                        f"Campo inteiro rejeitado pela política Zero-PII: '{safe_label}' "
                        f"aceita exclusivamente inteiro entre {min_v} e {max_v} "
                        "(nunca booleano ou número de documento)."
                    )
                continue
            if is_prohibited_key(raw_key, policy=policy):
                raise ValueError(
                    f"Campo identificador rejeitado pela política Zero-PII: '{safe_label}'. "
                    f"{policy.key_error_hint}"
                )
            # allowed_keys ignora apenas a rejeição do nome da chave; o valor é sempre varrido.
            _scan_value(item, policy, path=item_path, depth=depth + 1)
        return
    if isinstance(value, list | tuple | set | frozenset):
        for idx, item in enumerate(value):
            _scan_value(item, policy, path=f"{path}[{idx}]", depth=depth + 1)


def scan_payload_zero_pii(
    value: Any,
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
    *,
    path: str = "entrada",
) -> None:
    """Valida recursivamente ausência de chaves/padrões PII respeitando limite de profundidade."""
    _scan_value(value, policy, path=path, depth=0)


def assert_no_pii_in_mapping(
    payload: Mapping[str, Any],
    policy: ZeroPIIPolicy = BASE_ZERO_PII_POLICY,
) -> None:
    """Valida recursivamente um mapeamento contra uma política Zero-PII."""
    scan_payload_zero_pii(payload, policy=policy)


def make_zero_pii_base(
    policy: ZeroPIIPolicy,
    *,
    name: str = "StrictZeroPIIModel",
) -> type[BaseModel]:
    """Cria uma classe base Pydantic v2 vinculada a uma ``ZeroPIIPolicy`` específica."""

    class _DynamicZeroPIIBase(BaseModel):
        model_config = ConfigDict(
            extra="forbid",
            str_strip_whitespace=True,
            validate_default=True,
        )

        @model_validator(mode="before")
        @classmethod
        def _reject_pii(cls, data: Any) -> Any:
            if isinstance(data, BaseModel):
                scan_payload_zero_pii(data.model_dump(), policy=policy)
            elif isinstance(data, Mapping):
                scan_payload_zero_pii(data, policy=policy)
            return data

    _DynamicZeroPIIBase.__name__ = name
    _DynamicZeroPIIBase.__qualname__ = name
    return _DynamicZeroPIIBase


class StrictZeroPIIModel(BaseModel):
    """Base estrita vinculada à ``BASE_ZERO_PII_POLICY`` (``extra='forbid'``)."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        validate_default=True,
    )

    @model_validator(mode="before")
    @classmethod
    def _reject_pii(cls, data: Any) -> Any:
        if isinstance(data, BaseModel):
            scan_payload_zero_pii(data.model_dump(), policy=BASE_ZERO_PII_POLICY)
        elif isinstance(data, Mapping):
            scan_payload_zero_pii(data, policy=BASE_ZERO_PII_POLICY)
        return data


class StrictOutputModel(BaseModel):
    """Base imutável e estrita para saídas determinísticas."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        validate_default=True,
    )


__all__ = [
    "AGRO_PII_PACK",
    "ALL_UFS",
    "BASE_ZERO_PII_POLICY",
    "DIREITOS_PII_PACK",
    "EDUCACAO_PII_PACK",
    "MAX_SCAN_DEPTH",
    "SAUDE_PII_PACK",
    "StrictOutputModel",
    "StrictZeroPIIModel",
    "StringDetector",
    "UfBrasil",
    "ZeroPIIPolicy",
    "assert_no_pii_in_mapping",
    "detect_pii_in_string",
    "is_prohibited_key",
    "make_zero_pii_base",
    "normalize_key",
    "scan_payload_zero_pii",
]
