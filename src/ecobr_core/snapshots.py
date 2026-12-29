"""I/O seguro (``O_NOFOLLOW``), SHA-256, extração limitada e HTTP HTTPS em stdlib pura."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Literal

logger = logging.getLogger(__name__)

type RedirectPolicy = Literal["no_redirect", "https_allowlisted_redirects"]

GITHUB_RELEASE_ALLOWED_HOSTS: tuple[str, ...] = (
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)

_READ_CHUNK_BYTES = 65536
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_NON_RETRYABLE_STATUSES: frozenset[int] = frozenset({400, 401, 403, 404, 405, 422})


def get_cache_dir(app_name: str, *, env_var: str | None = None) -> Path:
    """Resolve diretório de cache XDG para ``app_name`` (ou variável ``env_var`` explícita)."""
    clean_app = app_name.strip()
    if not clean_app or "/" in clean_app or "\\" in clean_app or ".." in clean_app:
        raise ValueError(f"Nome de app inválido para cache: {app_name!r}.")
    if env_var:
        override = os.environ.get(env_var, "").strip()
        if override:
            return Path(override).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return base / clean_app


def safe_child_path(base_dir: Path, filename: str) -> Path:
    """Garante nome de arquivo seguro e confinado dentro de ``base_dir``."""
    name = str(filename).strip()
    if not name or ".." in name or "/" in name or "\\" in name or not _SAFE_NAME_RE.match(name):
        raise ValueError(f"Nome de arquivo inválido ou inseguro: {filename!r}.")
    root = base_dir.resolve()
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(f"Caminho fora do diretório permitido: {filename!r}.")
    return candidate


def read_regular_file_nofollow(path: Path, max_bytes: int) -> bytes:
    """Lê arquivo regular sem seguir symlinks (``O_NOFOLLOW``) com teto estrito de bytes."""
    if max_bytes < 0:
        raise ValueError("max_bytes deve ser não negativo.")
    if path.is_symlink():
        raise ValueError(f"Symlink recusado por segurança: '{path}'.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Acesso seguro recusado para '{path}': {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Arquivo '{path}' não é um arquivo regular.")
        if st.st_size > max_bytes:
            raise ValueError(
                f"Arquivo '{path}' excede o limite seguro ({st.st_size} > {max_bytes} bytes)."
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Leitura de '{path}' excedeu limite de {max_bytes} bytes.")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_prefix_nofollow(path: Path, max_bytes: int) -> bytes:
    """Lê apenas os primeiros ``max_bytes`` de um arquivo regular sem seguir symlinks."""
    if max_bytes < 0:
        raise ValueError("max_bytes deve ser não negativo.")
    if path.is_symlink():
        raise ValueError(f"Symlink recusado por segurança: '{path}'.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Acesso seguro recusado para '{path}': {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Arquivo '{path}' não é um arquivo regular.")
        return os.read(fd, max_bytes)
    finally:
        os.close(fd)


def write_bytes_nofollow(path: Path, data: bytes) -> None:
    """Grava bytes em arquivo regular recusando symlinks (``O_NOFOLLOW`` + ``S_ISREG``)."""
    if path.is_symlink():
        raise ValueError(f"Symlink recusado para escrita por segurança: '{path}'.")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(str(path), flags, 0o644)
    except OSError as exc:
        raise ValueError(f"Falha ao gravar arquivo com O_NOFOLLOW '{path}': {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Destino de escrita não é arquivo regular: '{path}'.")
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def atomic_write_bytes(target: Path, payload: bytes) -> None:
    """Grava bytes atomicamente em ``target`` via arquivo temporário e ``os.replace``."""
    if target.is_symlink():
        raise ValueError(f"Symlink recusado para escrita atômica: '{target}'.")
    target.parent.mkdir(parents=True, exist_ok=True)
    # tempfile.mkstemp cria o arquivo temporário com modo restritivo 0o600 por segurança.
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    tmp_path = Path(tmp_name)
    closed = False
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.close(fd)
        closed = True
        if target.is_symlink():
            raise ValueError(f"Symlink recusado para escrita atômica: '{target}'.")
        os.replace(tmp_path, target)
    except Exception:
        if not closed:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(target: Path, payload: str) -> None:
    """Grava texto UTF-8 atomicamente em ``target``."""
    atomic_write_bytes(target, payload.encode("utf-8"))


def safe_write_in_dir(base_dir: Path, filename: str, data: bytes) -> Path:
    """Valida confinamento em ``base_dir`` e grava via ``O_NOFOLLOW``."""
    base_dir.mkdir(parents=True, exist_ok=True)
    target = safe_child_path(base_dir, filename)
    write_bytes_nofollow(target, data)
    return target


def validate_sha256_hex(expected: str, *, label: str = "arquivo") -> str:
    """Normaliza e valida digest SHA-256 hexadecimal (64 caracteres)."""
    norm = str(expected).strip().lower()
    if not _SHA256_RE.match(norm):
        raise ValueError(f"Hash SHA-256 inválido para {label}.")
    return norm


def compute_bytes_sha256(payload: bytes) -> str:
    """Calcula SHA-256 hexadecimal de bytes em memória."""
    return hashlib.sha256(payload).hexdigest()


def compute_file_sha256(path: Path) -> str:
    """Calcula SHA-256 hexadecimal de arquivo regular sem seguir symlinks."""
    if path.is_symlink():
        raise ValueError(f"Symlink recusado para hash SHA-256: '{path}'.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Acesso seguro recusado para '{path}': {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Arquivo '{path}' não é um arquivo regular.")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1_048_576)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def verify_bytes_sha256(payload: bytes, expected_sha256: str) -> bool:
    """Compara SHA-256 em memória em tempo constante (``hmac.compare_digest``)."""
    expected = validate_sha256_hex(expected_sha256)
    return hmac.compare_digest(compute_bytes_sha256(payload), expected)


def verify_file_sha256(path: Path, expected_sha256: str) -> bool:
    """Compara SHA-256 de arquivo regular (``O_NOFOLLOW``) em tempo constante."""
    expected = validate_sha256_hex(expected_sha256)
    if not path.exists() or path.is_symlink():
        return False
    return hmac.compare_digest(compute_file_sha256(path), expected)


def decompress_gzip_bytes_bounded(payload: bytes, *, max_bytes: int) -> bytes:
    """Descomprime bytes gzip impondo teto estrito de saída (anti gzip-bomb)."""
    if max_bytes < 0:
        raise ValueError("max_bytes deve ser não negativo.")
    chunks: list[bytes] = []
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(payload), mode="rb") as gz_in:
        while True:
            chunk = gz_in.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"Conteúdo gzip descomprimido excedeu limite seguro ({max_bytes} bytes)."
                )
            chunks.append(chunk)
    return b"".join(chunks)


def extract_gzip_file_bounded(archive_path: Path, dest_path: Path, *, max_bytes: int) -> int:
    """Extrai arquivo gzip sem seguir symlinks, com teto de bytes e ``os.replace`` atômico."""
    if max_bytes < 0:
        raise ValueError("max_bytes deve ser não negativo.")
    if archive_path.is_symlink():
        raise ValueError(f"Symlink recusado como origem gzip: '{archive_path}'.")
    if dest_path.is_symlink():
        raise ValueError(f"Symlink recusado como destino gzip: '{dest_path}'.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        in_fd = os.open(str(archive_path), flags)
    except OSError as exc:
        raise ValueError(f"Acesso seguro recusado para '{archive_path}': {exc}") from exc

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    out_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest_path.name}.", suffix=".tmp", dir=dest_path.parent
    )
    tmp_path = Path(tmp_name)
    in_owned = False
    out_closed = False
    written = 0
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Origem gzip não é arquivo regular: '{archive_path}'.")
        raw_in = os.fdopen(in_fd, "rb")
        in_owned = True
        with raw_in, gzip.GzipFile(fileobj=raw_in, mode="rb") as gz_in:
            while True:
                chunk = gz_in.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(
                        f"Arquivo gzip descomprimido excedeu limite seguro ({max_bytes} bytes)."
                    )
                view = memoryview(chunk)
                pos = 0
                while pos < len(view):
                    pos += os.write(out_fd, view[pos:])
        os.close(out_fd)
        out_closed = True
        if dest_path.is_symlink():
            raise ValueError(f"Symlink recusado como destino gzip: '{dest_path}'.")
        os.replace(tmp_path, dest_path)
    except Exception:
        if not in_owned:
            os.close(in_fd)
        if not out_closed:
            os.close(out_fd)
        tmp_path.unlink(missing_ok=True)
        raise
    return written


def extract_zip_safe(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_files: int = 256,
    max_total_bytes: int = 512 * 1024 * 1024,
    max_ratio: float = 100.0,
    allowed_suffixes: tuple[str, ...] | None = None,
    allowed_filenames: frozenset[str] | None = None,
    flatten: bool = False,
) -> list[Path]:
    """Extrai arquivo zip bloqueando zip-slip, symlinks, excesso de arquivos e zip-bombs."""
    if zip_path.is_symlink():
        raise ValueError(f"Symlink recusado como origem zip: '{zip_path}'.")
    if max_files < 1 or max_total_bytes < 1 or max_ratio <= 0:
        raise ValueError("Limites de extração zip devem ser positivos.")

    norm_suffixes = tuple(s.lower() for s in allowed_suffixes) if allowed_suffixes else None
    norm_filenames = frozenset(n.lower() for n in allowed_filenames) if allowed_filenames else None

    dest_dir.mkdir(parents=True, exist_ok=True)
    root = dest_dir.resolve()
    stage_dir = Path(tempfile.mkdtemp(prefix=".ecobr_zip_", dir=root))
    extracted_rels: list[Path] = []
    seen_targets: set[str] = set()
    total_written = 0
    file_count = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                raw_name = member.filename
                if "\\" in raw_name or _CONTROL_RE.search(raw_name):
                    raise ValueError(f"Entrada zip insegura detectada: {raw_name!r}.")
                pure = PurePosixPath(raw_name)
                if pure.is_absolute() or ".." in pure.parts:
                    raise ValueError(f"Path traversal detectado no zip: {raw_name!r}.")
                if pure.parts and re.match(r"^[A-Za-z]:", pure.parts[0]):
                    raise ValueError(f"Caminho com letra de drive rejeitado no zip: {raw_name!r}.")
                mode = member.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError(f"Symlink rejeitado dentro do zip: {raw_name!r}.")
                fmt = stat.S_IFMT(mode)
                if (
                    fmt != 0
                    and not stat.S_ISREG(mode)
                    and not (member.is_dir() and stat.S_ISDIR(mode))
                ):
                    raise ValueError(
                        f"Entrada especial não regular rejeitada no zip: {raw_name!r}."
                    )
                if member.is_dir():
                    continue

                base_name = pure.name
                if not base_name or base_name in (".", ".."):
                    raise ValueError(f"Nome de arquivo inválido no zip: {raw_name!r}.")

                name_lc = base_name.lower()
                if norm_filenames is not None and norm_suffixes is not None:
                    if name_lc not in norm_filenames and not name_lc.endswith(norm_suffixes):
                        raise ValueError(f"Arquivo não permitido no zip: {raw_name!r}.")
                elif norm_filenames is not None and name_lc not in norm_filenames:
                    raise ValueError(f"Arquivo não permitido no zip: {raw_name!r}.")
                elif norm_suffixes is not None and not name_lc.endswith(norm_suffixes):
                    raise ValueError(f"Extensão não permitida no zip: {raw_name!r}.")

                file_count += 1
                if file_count > max_files:
                    raise ValueError(
                        f"Zip excede o limite máximo de arquivos ({file_count} > {max_files})."
                    )

                rel_target = Path(base_name) if flatten else Path(*pure.parts)
                target_key = rel_target.as_posix().lower()
                if target_key in seen_targets:
                    raise ValueError(f"Colisão de nome de arquivo ao extrair zip: {raw_name!r}.")
                seen_targets.add(target_key)
                staged_target = (stage_dir / rel_target).resolve()
                if not staged_target.is_relative_to(stage_dir.resolve()):
                    raise ValueError(f"Entrada zip escapa do destino: {raw_name!r}.")
                staged_target.parent.mkdir(parents=True, exist_ok=True)

                member_written = 0
                with zf.open(member, "r") as src, staged_target.open("wb") as dst:
                    while True:
                        chunk = src.read(_READ_CHUNK_BYTES)
                        if not chunk:
                            break
                        member_written += len(chunk)
                        total_written += len(chunk)
                        if total_written > max_total_bytes:
                            raise ValueError(
                                f"Extração zip excedeu limite total ({max_total_bytes} bytes)."
                            )
                        # Fail-safe: compress_size == 0 vira 1, rejeitando membros > 1024 bytes
                        # que ultrapassem max_ratio.
                        comp_size = max(member.compress_size, 1)
                        if member_written > 1024 and (member_written / comp_size) > max_ratio:
                            raise ValueError(
                                f"Taxa de compressão insegura no zip para {raw_name!r} "
                                f"(>{max_ratio}x)."
                            )
                        dst.write(chunk)
                extracted_rels.append(rel_target)

        final_paths: list[Path] = []
        for rel in extracted_rels:
            src_fp = stage_dir / rel
            raw_dst = root / rel
            cur = root
            for part in rel.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"Symlink recusado no destino final: '{cur}'.")
            resolved_dst = raw_dst.resolve(strict=False)
            if not resolved_dst.is_relative_to(root):
                raise ValueError(f"Destino final escapa de '{root}': {rel!r}.")
            raw_dst.parent.mkdir(parents=True, exist_ok=True)
            os.replace(src_fp, raw_dst)
            final_paths.append(raw_dst)
        return final_paths
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def assert_safe_https_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = (),
    allow_gov_br: bool = False,
    max_length: int = 2048,
) -> str:
    """Valida URL HTTPS estrita sem credenciais, IP literal, porta != 443 ou host proibido."""
    if _CONTROL_RE.search(url):
        raise ValueError("URL inválida ou insegura.")
    cleaned = url.strip()
    if not cleaned or len(cleaned) > max_length or _CONTROL_OR_WS_RE.search(cleaned):
        raise ValueError("URL inválida ou insegura.")
    if "\\" in cleaned:
        raise ValueError("Barra invertida não permitida na URL.")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("URL deve usar exclusivamente https:// com host explícito.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credenciais embutidas não são permitidas na URL.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Porta inválida na URL.") from exc
    if port is not None and port != 443:
        raise ValueError("Apenas a porta padrão HTTPS (443) é permitida.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("Host ausente na URL.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"Endereço IP literal não permitido na URL: {host!r}.")

    normalized_allowed = tuple(h.lower().rstrip(".") for h in allowed_hosts)
    is_gov = allow_gov_br and (host == "gov.br" or host.endswith(".gov.br"))
    is_listed = host in normalized_allowed
    if not (is_gov or is_listed):
        raise ValueError(f"Host fora da allowlist HTTPS permitida: {host!r}.")
    return cleaned


def assert_safe_https_gov_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = (),
    allow_gov_br: bool = True,
    max_length: int = 2048,
) -> str:
    """Valida URL HTTPS oficial (``.gov.br`` por padrão + allowlist opcional)."""
    return assert_safe_https_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_gov_br=allow_gov_br,
        max_length=max_length,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect bloqueado por segurança ({code}).",
            headers,
            fp,
        )


class _AllowlistedHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        *,
        allowed_hosts: tuple[str, ...],
        allow_gov_br: bool,
        max_redirects: int,
    ) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts
        self._allow_gov_br = allow_gov_br
        self._max_redirects = max_redirects
        self._seen_urls: set[str] = set()
        self._redirect_count = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._seen_urls.add(req.full_url)
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"Limite de redirecionamentos ({self._max_redirects}) excedido.",
                headers,
                fp,
            )
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        safe_target = assert_safe_https_url(
            resolved_url,
            allowed_hosts=self._allowed_hosts,
            allow_gov_br=self._allow_gov_br,
        )
        if safe_target in self._seen_urls:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                "Loop de redirecionamento HTTP detectado.",
                headers,
                fp,
            )
        new_req = super().redirect_request(req, fp, code, msg, headers, safe_target)
        if new_req is not None and _url_origin(req.full_url) != _url_origin(safe_target):
            _strip_sensitive_headers(new_req)
        return new_req


_SENSITIVE_REDIRECT_HEADERS: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "cookie"}
)


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    return (
        parsed.scheme.lower(),
        (parsed.hostname or "").lower().rstrip("."),
        parsed.port or 443,
    )


def _strip_sensitive_headers(req: urllib.request.Request) -> None:
    for mapping in (req.headers, req.unredirected_hdrs):
        to_remove = [k for k in mapping if k.lower() in _SENSITIVE_REDIRECT_HEADERS]
        for key in to_remove:
            del mapping[key]


def build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Cria opener ``urllib`` que bloqueia qualquer redirecionamento 3xx."""
    return urllib.request.build_opener(_NoRedirectHandler())


def build_allowlisted_https_redirect_opener(
    *,
    allowed_hosts: tuple[str, ...],
    allow_gov_br: bool = False,
    max_redirects: int = 5,
) -> urllib.request.OpenerDirector:
    """Cria opener ``urllib`` que revalida cada salto 3xx contra a allowlist HTTPS."""
    return urllib.request.build_opener(
        _AllowlistedHttpsRedirectHandler(
            allowed_hosts=allowed_hosts,
            allow_gov_br=allow_gov_br,
            max_redirects=max_redirects,
        )
    )


def _make_opener(
    redirect_policy: RedirectPolicy,
    *,
    allowed_hosts: tuple[str, ...],
    allow_gov_br: bool,
    max_redirects: int,
) -> urllib.request.OpenerDirector:
    if redirect_policy == "no_redirect":
        return build_no_redirect_opener()
    if redirect_policy == "https_allowlisted_redirects":
        return build_allowlisted_https_redirect_opener(
            allowed_hosts=allowed_hosts,
            allow_gov_br=allow_gov_br,
            max_redirects=max_redirects,
        )
    raise ValueError(f"Política de redirect desconhecida: {redirect_policy!r}.")


def http_get_bytes(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    max_bytes: int = 50 * 1024 * 1024,
    max_attempts: int = 2,
    backoff_seconds: float = 1.0,
    allowed_hosts: tuple[str, ...] = (),
    allow_gov_br: bool = False,
    redirect_policy: RedirectPolicy = "no_redirect",
    max_redirects: int = 5,
    non_retryable_statuses: frozenset[int] = _NON_RETRYABLE_STATUSES,
) -> tuple[int, bytes]:
    """Executa GET HTTPS estrito em stdlib com streaming limitado e backoff exponencial."""
    if max_bytes < 0:
        raise ValueError("max_bytes deve ser não negativo.")
    safe_url = assert_safe_https_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_gov_br=allow_gov_br,
    )
    req = urllib.request.Request(safe_url, headers=headers or {}, method="GET")
    attempts = max(1, max_attempts)
    last_exc: Exception | None = None

    for attempt in range(attempts):
        opener = _make_opener(
            redirect_policy,
            allowed_hosts=allowed_hosts,
            allow_gov_br=allow_gov_br,
            max_redirects=max_redirects,
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                if status == 204:
                    return 204, b""
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(
                            f"Resposta HTTP excedeu limite seguro ({max_bytes} bytes)."
                        )
                    chunks.append(chunk)
                return status, b"".join(chunks)
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if 300 <= exc.code < 400 or exc.code in non_retryable_statuses:
                raise
            if attempt + 1 >= attempts:
                raise
            with contextlib.suppress(Exception):
                exc.close()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 >= attempts:
                raise
        time.sleep(min(backoff_seconds * (2**attempt), 30.0))

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Falha inesperada ao executar requisição HTTPS.")


def download_https_to_file(
    url: str,
    dest: Path,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
    max_bytes: int = 300 * 1024 * 1024,
    expected_sha256: str | None = None,
    allowed_hosts: tuple[str, ...] = (),
    allow_gov_br: bool = False,
    redirect_policy: RedirectPolicy = "no_redirect",
    max_redirects: int = 5,
) -> tuple[int, str]:
    """Baixa HTTPS em streaming, valida SHA-256 antes do ``os.replace`` e recusa symlink."""
    if max_bytes < 0:
        raise ValueError("max_bytes deve ser não negativo.")
    safe_url = assert_safe_https_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_gov_br=allow_gov_br,
    )
    expected = (
        validate_sha256_hex(expected_sha256, label=dest.name)
        if expected_sha256 is not None
        else None
    )
    if dest.is_symlink():
        raise ValueError(f"Symlink recusado para escrita por segurança: '{dest}'.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(safe_url, headers=headers or {}, method="GET")
    opener = _make_opener(
        redirect_policy,
        allowed_hosts=allowed_hosts,
        allow_gov_br=allow_gov_br,
        max_redirects=max_redirects,
    )
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp_path = Path(tmp_name)
    closed = False
    total = 0
    digest = hashlib.sha256()

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Arquivo temporário não é regular: '{tmp_path}'.")
        with opener.open(req, timeout=timeout) as resp:
            while True:
                chunk = resp.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Download excedeu limite seguro ({max_bytes} bytes).")
                digest.update(chunk)
                view = memoryview(chunk)
                pos = 0
                while pos < len(view):
                    pos += os.write(fd, view[pos:])
        os.close(fd)
        closed = True
        actual_sha = digest.hexdigest()
        if expected is not None and not hmac.compare_digest(actual_sha, expected):
            raise ValueError(
                f"Hash SHA-256 divergente para '{dest.name}': "
                f"esperado {expected}, obtido {actual_sha}."
            )
        if dest.is_symlink():
            raise ValueError(f"Symlink recusado para escrita por segurança: '{dest}'.")
        os.replace(tmp_path, dest)
        return total, actual_sha
    except Exception:
        if not closed:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def _is_valid_release_tag(tag: str) -> bool:
    return bool(_TAG_RE.fullmatch(tag)) and ".." not in tag and tag != "."


def _validate_repo_and_tag(repo: str, tag: str | None = None) -> None:
    if not _REPO_RE.fullmatch(repo) or ".." in repo:
        raise ValueError(f"Repositório GitHub inválido: {repo!r}.")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ValueError(f"Repositório GitHub inválido: {repo!r}.")
    if tag is not None and not _is_valid_release_tag(tag):
        raise ValueError(f"Tag de release inválida: {tag!r}.")


def build_github_release_asset_urls(
    repo: str,
    tag: str,
    filenames: Sequence[str],
) -> dict[str, str]:
    """Monta URLs HTTPS diretas de assets em GitHub Releases validando ``repo``/``tag``/nomes."""
    _validate_repo_and_tag(repo, tag)
    urls: dict[str, str] = {}
    base = f"https://github.com/{repo}/releases/download/{tag}"
    for fn in filenames:
        if not _SAFE_NAME_RE.fullmatch(fn) or ".." in fn:
            raise ValueError(f"Nome de asset inválido para release GitHub: {fn!r}.")
        urls[fn] = f"{base}/{fn}"
    return urls


def discover_github_release_assets(
    repo: str,
    tag: str | None = None,
    *,
    tag_prefix: str = "data-",
    filenames: Sequence[str] = (),
    timeout: float = 30.0,
) -> tuple[str, dict[str, str]]:
    """Localiza tag e URLs validadas de assets via tag direta, API REST ou fallback Atom."""
    _validate_repo_and_tag(repo, tag)
    expected = list(filenames)
    if tag is not None:
        return tag, build_github_release_asset_urls(repo, tag, expected)

    headers = {
        "User-Agent": "ecobr-core-snapshot-client/0.1",
        "Accept": "application/vnd.github+json, application/atom+xml, */*",
    }
    try:
        _, raw_api = http_get_bytes(
            f"https://api.github.com/repos/{repo}/releases",
            headers=headers,
            timeout=timeout,
            max_bytes=10 * 1024 * 1024,
            allowed_hosts=GITHUB_RELEASE_ALLOWED_HOSTS,
            redirect_policy="https_allowlisted_redirects",
        )
        releases_raw = json.loads(raw_api.decode("utf-8"))
        if isinstance(releases_raw, list):
            for rel in releases_raw:
                if not isinstance(rel, dict):
                    continue
                rel_tag = str(rel.get("tag_name") or "")
                if not rel_tag.startswith(tag_prefix) or rel.get("draft"):
                    continue
                _validate_repo_and_tag(repo, rel_tag)
                assets: dict[str, str] = {}
                for asset in rel.get("assets", []):
                    if not isinstance(asset, dict):
                        continue
                    a_name = str(asset.get("name") or "")
                    a_url = str(asset.get("browser_download_url") or "")
                    if not a_name or not a_url:
                        continue
                    if expected and a_name not in expected:
                        continue
                    assets[a_name] = assert_safe_https_url(
                        a_url,
                        allowed_hosts=GITHUB_RELEASE_ALLOWED_HOSTS,
                    )
                if all(fn in assets for fn in expected) and (expected or assets):
                    return rel_tag, assets
    except (urllib.error.URLError, json.JSONDecodeError, ValueError, OSError) as exc:
        logger.info("API REST de releases indisponível (%s); tentando fallback Atom.", exc)

    _, raw_atom = http_get_bytes(
        f"https://github.com/{repo}/releases.atom",
        headers=headers,
        timeout=timeout,
        max_bytes=5 * 1024 * 1024,
        allowed_hosts=GITHUB_RELEASE_ALLOWED_HOSTS,
        redirect_policy="https_allowlisted_redirects",
    )
    atom_text = raw_atom.decode("utf-8")
    for match_tag in re.findall(r"/releases/tag/([^\"'<>\s/]+)", atom_text):
        if match_tag.startswith(tag_prefix) and _is_valid_release_tag(match_tag):
            return match_tag, build_github_release_asset_urls(repo, match_tag, expected)

    raise LookupError(f"Nenhuma release de dados ({tag_prefix}*) encontrada em '{repo}'.")


__all__ = [
    "GITHUB_RELEASE_ALLOWED_HOSTS",
    "RedirectPolicy",
    "assert_safe_https_gov_url",
    "assert_safe_https_url",
    "atomic_write_bytes",
    "atomic_write_text",
    "build_allowlisted_https_redirect_opener",
    "build_github_release_asset_urls",
    "build_no_redirect_opener",
    "compute_bytes_sha256",
    "compute_file_sha256",
    "decompress_gzip_bytes_bounded",
    "discover_github_release_assets",
    "download_https_to_file",
    "extract_gzip_file_bounded",
    "extract_zip_safe",
    "get_cache_dir",
    "http_get_bytes",
    "read_prefix_nofollow",
    "read_regular_file_nofollow",
    "safe_child_path",
    "safe_write_in_dir",
    "validate_sha256_hex",
    "verify_bytes_sha256",
    "verify_file_sha256",
    "write_bytes_nofollow",
]
