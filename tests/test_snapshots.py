"""Testes offline de I/O seguro (O_NOFOLLOW), SHA-256, gzip/zip, redirects HTTPS e Releases."""

from __future__ import annotations

import gzip
import io
import json
import stat
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

from ecobr_core import snapshots
from ecobr_core.snapshots import (
    GITHUB_RELEASE_ALLOWED_HOSTS,
    assert_safe_https_gov_url,
    assert_safe_https_url,
    atomic_write_bytes,
    atomic_write_text,
    build_allowlisted_https_redirect_opener,
    build_github_release_asset_urls,
    build_no_redirect_opener,
    compute_bytes_sha256,
    compute_file_sha256,
    decompress_gzip_bytes_bounded,
    discover_github_release_assets,
    download_https_to_file,
    extract_gzip_file_bounded,
    extract_zip_safe,
    get_cache_dir,
    http_get_bytes,
    read_prefix_nofollow,
    read_regular_file_nofollow,
    safe_child_path,
    safe_write_in_dir,
    validate_sha256_hex,
    verify_bytes_sha256,
    verify_file_sha256,
    write_bytes_nofollow,
)


class _FakeResponse(io.BytesIO):
    def __init__(self, payload: bytes, status: int = 200) -> None:
        super().__init__(payload)
        self.status = status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def test_cache_dir_and_safe_child_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert get_cache_dir("meu-app") == tmp_path / "xdg" / "meu-app"
    monkeypatch.setenv("MEU_APP_CACHE", str(tmp_path / "custom"))
    assert get_cache_dir("meu-app", env_var="MEU_APP_CACHE") == tmp_path / "custom"

    with pytest.raises(ValueError):
        get_cache_dir("../evil")

    assert safe_child_path(tmp_path, "dados.json") == (tmp_path / "dados.json").resolve()
    for bad in ("", "../fora.json", "sub/a.json", "a\\b.json", ".hidden"):
        with pytest.raises(ValueError):
            safe_child_path(tmp_path, bad)


def test_nofollow_io_and_atomic_writes(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"
    atomic_write_text(target, "olá ecobr")
    assert read_regular_file_nofollow(target, 100) == "olá ecobr".encode()
    assert read_prefix_nofollow(target, 3) == b"ol\xc3"

    with pytest.raises(ValueError, match="excede o limite"):
        read_regular_file_nofollow(target, 4)

    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="Symlink"):
        read_regular_file_nofollow(link, 100)
    with pytest.raises(ValueError, match="Symlink"):
        read_prefix_nofollow(link, 4)
    with pytest.raises(ValueError, match="Symlink"):
        write_bytes_nofollow(link, b"bad")
    with pytest.raises(ValueError, match="Symlink"):
        atomic_write_bytes(link, b"bad")
    with pytest.raises(ValueError, match="Symlink"):
        compute_file_sha256(link)

    written = safe_write_in_dir(tmp_path, "safe.bin", b"123")
    assert written.read_bytes() == b"123"


def test_sha256_helpers(tmp_path: Path) -> None:
    payload = b"ecobr-core"
    digest = compute_bytes_sha256(payload)
    assert validate_sha256_hex(digest.upper()) == digest
    assert verify_bytes_sha256(payload, digest) is True
    assert verify_bytes_sha256(b"other", digest) is False

    fp = tmp_path / "data.bin"
    fp.write_bytes(payload)
    assert compute_file_sha256(fp) == digest
    assert verify_file_sha256(fp, digest) is True
    assert verify_file_sha256(tmp_path / "missing.bin", digest) is False

    with pytest.raises(ValueError):
        validate_sha256_hex("nao-e-sha")


def test_gzip_bounded_extraction(tmp_path: Path) -> None:
    raw = b"A" * 5000
    gz_bytes = gzip.compress(raw)
    assert decompress_gzip_bytes_bounded(gz_bytes, max_bytes=5000) == raw
    with pytest.raises(ValueError, match="limite seguro"):
        decompress_gzip_bytes_bounded(gz_bytes, max_bytes=100)

    gz_path = tmp_path / "a.gz"
    gz_path.write_bytes(gz_bytes)
    out_path = tmp_path / "a.bin"
    assert extract_gzip_file_bounded(gz_path, out_path, max_bytes=5000) == 5000
    assert out_path.read_bytes() == raw

    with pytest.raises(ValueError, match="limite seguro"):
        extract_gzip_file_bounded(gz_path, tmp_path / "bomb.bin", max_bytes=100)


def test_extract_zip_safe_blocks_attacks(tmp_path: Path) -> None:
    ok_zip = tmp_path / "ok.zip"
    with zipfile.ZipFile(ok_zip, "w") as zf:
        zf.writestr("sub/data.json", '{"ok": true}')
    extracted = extract_zip_safe(
        ok_zip,
        tmp_path / "out_ok",
        allowed_suffixes=(".json",),
        flatten=True,
    )
    assert [p.name for p in extracted] == ["data.json"]
    assert extracted[0].read_text(encoding="utf-8") == '{"ok": true}'

    # Zip-slip
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../evil.txt", "boom")
    with pytest.raises(ValueError, match="Path traversal"):
        extract_zip_safe(slip_zip, tmp_path / "out_slip")

    # Symlink member
    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("bad_link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(ValueError, match="Symlink"):
        extract_zip_safe(sym_zip, tmp_path / "out_sym")

    # Compression ratio bomb
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.txt", b"0" * 200_000)
    with pytest.raises(ValueError, match="Taxa de compressão"):
        extract_zip_safe(bomb_zip, tmp_path / "out_bomb", max_ratio=10.0)

    # Max files exceeded
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        zf.writestr("a.txt", "1")
        zf.writestr("b.txt", "2")
    with pytest.raises(ValueError, match="limite máximo de arquivos"):
        extract_zip_safe(many_zip, tmp_path / "out_many", max_files=1)


def test_url_validation_and_redirect_handlers() -> None:
    assert (
        assert_safe_https_gov_url("https://www.gov.br/receitafederal/pt-br")
        == "https://www.gov.br/receitafederal/pt-br"
    )
    assert (
        assert_safe_https_url(
            "https://github.com/vstiago/ecobr-core",
            allowed_hosts=GITHUB_RELEASE_ALLOWED_HOSTS,
        )
        == "https://github.com/vstiago/ecobr-core"
    )
    for bad in (
        "http://www.gov.br/",
        "https://127.0.0.1/secret",
        "https://www.gov.br:8443/x",
        "https://user:pass@www.gov.br/x",
        "https://evil.example.com/x",
    ):
        with pytest.raises(ValueError):
            assert_safe_https_gov_url(bad)

    no_redir = build_no_redirect_opener()
    handler = next(
        h
        for h in no_redir.handlers  # type: ignore[attr-defined]
        if hasattr(h, "redirect_request")
    )
    req = urllib.request.Request("https://www.gov.br/start")
    with pytest.raises(urllib.error.HTTPError, match="bloqueado"):
        handler.redirect_request(req, None, 302, "Found", {}, "https://www.gov.br/next")

    allow_redir = build_allowlisted_https_redirect_opener(
        allowed_hosts=("github.com", "objects.githubusercontent.com"),
        max_redirects=2,
    )
    allow_handler = next(
        h
        for h in allow_redir.handlers  # type: ignore[attr-defined]
        if hasattr(h, "redirect_request")
    )
    req_gh = urllib.request.Request("https://github.com/a/b/releases/download/v1/f.gz")
    # Valid allowlisted HTTPS redirect
    next_req = allow_handler.redirect_request(
        req_gh,
        None,
        302,
        "Found",
        {},
        "https://objects.githubusercontent.com/asset.gz",
    )
    assert next_req is not None
    # Blocks http:// downgrade
    with pytest.raises(ValueError, match="https://"):
        allow_handler.redirect_request(req_gh, None, 302, "Found", {}, "http://github.com/x")
    # Blocks non-allowlisted host
    allow_handler2 = next(
        h
        for h in build_allowlisted_https_redirect_opener(
            allowed_hosts=("github.com", "objects.githubusercontent.com"),
            max_redirects=1,
        ).handlers  # type: ignore[attr-defined]
        if hasattr(h, "redirect_request")
    )
    with pytest.raises(ValueError, match="allowlist"):
        allow_handler2.redirect_request(req_gh, None, 302, "Found", {}, "https://evil.example/x")
    # Blocks max redirects exceeded
    with pytest.raises(urllib.error.HTTPError, match="Limite de redirecionamentos"):
        allow_handler2.redirect_request(
            req_gh,
            None,
            302,
            "Found",
            {},
            "https://objects.githubusercontent.com/asset.gz",
        )
    # Blocks redirect loop
    loop_handler = next(
        h
        for h in build_allowlisted_https_redirect_opener(
            allowed_hosts=("github.com",),
            max_redirects=5,
        ).handlers  # type: ignore[attr-defined]
        if hasattr(h, "redirect_request")
    )
    with pytest.raises(urllib.error.HTTPError, match="Loop"):
        loop_handler.redirect_request(req_gh, None, 302, "Found", {}, req_gh.full_url)


def test_http_get_download_sha_mismatch_preserves_existing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "catalog.bin"
    dest.write_bytes(b"original")

    class _FakeOpener:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def open(self, req: urllib.request.Request, timeout: float = 15.0) -> _FakeResponse:
            return _FakeResponse(self._data)

    monkeypatch.setattr(snapshots, "_make_opener", lambda *a, **k: _FakeOpener(b"corrupted"))
    bad_sha = compute_bytes_sha256(b"expected-good")
    with pytest.raises(ValueError, match="SHA-256 divergente"):
        download_https_to_file(
            "https://github.com/vstiago/ecobr-core/releases/download/v1/catalog.bin",
            dest,
            expected_sha256=bad_sha,
            allowed_hosts=GITHUB_RELEASE_ALLOWED_HOSTS,
        )
    assert dest.read_bytes() == b"original"

    good_data = b"verified-payload"
    good_sha = compute_bytes_sha256(good_data)
    monkeypatch.setattr(snapshots, "_make_opener", lambda *a, **k: _FakeOpener(good_data))
    size, sha = download_https_to_file(
        "https://github.com/vstiago/ecobr-core/releases/download/v1/catalog.bin",
        dest,
        expected_sha256=good_sha,
        allowed_hosts=GITHUB_RELEASE_ALLOWED_HOSTS,
    )
    assert size == len(good_data)
    assert sha == good_sha
    assert dest.read_bytes() == good_data

    status, body = http_get_bytes(
        "https://www.gov.br/test",
        allow_gov_br=True,
        max_bytes=1024,
    )
    assert status == 200
    assert body == good_data


def test_github_release_discovery_rest_and_atom_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    urls = build_github_release_asset_urls("vstiago/ecobr-core", "data-v1", ["manifest.json"])
    assert urls == {
        "manifest.json": "https://github.com/vstiago/ecobr-core/releases/download/data-v1/manifest.json"
    }
    with pytest.raises(ValueError):
        build_github_release_asset_urls("../evil/repo", "data-v1", ["a.json"])

    # REST success
    def _fake_rest(url: str, **kwargs: Any) -> tuple[int, bytes]:
        payload = [
            {
                "tag_name": "data-2026-12",
                "draft": False,
                "assets": [
                    {
                        "name": "manifest.json",
                        "browser_download_url": (
                            "https://github.com/vstiago/ecobr-core/releases/download/"
                            "data-2026-12/manifest.json"
                        ),
                    }
                ],
            }
        ]
        return 200, json.dumps(payload).encode("utf-8")

    monkeypatch.setattr(snapshots, "http_get_bytes", _fake_rest)
    tag, assets = discover_github_release_assets(
        "vstiago/ecobr-core",
        tag_prefix="data-",
        filenames=["manifest.json"],
    )
    assert tag == "data-2026-12"
    assert "manifest.json" in assets

    # REST failure -> Atom fallback
    def _fake_atom(url: str, **kwargs: Any) -> tuple[int, bytes]:
        if "api.github.com" in url:
            raise urllib.error.URLError("rate limited")
        atom = (
            '<feed><link href="https://github.com/vstiago/ecobr-core/releases/tag/data-v2"/></feed>'
        )
        return 200, atom.encode("utf-8")

    monkeypatch.setattr(snapshots, "http_get_bytes", _fake_atom)
    tag2, assets2 = discover_github_release_assets(
        "vstiago/ecobr-core",
        tag_prefix="data-",
        filenames=["manifest.json"],
    )
    assert tag2 == "data-v2"
    assert assets2["manifest.json"].endswith("/data-v2/manifest.json")


def test_extract_gzip_directory_does_not_leak_fd(tmp_path: Path) -> None:
    sub_dir = tmp_path / "not_a_file"
    sub_dir.mkdir()
    fd_dir = Path("/proc/self/fd")
    before = len(list(fd_dir.iterdir())) if fd_dir.exists() else None
    with pytest.raises(ValueError, match="arquivo regular"):
        extract_gzip_file_bounded(sub_dir, tmp_path / "out.bin", max_bytes=1024)
    if before is not None:
        after = len(list(fd_dir.iterdir()))
        assert after <= before


def test_extract_zip_internal_symlink_and_flatten_collision(tmp_path: Path) -> None:
    # (a) Symlink file inside dest_dir pointing to sibling victim file inside dest_dir
    dest_a = tmp_path / "dest_sym_file"
    dest_a.mkdir()
    victim = dest_a / "victim.txt"
    victim.write_text("KEEP", encoding="utf-8")
    (dest_a / "evil.txt").symlink_to(victim)

    zip_a = tmp_path / "sym_overwrite.zip"
    with zipfile.ZipFile(zip_a, "w") as zf:
        zf.writestr("evil.txt", "OVERWRITTEN")
    with pytest.raises(ValueError, match="Symlink"):
        extract_zip_safe(zip_a, dest_a)
    assert victim.read_text(encoding="utf-8") == "KEEP"

    # (b) Symlinked intermediate parent directory inside dest_dir
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    dest_b = tmp_path / "dest_sym_dir"
    dest_b.mkdir()
    (dest_b / "sub").symlink_to(real_dir)

    zip_b = tmp_path / "dir_overwrite.zip"
    with zipfile.ZipFile(zip_b, "w") as zf:
        zf.writestr("sub/file.txt", "OVERWRITTEN")
    with pytest.raises(ValueError, match="Symlink"):
        extract_zip_safe(zip_b, dest_b)
    assert not (real_dir / "file.txt").exists()

    # (c) Duplicate basename collision with flatten=True
    dest_c = tmp_path / "dest_flatten"
    zip_c = tmp_path / "collision.zip"
    with zipfile.ZipFile(zip_c, "w") as zf:
        zf.writestr("a/same.txt", "first")
        zf.writestr("b/same.txt", "second")
    with pytest.raises(ValueError, match="Colisão"):
        extract_zip_safe(zip_c, dest_c, flatten=True)
    assert list(dest_c.iterdir()) == []


def test_cross_origin_redirect_strips_sensitive_headers() -> None:
    opener = build_allowlisted_https_redirect_opener(
        allowed_hosts=("api.github.com", "objects.githubusercontent.com"),
        max_redirects=3,
    )
    handler = next(
        h
        for h in opener.handlers  # type: ignore[attr-defined]
        if hasattr(h, "redirect_request")
    )
    req = urllib.request.Request(
        "https://api.github.com/repos/a/b/releases/assets/1",
        headers={
            "Authorization": "Bearer secret",
            "Proxy-Authorization": "Basic proxy",
            "Cookie": "sid=abc",
            "Accept": "application/octet-stream",
        },
        unverifiable=False,
    )
    req.add_unredirected_header("Authorization", "Bearer unred")
    req.add_unredirected_header("Proxy-Authorization", "Basic unred")
    req.add_unredirected_header("Cookie", "sid=unred")

    cross = handler.redirect_request(
        req,
        None,
        302,
        "Found",
        {},
        "https://objects.githubusercontent.com/blob/1",
    )
    assert cross is not None
    for mapping in (cross.headers, cross.unredirected_hdrs):
        lower_keys = {k.lower() for k in mapping}
        assert "authorization" not in lower_keys
        assert "proxy-authorization" not in lower_keys
        assert "cookie" not in lower_keys
    assert cross.headers.get("Accept") == "application/octet-stream"

    # Same-origin redirect preserves headers
    same_origin = handler.redirect_request(
        req,
        None,
        302,
        "Found",
        {},
        "https://api.github.com/repos/a/b/releases/assets/2",
    )
    assert same_origin is not None
    assert {k.lower() for k in same_origin.headers} >= {
        "authorization",
        "proxy-authorization",
        "cookie",
    }
    # Ensure _strip_sensitive_headers clears unredirected_hdrs even if populated post-super()
    snapshots._strip_sensitive_headers(req)
    assert req.headers == {"Accept": "application/octet-stream"}
    assert req.unredirected_hdrs == {}


def test_extract_zip_combined_allowlists_and_special_entries(tmp_path: Path) -> None:
    import stat

    good_zip = tmp_path / "combined_ok.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("manifest.json", '{"ok": true}')
        zf.writestr("sub/data.parquet", b"PAR1")
    out_ok = tmp_path / "out_ok"
    extracted = extract_zip_safe(
        good_zip,
        out_ok,
        allowed_filenames=frozenset({"manifest.json"}),
        allowed_suffixes=(".parquet",),
        flatten=True,
    )
    assert sorted(p.name for p in extracted) == ["data.parquet", "manifest.json"]

    for bad_name in ("rogue.json", "evil.txt"):
        bad_zip = tmp_path / f"{bad_name}.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr(bad_name, "nope")
        with pytest.raises(ValueError, match="não permitido"):
            extract_zip_safe(
                bad_zip,
                tmp_path / f"out_{bad_name}",
                allowed_filenames=frozenset({"manifest.json"}),
                allowed_suffixes=(".parquet",),
            )

    ctrl_zip = tmp_path / "ctrl.zip"
    with zipfile.ZipFile(ctrl_zip, "w") as zf:
        zf.writestr("bad\nname.txt", "x")
    with pytest.raises(ValueError, match="insegura"):
        extract_zip_safe(ctrl_zip, tmp_path / "out_ctrl")

    fifo_zip = tmp_path / "fifo.zip"
    with zipfile.ZipFile(fifo_zip, "w") as zf:
        info = zipfile.ZipInfo("pipe.dat")
        info.external_attr = (stat.S_IFIFO | 0o644) << 16
        zf.writestr(info, b"")
    with pytest.raises(ValueError, match="não regular"):
        extract_zip_safe(fifo_zip, tmp_path / "out_fifo")


def test_negative_max_bytes_url_newline_dot_segments_and_http_error_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"ok")
    with pytest.raises(ValueError, match="não negativo"):
        read_regular_file_nofollow(sample, -1)
    with pytest.raises(ValueError, match="não negativo"):
        http_get_bytes(
            "https://api.github.com/test", allowed_hosts=("api.github.com",), max_bytes=-1
        )
    with pytest.raises(ValueError, match="não negativo"):
        download_https_to_file(
            "https://api.github.com/test",
            tmp_path / "dl.bin",
            allowed_hosts=("api.github.com",),
            max_bytes=-1,
        )

    assert (
        assert_safe_https_url(" https://api.github.com/x ", allowed_hosts=("api.github.com",))
        == "https://api.github.com/x"
    )
    with pytest.raises(ValueError, match="inválida"):
        assert_safe_https_url("https://api.github.com/x\n", allowed_hosts=("api.github.com",))

    for bad_repo in ("./repo", "owner/."):
        with pytest.raises(ValueError, match="inválido"):
            build_github_release_asset_urls(bad_repo, "data-v1", ["a.json"])
    with pytest.raises(ValueError, match="inválida"):
        build_github_release_asset_urls("owner/repo", ".", ["a.json"])

    # Atom fallback skips tag containing '..' and selects valid tag
    atom_xml = (
        b'<feed><entry><link href="/owner/repo/releases/tag/data-v1..bad"/></entry>'
        b'<entry><link href="/owner/repo/releases/tag/data-v2"/></entry></feed>'
    )

    def _fake_get(url: str, **_kwargs: object) -> tuple[int, bytes]:
        if "api.github.com" in url:
            raise urllib.error.URLError("down")
        return 200, atom_xml

    monkeypatch.setattr(snapshots, "http_get_bytes", _fake_get)
    tag, assets = discover_github_release_assets(
        "owner/repo", tag_prefix="data-", filenames=["m.json"]
    )
    assert tag == "data-v2"
    assert assets["m.json"].endswith("/data-v2/m.json")

    from email.message import Message

    # Retryable HTTPError calls close() before sleeping
    closed_flag: list[bool] = []

    class _ClosableHttpError(urllib.error.HTTPError):
        def close(self) -> None:
            closed_flag.append(True)

    calls = 0

    class _FakeOpener:
        def open(self, _req: object, timeout: float = 0) -> object:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise _ClosableHttpError(
                    "https://api.github.com/r", 503, "Service Unavailable", Message(), None
                )
            return io.BytesIO(b"recovered")

    monkeypatch.setattr(snapshots, "_make_opener", lambda *_a, **_kw: _FakeOpener())
    monkeypatch.setattr("time.sleep", lambda _s: None)
    status, body = http_get_bytes(
        "https://api.github.com/r",
        allowed_hosts=("api.github.com",),
        max_attempts=2,
        backoff_seconds=0.0,
    )
    assert status == 200
    assert body == b"recovered"
    assert closed_flag == [True]


def test_read_prefix_nofollow_and_release_tag_helper(tmp_path: Path) -> None:
    import os

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abcdef")
    assert read_prefix_nofollow(sample, 0) == b""
    assert read_prefix_nofollow(sample, 3) == b"abc"

    with pytest.raises(ValueError, match="não negativo"):
        read_prefix_nofollow(sample, -1)

    sub_dir = tmp_path / "subdir"
    sub_dir.mkdir()
    with pytest.raises(ValueError, match="arquivo regular"):
        read_prefix_nofollow(sub_dir, 8)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.fifo"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="arquivo regular"):
            read_prefix_nofollow(fifo, 8)

    assert snapshots._is_valid_release_tag("data-2026-12") is True
    assert snapshots._is_valid_release_tag("v0.1.2") is True
    for bad_tag in ("", ".", "..", "data-v1..bad", "a/b", "tag com espaco"):
        assert snapshots._is_valid_release_tag(bad_tag) is False, bad_tag


def test_read_regular_file_nofollow_rejects_fifo_without_blocking(tmp_path: Path) -> None:
    import os
    import time

    if not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo indisponível nesta plataforma.")
    fifo = tmp_path / "blocking_test.fifo"
    os.mkfifo(fifo)
    started = time.monotonic()
    with pytest.raises(ValueError, match="não é um arquivo regular"):
        snapshots.read_regular_file_nofollow(fifo, 1024)
    elapsed = time.monotonic() - started
    assert elapsed < 1.0, f"read_regular_file_nofollow bloqueou no FIFO ({elapsed:.2f}s)"
