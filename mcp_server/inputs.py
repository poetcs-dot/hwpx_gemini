"""도구에 HWPX 파일을 넣는 네 길과 그 안전 검사(요청마다 임시 폴더).

넣는 길(도구 입력 칸, 넷 중 하나만)
  <이름>_base64  파일 전체를 base64로(3MB까지).
  <이름>_link    이 서버가 준 내려받기 링크(긴 링크·그 d= 토큰·짧은 링크 /d/<이름>). 서명이 맞아야 하고(다른 서버·위조 링크는 거절),
                 링크 속 '만드는 법'(계획(안) 입력, 로컬 파일 경로+해시, 고치기 목록)으로 문서를 다시 만든다.
  <이름>_path    로컬 실행 때만: run_local.py --files-dir로 정한 폴더(환경 변수 HWPX_FILES_DIR) 안의 파일.
                 '..'·폴더 밖·링크(바로 가기·junction)·':'(대체 스트림)·파일 아닌 것은 거절한다. 폴더가 없으면 이 길은 꺼져 있다.
  <이름>_file_id 올리기 링크로 받은 파일의 번호(선택 보관소에 암호문으로만 남는다).
들어온 파일은 모두 check_zip_safety(zip 경로·개수·크기·압축률·헤더 위조, XML 인코딩·DTD/ENTITY)를 통과해야 한다.

검증: py -3 tests/test_inputs.py; py -3 tests/test_upload.py
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from mcp_server import download_link, xml_safety

MAX_HWPX_BYTES = 3 * 1024 * 1024
MAX_B64_CHARS = (MAX_HWPX_BYTES + 2) // 3 * 4 + 1024      # 줄바꿈·빈칸 여유
MAX_ZIP_ENTRIES = 300
MAX_ENTRY_UNCOMPRESSED = 20 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 40 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200          # 1MB 넘는 항목에만 적용
RATIO_CHECK_MIN_BYTES = 1024 * 1024
DECOMPRESS_CHUNK = 64 * 1024
XML_SUFFIXES = (".xml", ".hpf", ".rdf")
FILES_DIR_ENV = "HWPX_FILES_DIR"
MAX_PATH_CHARS = 500
MAX_LINK_CHARS = download_link.MAX_TOKEN_CHARS + 500
WAYS = ("base64", "link", "file_id", "path", "drive")
SHORT_PATH_RE = re.compile(r"^/d/([^/]+)/?$")


class InputError(Exception):
    """사용자에게 그대로 보여 줄 입력 오류."""


# ---------------------------------------------------------------- zip 안전 검사

def _unsafe_name(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name:
        return True
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return True
    return any(part == ".." for part in name.split("/"))


def _true_size_matches(path: Path, info: zipfile.ZipInfo) -> bool:
    """항목의 압축 데이터를 64KB씩 직접 풀어 실제 크기가 선언 크기와 같은지 본다(선언 크기를 속인 폭탄 막기)."""
    with open(path, "rb") as fh:
        fh.seek(info.header_offset)
        local = fh.read(30)
        if len(local) != 30 or local[:4] != b"PK\x03\x04":
            return False
        name_len, extra_len = struct.unpack("<HH", local[26:30])
        fh.seek(info.header_offset + 30 + name_len + extra_len)
        if info.compress_type == zipfile.ZIP_STORED:
            return info.compress_size == info.file_size
        if info.compress_type != zipfile.ZIP_DEFLATED:
            return False
        decomp = zlib.decompressobj(-15)
        remaining, produced, pending = info.compress_size, 0, b""
        while remaining > 0 or pending:
            if not pending:
                pending = fh.read(min(DECOMPRESS_CHUNK, remaining))
                if not pending:
                    return False
                remaining -= len(pending)
            try:
                out = decomp.decompress(pending, DECOMPRESS_CHUNK)
            except zlib.error:
                return False
            pending = decomp.unconsumed_tail
            produced += len(out)
            if produced > info.file_size:
                return False
            if decomp.eof:
                break
        return produced == info.file_size


def check_zip_safety(path: Path) -> None:
    """zip 경로·크기·압축률·헤더 위조·XML 인코딩과 DTD를 검사한다. 통과 못 하면 InputError."""
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        raise InputError("올바른 HWPX(zip) 파일이 아닙니다.")
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise InputError(f"zip 항목이 너무 많습니다({len(infos)} > {MAX_ZIP_ENTRIES}).")
        if len({i.filename for i in infos}) != len(infos):
            raise InputError("zip 안에 같은 이름의 항목이 두 번 있습니다(올바른 HWPX가 아닙니다).")
        total = 0
        for info in infos:
            if _unsafe_name(info.filename):
                raise InputError(f"허용하지 않는 zip 경로입니다: {info.filename[:80]!r}")
            if info.file_size > MAX_ENTRY_UNCOMPRESSED:
                raise InputError(f"zip 항목이 너무 큽니다: {info.filename[:80]}")
            total += info.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise InputError("압축을 푼 전체 크기가 상한을 넘습니다(압축 폭탄 의심).")
            if info.file_size >= RATIO_CHECK_MIN_BYTES and info.file_size / max(info.compress_size, 1) > MAX_COMPRESSION_RATIO:
                raise InputError("압축률이 비정상입니다(압축 폭탄 의심).")
        for info in infos:
            if not _true_size_matches(path, info):
                raise InputError(f"zip 항목의 실제 크기가 선언과 다릅니다(헤더 위조 의심): {info.filename[:80]}")
        names = {i.filename for i in infos}
        if "mimetype" not in names or "Contents/section0.xml" not in names:
            raise InputError("HWPX 필수 항목(mimetype, Contents/section0.xml)이 없습니다.")
        for info in infos:
            if not info.filename.lower().endswith(XML_SUFFIXES):
                continue
            try:
                data = zf.read(info)
            except Exception:
                raise InputError(f"zip 항목을 읽을 수 없습니다: {info.filename[:80]}")
            try:
                xml_safety.check_xml_bytes(info.filename, data)
            except xml_safety.UnsafeXml as exc:
                raise InputError(str(exc)) from None


# ---------------------------------------------------------------- 세 길

def decode_base64(b64: Any, field: str) -> bytes:
    if not isinstance(b64, str) or not b64:
        raise InputError(f"{field}: base64 문자열이 필요합니다.")
    if len(b64) > MAX_B64_CHARS:
        raise InputError(f"{field}: 파일이 너무 큽니다(상한 {MAX_HWPX_BYTES // (1024 * 1024)}MB).")
    try:
        data = base64.b64decode("".join(b64.split()), validate=True)
    except (binascii.Error, ValueError):
        raise InputError(f"{field}: 올바른 base64가 아닙니다.")
    if len(data) > MAX_HWPX_BYTES:
        raise InputError(f"{field}: 파일이 너무 큽니다(상한 {MAX_HWPX_BYTES // (1024 * 1024)}MB).")
    return data


def read_link(value: Any, field: str) -> dict[str, Any]:
    """내려받기 링크 전체 또는 d= 토큰 → 링크 속 만드는 법. 위조·만료·다른 서버 링크는 InputError."""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_LINK_CHARS:
        raise InputError(f"{field}: 이 서버가 준 내려받기 링크가 필요합니다.")
    value = value.strip()
    short = SHORT_PATH_RE.match(urlsplit(value).path)
    if short:                                       # 짧은 링크 …/d/<이름>(보관소가 켜진 서버)
        claims = download_link.read_short(short.group(1))
    else:
        token = parse_qs(urlsplit(value).query).get("d", [""])[0] if "d=" in value else value
        claims = download_link.read_token(token)
    if claims is None:
        raise InputError(f"{field}: 링크가 만료되었거나 이 서버가 만든 링크가 아닙니다.")
    return claims


def files_dir() -> Path | None:
    """로컬 파일 입력을 받는 폴더(실제 경로). 환경 변수가 없거나 폴더가 아니면 None(이 길은 꺼짐)."""
    raw = os.environ.get(FILES_DIR_ENV, "").strip()
    if not raw or os.environ.get("VERCEL"):          # 배포 서버에서는 늘 꺼 둔다(서버 파일을 읽지 않게)
        return None
    real = Path(os.path.realpath(raw))
    return real if real.is_dir() else None


def resolve_local(raw: Any, field: str) -> tuple[Path, str]:
    """폴더 안 파일의 (실제 경로, 폴더 기준 상대 경로 '/'). 폴더 밖·'..'·링크·대체 스트림·파일 아님은 InputError."""
    base = files_dir()
    if base is None:
        raise InputError(f"{field}: 로컬 파일 입력이 꺼져 있습니다(내 컴퓨터에서 run_local.py --files-dir <폴더>로 켤 때만 됩니다).")
    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_PATH_CHARS or "\x00" in raw:
        raise InputError(f"{field}: 파일 경로가 올바르지 않습니다.")
    given = Path(raw.strip())
    if any(part == ".." for part in given.parts):
        raise InputError(f"{field}: '..'가 든 경로는 받지 않습니다.")
    if any(":" in part for part in given.parts[1 if given.drive else 0:]):
        raise InputError(f"{field}: 경로에 ':'를 쓸 수 없습니다.")
    full = os.path.abspath(given if given.is_absolute() else base / given)
    real = os.path.realpath(full)
    if os.path.normcase(full) != os.path.normcase(real):
        raise InputError(f"{field}: 링크(바로 가기)를 거치는 경로는 따라가지 않습니다.")
    base_n = os.path.normcase(str(base))
    try:
        inside = os.path.commonpath([os.path.normcase(real), base_n]) == base_n
    except ValueError:                       # 드라이브가 다름
        inside = False
    if not inside or os.path.normcase(real) == base_n:
        raise InputError(f"{field}: 정한 폴더 밖의 파일은 열 수 없습니다.")
    if not os.path.isfile(real):
        raise InputError(f"{field}: 폴더 안에 그런 파일이 없습니다.")
    if os.path.getsize(real) > MAX_HWPX_BYTES:
        raise InputError(f"{field}: 파일이 너무 큽니다(상한 {MAX_HWPX_BYTES // (1024 * 1024)}MB).")
    return Path(real), Path(os.path.relpath(real, base)).as_posix()


def read_local(rel: str, sha256: str | None, field: str) -> bytes:
    """폴더 안 상대 경로의 파일 바이트. sha256을 주면 그 사이 파일이 바뀌었는지 본다."""
    real, _ = resolve_local(rel, field)
    data = real.read_bytes()
    if len(data) > MAX_HWPX_BYTES:
        raise InputError(f"{field}: 파일이 너무 큽니다.")
    if sha256 is not None and hashlib.sha256(data).hexdigest() != sha256:
        raise InputError(f"{field}: 링크를 만든 뒤 원본 파일이 바뀌어 같은 문서를 만들 수 없습니다. 다시 고쳐 주세요.")
    return data


def given_ways(args: dict[str, Any], prefix: str) -> list[str]:
    """입력 칸 중 값이 있는 길(base64·link·file_id·path)."""
    return [way for way in WAYS if args.get(f"{prefix}_{way}") not in (None, "")]
