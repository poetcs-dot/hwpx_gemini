"""구글 드라이브에서 HWPX 파일을 받아온다(서비스 계정, 읽기 전용).

환경 변수 GOOGLE_SERVICE_ACCOUNT_JSON에 서비스 계정 키 JSON 전체를 넣는다.
사용자가 드라이브 폴더를 서비스 계정 이메일에 '뷰어'로 공유해야 그 폴더 파일을 읽을 수 있다.
입력은 드라이브 링크, 파일 ID, 또는 파일 이름 일부(공유된 범위에서 검색) 중 하나다.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.parse
import urllib.request

ENV = "GOOGLE_SERVICE_ACCOUNT_JSON"
SCOPE = "https://www.googleapis.com/auth/drive.readonly"
MAX_BYTES = 3 * 1024 * 1024
ID_RE = re.compile(r"[-\w]{20,}")
_token_cache: dict = {}


class DriveError(Exception):
    pass


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _access_token() -> str:
    now = int(time.time())
    if _token_cache.get("exp", 0) > now + 60:
        return _token_cache["token"]
    refresh = os.environ.get("GOOGLE_OAUTH_REFRESH_TOKEN", "")
    if refresh:
        body = urllib.parse.urlencode({
            "client_id": os.environ.get("GOOGLE_OAUTH_CLIENT_ID", ""),
            "client_secret": os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET", ""),
            "refresh_token": refresh, "grant_type": "refresh_token"}).encode()
        req = urllib.request.Request("https://oauth2.googleapis.com/token", data=body)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read())
        except Exception as exc:
            raise DriveError("드라이브 인증에 실패했습니다.") from exc
        _token_cache.update(token=data["access_token"], exp=now + int(data.get("expires_in", 3600)))
        return _token_cache["token"]
    raw = os.environ.get(ENV, "")
    if not raw:
        raise DriveError("서버에 드라이브 접근 설정이 없습니다(환경 변수 미설정).")
    try:
        sa = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DriveError("드라이브 접근 설정 형식이 잘못됐습니다.") from exc
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {"iss": sa["client_email"], "scope": SCOPE,
              "aud": "https://oauth2.googleapis.com/token", "iat": now, "exp": now + 3600}
    signing = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(claims).encode())}"
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
    sig = key.sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
    jwt = f"{signing}.{_b64url(sig)}"
    body = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": jwt}).encode()
    req = urllib.request.Request("https://oauth2.googleapis.com/token", data=body)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
    except Exception as exc:
        raise DriveError("드라이브 인증에 실패했습니다.") from exc
    _token_cache.update(token=data["access_token"], exp=now + int(data.get("expires_in", 3600)))
    return _token_cache["token"]


def _api(path: str, params: dict | None = None) -> bytes:
    url = f"https://www.googleapis.com/drive/v3/{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {_access_token()}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise DriveError("드라이브에서 파일을 찾을 수 없습니다. 폴더 공유와 파일 이름을 확인하세요.") from exc
        raise DriveError(f"드라이브 요청 실패({exc.code}).") from exc


def _file_id(value: str) -> str | None:
    value = value.strip()
    m = re.search(r"/d/([-\w]+)", value) or re.search(r"[?&]id=([-\w]+)", value)
    if m:
        return m.group(1)
    if ID_RE.fullmatch(value):
        return value
    return None


def _folder_name(parents: list) -> str:
    if not parents:
        return ""
    try:
        return json.loads(_api(f"files/{parents[0]}", {"fields": "name"})).get("name", "")
    except DriveError:
        return ""


def fetch(value: str) -> tuple[str, bytes, dict]:
    """링크·파일 ID·파일 이름 일부로 (파일 이름, 내용, 메타데이터)를 돌려준다."""
    fid = _file_id(value)
    if fid is None:
        q = f"name contains '{value.replace(chr(39), chr(92) + chr(39))}' and trashed = false"
        data = json.loads(_api("files", {"q": q, "fields": "files(id,name,modifiedTime,parents)",
                                          "orderBy": "modifiedTime desc", "pageSize": "10"}))
        files = [f for f in data.get("files", []) if f["name"].lower().endswith(".hwpx")]
        if not files:
            raise DriveError(f"드라이브에서 '{value}' 이름의 hwpx 파일을 찾지 못했습니다.")
        exact = [f for f in files if f["name"].lower() == value.strip().lower()
                 or f["name"].rsplit(".", 1)[0].lower() == value.strip().lower()]
        if len(files) > 1 and not exact:
            lines = [f"- {f['name']} (폴더: {_folder_name(f.get('parents', []))}, 수정: {f.get('modifiedTime', '')})"
                     for f in files]
            raise DriveError("이름이 맞는 파일이 여러 개입니다. 정확한 파일 이름이나 드라이브 링크로 다시 부르세요:\n"
                             + "\n".join(lines))
        chosen = exact[0] if exact else files[0]
        fid, name = chosen["id"], chosen["name"]
        meta = {"folder_name": _folder_name(chosen.get("parents", [])),
                "modified_time": chosen.get("modifiedTime", "")}
    else:
        info = json.loads(_api(f"files/{fid}", {"fields": "name,modifiedTime,parents"}))
        name = info.get("name", "문서.hwpx")
        meta = {"folder_name": _folder_name(info.get("parents", [])),
                "modified_time": info.get("modifiedTime", "")}
    content = _api(f"files/{fid}", {"alt": "media"})
    if len(content) > MAX_BYTES:
        raise DriveError("파일이 너무 큽니다(3MB 초과).")
    return name, content, meta
