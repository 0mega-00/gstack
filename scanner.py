#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""바이브코딩 앱 읽기 전용 기초 보안 스캔 (Vibe Security Check MVP, scanner.py v0.1)

무엇을 하는가
  신청자가 "본인 소유이거나 점검 권한이 있다"고 동의한 공개 주소(또는 GitHub 공개 저장소)를
  읽기 전용(GET)으로만 조회해서, AI 코딩 도구로 만든 앱의 단골 보안 구멍을 점검한다.

  ① 클라이언트 번들(HTML/JS)에 노출된 비밀키 패턴
     - Supabase service_role JWT / sb_secret_, OpenAI sk-, Anthropic sk-ant-,
       Stripe sk_live_·rk_live_·whsec_, 토스페이먼츠 test_sk_·live_sk_,
       포트원/아임포트 시크릿, 카카오페이 Admin 키, AWS AKIA, GitHub/Slack 토큰,
       PEM 개인키, NEXT_PUBLIC_*_SECRET 같은 프론트 공개 환경변수 실수
  ② 공개된 .env / .git 경로 노출 (고정된 잘 알려진 경로만 확인, 값은 기록하지 않고 변수 이름만)
  ③ 기본 보안 헤더(CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) 유무
  ④ 클라이언트 측 Supabase anon 키 + 열린 테이블 징후
     - /rest/v1/ OpenAPI에서 테이블 목록만 읽고, 각 테이블은 limit=0 + Prefer: count=exact로
       "행 수"만 확인한다. 행 데이터는 절대 내려받지 않는다.

절대 하지 않는 것
  - POST/PUT/PATCH/DELETE 등 상태를 바꾸는 요청, 폼 제출, 로그인 시도, 비밀번호 추측
  - 디렉터리 브루트포스(잘 알려진 경로 5개만 1회씩 GET)
  - 사설/로컬 네트워크 주소 접근 (테스트용 --allow-local 제외)
  - --authorized 없이 실행 (소유/권한 확인 플래그)

사용 예
  python3 scanner.py https://my-app.example.com --authorized
  python3 scanner.py https://my-app.example.com --authorized --json report.json
  python3 scanner.py --github owner/repo --authorized
  python3 scanner.py http://127.0.0.1:8765/ --authorized --allow-local --no-supabase-probe
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.parse

try:
    import requests
except ImportError:  # pragma: no cover
    print("requests 패키지가 필요합니다: pip install requests", file=sys.stderr)
    raise SystemExit(2)

VERSION = "0.1.0"
USER_AGENT = "VibeSecurityCheck/0.1 (+read-only pre-launch check; authorized owner only)"
KST = _dt.timezone(_dt.timedelta(hours=9))

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_KO = {"CRITICAL": "심각", "HIGH": "높음", "MEDIUM": "보통", "LOW": "낮음", "INFO": "참고"}
SEVERITY_MARK = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}


class ScanError(Exception):
    """사용자에게 그대로 보여 줄 스캔 오류."""


class BlockedHostError(ScanError):
    """사설/로컬 주소 등 접근이 차단된 호스트."""


# --------------------------------------------------------------------------
# 읽기 전용 HTTP 클라이언트 (공개 호스트 확인 + 요청 수/속도 제한 + 크기 제한)
# --------------------------------------------------------------------------
class Resp:
    __slots__ = ("status", "headers", "text", "url", "size", "truncated", "content_type")

    def __init__(self, status, headers, text, url, size, truncated, content_type):
        self.status = status
        self.headers = headers
        self.text = text
        self.url = url
        self.size = size
        self.truncated = truncated
        self.content_type = content_type


def _ip_blocked(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def host_is_public(host: str, allow_local: bool = False) -> bool:
    """호스트가 공개 인터넷 주소인지 확인. allow_local=True면 사설/로컬도 허용(테스트 전용)."""
    host = host.strip("[]").lower()
    if not host:
        return False
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
        return allow_local
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal:
        return allow_local or not _ip_blocked(ipaddress.ip_address(host))
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise ScanError(f"호스트를 찾을 수 없습니다: {host} ({e})")
    for info in infos:
        addr = str(info[4][0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _ip_blocked(ip) and not allow_local:
            return False
    return True


class ReadOnlyClient:
    """GET만 보내는 클라이언트. 리다이렉트도 매 홉마다 호스트를 검사한다."""

    def __init__(self, allow_local=False, timeout=8.0, delay=0.25, max_requests=60, max_redirects=4):
        self.allow_local = allow_local
        self.timeout = timeout
        self.delay = delay
        self.max_requests = max_requests
        self.max_redirects = max_redirects
        self.count = 0
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        self._last_at = 0.0

    def _validate_url(self, url: str) -> str:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise ScanError(f"http/https 주소만 스캔할 수 있습니다: {url}")
        if not parsed.hostname:
            raise ScanError(f"호스트가 없는 주소입니다: {url}")
        if not host_is_public(parsed.hostname, self.allow_local):
            raise BlockedHostError(
                f"사설/로컬 네트워크 주소는 기본 차단됩니다: {parsed.hostname} "
                "(로컬 테스트라면 --allow-local)"
            )
        return url

    def get(self, url: str, headers: dict | None = None, max_bytes: int = 2_000_000) -> Resp:
        current = url
        for hop in range(self.max_redirects + 1):
            self._validate_url(current)
            if self.count >= self.max_requests:
                raise ScanError(f"요청 상한({self.max_requests}회)에 도달해 스캔을 멈췄습니다.")
            # 요청 간 최소 간격 (서버 부담 방지, 보통의 요청 수에서 0.25초)
            wait = self.delay - (time.monotonic() - self._last_at)
            if wait > 0:
                time.sleep(wait)
            self.count += 1
            try:
                r = self.session.get(
                    current,
                    headers=headers or None,
                    stream=True,
                    timeout=self.timeout,
                    allow_redirects=False,
                )
            except requests.RequestException as e:
                raise ScanError(f"요청 실패: {current} ({e.__class__.__name__}: {e})")
            finally:
                self._last_at = time.monotonic()
            try:
                chunks = []
                total = 0
                truncated = False
                for chunk in r.iter_content(65536):
                    if not chunk:
                        continue
                    if total + len(chunk) > max_bytes:
                        chunks.append(chunk[: max_bytes - total])
                        total = max_bytes
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw = b"".join(chunks)
                status = r.status_code
                resp_headers = {k.lower(): v for k, v in r.headers.items()}
                location = resp_headers.get("location")
            finally:
                r.close()

            if status in (301, 302, 303, 307, 308) and location and hop < self.max_redirects:
                current = urllib.parse.urljoin(current, location)
                continue

            ctype = resp_headers.get("content-type", "")
            charset = "utf-8"
            m = re.search(r"charset=([\w-]+)", ctype, re.I)
            if m:
                charset = m.group(1)
            try:
                text = raw.decode(charset, errors="replace")
            except LookupError:
                text = raw.decode("utf-8", errors="replace")
            return Resp(status, resp_headers, text, current, len(raw), truncated, ctype)
        raise ScanError(f"리다이렉트가 너무 많습니다: {url}")


# --------------------------------------------------------------------------
# 비밀키 패턴
# --------------------------------------------------------------------------
PLACEHOLDER_HINTS = (
    "xxxx",
    "your_",
    "your-",
    "yourapi",
    "example",
    "placeholder",
    "changeme",
    "change_me",
    "dummy",
    "sample",
    "todo",
    "1234567890",
    "abcdefgh",
    "000000",
    "****",
    "<",
)


def looks_placeholder(value: str) -> bool:
    v = value.lower()
    if any(h in v for h in PLACEHOLDER_HINTS):
        return True
    # 같은 문자 6번 이상 반복 (aaaaaa 등)
    if re.search(r"(.)\1{5,}", v):
        return True
    return False


class Rule:
    __slots__ = ("rid", "title", "severity", "pattern", "category", "advice", "severity_repo")

    def __init__(self, rid, title, severity, pattern, advice, category="secret", severity_repo=None, ignore_case=False):
        self.rid = rid
        self.title = title
        self.severity = severity
        self.pattern = re.compile(pattern, re.I if ignore_case else 0)
        self.advice = advice
        self.category = category
        self.severity_repo = severity_repo


ADVICE_SECRET = (
    "이미 공개된 키는 즉시 폐기(재발급)하고, 서버(환경변수)로 옮긴 뒤 클라이언트 번들에서 제거하세요. "
    "키를 바꾸기 전까지는 배포본을 내리는 것을 권합니다."
)
ADVICE_KR_PG = (
    "시크릿 키는 서버에서만 사용하고, 결제 승인·취소·웹훅 서명 검증은 서버에서 처리하세요. "
    "노출됐다면 토스페이먼츠/포트원/카카오페이 콘솔에서 키를 재발급하세요."
)

RULES: list[Rule] = [
    Rule(
        "openai_key",
        "OpenAI API 키 노출",
        "CRITICAL",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b",
        ADVICE_SECRET,
    ),
    Rule(
        "anthropic_key",
        "Anthropic API 키 노출",
        "CRITICAL",
        r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
        ADVICE_SECRET,
    ),
    Rule(
        "stripe_secret",
        "Stripe 시크릿 키 노출 (sk_live_/rk_live_)",
        "CRITICAL",
        r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b",
        ADVICE_SECRET + " Stripe 대시보드에서 키를 롤(roll)하세요.",
    ),
    Rule(
        "stripe_webhook_secret",
        "Stripe 웹훅 시크릿 노출 (whsec_)",
        "HIGH",
        r"\bwhsec_[0-9A-Za-z]{16,}\b",
        ADVICE_SECRET,
    ),
    Rule(
        "stripe_publishable",
        "Stripe 공개 키(pk_) 사용",
        "INFO",
        r"\bpk_live_[0-9A-Za-z]{16,}\b",
        "공개 키는 브라우저에 노출돼도 되는 키입니다. 다만 결제 금액·권한 검증은 서버에서 하세요.",
    ),
    Rule(
        "toss_secret",
        "토스페이먼츠 시크릿 키 노출 (test_sk_/live_sk_)",
        "CRITICAL",
        r"\b(?:live|test)_sk_[0-9A-Za-z_-]{10,}\b",
        ADVICE_KR_PG,
    ),
    Rule(
        "toss_client",
        "토스페이먼츠 클라이언트 키 사용 (ck_)",
        "INFO",
        r"\b(?:live|test)_ck_[0-9A-Za-z_-]{10,}\b",
        "클라이언트 키는 공개돼도 되는 키입니다. 시크릿 키(sk_)와 바꿔 쓰지 않았는지만 확인하세요.",
    ),
    Rule(
        "portone_secret",
        "포트원 시크릿 키 변수에 값이 지정됨",
        "HIGH",
        r"\b(?:PORTONE|IAMPORT|IMP)_(?:V\d_)?(?:API_)?SECRET[A-Z0-9_]*\b\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        ADVICE_KR_PG,
        ignore_case=True,
    ),
    Rule(
        "imp_secret",
        "아임포트(포트원 v1) rest api secret 노출",
        "HIGH",
        r"['\"]?imp_secret['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        ADVICE_KR_PG,
        ignore_case=True,
    ),
    Rule(
        "kakaopay_admin",
        "카카오페이 Admin 키 노출 (KakaoAK ...)",
        "HIGH",
        r"\bKakaoAK\s+[0-9a-fA-F]{32}\b",
        ADVICE_KR_PG,
    ),
    Rule(
        "kr_pg_secret",
        "국내 PG 시크릿 키 변수에 값이 지정됨 (토스·카카오페이·나이스·KG 등)",
        "HIGH",
        r"\b(?:TOSS|KAKAOPAY|NICEPAY|NICE|KG|INICIS|KSNET|DANAL|SMARTRO)[A-Z0-9_]*(?:SECRET|API_KEY|ADMIN_KEY)[A-Z0-9_]*\b\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        ADVICE_KR_PG,
        ignore_case=True,
    ),
    Rule(
        "supabase_secret_new",
        "Supabase 새 시크릿 키 노출 (sb_secret_)",
        "CRITICAL",
        r"\bsb_secret_[A-Za-z0-9_-]{10,}\b",
        ADVICE_SECRET,
        ignore_case=True,
    ),
    Rule(
        "supabase_publishable_new",
        "Supabase 공개 키(sb_publishable_) 사용",
        "INFO",
        r"\bsb_publishable_[A-Za-z0-9_-]{10,}\b",
        "공개 키 자체는 정상입니다. 이 키로 읽히면 안 되는 테이블에 RLS가 켜져 있는지 확인하세요.",
        ignore_case=True,
    ),
    Rule(
        "aws_access_key",
        "AWS 액세스 키 노출 (AKIA...)",
        "HIGH",
        r"\bAKIA[0-9A-Z]{16}\b",
        ADVICE_SECRET,
    ),
    Rule(
        "google_api_key",
        "Google API 키 노출 (AIza...)",
        "LOW",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        "지도·Firebase용 공개 키일 수 있습니다. Google Cloud 콘솔에서 HTTP 리퍼러·API 제한이 걸려 있는지 확인하세요.",
    ),
    Rule(
        "github_token",
        "GitHub 토큰 노출",
        "HIGH",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        ADVICE_SECRET,
    ),
    Rule(
        "slack_token",
        "Slack 토큰 노출",
        "HIGH",
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        ADVICE_SECRET,
    ),
    Rule(
        "private_key_block",
        "개인키(PEM) 블록 노출",
        "CRITICAL",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        "개인키는 어떤 클라이언트 코드에도 있어서는 안 됩니다. 즉시 키를 교체하고 서버 보관으로 옮기세요.",
    ),
    Rule(
        "public_env_secret",
        "프론트 공개 환경변수 이름에 SECRET (NEXT_PUBLIC_·VITE_ 등)",
        "HIGH",
        r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|ADMIN_KEY)[A-Z0-9_]*\b",
        "NEXT_PUBLIC_·VITE_·REACT_APP_ 접두사가 붙은 값은 빌드되면 브라우저 번들에 그대로 들어갑니다. "
        "이 접두사를 떼고 서버 전용 환경변수로 옮기세요.",
    ),
    Rule(
        "supabase_service_env",
        "service_role 키를 클라이언트에서 참조하는 흔적",
        "HIGH",
        r"\bSUPABASE_SERVICE_ROLE(?:_KEY)?\b|\bservice_role\b",
        "service_role 키는 Supabase의 모든 RLS를 무시합니다. 서버(또는 Edge Function)에서만 사용하고 클라이언트에서 제거하세요.",
        severity_repo="INFO",
    ),
    Rule(
        "ai_endpoint_mention",
        "클라이언트 코드에서 AI API 호스트 직접 호출 흔적",
        "INFO",
        r"(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai|api\.groq\.com|api\.mistral\.ai)",
        "브라우저에서 AI API를 직접 부르면 키가 노출되고 속도 제한이 없어 요금 폭탄이 날 수 있습니다. "
        "서버(프록시) 엔드포인트로 옮기고 로그인 확인·속도 제한을 거세요.",
        ignore_case=True,
    ),
]

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9-]{5,})\.supabase\.co\b", re.I)


def decode_jwt_payload(token: str):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        pad = parts[1] + "=" * (-len(parts[1]) % 4)
        raw = base64.urlsafe_b64decode(pad.encode("ascii"))
        payload = json.loads(raw.decode("utf-8", "replace"))
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def mask_secret(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return v[:2] + "…" + f"(총 {len(v)}자)"
    return v[:8] + "…" + f"(총 {len(v)}자, 끝 4자 {v[-4:]})"


def redact_text(text: str) -> str:
    """문맥 조각 안에 우연히 함께 들어온 다른 비밀값까지 모두 [MASKED]로 지운다."""
    out = text
    for rule in RULES:
        out = rule.pattern.sub("[MASKED]", out)
    out = JWT_RE.sub("[MASKED]", out)
    # 패턴이 걸리지 않은 채 잘린 긴 토큰 조각(예: JWT의 일부)도 지운다
    out = re.sub(r"[A-Za-z0-9_+=/-]{18,}", "[MASKED]", out)
    return out


def context_snippet(text: str, start: int, end: int, width: int = 60) -> str:
    """매치된 비밀값 자체는 절대 들어가지 않는 주변 문맥 조각 (주변의 다른 비밀값도 마스킹)."""
    before = text[max(0, start - width):start]
    after = text[end:end + width]
    clean = lambda s: s.replace("\r", " ").replace("\n", " ")
    snippet = clean(before)[-80:] + "[MASKED]" + clean(after)[:80]
    return redact_text(snippet)


def _add_finding(findings, category, severity, title, message, evidence=None, advice=""):
    findings.append(
        {
            "category": category,
            "severity": severity,
            "title": title,
            "message": message,
            "evidence": evidence or {},
            "advice": advice,
        }
    )


def scan_text_for_secrets(text: str, source_label: str, mode: str, findings: list, seen: set, max_per_rule: int = 8):
    """텍스트(HTML/JS/파일) 하나에서 비밀키 패턴과 JWT를 찾는다. 값은 마스킹해서만 기록."""
    if not text:
        return
    for rule in RULES:
        hits = 0
        for m in rule.pattern.finditer(text):
            value = m.group(0)
            if looks_placeholder(value):
                sev = "INFO"
                title = rule.title + " (예시·플레이스홀더 의심)"
            else:
                sev = rule.severity
                title = rule.title
                if mode == "repo" and rule.severity_repo:
                    sev = rule.severity_repo
            key = (rule.rid, value[:24], source_label)
            if key in seen:
                continue
            seen.add(key)
            _add_finding(
                findings,
                rule.category,
                sev,
                title,
                f"{source_label} 에서 「{rule.title}」 패턴이 발견되었습니다.",
                {
                    "rule": rule.rid,
                    "source": source_label,
                    "matched": mask_secret(value),
                    "context": context_snippet(text, m.start(), m.end()),
                },
                rule.advice,
            )
            hits += 1
            if hits >= max_per_rule:
                break

    # JWT: payload의 role로 service_role / anon 구분
    hits = 0
    for m in JWT_RE.finditer(text):
        token = m.group(0)
        payload = decode_jwt_payload(token)
        if not payload:
            continue
        role = str(payload.get("role", ""))
        key = ("jwt-" + role, token[:24], source_label)
        if key in seen:
            continue
        if role == "service_role":
            seen.add(key)
            _add_finding(
                findings,
                "secret",
                "CRITICAL",
                "Supabase service_role JWT 노출",
                f"{source_label} 에 role=service_role 인 Supabase JWT가 들어 있습니다. 이 키는 모든 RLS를 무시하고 DB 전체를 읽고 쓸 수 있습니다.",
                {
                    "rule": "supabase_service_role_jwt",
                    "source": source_label,
                    "matched": mask_secret(token),
                    "context": context_snippet(text, m.start(), m.end()),
                },
                "즉시 Supabase 대시보드에서 service_role 키를 재발급(rotate)하고, 이 키를 서버 환경변수로만 옮기세요. "
                "배포본에 남아 있으면 그 사이 어떤 테이블이든 읽혔을 수 있으니 접근 로그를 확인하세요.",
            )
            hits += 1
            if hits >= 8:
                break


def find_supabase_material(texts: dict[str, str]) -> dict:
    """수집한 텍스트에서 Supabase 프로젝트 URL과 anon 키 후보를 찾는다."""
    urls: list[str] = []
    anon_keys: list[str] = []
    for _label, text in texts.items():
        for m in SUPABASE_URL_RE.finditer(text or ""):
            u = f"https://{m.group(1).lower()}.supabase.co"
            if u not in urls:
                urls.append(u)
        for m in JWT_RE.finditer(text or ""):
            tok = m.group(0)
            payload = decode_jwt_payload(tok)
            if payload and payload.get("role") == "anon" and tok not in anon_keys:
                anon_keys.append(tok)
                ref = payload.get("ref")
                if isinstance(ref, str) and ref:
                    u = f"https://{ref.lower()}.supabase.co"
                    if u not in urls:
                        urls.insert(0, u)
        for m in re.finditer(r"\bsb_publishable_[A-Za-z0-9_-]{10,}\b", text or ""):
            tok = m.group(0)
            if tok not in anon_keys:
                anon_keys.append(tok)
    return {"urls": urls, "anon_keys": anon_keys}


# --------------------------------------------------------------------------
# ④ Supabase: anon 키로 "열린 테이블 징후"를 행 데이터 없이 확인 (limit=0 + count)
# --------------------------------------------------------------------------
def probe_supabase(client: ReadOnlyClient, base_url: str, anon_key: str, max_tables: int = 10) -> dict:
    """PostgREST OpenAPI에서 테이블 목록만 읽고, 각 테이블은 limit=0 + Prefer: count=exact로 행 수만 센다.

    행 데이터는 절대 요청하지 않는다 (limit=0). 응답은 200 + 빈 배열 + Content-Range 헤더.
    """
    base = base_url.rstrip("/")
    result = {
        "base": base,
        "schema_ok": False,
        "tables_found": [],
        "rpc_functions": [],
        "open_tables": [],   # count > 0 : anon으로 실제 행이 보임
        "empty_tables": [],  # 200, count == 0
        "blocked_tables": [],  # 401/403
        "errors": [],
    }
    hdr = {"apikey": anon_key, "Authorization": f"Bearer {anon_key}", "Accept": "application/json"}
    try:
        root = client.get(base + "/rest/v1/", headers=hdr, max_bytes=1_000_000)
    except ScanError as e:
        result["errors"].append(f"OpenAPI 조회 실패: {e}")
        return result
    if root.status != 200:
        result["errors"].append(f"OpenAPI 응답 상태 {root.status} (anon 키 또는 스키마 접근 차단)")
        return result
    try:
        spec = json.loads(root.text)
    except ValueError:
        result["errors"].append("OpenAPI 응답이 JSON이 아닙니다.")
        return result
    paths = spec.get("paths") if isinstance(spec, dict) else None
    if not isinstance(paths, dict):
        result["errors"].append("OpenAPI 응답에 paths 가 없습니다.")
        return result
    result["schema_ok"] = True
    tables = []
    for p in paths.keys():
        if not isinstance(p, str) or p == "/":
            continue
        seg = p.lstrip("/")
        if seg.startswith("rpc/"):
            result["rpc_functions"].append(seg[4:])
            continue
        if "/" in seg or "*" in seg:
            continue
        if seg not in tables:
            tables.append(seg)
    result["tables_found"] = tables

    for t in tables[:max_tables]:
        url = f"{base}/rest/v1/{urllib.parse.quote(t, safe='')}?select=*&limit=0"
        h = dict(hdr)
        h["Prefer"] = "count=exact"
        try:
            r = client.get(url, headers=h, max_bytes=16_000)
        except ScanError as e:
            result["errors"].append(f"{t}: 요청 실패 ({e})")
            continue
        if r.status in (401, 403):
            result["blocked_tables"].append({"table": t, "status": r.status})
            continue
        if r.status == 404:
            result["blocked_tables"].append({"table": t, "status": 404})
            continue
        if r.status != 200:
            result["errors"].append(f"{t}: 상태 {r.status}")
            continue
        cr = r.headers.get("content-range", "")
        count = None
        m = re.search(r"/(\d+|\*)\s*$", cr)
        if m and m.group(1).isdigit():
            count = int(m.group(1))
        if count is None:
            # 헤더가 없으면 내용이 비어 있는지만 본다 (행 데이터는 limit=0이라 어차피 없음)
            result["empty_tables"].append({"table": t, "count": None})
        elif count > 0:
            result["open_tables"].append({"table": t, "count": count})
        else:
            result["empty_tables"].append({"table": t, "count": 0})
    return result


# --------------------------------------------------------------------------
# 웹(URL) 스캔
# --------------------------------------------------------------------------
WELL_KNOWN_PATHS = ["/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config"]


def _looks_like_html(text: str) -> bool:
    head = (text or "")[:600].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<head" in head[:300]


def _looks_like_spa_fallback(resp: Resp, main: Resp) -> bool:
    if resp.status != 200:
        return False
    if "html" not in resp.content_type.lower() and not _looks_like_html(resp.text):
        return False
    a = (resp.text or "")[:300].strip()
    b = (main.text or "")[:300].strip()
    return a[:120] == b[:120] if a and b else False


def check_headers(headers: dict, final_url: str, findings: list):
    has = lambda k: bool((headers.get(k) or "").strip())
    csp = headers.get("content-security-policy", "")
    if not has("content-security-policy"):
        if has("content-security-policy-report-only"):
            _add_finding(
                findings, "headers", "LOW",
                "CSP가 Report-Only로만 설정됨",
                "Content-Security-Policy-Report-Only 헤더만 있습니다. 차단 없이 위반만 기록하므로 실제 방어는 되지 않습니다.",
                {"header": "content-security-policy-report-only"},
                "CSP를 enforce 모드(Content-Security-Policy)로 전환하세요.",
            )
        else:
            _add_finding(
                findings, "headers", "MEDIUM",
                "CSP(콘텐츠 보안 정책) 헤더 없음",
                "XSS가 났을 때 외부 스크립트 실행을 제한하는 Content-Security-Policy 헤더가 응답에 없습니다.",
                {"header": "content-security-policy"},
                "최소한 default-src 'self'; script-src 'self' 같은 CSP를 추가하세요. Next.js/Vite 호스팅 설정이나 미들웨어에서 붙일 수 있습니다.",
            )
    if final_url.startswith("https://"):
        if not has("strict-transport-security"):
            _add_finding(
                findings, "headers", "LOW",
                "HSTS 헤더 없음",
                "Strict-Transport-Security 헤더가 없어 첫 접속을 HTTP로 시도할 때 중간자 공격에 노출될 수 있습니다.",
                {"header": "strict-transport-security"},
                "Strict-Transport-Security: max-age=31536000; includeSubDomains 를 추가하세요.",
            )
    else:
        _add_finding(
            findings, "headers", "HIGH",
            "HTTPS가 아닌 HTTP로 열림",
            f"최종 주소가 http:// 입니다 ({final_url}). 로그인·결제 정보가 암호화 없이 오갈 수 있습니다.",
            {"url": final_url},
            "HTTPS로 리다이렉트하고 HSTS를 설정하세요. Vercel·Netlify·Cloudflare는 기본으로 HTTPS를 제공합니다.",
        )
    frame_ancestors = "frame-ancestors" in csp.lower()
    if not has("x-frame-options") and not frame_ancestors:
        _add_finding(
            findings, "headers", "MEDIUM",
            "X-Frame-Options 헤더 없음",
            "다른 사이트 iframe 안에 앱을 넣어 클릭을 유도하는 클릭재킹을 막는 헤더(X-Frame-Options 또는 CSP frame-ancestors)가 없습니다.",
            {"header": "x-frame-options"},
            "X-Frame-Options: DENY 또는 CSP에 frame-ancestors 'none'을 추가하세요.",
        )
    if not has("x-content-type-options"):
        _add_finding(
            findings, "headers", "LOW",
            "X-Content-Type-Options 헤더 없음",
            "브라우저가 응답을 다른 형식으로 해석(MIME 스니핑)하지 못하게 하는 nosniff 헤더가 없습니다.",
            {"header": "x-content-type-options"},
            "X-Content-Type-Options: nosniff 를 추가하세요.",
        )
    if not has("referrer-policy"):
        _add_finding(
            findings, "headers", "LOW",
            "Referrer-Policy 헤더 없음",
            "외부 링크로 이동할 때 주소·쿼리 파라미터(토큰 포함)가 Referer로 새어 나갈 수 있습니다.",
            {"header": "referrer-policy"},
            "Referrer-Policy: strict-origin-when-cross-origin 을 추가하세요.",
        )
    if not has("permissions-policy"):
        _add_finding(
            findings, "headers", "INFO",
            "Permissions-Policy 헤더 없음",
            "카메라·마이크·위치 등 브라우저 권한을 제한하는 Permissions-Policy 헤더가 없습니다.",
            {"header": "permissions-policy"},
            "필요 없는 권한을 막도록 Permissions-Policy를 추가하면 좋습니다.",
        )


def check_well_known_paths(client: ReadOnlyClient, base_url: str, main: Resp, findings: list) -> dict:
    checked = []
    parsed = urllib.parse.urlsplit(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    for path in WELL_KNOWN_PATHS:
        url = origin + path
        rec = {"path": path, "status": None, "exposed": False, "note": ""}
        try:
            r = client.get(url, max_bytes=120_000)
        except ScanError as e:
            rec["note"] = f"요청 실패: {e}"
            checked.append(rec)
            continue
        rec["status"] = r.status
        if r.status != 200 or not r.text.strip():
            checked.append(rec)
            continue
        if _looks_like_spa_fallback(r, main):
            rec["note"] = "SPA fallback(HTML) 응답 — 노출 아님"
            checked.append(rec)
            continue
        if path.startswith("/.git/"):
            text = r.text
            if path == "/.git/HEAD" and re.match(r"^\s*ref:\s+refs/", text):
                rec["exposed"] = True
                _add_finding(
                    findings, "exposure", "CRITICAL",
                    "Git 저장소 노출: /.git/HEAD",
                    f"{url} 가 200으로 응답하며 git HEAD 내용이 그대로 보입니다. 소스 코드 전체와 커밋 이력(과거에 지운 키 포함)이 유출될 수 있습니다.",
                    {"path": path, "status": r.status, "preview": text.strip()[:80]},
                    "서버에서 .git 디렉터리 접근을 차단하고, 이미 노출된 과거 커밋의 비밀키는 모두 재발급하세요. "
                    "GitHub Pages가 아니라면 빌드 산출물만 배포하세요.",
                )
            elif path == "/.git/config" and "[core]" in text and "repositoryformatversion" in text.lower():
                rec["exposed"] = True
                _add_finding(
                    findings, "exposure", "CRITICAL",
                    "Git 저장소 노출: /.git/config",
                    f"{url} 가 200으로 응답하며 git 설정 파일([core])이 보입니다. 원격 저장소 주소 등이 노출됩니다.",
                    {"path": path, "status": r.status, "preview": text.strip()[:120]},
                    "서버에서 .git 디렉터리 접근을 차단하고 빌드 산출물만 배포하세요.",
                )
        else:
            # .env 계열: KEY=VALUE 형태의 줄이 있거나 이름에 KEY/SECRET 등이 있으면 노출
            env_keys = re.findall(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=", r.text)
            if env_keys:
                rec["exposed"] = True
                keys = env_keys[:15]
                _add_finding(
                    findings, "exposure", "CRITICAL",
                    f"환경변수 파일 노출: {path}",
                    f"{url} 가 200으로 응답하며 KEY=VALUE 형태의 환경변수 파일이 보입니다. 변수 이름만 기록했습니다: {', '.join(keys)}",
                    {"path": path, "status": r.status, "env_keys": keys, "note": "값은 기록하지 않음"},
                    "서버에서 .env 파일 접근을 차단하고, 이 파일에 있던 모든 키를 재발급하세요. .env는 절대 배포 폴더에 넣지 않습니다.",
                )
        checked.append(rec)
    return {"checked": checked}


def extract_script_urls(html: str, base_url: str) -> list[str]:
    urls = []
    for m in re.finditer(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", html, re.I):
        urls.append(m.group(1))
    for m in re.finditer(r"<link[^>]+rel\s*=\s*[\"']modulepreload[\"'][^>]*href\s*=\s*[\"']([^\"']+)[\"']", html, re.I):
        urls.append(m.group(1))
    for m in re.finditer(r"<link[^>]+href\s*=\s*[\"']([^\"']+\.js(?:\?[^\"']*)?)[\"'][^>]*>", html, re.I):
        urls.append(m.group(1))
    out = []
    base_host = urllib.parse.urlsplit(base_url).hostname or ""
    for u in urls:
        full = urllib.parse.urljoin(base_url, u.strip())
        p = urllib.parse.urlsplit(full)
        if p.scheme not in ("http", "https") or not p.hostname:
            continue
        # 같은 사이트(같은 호스트 또는 같은 상위 도메인)만 따라간다
        host = p.hostname.lower()
        if not (host == base_host.lower() or host.endswith("." + base_host.lower()) or base_host.endswith("." + host)):
            continue
        clean = full.split("#")[0]
        if clean not in out:
            out.append(clean)
    return out


def scan_web(url: str, args, client: ReadOnlyClient) -> dict:
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ScanError("http/https 주소만 스캔할 수 있습니다.")
    client._validate_url(url)

    findings: list = []
    errors: list = []

    main = client.get(url, max_bytes=1_500_000)
    final_url = main.url
    if main.status >= 400:
        raise ScanError(f"대상 페이지가 상태 {main.status}로 응답했습니다: {final_url}")

    headers_info = {
        "status": main.status,
        "final_url": final_url,
        "https": final_url.startswith("https://"),
        "present": {
            "content-security-policy": bool(main.headers.get("content-security-policy")),
            "strict-transport-security": bool(main.headers.get("strict-transport-security")),
            "x-frame-options": bool(main.headers.get("x-frame-options")),
            "x-content-type-options": bool(main.headers.get("x-content-type-options")),
            "referrer-policy": bool(main.headers.get("referrer-policy")),
            "permissions-policy": bool(main.headers.get("permissions-policy")),
        },
    }
    check_headers(main.headers, final_url, findings)

    # ① 클라이언트 번들에서 비밀키 찾기
    texts: dict[str, str] = {"HTML (index)": main.text}
    label_urls: dict[str, str] = {"HTML (index)": final_url}
    scripts = extract_script_urls(main.text, final_url)
    scripts_scanned = []
    for s in scripts[: args.max_scripts]:
        try:
            r = client.get(s, max_bytes=1_500_000)
        except ScanError as e:
            errors.append(f"스크립트 조회 실패 {s}: {e}")
            continue
        if r.status != 200:
            continue
        label = urllib.parse.urlsplit(r.url).path or s
        texts[label] = r.text
        label_urls[label] = r.url
        scripts_scanned.append({"url": r.url, "bytes": r.size, "truncated": r.truncated})

    seen: set = set()
    for label, text in texts.items():
        scan_text_for_secrets(text, label, "web", findings, seen)

    # 소스맵 노출 (낮은 심각도, 최대 3개)
    sm_count = 0
    for label, text in list(texts.items()):
        if sm_count >= 3:
            break
        m = re.search(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)", text or "")
        if not m:
            continue
        sm_url = urllib.parse.urljoin(label_urls.get(label, final_url), m.group(1))
        try:
            r = client.get(sm_url, max_bytes=60_000)
        except ScanError:
            continue
        if r.status == 200 and r.text.lstrip().startswith("{"):
            sm_count += 1
            _add_finding(
                findings, "exposure", "LOW",
                "소스맵(.map) 파일 공개",
                f"{sm_url} 에서 소스맵이 내려받아집니다. 원본 소스와 주석·내부 경로가 그대로 노출됩니다.",
                {"source": label, "url": sm_url},
                "프로덕션 빌드에서 sourcemap 생성을 끄거나(.map 파일 삭제) 공개되지 않게 하세요.",
            )

    # ② .env / .git 노출
    paths_info = check_well_known_paths(client, final_url, main, findings)

    # ④ Supabase anon + 열린 테이블 징후
    sb = find_supabase_material(texts)
    supabase_info = {"urls": sb["urls"], "anon_found": bool(sb["anon_keys"]), "probe": None, "note": ""}
    if sb["anon_keys"] and sb["urls"]:
        if args.no_supabase_probe:
            supabase_info["note"] = "Supabase 공개(anon) 키와 프로젝트 URL이 클라이언트 코드에 있습니다. 자동 테이블 점검은 --no-supabase-probe로 생략됨."
            _add_finding(
                findings, "supabase", "INFO",
                "클라이언트에 Supabase anon 키 사용 중",
                f"{sb['urls'][0]} 프로젝트의 공개(anon) 키가 클라이언트 코드에 있습니다. anon 키 자체는 공개용이지만, RLS가 꺼진 테이블이 있으면 누구나 읽을 수 있게 됩니다.",
                {"supabase_url": sb["urls"][0], "anon_key": mask_secret(sb["anon_keys"][0])},
                "Supabase 대시보드 Authentication → Policies에서 모든 공개 테이블에 RLS가 켜져 있는지 확인하세요. "
                "자동 테이블 점검을 돌리려면 --no-supabase-probe 없이 다시 실행하세요.",
            )
        else:
            probe = probe_supabase(client, sb["urls"][0], sb["anon_keys"][0], max_tables=args.max_supabase_tables)
            supabase_info["probe"] = probe
            if probe["open_tables"]:
                detail = ", ".join(f"{t['table']}({t['count']}행)" for t in probe["open_tables"][:8])
                _add_finding(
                    findings, "supabase", "CRITICAL",
                    "Supabase 테이블이 anon 키로 열려 있음 (RLS 꺼짐 의심)",
                    f"{sb['urls'][0]} 에서 공개 anon 키로 행이 조회되는 테이블이 {len(probe['open_tables'])}개 있습니다: {detail}. "
                    "행 데이터는 내려받지 않고 행 수만 확인했습니다(limit=0 + count).",
                    {"supabase_url": sb["urls"][0], "open_tables": probe["open_tables"]},
                    "Supabase 대시보드 → Table Editor → RLS 활성화 후, 본인 데이터만 보이도록 정책(예: auth.uid() = user_id)을 거세요. "
                    "이미 이메일·요금제 등이 노출됐을 수 있으니 접근 로그를 확인하세요.",
                )
            if probe["empty_tables"] and not probe["open_tables"]:
                _add_finding(
                    findings, "supabase", "INFO",
                    "Supabase anon 키로 스키마·테이블 조회 응답 (열린 행은 확인되지 않음)",
                    f"{sb['urls'][0]} 의 REST 스키마에서 테이블 {len(probe['tables_found'])}개가 보이고, 확인한 테이블에서 anon으로 조회되는 행은 0건 또는 차단되었습니다.",
                    {
                        "supabase_url": sb["urls"][0],
                        "tables_found": probe["tables_found"][:20],
                        "empty_tables": probe["empty_tables"][:20],
                        "blocked_tables": probe["blocked_tables"][:20],
                    },
                    "RLS 정책이 본인 데이터만 보이게 되어 있는지는 계정 두 개로 꼭 직접 확인하세요 (아래 수동 점검 참고).",
                )
            if not probe["schema_ok"] and probe["errors"]:
                errors.append("Supabase 프로브: " + "; ".join(probe["errors"][:3]))
    elif sb["urls"] or sb["anon_keys"]:
        supabase_info["note"] = "Supabase 관련 문자열은 찾았지만 URL과 anon 키가 모두 확인되지는 않아 자동 테이블 점검을 건너뛰었습니다."
        _add_finding(
            findings, "supabase", "INFO",
            "Supabase 사용 흔적 확인 (자동 테이블 점검 미실행)",
            f"클라이언트 코드에 Supabase URL 또는 anon 키 중 하나만 발견되었습니다. urls={sb['urls'][:3]}, anon_found={bool(sb['anon_keys'])}",
            {"urls": sb["urls"][:3], "anon_found": bool(sb["anon_keys"])},
            "Supabase를 쓴다면 RLS가 모든 공개 테이블에 켜져 있는지 대시보드에서 직접 확인하세요.",
        )

    manual = build_manual_checklist(has_supabase=bool(sb["urls"]))
    summary = summarize(findings)
    return {
        "tool": "vibe-security-mvp/scanner.py",
        "version": VERSION,
        "generated_at": _dt.datetime.now(KST).isoformat(timespec="seconds"),
        "mode": "web",
        "target": final_url,
        "requests_made": client.count,
        "read_only": True,
        "summary": summary,
        "headers": headers_info,
        "scripts_scanned": scripts_scanned,
        "paths": paths_info,
        "supabase": supabase_info,
        "findings": sort_findings(findings),
        "manual_checklist": manual,
        "errors": errors,
        "limits": [
            "공개된 HTML과 그 HTML이 참조하는 같은 사이트 스크립트만 확인했습니다(동적 로딩 청크·앱 번들 전체는 범위 밖).",
            "자동 점검은 비밀키 패턴·헤더·잘 알려진 경로·Supabase anon 열린 테이블 징후만 확인합니다.",
            "IDOR·결제 벽·AI 엔드포인트 권한 같은 항목은 사람이 코드/계정 두 개로 확인해야 합니다(수동 체크리스트 참고).",
            "이 결과는 침투테스트 인증이 아니며 100% 보안을 보장하지 않습니다.",
        ],
    }


# --------------------------------------------------------------------------
# GitHub 공개 저장소 스캔 (보너스 모드)
# --------------------------------------------------------------------------
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".zip", ".gz", ".tgz",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".wav", ".exe", ".dll", ".so",
    ".pyc", ".class", ".jar", ".lock",
}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", ".DS_Store"}
TEXT_EXT_PRIORITY = [".env", ".js", ".ts", ".jsx", ".tsx", ".html", ".htm", ".vue", ".svelte", ".json", ".py", ".toml", ".yml", ".yaml", ".md", ".txt", ".cs", ".java", ".go", ".rb", ".php"]


def scan_github(repo: str, args, client: ReadOnlyClient) -> dict:
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
        raise ScanError("GitHub 저장소는 owner/repo 형식으로 적어 주세요. 예: owner/my-app")
    api = "https://api.github.com"
    hdr = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        hdr["Authorization"] = f"Bearer {token}"

    findings: list = []
    errors: list = []

    meta_r = client.get(f"{api}/repos/{repo}", headers=hdr, max_bytes=300_000)
    if meta_r.status == 404:
        raise ScanError(f"공개 저장소를 찾을 수 없습니다: {repo} (비공개라면 공개 저장소만 지원)")
    if meta_r.status == 403:
        raise ScanError("GitHub API 요청 한도에 걸렸습니다. 잠시 후 다시 시도하거나 GITHUB_TOKEN 환경변수를 설정하세요.")
    if meta_r.status != 200:
        raise ScanError(f"GitHub API 상태 {meta_r.status}")
    meta = json.loads(meta_r.text)
    branch = meta.get("default_branch") or "main"
    full_repo = meta.get("full_name") or repo

    tree_r = client.get(f"{api}/repos/{full_repo}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1", headers=hdr, max_bytes=4_000_000)
    if tree_r.status != 200:
        raise ScanError(f"저장소 트리 조회 실패 (상태 {tree_r.status})")
    tree = json.loads(tree_r.text)
    blobs = [e for e in tree.get("tree", []) if e.get("type") == "blob"]

    env_files = []
    candidates = []
    for e in blobs:
        path = e.get("path", "")
        size = int(e.get("size") or 0)
        lower = path.lower()
        name = os.path.basename(lower)
        if "/node_modules/" in "/" + lower or lower.startswith("node_modules/"):
            continue
        if name in SKIP_NAMES or os.path.splitext(name)[1] in SKIP_EXT:
            continue
        is_env = name == ".env" or name.startswith(".env.") or name.endswith(".env")
        if is_env:
            env_files.append(path)
            candidates.insert(0, (0, path, size))
            continue
        ext = os.path.splitext(name)[1]
        pr = TEXT_EXT_PRIORITY.index(ext) + 1 if ext in TEXT_EXT_PRIORITY else 50
        if size <= 120_000:
            candidates.append((pr, path, size))
    candidates.sort(key=lambda x: (x[0], x[2]))

    files_scanned = []
    texts: dict[str, str] = {}
    seen: set = set()
    total_bytes = 0
    for _pr, path, size in candidates[: args.max_files]:
        if total_bytes + size > args.max_total_bytes:
            continue
        raw_url = f"https://raw.githubusercontent.com/{full_repo}/{urllib.parse.quote(branch, safe='')}/{urllib.parse.quote(path)}"
        try:
            r = client.get(raw_url, max_bytes=200_000)
        except ScanError as e:
            errors.append(f"{path}: {e}")
            continue
        if r.status != 200:
            continue
        texts[path] = r.text
        files_scanned.append({"path": path, "bytes": r.size})
        total_bytes += r.size
        if path.lower().endswith(".map") or path.lower().endswith("-lock.json"):
            continue
        if os.path.basename(path.lower()) == ".env" or os.path.basename(path.lower()).startswith(".env"):
            env_keys = re.findall(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=", r.text)
            _add_finding(
                findings, "exposure", "CRITICAL",
                f"환경변수 파일이 저장소에 커밋됨: {path}",
                f"공개 저장소에 {path} 파일이 있습니다. 변수 이름만 기록했습니다: {', '.join(env_keys[:15]) or '(변수 이름을 찾지 못함)'}",
                {"path": path, "env_keys": env_keys[:15], "note": "값은 기록하지 않음"},
                "이 파일을 저장소에서 삭제하고 .gitignore에 추가하세요. 이미 커밋된 키는 전부 재발급하세요 (git history에 남습니다).",
            )
        scan_text_for_secrets(r.text, path, "repo", findings, seen)

    # .env 내용에서도 패턴 검사
    sb = find_supabase_material(texts)
    supabase_info = {"urls": sb["urls"], "anon_found": bool(sb["anon_keys"]), "probe": None, "note": ""}
    if sb["anon_keys"] and sb["urls"] and not args.no_supabase_probe:
        probe = probe_supabase(client, sb["urls"][0], sb["anon_keys"][0], max_tables=args.max_supabase_tables)
        supabase_info["probe"] = probe
        if probe["open_tables"]:
            _add_finding(
                findings, "supabase", "CRITICAL",
                "Supabase 테이블이 anon 키로 열려 있음 (RLS 꺼짐 의심)",
                f"저장소에서 찾은 anon 키로 {sb['urls'][0]} 의 테이블 {len(probe['open_tables'])}개가 조회됩니다: "
                + ", ".join(f"{t['table']}({t['count']}행)" for t in probe["open_tables"][:8])
                + " (행 데이터 없이 행 수만 확인)",
                {"supabase_url": sb["urls"][0], "open_tables": probe["open_tables"]},
                "RLS를 켜고 본인 데이터만 보이도록 정책을 추가하세요.",
            )

    manual = build_manual_checklist(has_supabase=bool(sb["urls"]))
    return {
        "tool": "vibe-security-mvp/scanner.py",
        "version": VERSION,
        "generated_at": _dt.datetime.now(KST).isoformat(timespec="seconds"),
        "mode": "github",
        "target": f"https://github.com/{full_repo} (기본 브랜치 {branch})",
        "requests_made": client.count,
        "read_only": True,
        "summary": summarize(findings),
        "repository": {
            "full_name": full_repo,
            "default_branch": branch,
            "public": not bool(meta.get("private")),
            "files_total": len(blobs),
            "files_scanned": files_scanned,
            "env_files_found": env_files[:15],
        },
        "supabase": supabase_info,
        "findings": sort_findings(findings),
        "manual_checklist": manual,
        "errors": errors,
        "limits": [
            f"공개 저장소 파일 {len(files_scanned)}개(최대 {args.max_files}개, 1개 {args.max_file_kb if hasattr(args,'max_file_kb') else 120}KB 이하)만 검사했습니다.",
            "배포된 사이트의 보안 헤더·/.env·/.git 노출은 URL 스캔으로 따로 확인해야 합니다.",
            "이 결과는 침투테스트 인증이 아니며 100% 보안을 보장하지 않습니다.",
        ],
    }


# --------------------------------------------------------------------------
# 공통: 요약·수동 체크리스트·정렬
# --------------------------------------------------------------------------
def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f["severity"]) if f["severity"] in SEVERITY_ORDER else 9))


def summarize(findings: list) -> dict:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
    top = next((k for k in SEVERITY_ORDER if counts[k] > 0), "NONE")
    return {"counts": counts, "highest": top, "total": len(findings)}


def build_manual_checklist(has_supabase: bool = True) -> list:
    items = [
        {
            "item": "IDOR (남의 데이터 조회)",
            "how": "계정 두 개로 로그인해, 내 데이터 주소의 id(또는 slug)만 다른 사람 것으로 바꿔 열어 봅니다. 남의 데이터가 보이면 IDOR입니다.",
            "why_not_auto": "실제 계정으로 로그인해 조작하는 시험은 자동 스캔 범위 밖입니다.",
        },
        {
            "item": "결제 벽이 브라우저에만 있는지",
            "how": "무료 계정으로 Pro 전용 API(예: /api/generate)를 직접 호출해 봅니다. 응답이 오면 서버에서 권한·결제를 확인하지 않는 것입니다.",
            "why_not_auto": "서버 권한 검증 코드와 실제 호출 결과는 코드 열람·계정 시험이 필요합니다.",
        },
        {
            "item": "토스페이먼츠·카카오페이·포트원 웹훅 검증",
            "how": "웹훅(결제 완료 알림) 처리 서버에서 서명·금액·주문번호를 검증하는지 코드를 확인합니다. 클라이언트에서 결제 성공 처리만 하고 서버 확인이 없으면 결제 우회가 가능합니다.",
            "why_not_auto": "서버 코드가 공개돼 있지 않으면 확인할 수 없습니다.",
        },
        {
            "item": "AI 엔드포인트 로그인 확인·속도 제한",
            "how": "로그아웃 상태(또는 무료 계정)로 AI 생성 API를 연속 호출해 401/429가 오는지 확인합니다.",
            "why_not_auto": "부하를 주는 호출은 읽기 전용 스캔에서 하지 않습니다.",
        },
    ]
    if has_supabase:
        items.insert(
            0,
            {
                "item": "Supabase RLS 정책",
                "how": "Supabase 대시보드 → Table Editor에서 모든 공개 테이블의 RLS가 켜져 있고, 정책이 auth.uid() = user_id 처럼 본인 행만 허용하는지 확인합니다.",
                "why_not_auto": "자동 점검은 행 수(count)만 확인하며, 정책 내용이 올바른지는 사람이 대시보드에서 봐야 합니다.",
            },
        )
    return items


# --------------------------------------------------------------------------
# 사람이 읽는 리포트
# --------------------------------------------------------------------------
def render_text(report: dict) -> str:
    lines = []
    s = report["summary"]
    lines.append("=" * 62)
    lines.append("바이브코딩 앱 읽기 전용 기초 보안 스캔 결과")
    lines.append("=" * 62)
    lines.append(f"대상      : {report['target']}")
    lines.append(f"모드      : {report['mode']} (읽기 전용 GET, 요청 {report['requests_made']}회)")
    lines.append(f"스캔 시각 : {report['generated_at']}")
    c = s["counts"]
    lines.append("")
    lines.append(
        "요약: "
        + " · ".join(f"{SEVERITY_MARK[k]}{SEVERITY_KO[k]} {c[k]}" for k in SEVERITY_ORDER)
        + f"  (가장 높은 위험: {SEVERITY_KO.get(s['highest'], '없음')})"
    )
    lines.append("")
    if not report["findings"]:
        lines.append("발견된 항목이 없습니다. 다만 이 스캔은 공개 정보만 보는 기초 점검이므로 수동 점검 항목을 함께 확인하세요.")
    for i, f in enumerate(report["findings"], 1):
        lines.append("-" * 62)
        lines.append(f"{i}. [{SEVERITY_MARK.get(f['severity'], '')}{SEVERITY_KO.get(f['severity'], f['severity'])}] {f['title']}")
        lines.append(f"   {f['message']}")
        ev = f.get("evidence") or {}
        if ev.get("source"):
            tail = f" · {ev.get('matched','')}" if ev.get("matched") else ""
            lines.append(f"   근거: {ev['source']}{tail}")
            if ev.get("context"):
                lines.append(f"   주변: …{ev['context']}…")
        if ev.get("path") and not ev.get("source"):
            lines.append(f"   경로: {ev['path']} (HTTP {ev.get('status','?')})")
        if f.get("advice"):
            lines.append(f"   조치: {f['advice']}")
    lines.append("")
    lines.append("-" * 62)
    lines.append("수동 점검 체크리스트 (자동 스캔 범위 밖)")
    for i, m in enumerate(report["manual_checklist"], 1):
        lines.append(f"{i}) {m['item']}")
        lines.append(f"   - 방법: {m['how']}")
        lines.append(f"   - 자동화 안 함: {m['why_not_auto']}")
    if report.get("errors"):
        lines.append("")
        lines.append("스캔 중 참고 메모:")
        for e in report["errors"][:12]:
            lines.append(f"  · {e}")
    lines.append("")
    lines.append("범위와 한계:")
    for l in report["limits"]:
        lines.append(f"  · {l}")
    lines.append("")
    lines.append("※ 이 리포트는 출시 전 사전 점검이며 침투테스트 인증이 아닙니다. 100% 보안을 보장하지 않습니다.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="바이브코딩 앱 읽기 전용 기초 보안 스캔 (Vibe Security Check MVP). "
        "본인 소유이거나 점검 권한이 있는 공개 대상에만 --authorized 와 함께 사용하세요."
    )
    p.add_argument("url", nargs="?", help="점검할 공개 URL (예: https://my-app.com)")
    p.add_argument("--github", metavar="OWNER/REPO", help="GitHub 공개 저장소 모드 (owner/repo)")
    p.add_argument("--authorized", action="store_true", help="본인 소유 또는 점검 권한이 있음을 확인 (필수)")
    p.add_argument("--json", metavar="PATH", help="JSON 리포트 저장 경로")
    p.add_argument("--allow-local", action="store_true", help="로컬/사설 주소 허용 (자체 테스트 전용)")
    p.add_argument("--no-supabase-probe", action="store_true", help="Supabase 테이블 자동 확인 생략")
    p.add_argument("--max-scripts", type=int, default=12, help="따라갈 같은 사이트 스크립트 수 (기본 12)")
    p.add_argument("--max-supabase-tables", type=int, default=10, help="확인할 Supabase 테이블 수 (기본 10)")
    p.add_argument("--max-requests", type=int, default=60, help="전체 요청 상한 (기본 60)")
    p.add_argument("--timeout", type=float, default=8.0, help="요청 타임아웃 초 (기본 8)")
    p.add_argument("--delay", type=float, default=0.25, help="요청 간 최소 간격 초 (기본 0.25)")
    p.add_argument("--max-files", type=int, default=40, help="GitHub 모드에서 읽을 파일 수 상한 (기본 40)")
    p.add_argument("--max-total-bytes", type=int, default=1_500_000, help="GitHub 모드 총 읽기 바이트 상한 (기본 1.5MB)")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.url and not args.github:
        parser.error("점검할 URL 또는 --github owner/repo 를 지정하세요.")
    if args.url and args.github:
        parser.error("URL과 --github 중 하나만 지정하세요.")
    if not args.authorized:
        print(
            "중단: --authorized 플래그가 필요합니다.\n"
            "본인 소유이거나 점검 권한을 받은 공개 서비스에만 사용하세요. (타인 사이트 무단 스캔 금지)",
            file=sys.stderr,
        )
        return 2
    if args.github and args.allow_local:
        parser.error("--allow-local 은 URL 모드에서만 사용합니다.")

    client = ReadOnlyClient(
        allow_local=args.allow_local,
        timeout=args.timeout,
        delay=args.delay,
        max_requests=args.max_requests,
    )
    try:
        if args.github:
            report = scan_github(args.github, args, client)
        else:
            report = scan_web(args.url, args, client)
    except BlockedHostError as e:
        print(f"차단됨: {e}", file=sys.stderr)
        return 3
    except ScanError as e:
        print(f"스캔 실패: {e}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as e:
        print(f"응답 해석 실패: {e}", file=sys.stderr)
        return 1

    text = render_text(report)
    print(text)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        print(f"\nJSON 리포트 저장: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
