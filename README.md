# 🛡️ 바이브코딩 보안 무료점검 — 메가보안 연구소

Cursor · Lovable · Bolt · Replit 등 AI 코딩 도구로 만든 앱을 위한 **읽기 전용(GET) 출시 전 보안 사전 점검** 도구와 소개 페이지입니다.

- **공개 페이지 (GitHub Pages)**: <https://0mega-00.github.io/gstack/>
- **진단 리포트 샘플 UI**: <https://0mega-00.github.io/gstack/#report>
- **무료 진단 신청**: 선착순 10개 앱 · <meta3535@gmail.com>

> 참고: GitHub 연결 권한상 새 저장소 생성이 막혀, 공개 포크 `0mega-00/gstack`의 `gh-pages` 브랜치에 배포했습니다. (기본 브랜치 `main`은 건드리지 않음)

## 이 저장소에 있는 것

| 파일 | 설명 |
| --- | --- |
| `index.html` | GitHub Pages 단일 페이지 랜딩 (제품 소개, 5대 취약점, 인터랙티브 리포트 샘플 UI, 신청 양식) |
| `scanner.py` | 실제 읽기 전용 보안 스캔 스크립트 (웹 URL / GitHub 공개 저장소) |
| `README.md` | 이 문서 |

## 5대 취약점 점검 항목

| # | 항목 | 점검 방식 |
| --- | --- | --- |
| 01 | Supabase RLS 미적용 — anon key 우회 조회 | 자동: `/rest/v1/` OpenAPI로 테이블 목록을 읽고, 각 테이블은 `select=*&limit=0` + `Prefer: count=exact`로 **행 수만** 확인 (데이터 미요청) |
| 02 | 클라이언트 번들 내 API·시크릿 키 노출 | 자동: HTML/JS의 service_role JWT·OpenAI·Anthropic·Stripe·토스페이먼츠·포트원·카카오페이·AWS·GitHub·Slack·PEM 키 패턴, `.env`/`.git` 노출, 보안 헤더 |
| 03 | IDOR — 로그인만 확인하고 소유자 확인이 빠진 API | 자동 흔적 탐지 + 체크리스트(`user_id` 비교 누락, `/api/orders/:id` 류) |
| 04 | 결제 벽이 브라우저에만 있음 · 웹훅 서명 검증 누락 | 자동 흔적 탐지 + 체크리스트(토스페이먼츠·카카오페이·포트원·Stripe 웹훅 서명·금액 검증, CORS·오픈 리다이렉트, SSRF) |
| 05 | AI API가 열린 문 — 인증·속도 제한 없는 AI 엔드포인트 | 자동 흔적 탐지 + 체크리스트(`/api/*` 세션 확인, AI 프록시) |

## 랜딩 v2 (2026-12-23)

- 신청은 **점검할 URL(또는 GitHub 저장소) + 결과 받을 이메일** 두 칸만. 버튼을 누르면 메일 앱에 제목·본문이 미리 채워집니다(`mailto:`).
- 상단·신청란에 **결과 절대 비공개** 약속 명시. 읽기 전용(GET)·데이터 미수집·설정 변경 0.
- 항목별 **"방치하면 실제로 벌어지는 일"** 한 줄 + 상단 경고 박스.
- 주소를 보내기 부담스러울 때: ① GitHub 공개 저장소 ② Supabase 정책 SQL·`package.json` 일부 ③ 1분 자가 진단 `curl`.
- 포함 범위: 읽기 전용 사전 진단 리포트 + 비개발자 눈높이 위험 설명 + 복붙용 수정 코드·SQL + 직접 수정 후 **1회 무료 재점검**. 제외 범위: 신청자 서버·DB·저장소 직접 접속, 대신 수정·배포.
- v1 백업: `../landing-v1-backup-2026-12-23.html`

## scanner.py 사용법

```bash
# 공개 URL 점검 (--authorized 필수: 소유/권한 확인)
python3 scanner.py https://my-app.example.com --authorized

# GitHub 공개 저장소 점검
python3 scanner.py --github owner/repo --authorized --json report.json
```

### 안전장치

- `--authorized` 없으면 실행 거부 (종료 코드 2)
- 사설/로컬/루프백 호스트 기본 차단
- **GET만 사용**, 리다이렉트도 매 홉마다 호스트 재검사
- 요청 상한 기본 60회, 요청 간 최소 0.25초, 응답 크기 상한
- 비밀키는 리포트·콘솔 어디에도 원문으로 출력하지 않음 (마스킹)
- `.env`는 변수 이름만 기록, Supabase는 행 수만 확인 (`limit=0`)

## 범위와 한계

- 이 점검은 **출시 전 사전 점검**이며 침투테스트 인증이 아닙니다. 100% 보안을 보장하지 않습니다.
- 자동 점검은 공개된 HTML과 같은 사이트 스크립트, GitHub 공개 저장소 파일 범위까지만 확인합니다.
- IDOR·결제 벽·AI 엔드포인트 권한 같은 항목은 사람이 코드/계정으로 확인하는 체크리스트로 함께 안내합니다.
- 본인 소유이거나 점검 권한이 있는 서비스만 신청할 수 있습니다.
