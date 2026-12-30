<p align="center"><img src="assets/banner.svg" alt="Sysruna folkdex banner" width="100%"></p>

# Sysruna / folkdex (포크덱스)

개인 프로필·한국 민법 기반 촌수/호칭 그래프·KASI 공식 음력 엔진(1900–2050)·RFC 6350/Apple vCard 주소록을 **최소 권한 MCP `2026-07-28`**(`:8807`)로 제공하는 **로컬 퍼스트 개인 CRM 엔진**입니다.

> **비제휴 안내:** `Sysruna/folkdex`는 Apache-2.0 독립 오픈소스 프로젝트이며 상용 서비스 Folk(`folk.app`)·Dex(`getdex.com`)와 무관합니다.

[English README](README.md) · [에이전트 스펙 (`llms.txt`)](llms.txt) · [소개 페이지](https://www.sysruna.com/oss/folkdex)

## 핵심 기능
- **순수 Python 3.12 표준 라이브러리 + SQLite WAL**: `BEGIN IMMEDIATE` 단일 쓰기 트랜잭션, `PRAGMA secure_delete=ON`, 선택적 `sqlcipher` 드라이버 훅.
- **2축 민감도 x 권한 프로젝션 & 볼트 분리**: 와일드카드(`fields:["*"]`) 차단, `{{vault:...}}` 인라인 확장 금지, Unicode TAG/Bidi 제거 및 비신뢰 vCard 메모 `untrusted_notes` 격리.
- **암호 파쇄(Crypto-Shredding) HMAC 감사 체인**: 감사 로그에 평문 `person_id` 대신 `HMAC-SHA256(salt, person_id)`만 남겨, 파기 요청(`folkdex_erase_person`) 후 `VACUUM` + `memseal` 철회 영수증 발행 시에도 감사 체인 무결성이 100% 유지됩니다.
- **민법 767~777조 5상태 FSM + 0-1 BFS 촌수 엔진**: 직계·방계 8촌, 인척 4촌, 이혼 소멸·사별 후 재혼 소멸(775조), 양자 동등(772조), **사돈(`non_kin_customary`)** 오분류 방지 지원.
- **321B KASI 공식 음력 엔진 (1900–2050 KST)**: `2027-02-07` / `2028-01-27` 설날 정확 일치, 3개 음력 연도 윈도우 스캔 지원.
