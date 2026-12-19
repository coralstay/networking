# networking

- **소개**: 컴퓨터 네트워크 계층(`L2~L7`), `TCP`/`IP`, `HTTP/1.1·2·3`, `TLS`, 소켓 프로그래밍 및 패킷·프로토콜 분석 분야의 보유 원서와 공식 표준(Request for Comments, RFC)을 실행 가능한 수련 과제(Kata)와 자동 검증 테스트로 전환해 축적하는 [`freeride`](https://github.com/coralstay/freeride) 핸드크래프트 트랙 저장소입니다.
- **실측 · 특징**: 기본 대상 언어 `C` 및 지원 언어 `Python`·`Bash`([`.doctree-track.yaml`](.doctree-track.yaml)), 정준 실행·테스트·초기화·역추적·스니펫 스크립트 6종([`scripts/`](scripts/))과 품질·피트니스 테스트 스위트 7종([`tests/`](tests/))을 포함하며, [`doctree`](https://github.com/coralstay/doctree) 툴체인이 스냅샷·전사·스캐폴딩을 담당합니다.
- **트랙 · 실습 실행**: [실습 진행 안내 (`PRACTICE_GUIDE.md`)](PRACTICE_GUIDE.md) · [`scripts/run.sh`](scripts/run.sh) · [`scripts/test.sh`](scripts/test.sh) · [`scripts/reset.sh`](scripts/reset.sh)
- **규격 · 문서 지도**: [트랙 · 미러링 규격 (`PROJECT_STRUCTURE.md`)](PROJECT_STRUCTURE.md) · [트랙 설정 (`.doctree-track.yaml`)](.doctree-track.yaml)
- **검증 · 출처**: [문서일치 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [사실 원장 (`facts.v1.json`)](docs/docsync/facts.v1.json) · [증거 매니페스트 (`evidence.v1.json`)](docs/docsync/evidence.v1.json)

> **계열 구분**: 이 저장소는 [`freeride`](https://github.com/coralstay/freeride) 수련 트랙 계열에 속하며, 원본 도서 스냅샷·전사·스캐폴딩·검증 자동화는 [`doctree`](https://github.com/coralstay/doctree) 툴체인 계열이 담당합니다. 거시 목표는 [`coralstay` 프로필 대문(실험 1 · 지식의 코드화)](https://github.com/coralstay/coralstay)을 따릅니다.

---

## 1. 핵심 구조

원본 PDF(`contents/`)를 1:1 페이지 중간 표현(`content_data/`)으로 파싱한 뒤 장·절별 수련 과제(`practice/`)와 스니펫(`tips/`)으로 전환하며, 모든 구조와 스크립트는 `doctree scaffold handcrafted` 규격을 따릅니다.

| 계층 디렉터리 | 역할 및 규격 | 주요 산출물 · 비고 |
| :--- | :--- | :--- |
| **`contents/`** | 구글 드라이브 원본 도서 PDF 및 2단 시각-언어 모델(Vision-Language Model) 전처리 정본 | `page_NNNN.{ocr.txt,vlm.txt,md}` (`.gitignore` 격리 대상) |
| **`content_data/`** | `contents/<도서명>/` 1:1 미러링 페이지별 PDF 파싱 중간 결과물 | `index.json`, `*-Npage.txt`, `*.txt`, `assets/*.{png,svg}` |
| **`practice/`** | `<도서명>/<장>/<절>` 계층 4대 표준 파일 및 초기 뼈대 | `README.md`, `PITFALLS.md`, `main.*`, `test.*`, `.skeleton/`, `assets/` |
| **`scripts/`** | 실습 실행·테스트·초기화·원문 역추적·스니펫 정준 셸 도구 6종 | `run.sh`, `test.sh`, `reset.sh`, `locate.sh`, `snippets.sh`, `help.sh` |
| **`tips/`** | `[[snippet]]` / `@snippet` 마커 추출 스니펫 관리 | `snippets_registry.json`, `snippets.md`, `posts/` |
| **`.opensource/`** | 실습에 참고·연동하는 외부 오픈소스 저장소 참조 | `linux`, `kubernetes`, `opentelemetry-specification` |

---

## 2. 저장소 구조

```text
networking/
├── .doctree-track.yaml            # 트랙 메타데이터 (target_lang: c, content_langs: c/python/bash)
├── .docsync.json                  # 문서일치 v2 선언 매니페스트 (learning_track)
├── .source-header.json            # 파일 머리말·4절 주석 검사 범위 설정
├── ruff.toml                      # 테스트 스위트 Python 정적 분석·독스트링 규칙
├── PROJECT_STRUCTURE.md           # handcrafted 6대 디렉터리 및 1:1 미러링 규격
├── PRACTICE_GUIDE.md              # 수련(Kata) 실행·검증·초기화·역추적 절차 안내
├── .opensource/                   # 외부 오픈소스 참조 심볼릭 링크 (linux, kubernetes 등)
├── contents/                      # 원본 도서 PDF 보관소 (.gitignore 격리)
├── content_data/                  # 페이지별 중간 표현(IR) 및 벡터 도식 미러
├── practice/                      # 장·절별 수련 과제 및 단위 테스트
├── scripts/                       # 정준 실행·테스트·초기화·역추적·스니펫 스크립트 6종
├── tips/                          # 스니펫 레지스트리 및 원고 산출물
├── tests/                         # 스크립트 멱등성·아키텍처 피트니스·변이·상태전이 테스트
└── docs/docsync/                  # 사실 원장(facts.v1.json), 증거 매니페스트, 검증 리포트
```

---

## 3. 빠른 시작

```bash
./scripts/help.sh                                # 실습 스크립트 치트시트 출력
./scripts/run.sh practice/<도서명>/<장>/<절>      # 단일 수련 과제 실행
./scripts/test.sh practice/<도서명>/<장>/<절>     # 단위 테스트 검증
./scripts/reset.sh practice/<도서명>/<장>/<절>    # .skeleton/ 초기 상태 복원
./scripts/locate.sh <키워드_또는_경로>            # 원문 도서 페이지 역추적
./scripts/snippets.sh                            # 핵심 스니펫 조회 및 검증
~/githubs/bin/docsync check --strict .           # 문서일치 및 README 포맷 검증
```

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **트랙 · 미러링 규격** | [`PROJECT_STRUCTURE.md`](PROJECT_STRUCTURE.md) | `doctree scaffold handcrafted` 6대 디렉터리·1:1 미러링 규격 |
| **실습 진행 안내** | [`PRACTICE_GUIDE.md`](PRACTICE_GUIDE.md) | 실행·테스트·스켈레톤 복원·함정 점검(`PITFALLS.md`)·역추적·스니펫 6단계 |
| **트랙 언어 매니페스트** | [`.doctree-track.yaml`](.doctree-track.yaml) | 트랙 식별자(`networking`) 및 대상 언어(`c`, `python`, `bash`) 선언 |
| **문서일치 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `facts.v1.json` 기반 표준 기계 검증 요약 |
| **사실 원장 · 증거 매니페스트** | [`docs/docsync/facts.v1.json`](docs/docsync/facts.v1.json) · [`evidence.v1.json`](docs/docsync/evidence.v1.json) | 오프라인 결정론 사실 원장 및 원시 증거 매니페스트 |
| **실행 스크립트 · 테스트** | [`scripts/`](scripts/) · [`tests/`](tests/) | 정준 셸 도구 6종 및 아키텍처 피트니스·멱등성 테스트 스위트 |
| **라이선스** | [`LICENSE`](LICENSE) | `AGPL-3.0-only` 전문 |

---

## 5. 적용 경계 및 라이선스

- **적용 경계**: 이 저장소는 `freeride` 수련 트랙으로, 도서 파싱·전사·스캐폴딩 자동화 엔진은 [`doctree`](https://github.com/coralstay/doctree)에서 관리하며 공식 출처 허브는 상위 `freeride/references/`에서 통합 관리합니다. 원본 도서 PDF(`contents/`)와 외부 소스(`.opensource/`)는 `.gitignore`로 격리되며, 현재 `content_data/`·`practice/`·`tips/`는 스캐폴딩 준비 상태입니다.
- **라이선스**: [`AGPL-3.0-only`](LICENSE) (`LICENSE` 전문 참조).
