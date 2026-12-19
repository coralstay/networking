# networking

컴퓨터 네트워크 계층(`L2~L7`), `TCP`/`IP`, `HTTP/1.1·2·3`, `TLS`, 소켓 프로그래밍 및 패킷·프로토콜 분석 분야의 보유 원서와 공식 표준(RFC)을 **실행 가능한 수련 과제(Kata)와 자동 검증 테스트로 전환해 축적하는 [`freeride`](https://github.com/coralstay/freeride) 핸드크래프트 트랙 저장소**입니다.

> **계열 구분**: 이 저장소는 [`freeride`](https://github.com/coralstay/freeride) 수련 트랙 계열에 속하며, 원본 도서 스냅샷·전사·스캐폴딩·검증 자동화는 [`doctree`](https://github.com/coralstay/doctree) 툴체인 계열이 담당합니다. 거시 목표는 [`coralstay` 프로필 대문(실험 1 · 지식의 코드화)](https://github.com/coralstay/coralstay)을 따릅니다.

---

## 표준 디렉토리 구조 및 1:1 미러링 규격

- `content_data/`: `contents/<도서명>/`를 1:1로 미러링한 페이지별 PDF 파싱 중간 결과물 (`index.json`, `*-Npage.txt`, `*.txt` 중간 표현, `assets/*.{png,svg}`)
- `contents/`: 구글 드라이브에서 가져온 원본 도서 PDF 및 2단 시각-언어 모델(Vision-Language Model) 전처리 중간 산출물 (`.gitignore` 격리 대상)
- `practice/`: `<도서명>/<장>/<절>` 계층으로 생성된 4대 표준 파일(`README.md`, `PITFALLS.md`, `main.*`, `test.*`) 및 `.skeleton/` 수련 과제(Kata)와 단위 테스트 코드
- `scripts/`: 실습 실행·테스트·초기화·역추적·스니펫 도구
- `tips/`: `[[snippet]]` / `@snippet` 마커로 추출된 스니펫 레지스트리(`snippets_registry.json`), 대시보드(`snippets.md`), 블로그 원고(`posts/`)
- `.opensource/`: 실습에 참고·연동하는 외부 오픈소스 저장소

---

## 안내 문서 및 라이선스

- **실습 진행 안내**: [`PRACTICE_GUIDE.md`](PRACTICE_GUIDE.md)
- **프로젝트 구조 상세**: [`PROJECT_STRUCTURE.md`](PROJECT_STRUCTURE.md)
- **라이선스**: [`LICENSE`](LICENSE)
