#!/usr/bin/env bash
# ---
# title: scripts/help.sh
# description: 실습(Kata) 실행·테스트·초기화·역추적·스니펫 도구 치트시트를 출력한다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 실습 트랙에서 자주 쓰는 5개 스크립트 진입점과 인자 형식을 한 번에 안내하기 위해 필요하다.
#   잘못된 인자를 조용히 무시하던 문제를 막기 위해 인자 검증을 추가했다.
# [동작] 입력: 인자 없음 또는 -h/--help → 처리: 인자 검증 후 치트시트 출력 →
#   출력: stdout 치트시트(종료 0), 잘못된 인자 시 stderr 사용법(종료 1)
# [확인] tests/test_scripts_idempotency.py(unittest + pytest/Hypothesis), bash -n, shellcheck 통과
# [한계] 동적 명령어 발견은 하지 않으며 고정 치트시트 텍스트만 출력한다.
set -euo pipefail

if [ "$#" -gt 0 ]; then
  if [ "$#" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
    :
  else
    printf '사용법: %s [-h|--help]\n' "$0" >&2
    exit 1
  fi
fi

cat << 'EOF'
======================================================================
 🛠️  실습(Kata) 빠른 명령어 치트시트
======================================================================
1. 빠른 실행       : ./scripts/run.sh practice/<도서명>/<장>/<절>
2. 단위 테스트     : ./scripts/test.sh practice/<도서명>/<장>/<절>
3. 초기 상태 복원  : ./scripts/reset.sh practice/<도서명>/<장>/<절>
4. 원문 위치 추적  : ./scripts/locate.sh <키워드_또는_--tree>
5. 스니펫 검색     : ./scripts/snippets.sh [키워드|--status|--verify <심볼>|--export|--export-blog]
======================================================================
EOF
