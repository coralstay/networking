#!/usr/bin/env bash
# ---
# title: scripts/test.sh
# description: 실습 과제(test.cpp / test.py / test.java / test.sql) 고속 채점기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 기존 test.cpp 분기는 mktemp -d 후 exec로 프로세스를 대체해 매 실행마다 임시 디렉토리와
#   바이너리가 누수되었고, 초과 인자·빈 인자·하이픈(-) 시작 경로 처리가 빠져 있었다.
# [동작] 입력: 단일 실습 폴더 경로 → 처리: EXIT trap으로 임시 디렉토리 회수를 보장하며
#   test.py/test.cpp/test.java/test.sql을 실행·검증 →
#   출력: 테스트 결과 및 종료 코드 반환(임시 파일 누수 0건)
# [확인] tests/test_scripts_idempotency.py(unittest + pytest/Hypothesis), bash -n, shellcheck 통과
# [한계] C++는 clang++, Java는 java 런타임이 필요하며 test.sql은 SQL 키워드 존재 여부만 정적 검증한다.
set -euo pipefail

tmp_dir=""
trap 'if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then rm -rf -- "$tmp_dir"; fi' EXIT

usage() {
  printf '사용법: %s <실습_폴더_경로>\n' "$0"
}

if [ "$#" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
  usage
  exit 0
fi

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  usage >&2
  exit 1
fi

target="$1"
if [ ! -e "$target" ] && [ -e "practice/$target" ]; then
  target="practice/$target"
fi

while [ "$target" != "/" ] && [[ "$target" == */ ]]; do
  target="${target%/}"
done

if [[ "$target" == -* ]]; then
  target="./$target"
fi

if [ -d "$target" ]; then
  if [ -f "$target/test.py" ]; then
    rc=0
    python3 "$target/test.py" || rc=$?
    exit "$rc"
  elif [ -f "$target/test.cpp" ]; then
    tmp_base="${TMPDIR:-/tmp}"
    tmp_base="${tmp_base%/}"
    if [ -z "$tmp_base" ]; then
      tmp_base="/tmp"
    fi
    tmp_dir="$(mktemp -d "$tmp_base/kata-test.XXXXXX")"
    out="$tmp_dir/test_bin"
    clang++ -std=c++20 -O2 -o "$out" -- "$target/test.cpp"
    rc=0
    "$out" || rc=$?
    exit "$rc"
  elif [ -f "$target/test.java" ]; then
    rc=0
    java "$target/test.java" || rc=$?
    exit "$rc"
  elif [ -f "$target/test.sql" ]; then
    if grep -qiE "SELECT|CREATE|INSERT|EXPLAIN" -- "$target/test.sql"; then
      printf 'SQL test verified: %s\n' "$target/test.sql"
      exit 0
    fi
    printf 'SQL 테스트 검증 실패(SELECT/CREATE/INSERT/EXPLAIN 없음): %s\n' "$target/test.sql" >&2
    exit 1
  fi
fi

printf '실행 가능한 test 파일을 찾을 수 없습니다: %s\n' "$target" >&2
exit 1
