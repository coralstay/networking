#!/usr/bin/env bash
# ---
# title: scripts/run.sh
# description: 실습 과제(main.cpp / main.py / main.java / main.sql) 고속 실행기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 기존 main.cpp 분기는 mktemp -d 후 exec로 프로세스를 대체해 매 실행마다 임시 디렉토리와
#   바이너리가 누수되었고, 단일 파일 경로 지정 및 하이픈(-) 시작 경로 보호가 빠져 있었다.
# [동작] 입력: 실습 폴더 또는 단일 실행 파일 경로 + 선택적 프로그램 인자 →
#   처리: EXIT trap으로 임시 디렉토리 회수를 보장하며 py/cpp/java/sql을 실행 →
#   출력: 대상 프로그램의 stdout/stderr 및 종료 코드 반환(임시 파일 누수 0건)
# [확인] tests/test_scripts_idempotency.py(unittest + pytest/Hypothesis), bash -n, shellcheck 통과
# [한계] C++는 clang++, Java는 java 런타임이 PATH에 설치되어 있어야 실행할 수 있다.
set -euo pipefail

tmp_dir=""
trap 'if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then rm -rf -- "$tmp_dir"; fi' EXIT

usage() {
  printf '사용법: %s <실습_폴더_또는_파일_경로> [인자...]\n' "$0"
}

if [ "$#" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
  usage
  exit 0
fi

if [ "$#" -lt 1 ] || [ -z "$1" ]; then
  usage >&2
  exit 1
fi

target="$1"
shift
if [ ! -e "$target" ] && [ -e "practice/$target" ]; then
  target="practice/$target"
fi

while [ "$target" != "/" ] && [[ "$target" == */ ]]; do
  target="${target%/}"
done

if [[ "$target" == -* ]]; then
  target="./$target"
fi

run_cpp() {
  local src="$1"
  shift
  local tmp_base="${TMPDIR:-/tmp}"
  tmp_base="${tmp_base%/}"
  if [ -z "$tmp_base" ]; then
    tmp_base="/tmp"
  fi
  tmp_dir="$(mktemp -d "$tmp_base/kata-run.XXXXXX")"
  local out="$tmp_dir/a.out"
  clang++ -std=c++20 -O2 -o "$out" -- "$src"
  local rc=0
  "$out" "$@" || rc=$?
  exit "$rc"
}

run_file() {
  local file="$1"
  shift
  local rc=0
  case "$file" in
    *.py)
      python3 "$file" "$@" || rc=$?
      exit "$rc"
      ;;
    *.cpp)
      run_cpp "$file" "$@"
      ;;
    *.java)
      java "$file" "$@" || rc=$?
      exit "$rc"
      ;;
    *.sql)
      cat -- "$file" || rc=$?
      exit "$rc"
      ;;
  esac
}

if [ -d "$target" ]; then
  for candidate in main.py main.cpp main.java main.sql; do
    if [ -f "$target/$candidate" ]; then
      run_file "$target/$candidate" "$@"
    fi
  done
elif [ -f "$target" ]; then
  run_file "$target" "$@"
fi

printf '실행 가능한 main 파일을 찾을 수 없습니다: %s\n' "$target" >&2
exit 1
