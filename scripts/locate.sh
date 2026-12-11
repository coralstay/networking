#!/usr/bin/env bash
# ---
# title: scripts/locate.sh
# description: 실습 과제(practice/)와 원문 페이지(content_data/) 트리 조회 및 키워드 역추적 도구
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 기존 구현은 practice 또는 content_data 중 하나만 없어도 pipefail로 실패하고,
#   하이픈(-) 시작 검색어가 grep 옵션으로 해석되는 문제가 있었다.
# [동작] 입력: 생략/--tree/-h/--help 또는 단일 검색어 → 처리: 존재하는 탐색 루트만 수집해
#   --tree는 깊이 4 정렬 트리 출력, 키워드는 고정 문자열(grep -rnF --)로 정렬 검색 →
#   출력: 결정적 정렬 결과(종료 0), 인자 오류 시 stderr 사용법(종료 1)
# [확인] tests/test_scripts_idempotency.py(unittest + pytest/Hypothesis), bash -n, shellcheck 통과
# [한계] 정규표현식 검색 대신 고정 문자열(-F)로 매칭하며 현재 작업 디렉토리 기준 상대 경로만 탐색한다.
set -euo pipefail

usage() {
  printf '사용법: %s [<키워드>|--tree|-h|--help]\n' "$0"
}

if [ "$#" -gt 1 ]; then
  usage >&2
  exit 1
fi

if [ "$#" -eq 1 ]; then
  if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    usage
    exit 0
  fi
  if [ -z "$1" ]; then
    printf '검색어가 비어 있습니다.\n' >&2
    usage >&2
    exit 1
  fi
  query="$1"
else
  query="--tree"
fi

roots=()
for dir in practice content_data; do
  if [ -d "$dir" ]; then
    roots+=("$dir")
  fi
done

if [ "${#roots[@]}" -eq 0 ]; then
  exit 0
fi

if [ "$query" = "--tree" ]; then
  LC_ALL=C find "${roots[@]}" -maxdepth 4 | LC_ALL=C sort
else
  rc=0
  out="$(LC_ALL=C grep -rnF -- "$query" "${roots[@]}" 2>/dev/null)" || rc=$?
  if [ "$rc" -gt 1 ]; then
    exit "$rc"
  fi
  if [ -n "$out" ]; then
    printf '%s\n' "$out" | LC_ALL=C sort
  fi
fi
