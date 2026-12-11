#!/usr/bin/env bash
# ---
# title: scripts/snippets.sh
# description: 프로젝트 내 핵심 코드 스니펫([[snippet]] / @snippet) 검색·검증·추출기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] doctree CLI가 없는 환경에서도 practice/와 tips/의 스니펫을 안전하게 검색해야 하며,
#   기존 폴백은 빈 검색어·하이픈 시작 검색어·doctree 전용 옵션을 조용히 삼키는 문제가 있었다.
# [동작] 입력: doctree 존재 시 전체 인자 위임; 미설치 시 생략/-h/--help/단일 키워드 →
#   처리: doctree 전용 옵션은 명시적 오류로 거부, 키워드는 고정 문자열(grep -rnF --)로 정렬 검색 →
#   출력: 결정적 정렬 결과(종료 0), 인자·옵션 오류 시 stderr 메시지(종료 1)
# [확인] tests/test_scripts_idempotency.py(unittest + pytest/Hypothesis), bash -n, shellcheck 통과
# [한계] --status/--verify/--export/--export-blog 기능은 doctree CLI가 PATH에 있을 때만 동작한다.
set -euo pipefail

usage() {
  printf '사용법: %s [키워드|--status|--verify <심볼>|--export|--export-blog|-h|--help]\n' "$0"
}

if command -v doctree >/dev/null 2>&1; then
  rc=0
  doctree snippet "$@" || rc=$?
  exit "$rc"
fi

if [ "$#" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
  usage
  exit 0
fi

if [ "$#" -gt 1 ]; then
  case "$1" in
    --status|--verify|--export|--export-blog)
      printf 'doctree CLI가 PATH에 없어 옵션을 실행할 수 없습니다: %s\n' "$1" >&2
      exit 1
      ;;
  esac
  usage >&2
  exit 1
fi

if [ "$#" -eq 1 ]; then
  if [ -z "$1" ]; then
    printf '검색어가 비어 있습니다.\n' >&2
    usage >&2
    exit 1
  fi
  case "$1" in
    --status|--verify|--export|--export-blog)
      printf 'doctree CLI가 PATH에 없어 옵션을 실행할 수 없습니다: %s\n' "$1" >&2
      exit 1
      ;;
  esac
  query="$1"
else
  query="@snippet"
fi

roots=()
for dir in practice tips; do
  if [ -d "$dir" ]; then
    roots+=("$dir")
  fi
done

if [ "${#roots[@]}" -eq 0 ]; then
  exit 0
fi

rc=0
out="$(LC_ALL=C grep -rnF -- "$query" "${roots[@]}" 2>/dev/null)" || rc=$?
if [ "$rc" -gt 1 ]; then
  exit "$rc"
fi
if [ -n "$out" ]; then
  printf '%s\n' "$out" | LC_ALL=C sort
fi
