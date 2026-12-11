#!/usr/bin/env bash
# ---
# title: scripts/reset.sh
# description: 실습 과제(main.* / test.*)를 초기 스켈레톤(.skeleton/) 상태로 멱등 복원한다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 기존 find | sort | while read 루프는 앞뒤 공백·개행 등 특수문자 경로에서 깨질 수 있었고
#   다중 인자·빈 인자 검증과 심볼릭 링크 덮어쓰기 방어가 없었다.
# [동작] 입력: 단일 실습 폴더 경로(상대 경로면 practice/<경로> 폴백) →
#   처리: -print0 | sort -z | IFS= read -r -d ''로 .skeleton을 결정적 순서로 순회하며
#   정규 파일을 rm -f + cp + chmod 644로 복원 → 출력: 복원 경로 로그(종료 0), 오류 시 stderr(종료 1)
# [확인] tests/test_scripts_idempotency.py(unittest + pytest/Hypothesis), bash -n, shellcheck 통과
# [한계] .skeleton 바로 아래의 정규 파일만 복원하며 중첩 하위 디렉토리와 점(.) 시작 숨김 파일은 복사하지 않는다.
set -euo pipefail
shopt -s nullglob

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

if [ ! -d "$target" ]; then
  printf '실습 디렉토리를 찾을 수 없습니다: %s\n' "$target" >&2
  exit 1
fi

reset_kata_dir() {
  local kdir="$1"
  local skel="$kdir/.skeleton"
  local src base dest
  [ -d "$skel" ] || return 0
  for src in "$skel"/*; do
    [ -f "$src" ] || continue
    base="${src##*/}"
    dest="$kdir/$base"
    if [ -L "$dest" ] || [ -e "$dest" ]; then
      if [ -d "$dest" ] && [ ! -L "$dest" ]; then
        printf '복원 대상 경로가 디렉토리여서 덮어쓸 수 없습니다: %s\n' "$dest" >&2
        return 1
      fi
      rm -f -- "$dest"
    fi
    cp -- "$src" "$dest"
    chmod -- 644 "$dest"
  done
  printf '초기화 완료: %s\n' "$kdir"
}

if [ -d "$target/.skeleton" ]; then
  reset_kata_dir "$target"
else
  find "$target" -type d -name ".skeleton" -print0 \
    | LC_ALL=C sort -z \
    | while IFS= read -r -d '' sdir; do
      if [[ "$sdir" == */.skeleton ]]; then
        kdir="${sdir%/.skeleton}"
        kdir="${kdir:-/}"
      else
        kdir="."
      fi
      reset_kata_dir "$kdir"
    done
fi
