#!/usr/bin/env bash
# ---
# title: run
# description: 실습 과제(main.py/cpp/cc/cxx/c/java/ts/js/sh/sql 또는 단일 파일) bash/zsh 호환 고속 실행기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] macOS mktemp의 TMPDIR 무시(거짓 양성 누수), zsh/bash SIGTERM·SIGHUP 고아 프로세스·임시 폴더 누수,
#   CWE-22 트랙 루트 외부 실행·읽기, CWE-59 심볼릭 링크 탈출, CWE-426 CDPATH 환경 주입, 대소문자 무관 격리 백업(*.bak) 실행,
#   CWE-88 @argfile/-flag·JDK_JAVA_OPTIONS 주입(JEP 293/330), 단일 *.sql의 cat/SIGPIPE 오류 삼킴, C/C++(.c/.cc/.cxx) 누락을 근본 해결하려고 만들었다.
#   참고: 『읽기 쉬운 코드』 Ch.2-3, 『Code Complete 2』 Ch.7·8·11, 『Efficient Linux at the Command Line』,
#   『리팩터링 2판』 Ch.6·10, 『굳코드 배드코드』 Ch.3, 『실용주의 프로그래머』 Ch.4,
#   MITRE CWE-22/CWE-59/CWE-88/CWE-426 (https://cwe.mitre.org/),
#   OWASP ASVS v5.0 V5.3.2 & V1.2.5, NIST SP 800-218 SSDF PW.7/PW.8,
#   POSIX.1-2024 Ch.12.2 / cd(1) CDPATH (https://pubs.opengroup.org/onlinepubs/9799919799/),
#   Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html),
#   clig.dev (https://clig.dev/), OpenJDK JEP 293/330 (https://openjdk.org/jeps/293), macOS MKTEMP(1).
# [동작] 입력: 실습 디렉터리 또는 단일 파일 경로와 선택 인자, -h/--help, -V/--version, -- <경로> →
#   처리: 시작 시 CDPATH 해제 → POSIX 옵션 검증(잘못된 사용법 종료 2) → 경로 정규화(-*/@* 방어 및 ../ practice/ 치환 차단) →
#   CDPATH="" cd -P/pwd -P 트랙 루트 정준 경계·전 경로 구성요소/진입점 심볼릭 링크·대소문자 무관 *.bak 격리 경로 차단(종료 1) 후 확장자별 실행
#   (Python -B, Java는 ./ 접두 + unset JDK_JAVA_OPTIONS, C/C++는 명시적 TMPDIR/kata-run.XXXXXX + trap + 자식 회수, SQL은 exec cat) →
#   출력: 프로그램 stdout/stderr 및 원본 종료 코드·시그널.
# [확인] doctree test_project_scaffolder(CWE-22/59/88/426·JEP 293/330·*.bak·bash/zsh 차분·SIGTERM·TMPDIR 무누수·shellcheck) 통과 (2026-12-12).
# [한계] C/C++는 clang/clang++, Java는 단일 파일 java 런처, TypeScript는 tsx/ts-node/bun/deno/node가 PATH에 있어야 한다.
set -euo pipefail
unset CDPATH

readonly SCRIPT_NAME="$0"
readonly SCRIPT_VERSION="run.sh 2.0.0"

print_usage() {
  cat << EOF
사용법: $SCRIPT_NAME <실습_폴더_또는_파일_경로> [인자...]
옵션:
  -- <경로>       옵션 파싱 종료 후 경로 지정 (예: -- -h)
  -h, --help      이 도움말을 출력하고 종료
  -V, --version   스크립트 버전을 출력하고 종료
EOF
}

if [ -n "${ZSH_VERSION:-}" ]; then
  unsetopt BG_NICE 2>/dev/null || true
fi

temp_dir=""
child_pid=""
canonical_dir=""
track_root_canonical=""
track_root_logical=""
track_root_alias=""

# shellcheck disable=SC2329
cleanup_temp_dir() {
  if [ -n "$child_pid" ]; then
    kill -TERM "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
    child_pid=""
  fi
  if [ -n "$temp_dir" ] && [ -d "$temp_dir" ]; then
    rm -rf -- "$temp_dir"
    temp_dir=""
  fi
}

# shellcheck disable=SC2329
handle_signal() {
  local signal_name="$1"
  cleanup_temp_dir
  trap - EXIT INT TERM HUP
  if [ -n "${ZSH_VERSION:-}" ]; then
    trap - ZERR
  fi
  kill -s "$signal_name" "$$"
}

trap 'cleanup_temp_dir' EXIT
trap 'handle_signal INT' INT
trap 'handle_signal TERM' TERM
trap 'handle_signal HUP' HUP  # ---- 1
if [ -n "${ZSH_VERSION:-}" ]; then
  trap 'cleanup_temp_dir' ZERR
fi

is_safe_practice_shorthand() {
  case "$1" in
    ""|/*|..|../*|*/..|*/../*) return 1 ;;
    *) return 0 ;;
  esac
}

resolve_canonical_dir() {
  local input_path="$1"
  [ -n "$input_path" ] || return 1
  local newline_char=$'\n'
  local raw_physical=""
  if ! raw_physical="$(CDPATH="" cd -P -- "$input_path" >/dev/null 2>&1 && pwd -P && printf 'x')"; then
    return 1
  fi
  raw_physical="${raw_physical%x}"
  canonical_dir="${raw_physical%"$newline_char"}"
}

is_quarantined_bak_path() {
  case "/$1/" in
    */*.[bB][aA][kK]/*) return 0 ;;
    *) return 1 ;;
  esac
}

is_within_track_root() {
  local candidate_canonical="$1"
  local root_canonical="$2"
  if [ "$root_canonical" = "/" ]; then
    return 0
  fi
  case "$candidate_canonical" in
    "$root_canonical"|"$root_canonical"/*) return 0 ;;
    *) return 1 ;;
  esac
}

resolve_track_root_alias() {
  track_root_alias=""
  case "$track_root_canonical" in
    /private/*)
      local alias_candidate="${track_root_canonical#/private}"
      if [ ! -L "$alias_candidate" ] && resolve_canonical_dir "$alias_candidate" && [ "$canonical_dir" = "$track_root_canonical" ]; then
        track_root_alias="$alias_candidate"
      fi
      ;;
  esac
}

initialize_track_root_bounds() {
  local root_candidate="${FREERIDE_TRACK_ROOT:-$PWD}"
  while [ "$root_candidate" != "/" ] && [ "${root_candidate%/}" != "$root_candidate" ]; do
    root_candidate="${root_candidate%/}"
  done
  track_root_logical="$root_candidate"
  if ! resolve_canonical_dir "$root_candidate"; then
    printf '오류: 작업 트랙 루트 경로를 확인할 수 없습니다: %s\n' "$root_candidate" >&2
    return 1
  fi
  track_root_canonical="$canonical_dir"
  resolve_track_root_alias
}

reject_symlink_components() {
  local candidate_path="$1"
  local current_probe="."
  local remaining_path="$candidate_path"
  case "$remaining_path" in
    /*)
      if [ "$track_root_canonical" = "/" ]; then
        current_probe="/"
        remaining_path="${remaining_path#/}"
      elif [ "$remaining_path" = "$track_root_canonical" ] || [ "${remaining_path#"$track_root_canonical"/}" != "$remaining_path" ]; then
        current_probe="$track_root_canonical"
        remaining_path="${remaining_path#"$track_root_canonical"}"
        remaining_path="${remaining_path#/}"
      elif [ "$remaining_path" = "$track_root_logical" ] || [ "${remaining_path#"$track_root_logical"/}" != "$remaining_path" ]; then
        current_probe="$track_root_logical"
        remaining_path="${remaining_path#"$track_root_logical"}"
        remaining_path="${remaining_path#/}"
      elif [ -n "$track_root_alias" ] && { [ "$remaining_path" = "$track_root_alias" ] || [ "${remaining_path#"$track_root_alias"/}" != "$remaining_path" ]; }; then
        current_probe="$track_root_alias"
        remaining_path="${remaining_path#"$track_root_alias"}"
        remaining_path="${remaining_path#/}"
      else
        printf '보안 오류: 작업 트랙 루트 외부 경로는 허용되지 않습니다: %s\n' "$candidate_path" >&2
        return 1
      fi
      ;;
  esac
  local segment=""
  while [ -n "$remaining_path" ]; do
    case "$remaining_path" in
      */*)
        segment="${remaining_path%%/*}"
        remaining_path="${remaining_path#*/}"
        ;;
      *)
        segment="$remaining_path"
        remaining_path=""
        ;;
    esac
    if [ -z "$segment" ] || [ "$segment" = "." ]; then
      continue
    fi
    if [ "$current_probe" = "/" ]; then
      current_probe="/$segment"
    else
      current_probe="$current_probe/$segment"
    fi
    if [ -L "$current_probe" ]; then
      printf '보안 오류: 심볼릭 링크 경로 구성요소는 허용되지 않습니다: %s\n' "$current_probe" >&2
      return 1
    fi
  done
  return 0
}

validate_target_confinement() {
  local candidate_path="$1"
  initialize_track_root_bounds || return 1
  reject_symlink_components "$candidate_path" || return 1
  if [ ! -e "$candidate_path" ]; then
    return 0
  fi
  local check_dir="$candidate_path"
  if [ ! -d "$candidate_path" ]; then
    case "$candidate_path" in
      */*) check_dir="${candidate_path%/*}" ;;
      *) check_dir="." ;;
    esac
    check_dir="${check_dir:-/}"
  fi
  if ! resolve_canonical_dir "$check_dir"; then
    printf '권한 오류: 대상 경로에 접근할 수 없습니다: %s\n' "$candidate_path" >&2
    return 1
  fi
  if ! is_within_track_root "$canonical_dir" "$track_root_canonical"; then
    printf '보안 오류: 작업 트랙 루트 외부 경로는 실행할 수 없습니다: %s\n' "$candidate_path" >&2
    return 1
  fi
  local relative_probe="${canonical_dir#"$track_root_canonical"}"
  if [ ! -d "$candidate_path" ]; then
    relative_probe="$relative_probe/${candidate_path##*/}"
  fi
  if is_quarantined_bak_path "$relative_probe"; then
    printf '보안 오류: 격리된 백업(*.bak) 경로는 실행할 수 없습니다: %s\n' "$candidate_path" >&2
    return 1
  fi
  return 0
}

normalize_target_path() {
  local raw_path="$1"
  while [ "$raw_path" != "/" ] && [ "${raw_path%/}" != "$raw_path" ]; do
    raw_path="${raw_path%/}"
  done
  while :; do
    case "$raw_path" in
      ./-*|./@*) break ;;
      ./?*) raw_path="${raw_path#./}" ;;
      *) break ;;
    esac
  done
  if is_safe_practice_shorthand "$raw_path" && [ ! -e "$raw_path" ] && [ ! -L "$raw_path" ] && { [ -e "practice/$raw_path" ] || [ -L "practice/$raw_path" ]; }; then
    raw_path="practice/$raw_path"
  fi
  case "$raw_path" in
    -*|@*) raw_path="./$raw_path" ;;  # ---- 2
  esac
  target_path="$raw_path"
}

resolve_native_temp_root() {
  local candidate_root="${TMPDIR:-/tmp}"
  while [ "$candidate_root" != "/" ] && [ "${candidate_root%/}" != "$candidate_root" ]; do
    candidate_root="${candidate_root%/}"
  done
  case "$candidate_root" in
    /*) ;;
    *) candidate_root="$PWD/${candidate_root#./}" ;;
  esac
  if [ ! -d "$candidate_root" ]; then
    printf '임시 디렉터리 오류: TMPDIR 경로가 존재하지 않습니다: %s\n' "$candidate_root" >&2
    exit 1
  fi
  temp_root="$candidate_root"
}

run_typescript_source() {
  local source_file="$1"
  shift
  if command -v tsx >/dev/null 2>&1; then
    exec tsx "$source_file" "$@"
  elif command -v ts-node >/dev/null 2>&1; then
    exec ts-node --transpile-only "$source_file" "$@"
  elif command -v bun >/dev/null 2>&1; then
    exec bun run "$source_file" "$@"
  elif command -v deno >/dev/null 2>&1; then
    exec deno run "$source_file" "$@"
  elif command -v node >/dev/null 2>&1; then
    exec node --experimental-strip-types "$source_file" "$@"
  fi
  printf '의존성 오류: TypeScript 실행기(tsx/ts-node/bun/deno/node)를 찾을 수 없습니다.\n' >&2
  exit 1
}

run_javascript_source() {
  local source_file="$1"
  shift
  if command -v node >/dev/null 2>&1; then
    exec node -- "$source_file" "$@"
  elif command -v bun >/dev/null 2>&1; then
    exec bun run "$source_file" "$@"
  elif command -v deno >/dev/null 2>&1; then
    exec deno run "$source_file" "$@"
  fi
  printf '의존성 오류: JavaScript 실행기(node/bun/deno)를 찾을 수 없습니다.\n' >&2
  exit 1
}

compile_and_run_native() {
  local compiler_command="$1"
  local standard_flag="$2"
  local source_file="$3"
  shift 3
  if ! command -v "$compiler_command" >/dev/null 2>&1; then
    printf '의존성 오류: %s 컴파일러를 찾을 수 없습니다.\n' "$compiler_command" >&2
    exit 1
  fi

  local temp_root=""
  resolve_native_temp_root

  temp_dir="$(mktemp -d -- "${temp_root%/}/kata-run.XXXXXX")"  # ---- 3
  local compiled_binary="$temp_dir/a.out"
  local exit_code=0

  "$compiler_command" "$standard_flag" -O2 -o "$compiled_binary" -- "$source_file" <&0 &
  child_pid=$!
  wait "$child_pid" || exit_code=$?
  child_pid=""
  if [ "$exit_code" -ne 0 ]; then
    exit "$exit_code"
  fi

  "$compiled_binary" "$@" <&0 &
  child_pid=$!
  exit_code=0
  wait "$child_pid" || exit_code=$?
  child_pid=""
  exit "$exit_code"
}

dispatch_source_file() {
  local source_file="$1"
  shift
  case "$source_file" in
    *.py)
      if ! command -v python3 >/dev/null 2>&1; then
        printf '의존성 오류: python3 인터프리터를 찾을 수 없습니다.\n' >&2
        exit 1
      fi
      exec python3 -B -- "$source_file" "$@"  # ---- 4
      ;;
    *.cpp|*.cc|*.cxx)
      compile_and_run_native clang++ -std=c++20 "$source_file" "$@"
      ;;
    *.c)
      compile_and_run_native clang -std=c17 "$source_file" "$@"
      ;;
    *.java)
      if ! command -v java >/dev/null 2>&1; then
        printf '의존성 오류: java 런처를 찾을 수 없습니다.\n' >&2
        exit 1
      fi
      unset JDK_JAVA_OPTIONS
      exec java "$source_file" "$@"
      ;;
    *.ts|*.mts|*.cts)
      run_typescript_source "$source_file" "$@"
      ;;
    *.js|*.mjs|*.cjs)
      run_javascript_source "$source_file" "$@"
      ;;
    *.sh)
      exec bash -- "$source_file" "$@"
      ;;
    *.sql)
      exec cat -- "$source_file"  # ---- 5
      ;;
    *)
      printf '지원하지 않는 실행 파일 형식입니다: %s\n' "$source_file" >&2
      exit 1
      ;;
  esac
}

dispatch_target_path() {
  local target_path="$1"
  shift
  if [ -d "$target_path" ]; then
    local entrypoint_name=""
    for entrypoint_name in main.py main.cpp main.cc main.cxx main.c main.java main.ts main.mts main.cts main.js main.mjs main.cjs main.sh main.sql; do
      if [ -L "$target_path/$entrypoint_name" ]; then  # ---- 6
        printf '보안 오류: 심볼릭 링크 진입점 파일은 실행할 수 없습니다: %s\n' "$target_path/$entrypoint_name" >&2
        return 1
      fi
      if [ -f "$target_path/$entrypoint_name" ]; then
        dispatch_source_file "$target_path/$entrypoint_name" "$@"
      fi
    done
  elif [ -f "$target_path" ]; then
    dispatch_source_file "$target_path" "$@"
  fi

  printf '실행 가능한 main 파일을 찾을 수 없습니다: %s\n' "$target_path" >&2
  return 1
}

main() {
  if [ "$#" -lt 1 ]; then
    print_usage >&2
    return 2
  fi

  case "$1" in
    -h|--help)
      if [ "$#" -ne 1 ]; then
        printf '오류: %s 옵션은 추가 인자를 받지 않습니다.\n' "$1" >&2
        print_usage >&2
        return 2
      fi
      print_usage
      return 0
      ;;
    -V|--version)
      if [ "$#" -ne 1 ]; then
        printf '오류: %s 옵션은 추가 인자를 받지 않습니다.\n' "$1" >&2
        print_usage >&2
        return 2
      fi
      printf '%s\n' "$SCRIPT_VERSION"
      return 0
      ;;
    --)
      shift
      if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
        print_usage >&2
        return 2
      fi
      ;;
    -*)
      printf '오류: 알 수 없는 옵션입니다: %s\n' "$1" >&2
      print_usage >&2
      return 2
      ;;
    "")
      print_usage >&2
      return 2
      ;;
  esac

  local target_path=""
  normalize_target_path "$1"
  shift
  validate_target_confinement "$target_path" || return 1
  dispatch_target_path "$target_path" "$@"
}

main "$@"

# ======== 노트 ========
# 1 시그널 안전 자식 회수 및 임시 디렉터리 정리
#   설명: bash 3.2/5.3 및 zsh에서 SIGINT/SIGTERM/SIGHUP 수신 시 실행 중인 컴파일러·바이너리를 종료하고 임시 디렉터리를 0 누수로 정리한다.
#   관련: POSIX.1-2024 trap (https://pubs.opengroup.org/onlinepubs/9799919799/)
#   개념: WCE(Wait and Cooperative Exit), 고아 프로세스 방지
# 2 하이픈·Java @argfile/JDK_JAVA_OPTIONS 옵션 주입 방어 (CWE-88, JEP 293/330)
#   설명: - 또는 @로 시작하는 경로에 ./ 접두를 붙이고 unset JDK_JAVA_OPTIONS로 JVM 환경 인자 주입 및 @argfile 확장을 차단한다.
#   관련: OpenJDK JEP 293/330 (https://openjdk.org/jeps/293), MITRE CWE-88, Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html)
#   개념: 인자 주입 방어, 환경 위생
# 3 macOS mktemp의 TMPDIR 준수 강제
#   설명: macOS 무인자 mktemp -d는 TMPDIR을 무시하므로 절대경로로 정규화한 temp_root 기반 명시적 템플릿을 전달한다.
#   관련: macOS MKTEMP(1), 『Efficient Linux at the Command Line』
#   개념: 격리 TMPDIR 준수, 거짓 양성 방지
# 4 바이트코드 무오염 Python 실행
#   설명: python3 -B로 __pycache__ 생성을 억제해 작업 트리 읽기 전용 멱등성을 유지한다.
#   관련: 『읽기 쉬운 코드』 Ch.2, 『리팩터링 2판』 Ch.10
#   개념: 무부작용 실행, 멱등성
# 5 exec cat 기반 SQL 오류·SIGPIPE 원형 보존
#   설명: exec cat으로 프로세스를 교체해 읽기 실패와 SIGPIPE(141)를 정확히 전파한다.
#   관련: POSIX.1-2024 exec, 『Efficient Linux at the Command Line』, 『Code Complete 2』 Ch.8
#   개념: 프로세스 교체, SIGPIPE 보존
# 6 트랙 루트 정준 격리·심볼릭 링크·CDPATH·대소문자 무관 *.bak 차단 (CWE-22/CWE-59/CWE-426)
#   설명: unset CDPATH와 CDPATH="" cd -P 정준 경로로 작업 루트 외부 이탈을 막고, 경로 구성요소·대상·진입점 파일 심링크 및 대소문자 무관 *.bak 격리 경로를 Fail-Closed(종료 1)로 거부한다.
#   관련: MITRE CWE-22/CWE-59/CWE-426, OWASP ASVS v5.0 V5.3.2
#   개념: 경로 탈출 방어, 심링크 차단, 격리 백업 차단, Fail-Closed
