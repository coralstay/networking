# ---
# title: tests/test_mutation_killing.py
# description: scripts/*.sh 6종(SSOT 2.0.0)의 비동치 셸 변이체 45종을 실제 테스트 스위트로 100% 살상 검증
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 1:1 비공개 프로브에 의한 순환 검증(circular probe)은 실제 테스트 스위트의 변이 탐지력 공백을 은폐한다.
#   override_scripts_dir를 통해 실제 동작 테스트 스위트(test_scripts_idempotency·test_advanced_quality·
#   test_differential_metamorphic)를 변이 스크립트에 직접 실행해 45종 비동치 변이체(기존 30종 +
#   생존자 14종 + zsh ZERR 트랩 1종)에 대한 실제 스위트 100% 살상률을 검증한다.
#   참고: Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4,
#   ISTQB CTFL v4.0.1 §4.3, 『유닛 테스팅 단위 테스트』 Ch.1·4, 『리팩터링 2판』 Ch.7(클래스 추출),
#   『클린 소프트웨어』 (SRP), 『오브젝트』 Ch.4, 『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.11,
#   POSIX.1-2024 trap EXIT/ZERR, PEP 8, PEP 257, ISO/IEC 25010:2023 Maintainability/Security,
#   no-color.org (https://no-color.org/), OpenJDK JEP 330 (https://openjdk.org/jeps/330),
#   MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   MITRE CWE-22 (https://cwe.mitre.org/data/definitions/22.html), MITRE CWE-367.
# [동작] 준비: 6종 스크립트 원본을 임시 디렉터리로 복사하고 대상 스크립트 코드 줄에 단일 비동치 변이 주입 →
#   실행: 원본 기준선 통과 확인 후 override_scripts_dir로 변이 스크립트에 동일 실제 테스트 실행 →
#   단언: 리셋·보안·zsh 변이체 15종 및 실행·SQL·검색·CLI 변이체 30종(총 45종) 실제 스위트 살상률 100%, 생존자 0건
# [확인] python3 -B -m unittest, pytest, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] 구문 AST가 아닌 비주석 코드 줄 단위 변이 치환을 사용하며 Java·TypeScript 분기는 격리 스텁으로 검증한다.

"""Real-suite mutation testing verifying 100% kill rate across 45 non-equivalent shell mutants."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

from tests.quality_support import (
    SCRIPT_NAMES,
    SCRIPTS_DIR,
    override_scripts_dir,
)

IDEMPOTENCY_EXEC = "tests.test_scripts_idempotency.TestExecutionScriptsRegression"
IDEMPOTENCY_SEARCH = "tests.test_scripts_idempotency.TestSearchAndHelpRegression"
IDEMPOTENCY_RESET = "tests.test_scripts_idempotency.TestResetScriptRegression"
ADVANCED_FAULT = "tests.test_advanced_quality.TestFaultInjectionAndSignalChaos"
METAMORPHIC = "tests.test_differential_metamorphic.TestMetamorphicRelations"


@dataclass(frozen=True)
class ShellMutantDefinition:
    """Single non-equivalent shell mutant killed by real behavioral suite tests."""

    mutant_id: str
    script_name: str
    target_snippet: str
    mutated_snippet: str
    real_suite_targets: tuple[str, ...]
    match_all: bool = False


RESET_MUTANTS = (
    ShellMutantDefinition(
        "M01",
        "reset.sh",
        'if [ -L "$skeleton_dir" ]; then',
        "if false; then",
        (f"{ADVANCED_FAULT}.test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks",),
    ),
    ShellMutantDefinition(
        "M02",
        "reset.sh",
        'if [ -L "$source_file" ]; then',
        "if false; then",
        (f"{ADVANCED_FAULT}.test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks",),
    ),
    ShellMutantDefinition(
        "M03",
        "reset.sh",
        'chmod -- "$preserved_mode" "$target_temp_file"',
        'chmod -- 444 "$target_temp_file"',
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_ignores_ds_store_and_preserves_exec_bit",),
    ),
    ShellMutantDefinition(
        "M04",
        "reset.sh",
        'atomic_replace_file "$temp_file" "$destination_file"',
        'mv -f -- "$temp_file" "$destination_file"',
        (f"{ADVANCED_FAULT}.test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks",),
    ),
    ShellMutantDefinition(
        "M05",
        "reset.sh",
        'rm -f -- "$find_raw_file" "$recursive_list_file"',
        "true",
        (f"{ADVANCED_FAULT}.test_reset_sh_recursive_locked_subdir_zero_leaks_all_shells",),
    ),
    ShellMutantDefinition(
        "M_R_ZERR_TRAP",
        "reset.sh",
        'rm -f -- "$temp_file" || true',
        "true",
        (f"{ADVANCED_FAULT}.test_reset_sh_midloop_and_mv_failure_zero_leaks_all_shells",),
    ),
    ShellMutantDefinition(
        "M06",
        "reset.sh",
        'if [ -L "$current_probe" ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_rejects_symlink_target_path_traversal_cwe59",),
    ),
    ShellMutantDefinition(
        "M07",
        "reset.sh",
        "*) return 1 ;;",
        "*) return 0 ;;",
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_blocks_absolute_symlink_and_dotdot_workspace_escape_cwe59",),
    ),
    ShellMutantDefinition(
        "M28",
        "reset.sh",
        '"$root_canonical"|"$root_canonical"/*)',
        '"$root_canonical"*)',
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_blocks_sibling_prefix_workspace_escape_cwe22",),
    ),
    ShellMutantDefinition(
        "M_R_SKEL_PERM",
        "reset.sh",
        'if [ ! -r "$skeleton_dir" ] || [ ! -x "$skeleton_dir" ]; then',
        "if false; then",
        (f"{ADVANCED_FAULT}.test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks",),
    ),
    ShellMutantDefinition(
        "M_R_RO_KATA",
        "reset.sh",
        'if [ ! -w "$kata_dir" ]; then',
        "if false; then",
        (f"{ADVANCED_FAULT}.test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks",),
    ),
    ShellMutantDefinition(
        "M_R_DS_STORE",
        "reset.sh",
        '[ "$base_name" = ".DS_Store" ] && continue',
        "true",
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_ignores_ds_store_and_preserves_exec_bit",),
        match_all=True,
    ),
    ShellMutantDefinition(
        "M_R_EXEC_BIT",
        "reset.sh",
        "((source_bits & 8#755) | 8#600)",
        "((source_bits & 8#644) | 8#600)",
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_ignores_ds_store_and_preserves_exec_bit",),
    ),
    ShellMutantDefinition(
        "M_R_FIND_ERR",
        "reset.sh",
        'if [ "$recursive_find_exit_code" -ne 0 ]; then',
        "if false; then",
        (f"{ADVANCED_FAULT}.test_reset_sh_recursive_locked_subdir_zero_leaks_all_shells",),
    ),
    ShellMutantDefinition(
        "M_R_TMPDIR",
        "reset.sh",
        'if [ ! -d "$candidate_root" ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_RESET}.test_reset_sh_tmpdir_validation_and_relative_normalization",),
    ),
)

EXECUTION_AND_SEARCH_MUTANTS = (
    ShellMutantDefinition(
        "M08",
        "run.sh",
        "trap 'cleanup_temp_dir' EXIT",
        "true",
        (f"{IDEMPOTENCY_EXEC}.test_run_sh_cpp_java_python_sql_and_zero_temp_leaks",),
    ),
    ShellMutantDefinition(
        "M09",
        "run.sh",
        "trap 'handle_signal TERM' TERM",
        "true",
        (f"{ADVANCED_FAULT}.test_sigterm_during_cpp_run_and_test_zero_leaks_and_orphans",),
    ),
    ShellMutantDefinition(
        "M10",
        "run.sh",
        "exec python3 -B --",
        "exec python3 --",
        (f"{METAMORPHIC}.test_metamorphic_path_equivalence_and_single_file_symmetry",),
    ),
    ShellMutantDefinition(
        "M11",
        "run.sh",
        "-*|@*)",
        "-*)",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_guards_at_argfile_prefix_jep330",),
    ),
    ShellMutantDefinition(
        "M12",
        "run.sh",
        'exec bash -- "$source_file" "$@"',
        "exit 1",
        (f"{IDEMPOTENCY_EXEC}.test_run_sh_and_test_sh_execute_bash_sh_scripts",),
    ),
    ShellMutantDefinition(
        "M13",
        "run.sh",
        "*.ts|*.mts|*.cts)",
        "*.never_ts)",
        (f"{IDEMPOTENCY_EXEC}.test_run_sh_and_test_sh_dispatch_typescript_javascript_and_c_variants",),
    ),
    ShellMutantDefinition(
        "M_U_TMPDIR",
        "run.sh",
        'if [ ! -d "$candidate_root" ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_EXEC}.test_run_sh_and_test_sh_tmpdir_validation_and_relative_normalization",),
    ),
    ShellMutantDefinition(
        "M14",
        "test.sh",
        "trap 'cleanup_temp_dir' EXIT",
        "true",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_cpp_java_python_sql_and_zero_temp_leaks",),
    ),
    ShellMutantDefinition(
        "M15",
        "test.sh",
        "exec python3 -B --",
        "exec python3 --",
        (f"{METAMORPHIC}.test_metamorphic_path_equivalence_and_single_file_symmetry",),
    ),
    ShellMutantDefinition(
        "M16",
        "test.sh",
        'if (pair == "--")',
        'if (pair == "__")',
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_cpp_java_python_sql_and_zero_temp_leaks",),
    ),
    ShellMutantDefinition(
        "M17",
        "test.sh",
        'if (pair == "/*") { block_depth = 1;',
        'if (pair == "__") { block_depth = 1;',
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_sql_block_comments_and_grep_options_hygiene",),
    ),
    ShellMutantDefinition(
        "M18",
        "test.sh",
        "unset GREP_OPTIONS",
        "true",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_sql_block_comments_and_grep_options_hygiene",),
    ),
    ShellMutantDefinition(
        "M19",
        "test.sh",
        'exec bash -- "$source_file"',
        "exit 1",
        (f"{IDEMPOTENCY_EXEC}.test_run_sh_and_test_sh_execute_bash_sh_scripts",),
    ),
    ShellMutantDefinition(
        "M29",
        "test.sh",
        "-*|@*)",
        "-*)",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_guards_at_argfile_prefix_jep330",),
    ),
    ShellMutantDefinition(
        "M30",
        "test.sh",
        "(^|[^[:alnum:]_])(SELECT|WITH|CREATE|INSERT|UPDATE|DELETE|ALTER|DROP|EXPLAIN|PRAGMA|VALUES)([^[:alnum:]_]|$)",
        "(SELECT|WITH|CREATE|INSERT|UPDATE|DELETE|ALTER|DROP|EXPLAIN|PRAGMA|VALUES)",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_sql_word_boundary_rejects_keyword_substrings",),
    ),
    ShellMutantDefinition(
        "M_T_SQL_QUOTE",
        "test.sh",
        "in_single_quote = 1",
        "in_single_quote = 0",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_sql_quotes_all_keywords_and_unreadable_file",),
    ),
    ShellMutantDefinition(
        "M_T_SQL_ALLKW",
        "test.sh",
        "|PRAGMA",
        "",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_sql_quotes_all_keywords_and_unreadable_file",),
    ),
    ShellMutantDefinition(
        "M_T_SQL_PERM",
        "test.sh",
        'if [ ! -r "$source_file" ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_EXEC}.test_test_sh_sql_quotes_all_keywords_and_unreadable_file",),
    ),
    ShellMutantDefinition(
        "M20",
        "locate.sh",
        "grep -rnFI -D skip",
        "grep -rnF -D skip",
        (f"{ADVANCED_FAULT}.test_fifo_broken_symlink_and_binary_safety",),
    ),
    ShellMutantDefinition(
        "M21",
        "locate.sh",
        "grep -rnFI -D skip",
        "grep -rnI -D skip",
        (f"{IDEMPOTENCY_SEARCH}.test_locate_sh_missing_dirs_and_edge_cases",),
    ),
    ShellMutantDefinition(
        "M22",
        "locate.sh",
        "unset GREP_OPTIONS",
        "true",
        (f"{IDEMPOTENCY_SEARCH}.test_locate_and_snippets_no_color_grep_options_and_track_root",),
    ),
    ShellMutantDefinition(
        "M23",
        "locate.sh",
        "    -*)\n",
        "    --never-option)\n",
        (f"{IDEMPOTENCY_SEARCH}.test_locate_sh_missing_dirs_and_edge_cases",),
    ),
    ShellMutantDefinition(
        "M_L_GREP_RC2",
        "locate.sh",
        'if [ "$grep_exit_code" -gt 1 ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_SEARCH}.test_locate_and_snippets_propagate_grep_io_error_exit_two",),
    ),
    ShellMutantDefinition(
        "M24",
        "snippets.sh",
        "grep -rnFI -D skip",
        "grep -rnF -D skip",
        (f"{ADVANCED_FAULT}.test_fifo_broken_symlink_and_binary_safety",),
    ),
    ShellMutantDefinition(
        "M25",
        "snippets.sh",
        "unset GREP_OPTIONS",
        "true",
        (f"{IDEMPOTENCY_SEARCH}.test_locate_and_snippets_no_color_grep_options_and_track_root",),
    ),
    ShellMutantDefinition(
        "M26",
        "snippets.sh",
        'if ! is_doctree_snippet_option "$option_token"; then',
        "if false; then",
        (f"{IDEMPOTENCY_SEARCH}.test_snippets_sh_fallback_export_flags_and_doctree_delegation",),
    ),
    ShellMutantDefinition(
        "M_S_GREP_RC2",
        "snippets.sh",
        'if [ "$grep_exit_code" -gt 1 ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_SEARCH}.test_locate_and_snippets_propagate_grep_io_error_exit_two",),
    ),
    ShellMutantDefinition(
        "M_S_MISSING_VAL",
        "snippets.sh",
        'if [ "$expect_value" -eq 1 ]; then',
        "if false; then",
        (f"{IDEMPOTENCY_SEARCH}.test_snippets_sh_rejects_missing_option_values_exit_two",),
        match_all=True,
    ),
    ShellMutantDefinition(
        "M27",
        "help.sh",
        "return 2",
        "return 0",
        (f"{IDEMPOTENCY_SEARCH}.test_all_scripts_version_two_zero_and_unknown_flag_exit_two",),
    ),
    ShellMutantDefinition(
        "M_H_EXTRA_ARG",
        "help.sh",
        'if [ "$#" -eq 1 ]; then',
        'if [ "$#" -ge 1 ]; then',
        (f"{IDEMPOTENCY_SEARCH}.test_help_sh_and_all_scripts_reject_extra_args_exit_two",),
    ),
)


def _mutate_code_lines(
    lines: list[str],
    target_snippet: str,
    mutated_snippet: str,
    *,
    match_all: bool = False,
) -> tuple[list[str], bool]:
    result_lines: list[str] = []
    replaced = False
    for line in lines:
        is_code_line = not line.lstrip().startswith("#")
        if is_code_line and target_snippet in line and (match_all or not replaced):
            result_lines.append(line.replace(target_snippet, mutated_snippet, 1))
            replaced = True
        else:
            result_lines.append(line)
    return result_lines, replaced


def _run_real_unittest_targets(target_names: tuple[str, ...]) -> unittest.TestResult:
    suite = unittest.TestSuite()
    for target_name in target_names:
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName(target_name))
    result = unittest.TestResult()
    suite.run(result)
    return result


def _stage_mutated_scripts_dir(
    mutant_definition: ShellMutantDefinition,
    staging_dir: Path,
    test_case: unittest.TestCase,
) -> None:
    for script_name in SCRIPT_NAMES:
        destination = staging_dir / script_name
        shutil.copy2(SCRIPTS_DIR / script_name, destination)
        destination.chmod(0o755)
    target_script = staging_dir / mutant_definition.script_name
    original_lines = target_script.read_text(encoding="utf-8").splitlines(keepends=True)
    mutated_lines, replaced = _mutate_code_lines(
        original_lines,
        mutant_definition.target_snippet,
        mutant_definition.mutated_snippet,
        match_all=mutant_definition.match_all,
    )
    test_case.assertTrue(
        replaced, f"target not found in code lines for {mutant_definition.mutant_id}"
    )
    target_script.write_text("".join(mutated_lines), encoding="utf-8")
    target_script.chmod(0o755)


def _ensure_baselines_pass(
    test_case: unittest.TestCase,
    target_names: tuple[str, ...],
    verified_baselines: set[str],
) -> None:
    for target_name in target_names:
        if target_name in verified_baselines:
            continue
        baseline_result = _run_real_unittest_targets((target_name,))
        test_case.assertTrue(
            baseline_result.wasSuccessful(),
            f"Real-suite baseline failed for {target_name}: "
            f"{baseline_result.failures + baseline_result.errors}",
        )
        verified_baselines.add(target_name)


def _is_mutant_killed_by_real_suite(
    mutant_definition: ShellMutantDefinition,
    test_case: unittest.TestCase,
) -> bool:
    with tempfile.TemporaryDirectory() as mutant_dir:
        staging_path = Path(mutant_dir)
        _stage_mutated_scripts_dir(mutant_definition, staging_path, test_case)
        with override_scripts_dir(staging_path):
            mutated_result = _run_real_unittest_targets(mutant_definition.real_suite_targets)
        return not mutated_result.wasSuccessful()


def _assert_real_suite_kills_all_mutants(
    test_case: unittest.TestCase,
    mutants: tuple[ShellMutantDefinition, ...],
) -> None:
    verified_baselines: set[str] = set()
    survivors: list[str] = []
    for mutant_definition in mutants:
        _ensure_baselines_pass(
            test_case, mutant_definition.real_suite_targets, verified_baselines
        )
        if not _is_mutant_killed_by_real_suite(mutant_definition, test_case):
            survivors.append(mutant_definition.mutant_id)
    killed_count = len(mutants) - len(survivors)
    score = (killed_count / len(mutants)) * 100.0
    test_case.assertEqual(
        survivors,
        [],
        f"Real-suite mutation score {score:.1f}% ({killed_count}/{len(mutants)}); survived={survivors}",
    )


class TestResetAndSecurityMutationKilling(unittest.TestCase):
    """Real-suite mutation killing for reset.sh confinement, permissions, traps, and TMPDIR."""

    def test_mutation_kills_all_reset_security_and_atomicity_mutants(self) -> None:
        """Verify the real test suite kills all 15 reset.sh security, permission, and trap mutants."""
        _assert_real_suite_kills_all_mutants(self, RESET_MUTANTS)


class TestExecutionAndSearchMutationKilling(unittest.TestCase):
    """Real-suite mutation killing for run.sh, test.sh, locate.sh, snippets.sh, and help.sh."""

    def test_mutation_kills_all_execution_search_and_cli_mutants(self) -> None:
        """Verify the real test suite kills all 30 execution, SQL, search, and CLI mutants."""
        _assert_real_suite_kills_all_mutants(self, EXECUTION_AND_SEARCH_MUTANTS)


if __name__ == "__main__":
    unittest.main()
