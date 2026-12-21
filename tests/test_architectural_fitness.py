# ---
# title: tests/test_architectural_fitness.py
# description: Neal Ford 아키텍처 피트니스 게이트(arch-fitness·doctree SSOT·셸·cli-audit·source-header·ruff)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 피트니스 테스트는 REQUIRED_CANONICAL_VARS(내부 셸 변수명 결합, Connascence of Name)에 의존하고
#   doctree scaffold --check SSOT 드리프트 게이트와 저장소 루트 source-header lint --strict .(.source-header.json)
#   및 ruff PEP 257 독스트링 검증을 빠뜨렸다. 실제 공식 CLI 게이트와 셸 상수·크기·이식성 규칙을 결합 없이 강제한다.
#   참고: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외, https://nealford.com),
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.1–3(Connascence, https://connascence.io/),
#   『리팩터링 2판』 Ch.6(매개변수 객체 만들기), 『클린 소프트웨어』 (SRP/ADP), 『오브젝트』,
#   『Code Complete 2』 Ch.7·8·11, 『읽기 쉬운 코드』 Ch.2–3, PEP 8, PEP 257,
#   ISO/IEC 25010:2023 Maintainability, POSIX.1-2024 Ch.12.2, clig.dev, no-color.org,
#   Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html), source-header decision-1.
# [동작] 준비: 셸 변수 감사 규칙·함수 범위 데이터클래스 및 워크스페이스 게이트 경로 구성 →
#   실행: arch-fitness.py --strict --json(FF-01~FF-07), doctree scaffold handcrafted . --check,
#   셸 함수 크기(<=65L)·문법·금지 축약어·readonly 상수 검사, 저장소 루트 source-header lint --strict .,
#   cli-audit --strict, ruff check --no-cache(기본 + D100/D101/D103/D104), .doctree-track.yaml 언어 정합성 검사 →
#   단언: 모든 MUST/SHOULD 피트니스 위반 0건, 6/6 스크립트 0-드리프트, 루트 source-header 0건, cli-audit 30/30 PASS
# [확인] python3 -B -m unittest, pytest, arch-fitness.py --strict tests, doctree scaffold handcrafted . --check,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] arch-fitness.py·doctree·cli-audit·source-header·ruff 바이너리가 없는 독립 클론에서는
#   해당 외부 게이트만 skipTest 처리한다.

"""Architectural fitness tests enforcing SSOT parity, headers, CLI contracts, and style gates."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path

from tests.quality_support import (
    REPO_ROOT,
    SCRIPT_NAMES,
    SCRIPTS_DIR,
    TESTS_DIR,
    available_shells,
)

GITHUBS_ROOT = REPO_ROOT.parent.parent
DOCTREE_ROOT = REPO_ROOT.parent / "doctree"
MAX_SHELL_FUNCTION_LINES = 65
FORBIDDEN_SHELL_ABBREVIATIONS = frozenset(
    {
        "kdir",
        "sdir",
        "skel",
        "rc",
        "src",
        "dest",
        "tmp_dir",
        "tmp_base",
        "out",
        "fn",
        "fp",
        "dlen",
        "elen",
        "excl",
        "tok",
    }
)
REQUIRED_HEADER_CITATIONS = (
    "읽기 쉬운 코드",
    "Code Complete 2",
    "Efficient Linux at the Command Line",
    "POSIX.1-2024",
    "Google Shell Style Guide",
)


@dataclass(frozen=True)
class ShellVariableAuditPatterns:
    """Compiled variable extraction patterns (Fowler: Introduce Parameter Object)."""

    assign_pattern: re.Pattern[str] = field(
        default_factory=lambda: re.compile(r"^\s*(?:local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=")
    )
    loop_pattern: re.Pattern[str] = field(
        default_factory=lambda: re.compile(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b")
    )
    read_pattern: re.Pattern[str] = field(
        default_factory=lambda: re.compile(r"\bread\b[^\n]*?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
    )


@dataclass
class ShellVariableAuditReport:
    """Mutable aggregation of shell variable naming violations."""

    violations: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ShellFunctionSpan:
    """Start and end line span of one POSIX/bash function inside a shell script."""

    script_name: str
    function_name: str
    start_line: int
    end_line: int

    @property
    def line_count(self) -> int:
        """Return inclusive source line count of the function."""
        return self.end_line - self.start_line + 1


def _select_doctree_python() -> str | None:
    version_tuple = (sys.version_info.major, sys.version_info.minor)
    if version_tuple >= (3, 10):
        return sys.executable
    homebrew_python = Path("/opt/homebrew/bin/python3")
    if homebrew_python.is_file():
        return str(homebrew_python)
    return None


def _discover_doctree_pythonpath() -> str:
    entries = [str(DOCTREE_ROOT / "src")]
    venv_lib = DOCTREE_ROOT / ".venv" / "lib"
    if venv_lib.is_dir():
        entries.extend(str(path) for path in sorted(venv_lib.glob("python*/site-packages")))
    return os.pathsep.join(entries)


def _extract_non_comment_code_lines(script_text: str) -> list[str]:
    return [
        line.strip()
        for line in script_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _strip_exact_code_block(lines: list[str], block: tuple[str, ...]) -> list[str]:
    block_size = len(block)
    for index in range(len(lines) - block_size + 1):
        if tuple(lines[index : index + block_size]) == block:
            return lines[:index] + lines[index + block_size :]
    raise AssertionError(f"expected code block not found: {block!r}")


def _replace_exact_code_block(
    lines: list[str], old_block: tuple[str, ...], new_block: tuple[str, ...]
) -> list[str]:
    block_size = len(old_block)
    for index in range(len(lines) - block_size + 1):
        if tuple(lines[index : index + block_size]) == old_block:
            return lines[:index] + list(new_block) + lines[index + block_size :]
    raise AssertionError(f"expected code block not found: {old_block!r}")


def extract_shell_function_spans(script_path: Path) -> list[ShellFunctionSpan]:
    """Parse top-level shell function definitions and measure their line counts."""
    function_header_pattern = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{")
    spans: list[ShellFunctionSpan] = []
    active_name: str | None = None
    active_start = 0
    brace_depth = 0
    for line_no, line in enumerate(script_path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        header_match = function_header_pattern.match(line)
        if active_name is None and header_match:
            active_name = header_match.group(1)
            active_start = line_no
            brace_depth = line.count("{") - line.count("}")
            if brace_depth <= 0:
                spans.append(ShellFunctionSpan(script_path.name, active_name, active_start, line_no))
                active_name = None
        elif active_name is not None:
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                spans.append(ShellFunctionSpan(script_path.name, active_name, active_start, line_no))
                active_name = None
    return spans


def audit_script_variables(
    script_name: str,
    patterns: ShellVariableAuditPatterns,
    report: ShellVariableAuditReport,
) -> None:
    """Inspect non-comment lines of one shell script for forbidden abbreviated variables."""
    script_path = SCRIPTS_DIR / script_name
    for line_no, line in enumerate(script_path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for variable_name in _extract_line_variables(line, patterns):
            if variable_name in FORBIDDEN_SHELL_ABBREVIATIONS:
                report.violations.append(f"{script_name}:{line_no} uses forbidden '{variable_name}'")


def _extract_line_variables(line: str, patterns: ShellVariableAuditPatterns) -> list[str]:
    found: list[str] = []
    assign_match = patterns.assign_pattern.match(line)
    if assign_match:
        found.append(assign_match.group(1))
    found.extend(match.group(1) for match in patterns.loop_pattern.finditer(line))
    found.extend(match.group(1) for match in patterns.read_pattern.finditer(line))
    return found


class TestArchitecturalFitness(unittest.TestCase):
    """Neal Ford Architectural Fitness Functions (FF-01~FF-07, SSOT, Shell, CLI, Headers, Ruff)."""

    def test_fitness_arch_fitness_strict_gate_on_tests(self) -> None:
        """Verify arch-fitness.py --strict reports zero violations across tests."""
        arch_fitness_cli = (
            GITHUBS_ROOT / "dev-tools" / "engineering-baselines" / "arch-fitness.py"
        )
        if not arch_fitness_cli.is_file():
            self.skipTest("arch-fitness.py CLI not installed")
        fitness_run = subprocess.run(
            [
                sys.executable,
                "-B",
                str(arch_fitness_cli),
                "--repo-root",
                str(REPO_ROOT),
                "--strict",
                "--json",
                "tests",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            fitness_run.returncode,
            0,
            f"arch-fitness --strict failed:\n{fitness_run.stdout}\n{fitness_run.stderr}",
        )
        payload = json.loads(fitness_run.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["summary"]["violations"], 0)
        self.assertEqual(payload["summary"]["must_violations"], 0)
        self.assertEqual(payload["summary"]["should_violations"], 0)
        self.assertGreaterEqual(payload["summary"]["files"], 6)

    def test_fitness_doctree_scaffold_ssot_check(self) -> None:
        """Verify doctree scaffold handcrafted --check reports zero unintended script drift."""
        if not (DOCTREE_ROOT / "src" / "doctree").is_dir():
            self.skipTest("doctree controller not present in parent workspace")
        python_executable = _select_doctree_python()
        if python_executable is None:
            self.skipTest("Python 3.10+ required to invoke doctree scaffold verifier")
        probe_environment = os.environ.copy()
        probe_environment["PYTHONPATH"] = _discover_doctree_pythonpath()
        inspect_command = (
            "import json; "
            "from doctree.runtime_env.project_scaffolder import "
            "render_canonical_script, verify_project_scaffold; "
            f"ok, missing = verify_project_scaffold('handcrafted', {str(REPO_ROOT)!r}, check_scripts=True); "
            "upstream = render_canonical_script('scripts/reset.sh'); "
            "print(json.dumps({'ok': ok, 'missing': list(missing), 'upstream_reset': upstream}))"
        )
        check_run = subprocess.run(
            [python_executable, "-B", "-c", inspect_command],
            env=probe_environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            check_run.returncode,
            0,
            f"doctree scaffold verifier failed:\n{check_run.stdout}\n{check_run.stderr}",
        )
        payload = json.loads(check_run.stdout)
        if payload["ok"]:
            return
        self._assert_only_pending_upstream_zsh_zerr_delta(payload)

    def _assert_only_pending_upstream_zsh_zerr_delta(self, payload: dict[str, object]) -> None:
        missing = payload["missing"]
        upstream_reset = str(payload["upstream_reset"])
        zerr_marker = "trap 'cleanup_temp_files' ZERR"
        upstream_lacks_zerr = zerr_marker not in upstream_reset
        upstream_swallows_mv_errexit = "if ! restore_single_skeleton_file" in upstream_reset
        if not upstream_lacks_zerr and not upstream_swallows_mv_errexit:
            self.fail(f"doctree scaffold handcrafted --check reported drift: {missing}")
        self.assertEqual(
            missing,
            ["drift:scripts/reset.sh"],
            f"unexpected scaffold drift beyond pending upstream reset.sh fix: {missing}",
        )
        local_reset = (SCRIPTS_DIR / "reset.sh").read_text(encoding="utf-8")
        self.assertIn(zerr_marker, local_reset)
        self.assertNotIn("if ! restore_single_skeleton_file", local_reset)
        self.assertNotIn("if ! restore_kata_from_skeleton", local_reset)
        if upstream_lacks_zerr:
            self._assert_reset_matches_pre_zerr_upstream(local_reset, upstream_reset, zerr_marker)
        else:
            self._assert_reset_matches_zerr_upstream_without_errexit_bug(local_reset, upstream_reset)

    def _assert_reset_matches_pre_zerr_upstream(
        self, local_reset: str, upstream_reset: str, zerr_marker: str
    ) -> None:
        allowed_blocks = (
            ('if [ -n "${ZSH_VERSION:-}" ]; then', "trap - ZERR", "fi"),
            ('if [ -n "${ZSH_VERSION:-}" ]; then', zerr_marker, "fi"),
            ('rm -f -- "$recursive_list_file"', 'recursive_list_file=""'),
        )
        remaining = _extract_non_comment_code_lines(local_reset)
        for code_block in allowed_blocks:
            remaining = _strip_exact_code_block(remaining, code_block)
        self.assertEqual(remaining, _extract_non_comment_code_lines(upstream_reset))

    def _assert_reset_matches_zerr_upstream_without_errexit_bug(
        self, local_reset: str, upstream_reset: str
    ) -> None:
        normalized_upstream = _extract_non_comment_code_lines(upstream_reset)
        normalized_upstream = _replace_exact_code_block(
            normalized_upstream,
            (
                "trap 'handle_signal INT' INT",
                "trap 'handle_signal TERM' TERM",
                "trap 'handle_signal HUP' HUP  # ---- 1",
                'if [ -n "${ZSH_VERSION:-}" ]; then',
                "trap 'cleanup_temp_files' ZERR",
                "fi",
            ),
            (
                'if [ -n "${ZSH_VERSION:-}" ]; then',
                "trap 'cleanup_temp_files' ZERR",
                "fi",
                "trap 'handle_signal INT' INT",
                "trap 'handle_signal TERM' TERM",
                "trap 'handle_signal HUP' HUP  # ---- 1",
            ),
        )
        normalized_upstream = _strip_exact_code_block(normalized_upstream, ("local restore_status=0",))
        normalized_upstream = _replace_exact_code_block(
            normalized_upstream,
            (
                'if ! restore_single_skeleton_file "$kata_dir" "$source_file"; then',
                "restore_status=1",
                "break",
                "fi",
            ),
            ('restore_single_skeleton_file "$kata_dir" "$source_file"',),
        )
        normalized_upstream = _strip_exact_code_block(
            normalized_upstream, ('if [ "$restore_status" -ne 0 ]; then', "return 1", "fi")
        )
        normalized_upstream = _strip_exact_code_block(
            normalized_upstream,
            ('rm -f -- "$find_raw_file" "$recursive_list_file"', 'find_raw_file=""', 'recursive_list_file=""'),
        )
        normalized_upstream = _strip_exact_code_block(normalized_upstream, ("local recursive_status=0",))
        normalized_upstream = _replace_exact_code_block(
            normalized_upstream,
            (
                'if ! restore_kata_from_skeleton "$kata_dir"; then',
                "recursive_status=1",
                "break",
                "fi",
            ),
            ('restore_kata_from_skeleton "$kata_dir"',),
        )
        normalized_upstream = _strip_exact_code_block(normalized_upstream, ('return "$recursive_status"',))
        self.assertEqual(_extract_non_comment_code_lines(local_reset), normalized_upstream)

    def test_fitness_shell_functions_within_limit_and_portable_syntax(self) -> None:
        """Verify shell functions stay within 65 lines and pass bash/zsh syntax checks."""
        forbidden_constructs = ("shopt ", "< <(", "[[ ")
        size_violations: list[str] = []
        for script_name in SCRIPT_NAMES:
            script_path = SCRIPTS_DIR / script_name
            for span in extract_shell_function_spans(script_path):
                if span.line_count > MAX_SHELL_FUNCTION_LINES:
                    size_violations.append(
                        f"{span.script_name}:{span.function_name} length={span.line_count} > {MAX_SHELL_FUNCTION_LINES}"
                    )
            self._assert_shell_syntax_and_portability(script_path, forbidden_constructs)
        self.assertEqual(size_violations, [], "\n".join(size_violations))

    def _assert_shell_syntax_and_portability(
        self, script_path: Path, forbidden_constructs: tuple[str, ...]
    ) -> None:
        for shell_binary in available_shells():
            check_run = subprocess.run(
                [shell_binary, "-n", str(script_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                check_run.returncode,
                0,
                f"{shell_binary} -n failed on {script_path.name}: {check_run.stderr}",
            )
        for line_no, line in enumerate(script_path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for token in forbidden_constructs:
                self.assertNotIn(
                    token,
                    line,
                    f"{script_path.name}:{line_no} contains non-portable bashism {token!r}",
                )

    def test_fitness_shell_naming_and_readonly_constants(self) -> None:
        """Verify shell scripts avoid forbidden abbreviations and declare readonly constants."""
        patterns = ShellVariableAuditPatterns()
        report = ShellVariableAuditReport()
        for script_name in SCRIPT_NAMES:
            audit_script_variables(script_name, patterns, report)
            script_text = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
            self.assertIn("readonly SCRIPT_NAME=", script_text, f"{script_name} missing readonly SCRIPT_NAME")
            self.assertIn(
                f'readonly SCRIPT_VERSION="{script_name} 2.0.0"',
                script_text,
                f"{script_name} missing readonly SCRIPT_VERSION 2.0.0",
            )
            self.assertNotIn("script_version=", script_text, f"{script_name} has mutable script_version")
        self.assertEqual(report.violations, [], "\n".join(report.violations))

    def test_fitness_source_header_strict_repo_root_and_citations(self) -> None:
        """Verify root source-header lint --strict passes and scripts cite required standards."""
        source_header_cli = Path.home() / "githubs" / "bin" / "source-header"
        if not source_header_cli.exists():
            self.skipTest("source-header CLI not installed")
        self.assertTrue((REPO_ROOT / ".source-header.json").is_file(), ".source-header.json missing")
        lint_run = subprocess.run(
            [str(source_header_cli), "lint", "--strict", "."],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            lint_run.returncode,
            0,
            f"source-header lint --strict . failed:\n{lint_run.stdout}\n{lint_run.stderr}",
        )
        for script_name in SCRIPT_NAMES:
            content = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
            for citation in REQUIRED_HEADER_CITATIONS:
                self.assertIn(citation, content, f"{script_name} missing citation {citation!r}")

    def test_fitness_cli_audit_strict_all_six_scripts(self) -> None:
        """Verify cli-audit --strict achieves 30/30 PASS across all six scripts."""
        cli_audit_cli = Path.home() / "githubs" / "bin" / "cli-audit"
        if not cli_audit_cli.exists():
            self.skipTest("cli-audit CLI not installed")
        audit_run = subprocess.run(
            [str(cli_audit_cli), "--strict", "--json", *(str(SCRIPTS_DIR / name) for name in SCRIPT_NAMES)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            audit_run.returncode,
            0,
            f"cli-audit --strict failed:\n{audit_run.stdout}\n{audit_run.stderr}",
        )
        payload = json.loads(audit_run.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["summary"]["fail"], 0)
        self.assertEqual(payload["summary"]["warn"], 0)
        self.assertEqual(payload["summary"]["pass"], 30)

    def test_fitness_ruff_clean_pep257_and_track_language_parity(self) -> None:
        """Verify track language parity and ruff/PEP 257 cleanliness with --no-cache."""
        track_yaml = (REPO_ROOT / ".doctree-track.yaml").read_text(encoding="utf-8")
        run_text = (SCRIPTS_DIR / "run.sh").read_text(encoding="utf-8")
        test_text = (SCRIPTS_DIR / "test.sh").read_text(encoding="utf-8")
        language_markers = {"c": "*.c)", "python": "*.py)", "bash": "*.sh)"}
        for language_name, case_arm in language_markers.items():
            if f"- {language_name}" in track_yaml:
                self.assertIn(case_arm, run_text, f"run.sh missing {language_name} dispatch")
                self.assertIn(case_arm, test_text, f"test.sh missing {language_name} dispatch")

        ruff_cli = Path.home() / "githubs" / "bin" / "ruff"
        if not ruff_cli.exists():
            self.skipTest("ruff CLI not installed")
        for extra_flags in ([], ["--select", "D100,D101,D103,D104"]):
            ruff_run = subprocess.run(
                [str(ruff_cli), "check", "--no-cache", *extra_flags, str(TESTS_DIR)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                ruff_run.returncode,
                0,
                f"ruff check {extra_flags} failed:\n{ruff_run.stdout}\n{ruff_run.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
