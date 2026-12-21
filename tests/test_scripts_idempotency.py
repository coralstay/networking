# ---
# title: tests/test_scripts_idempotency.py
# description: scripts/*.sh 6종의 실행·멱등성·임시 파일 무누수·SSOT 2.0.0 회귀·프로퍼티 기반 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] handcrafted 트랙 공통 scripts/*.sh(SSOT 2.0.0)에서 검증된 mktemp 임시 디렉토리 누수,
#   공백·특수문자 경로 처리, 옵션 주입·pipefail 실패, CWE-59/CWE-22 심링크·../·형제 접두(workspace_sibling)
#   워크스페이스 탈출, OpenJDK JEP 330 @argfile 우회,
#   SQL /* */ 블록 주석·단일따옴표 문자열·11종 키워드·권한 거부·단어 경계(SELECTOR),
#   GREP_OPTIONS 반전·NO_COLOR ANSI 누출·grep I/O 오류(exit 2) 전파, FREERIDE_TRACK_ROOT 무시,
#   snippets.sh 옵션 값 누락(exit 2)·--export-path/--export-blog-dir 오프라인(exit 1),
#   help.sh 및 전 스크립트 초과 인자(exit 2), reset.sh .DS_Store 무시·실행 비트(0755/0644)·TMPDIR 정규화/검증을
#   책임별 회귀 클래스와 프로퍼티 테스트로 영구 고정한다.
#   참고: 『리팩터링 2판』 Ch.6(함수 추출)·Ch.7(클래스 추출), 『클린 소프트웨어』 (SRP),
#   『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.7·8·11,
#   『실용주의 프로그래머』 Ch.2·4, 『유닛 테스팅 단위 테스트』 Ch.4,
#   Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4,
#   ISTQB CTFL v4.0.1 §4.3, PEP 8, PEP 257, ISO/IEC 25010:2023 Maintainability/Security,
#   POSIX.1-2024 Ch.12.2 / trap EXIT/ZERR (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html),
#   clig.dev (https://clig.dev/), no-color.org (https://no-color.org/),
#   OpenJDK JEP 330 (https://openjdk.org/jeps/330),
#   MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   MITRE CWE-22 (https://cwe.mitre.org/data/definitions/22.html),
#   Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html).
# [동작] 준비: 격리된 임시 작업 공간·TMPDIR·스텁 PATH·환경변수(NO_COLOR/GREP_OPTIONS/FREERIDE_TRACK_ROOT) 생성 →
#   실행: scripts/*.sh 6종을 실제 subprocess로 2회 연속 실행 및 bash -n/shellcheck/git check-ignore 수행 →
#   단언: 종료 코드·출력·파일 바이트/권한 멱등성(f(f(x))==f(x))과 TMPDIR 누수 0건 검증
# [확인] python3 -B -m unittest(stdlib 100회 시드 폴백), pytest+Hypothesis, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과 확인
# [한계] 격리 실행 환경에서 java·tsx·node 런타임 직접 실행 대신 격리 PATH의 스텁 바이너리로 위임 계약을 검증한다.

"""Idempotency, regression, environment-hygiene, and property-based tests for scripts/*.sh."""

from __future__ import annotations

import os
import random
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

from tests.quality_support import (
    REPO_ROOT,
    SCRIPT_NAMES,
    SCRIPTS_DIR,
    ExecutionContext,
    capture_tree_snapshot,
    execute_script,
    resolve_script,
)

try:
    from hypothesis import given, settings, strategies

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


FALLBACK_ITERATIONS = 100
PYTHON_FALLBACK_PROBABILITY = 0.1
SAFE_DIRECTORY_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-()[]가나다라마바사실습과제"
)
KEYWORD_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-.*+?[]()가나다실습"
)
RESERVED_SNIPPET_FLAGS = frozenset(
    {
        "-h",
        "--help",
        "-V",
        "--version",
        "--",
        "--status",
        "--list",
        "--verify",
        "--export",
        "--export-path",
        "--export-blog",
        "--export-blog-dir",
        "--include-unverified",
        "--path",
        "--reviewer",
    }
)


def _run_script(
    script_name: str,
    arguments: list[str],
    working_dir: Path,
    temp_probe_dir: Path,
    extra_bin_dir: Path | None = None,
    extra_environment: dict[str, str] | None = None,
    custom_tmpdir: str | None = None,
) -> subprocess.CompletedProcess[str]:
    context = ExecutionContext(
        working_dir=working_dir,
        temp_probe_dir=temp_probe_dir,
        extra_bin=extra_bin_dir,
        custom_tmpdir=custom_tmpdir,
        extra_environment=extra_environment,
    )
    return execute_script(resolve_script(script_name), arguments, context)


def _make_stub_executable(bin_directory: Path, command_name: str, body: str) -> Path:
    bin_directory.mkdir(parents=True, exist_ok=True)
    stub_path = bin_directory / command_name
    stub_path.write_text(body, encoding="utf-8")
    stub_path.chmod(0o755)
    return stub_path


def _random_directory_name(generator: random.Random) -> str:
    prefixes = ["", " ", "-", "한글 ", "kata "]
    suffixes = ["", " ", " 실습", "_01"]
    core = "".join(
        generator.choice(SAFE_DIRECTORY_ALPHABET) for _ in range(generator.randint(2, 10))
    )
    candidate_name = f"{generator.choice(prefixes)}{core}{generator.choice(suffixes)}"
    candidate_name = candidate_name.replace("/", "_").replace("\x00", "")
    if (
        not candidate_name.strip()
        or candidate_name in {".", "..", ".skeleton"}
        or candidate_name.startswith(".")
    ):
        candidate_name = f"kata {generator.randint(1, 9999)}"
    return candidate_name


def _random_keyword(generator: random.Random, forbidden: set[str] | frozenset[str]) -> str:
    prefixes = ["", "-", "--", "[", "한글-"]
    for _ in range(50):
        core = "".join(
            generator.choice(KEYWORD_ALPHABET) for _ in range(generator.randint(2, 12))
        )
        keyword = f"{generator.choice(prefixes)}{core}".strip("\r\n")
        if keyword and keyword not in forbidden:
            return keyword
    return "fallback-token"


def _dual_property(
    *,
    strategies_factory: Callable[[], dict[str, object]],
    fallback_generator: Callable[[random.Random], dict[str, object]],
    max_examples: int = 25,
    seed: int = 20261211,
) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Run with Hypothesis @given when available, else seeded stdlib loop."""

    def decorator(test_function: Callable[..., None]) -> Callable[..., None]:
        if HAS_HYPOTHESIS:
            strategy_kwargs = strategies_factory()

            @settings(max_examples=max_examples, deadline=None, database=None)
            @given(**strategy_kwargs)
            def wrapped_hypothesis(self: unittest.TestCase, **kwargs: object) -> None:
                test_function(self, **kwargs)

            wrapped_hypothesis.__name__ = test_function.__name__
            return wrapped_hypothesis

        def wrapped_fallback(self: unittest.TestCase) -> None:
            generator = random.Random(seed)
            for iteration in range(FALLBACK_ITERATIONS):
                kwargs = fallback_generator(generator)
                with self.subTest(iteration=iteration):
                    test_function(self, **kwargs)

        wrapped_fallback.__name__ = test_function.__name__
        return wrapped_fallback

    return decorator


def _hypothesis_directory_name() -> object:
    return (
        strategies.text(alphabet=SAFE_DIRECTORY_ALPHABET, min_size=1, max_size=14)
        .filter(lambda text: text not in {".", "..", ".skeleton"})
        .filter(lambda text: not text.startswith(".") and bool(text.strip()))
    )


def _hypothesis_keyword(forbidden: set[str] | frozenset[str]) -> object:
    return strategies.text(alphabet=KEYWORD_ALPHABET, min_size=1, max_size=14).filter(
        lambda text: text not in forbidden
    )


def _corrupt_kata_file(
    destination_file: Path,
    sentinel_file: Path,
    mutation_kind: str,
    corrupt_bytes: bytes,
) -> None:
    if mutation_kind == "overwrite":
        destination_file.write_bytes(corrupt_bytes)
    elif mutation_kind == "readonly":
        destination_file.write_bytes(corrupt_bytes)
        destination_file.chmod(0o444)
    elif mutation_kind == "symlink":
        if destination_file.exists() or destination_file.is_symlink():
            destination_file.unlink()
        os.symlink(str(sentinel_file), destination_file)
    elif mutation_kind == "delete" and (
        destination_file.exists() or destination_file.is_symlink()
    ):
        destination_file.unlink()


class TestScriptsStaticAndMetadata(unittest.TestCase):
    """Static syntax, shellcheck, .gitignore, and opensource symlink contracts."""

    def test_all_scripts_exist_executable_and_pass_bash_n(self) -> None:
        """Verify all six scripts exist, are executable, and pass bash -n syntax checks."""
        for script_name in SCRIPT_NAMES:
            script_path = SCRIPTS_DIR / script_name
            self.assertTrue(script_path.is_file(), f"missing script: {script_path}")
            self.assertTrue(
                os.access(script_path, os.X_OK), f"script not executable: {script_path}"
            )
            syntax_result = subprocess.run(
                ["bash", "-n", str(script_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                syntax_result.returncode,
                0,
                f"bash -n failed for {script_name}: {syntax_result.stderr}",
            )

    def test_all_scripts_pass_shellcheck(self) -> None:
        """Verify all six scripts pass shellcheck with zero findings."""
        shellcheck_cli = Path.home() / "githubs" / "bin" / "shellcheck"
        if not shellcheck_cli.exists():
            discovered = shutil.which("shellcheck")
            if not discovered:
                self.skipTest("shellcheck not found")
            shellcheck_cli = Path(discovered)
        lint_result = subprocess.run(
            [str(shellcheck_cli), *(str(SCRIPTS_DIR / name) for name in SCRIPT_NAMES)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            lint_result.returncode,
            0,
            f"shellcheck reported issues:\n{lint_result.stdout}\n{lint_result.stderr}",
        )

    def test_gitignore_ignores_book_sources(self) -> None:
        """Verify .gitignore ignores .book-sources/ symlinks."""
        gitignore_path = REPO_ROOT / ".gitignore"
        self.assertTrue(gitignore_path.is_file(), ".gitignore missing")
        lines = [
            line.strip()
            for line in gitignore_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(
            any(".book-sources/" in line and not line.startswith("#") for line in lines),
            ".gitignore must ignore .book-sources/",
        )
        with tempfile.TemporaryDirectory() as temp_root:
            repo_dir = Path(temp_root)
            subprocess.run(
                ["git", "init", "-q"],
                cwd=str(repo_dir),
                check=True,
                capture_output=True,
            )
            shutil.copy2(gitignore_path, repo_dir / ".gitignore")
            book_sources_dir = repo_dir / ".book-sources"
            book_sources_dir.mkdir()
            target_dir = repo_dir / "dummy_target"
            target_dir.mkdir()
            os.symlink(str(target_dir), book_sources_dir / "sample-book")
            check_result = subprocess.run(
                ["git", "check-ignore", "-q", ".book-sources/sample-book"],
                cwd=str(repo_dir),
                check=False,
            )
            self.assertEqual(
                check_result.returncode,
                0,
                ".book-sources symlink not ignored by .gitignore",
            )

    def test_opensource_symlinks_resolve_and_exclude_migrated_book_slugs(self) -> None:
        """Verify .opensource symlinks resolve to central mirrors without migrated book slugs."""
        migrated_slugs = {"ostep-code", "tlpi-dist", "Pro-Spring-7"}
        opensource_dir = REPO_ROOT / ".opensource"
        if not opensource_dir.is_dir():
            self.skipTest(".opensource directory not present in this checkout")
        symlinks = sorted(
            (entry for entry in opensource_dir.iterdir() if entry.is_symlink()),
            key=lambda entry: entry.name,
        )
        if not symlinks:
            self.skipTest(".opensource directory contains no linked packages")
        for symlink_entry in symlinks:
            link_target = os.readlink(symlink_entry)
            self.assertNotIn(
                symlink_entry.name,
                migrated_slugs,
                f"migrated book-source slug left in .opensource: {symlink_entry.name}",
            )
            self.assertTrue(
                link_target.startswith("../../.opensource/"),
                f"unexpected .opensource symlink target: {symlink_entry.name} -> {link_target}",
            )
            self.assertTrue(
                symlink_entry.is_dir(),
                f"broken .opensource symlink: {symlink_entry.name} -> {link_target}",
            )


class TestExecutionScriptsRegression(unittest.TestCase):
    """Language dispatch, SQL hygiene, and TMPDIR leak-freedom regressions for run.sh/test.sh."""

    def _verify_run_sh_cpp_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        cpp_ok = workspace / "practice" / "한글 C++ 실습"
        cpp_ok.mkdir(parents=True)
        (cpp_ok / "main.cpp").write_text(
            "#include <cstdio>\n"
            "int main(int argc, char** argv) {\n"
            '  std::printf("CPP:%s\\n", argc > 1 ? argv[1] : "none");\n'
            "  return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        first_run = _run_script("run.sh", [str(cpp_ok), "arg 1"], workspace, temp_probe_dir)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after run.sh cpp ok")
        second_run = _run_script("run.sh", [str(cpp_ok), "arg 1"], workspace, temp_probe_dir)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after 2nd run.sh cpp ok")
        self.assertEqual(first_run.returncode, 0, first_run.stderr)
        self.assertEqual(first_run.stdout, "CPP:arg 1\n")
        self.assertEqual(
            (first_run.returncode, first_run.stdout, first_run.stderr),
            (second_run.returncode, second_run.stdout, second_run.stderr),
        )

        cpp_exit_dir = workspace / "practice" / "-cpp-rc"
        cpp_exit_dir.mkdir(parents=True)
        (cpp_exit_dir / "main.cpp").write_text("int main() { return 19; }\n", encoding="utf-8")
        shortcut_run = _run_script("run.sh", ["--", "-cpp-rc"], workspace, temp_probe_dir)
        direct_run = _run_script("run.sh", [str(cpp_exit_dir / "main.cpp")], workspace, temp_probe_dir)
        self.assertEqual(_run_script("run.sh", ["-cpp-rc"], workspace, temp_probe_dir).returncode, 2)
        self.assertEqual(shortcut_run.returncode, 19)
        self.assertEqual(direct_run.returncode, 19)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after run.sh cpp rc")

        cpp_broken = workspace / "practice" / "cpp broken"
        cpp_broken.mkdir(parents=True)
        (cpp_broken / "main.cpp").write_text("int main( { BROKEN\n", encoding="utf-8")
        compile_error_run = _run_script("run.sh", [str(cpp_broken)], workspace, temp_probe_dir)
        self.assertNotEqual(compile_error_run.returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after run.sh compile error")

    def _verify_run_sh_java_python_sql_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        mock_bin_dir = workspace / "mock_bin"
        _make_stub_executable(
            mock_bin_dir,
            "java",
            "#!/usr/bin/env bash\nprintf 'JAVA:%s|%s\\n' \"$1\" \"${2:-}\"\nexit 0\n",
        )
        java_dir = workspace / "practice" / "자바 실습"
        java_dir.mkdir(parents=True)
        (java_dir / "main.java").write_text("class Main {}\n", encoding="utf-8")
        java_first = _run_script(
            "run.sh", [str(java_dir), "hello"], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
        )
        java_second = _run_script(
            "run.sh", [str(java_dir), "hello"], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
        )
        self.assertEqual(java_first.returncode, 0)
        self.assertEqual(java_first.stdout, java_second.stdout)
        self.assertIn("main.java|hello", java_first.stdout)

        python_dir = workspace / "practice" / "파이썬 실습"
        python_dir.mkdir(parents=True)
        (python_dir / "main.py").write_text(
            "import sys\nprint('PY:' + ','.join(sys.argv[1:]))\n", encoding="utf-8"
        )
        python_first_run = _run_script("run.sh", [str(python_dir), "--help", "-v"], workspace, temp_probe_dir)
        python_second_run = _run_script(
            "run.sh", [str(python_dir / "main.py"), "--help", "-v"], workspace, temp_probe_dir
        )
        self.assertEqual(python_first_run.returncode, 0)
        self.assertEqual(python_first_run.stdout, "PY:--help,-v\n")
        self.assertEqual(python_first_run.stdout, python_second_run.stdout)

        sql_dir = workspace / "practice" / "SQL 실습"
        sql_dir.mkdir(parents=True)
        (sql_dir / "main.sql").write_text("SELECT 42;\n", encoding="utf-8")
        sql_first = _run_script("run.sh", [str(sql_dir)], workspace, temp_probe_dir)
        sql_second = _run_script("run.sh", [str(sql_dir) + "/"], workspace, temp_probe_dir)
        self.assertEqual(sql_first.returncode, 0)
        self.assertEqual(sql_first.stdout, "SELECT 42;\n")
        self.assertEqual(sql_first.stdout, sql_second.stdout)

        empty_dir = workspace / "practice" / "empty_dir"
        empty_dir.mkdir()
        (empty_dir / "README.txt").write_text("not runnable", encoding="utf-8")
        for usage_error_args in ([], [""]):
            usage_run = _run_script("run.sh", usage_error_args, workspace, temp_probe_dir)
            self.assertEqual(usage_run.returncode, 2, f"expected exit 2 for {usage_error_args}")
            self.assertNotEqual(usage_run.stderr.strip(), "")
        for runtime_error_args in (["missing_dir"], [str(empty_dir)], [str(empty_dir / "README.txt")]):
            runtime_run = _run_script("run.sh", runtime_error_args, workspace, temp_probe_dir)
            self.assertEqual(runtime_run.returncode, 1, f"expected exit 1 for {runtime_error_args}")
            self.assertNotEqual(runtime_run.stderr.strip(), "")
        self.assertEqual(_run_script("run.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [])

    def _verify_test_sh_cpp_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        cpp_pass = workspace / "practice" / "한글 C++ 테스트"
        cpp_pass.mkdir(parents=True)
        (cpp_pass / "test.cpp").write_text(
            '#include <cstdio>\nint main() { std::puts("PASS"); return 0; }\n',
            encoding="utf-8",
        )
        first_run = _run_script("test.sh", [str(cpp_pass)], workspace, temp_probe_dir)
        second_run = _run_script("test.sh", [str(cpp_pass) + "/"], workspace, temp_probe_dir)
        self.assertEqual(first_run.returncode, 0, first_run.stderr)
        self.assertEqual(
            (first_run.returncode, first_run.stdout, first_run.stderr),
            (second_run.returncode, second_run.stdout, second_run.stderr),
        )
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after test.sh cpp pass")

        cpp_fail = workspace / "practice" / "cpp fail"
        cpp_fail.mkdir(parents=True)
        (cpp_fail / "test.cpp").write_text("int main() { return 5; }\n", encoding="utf-8")
        fail_run = _run_script("test.sh", [str(cpp_fail)], workspace, temp_probe_dir)
        self.assertEqual(fail_run.returncode, 5)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after test.sh cpp fail")

        cpp_error_dir = workspace / "practice" / "cpp syntax error"
        cpp_error_dir.mkdir(parents=True)
        (cpp_error_dir / "test.cpp").write_text("syntax error ;;;\n", encoding="utf-8")
        compile_error_run = _run_script("test.sh", [str(cpp_error_dir)], workspace, temp_probe_dir)
        self.assertNotEqual(compile_error_run.returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after test.sh compile error")

    def _verify_test_sh_java_sql_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        mock_bin_dir = workspace / "mock_bin"
        _make_stub_executable(
            mock_bin_dir,
            "java",
            "#!/usr/bin/env bash\nprintf 'JTEST:%s\\n' \"$1\"\nexit 0\n",
        )
        java_dir = workspace / "practice" / "자바 테스트"
        java_dir.mkdir(parents=True)
        (java_dir / "test.java").write_text("class Test {}\n", encoding="utf-8")
        java_first = _run_script(
            "test.sh", [str(java_dir)], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
        )
        java_second = _run_script(
            "test.sh", [str(java_dir)], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
        )
        self.assertEqual(java_first.returncode, 0)
        self.assertEqual(java_first.stdout, java_second.stdout)

        sql_ok = workspace / "practice" / "SQL 테스트"
        sql_ok.mkdir(parents=True)
        (sql_ok / "test.sql").write_text("explain select 1;\n", encoding="utf-8")
        sql_first = _run_script("test.sh", [str(sql_ok)], workspace, temp_probe_dir)
        sql_second = _run_script("test.sh", [str(sql_ok) + "/"], workspace, temp_probe_dir)
        self.assertEqual(sql_first.returncode, 0)
        self.assertEqual(sql_first.stdout, sql_second.stdout)
        self.assertNotIn("//test.sql", sql_second.stdout)

        sql_bad = workspace / "practice" / "SQL 실패"
        sql_bad.mkdir(parents=True)
        (sql_bad / "test.sql").write_text("-- SELECT 1; empty comment only\n", encoding="utf-8")
        sql_failed = _run_script("test.sh", [str(sql_bad)], workspace, temp_probe_dir)
        self.assertNotEqual(sql_failed.returncode, 0)
        self.assertNotEqual(sql_failed.stderr.strip(), "")

        for usage_error_args in ([], [""], [str(sql_ok), "extra"]):
            usage_run = _run_script("test.sh", usage_error_args, workspace, temp_probe_dir)
            self.assertEqual(usage_run.returncode, 2, f"expected exit 2 for {usage_error_args}")
            self.assertNotEqual(usage_run.stderr.strip(), "")
        missing_run = _run_script("test.sh", ["missing_xyz"], workspace, temp_probe_dir)
        self.assertEqual(missing_run.returncode, 1, "expected exit 1 for missing target")
        self.assertNotEqual(missing_run.stderr.strip(), "")
        self.assertEqual(_run_script("test.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_run_sh_cpp_java_python_sql_and_zero_temp_leaks(self) -> None:
        """Verify run.sh executes C++, Java, Python, and SQL cleanly with zero TMPDIR leaks."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._verify_run_sh_cpp_cases(workspace, temp_probe_dir)
            self._verify_run_sh_java_python_sql_cases(workspace, temp_probe_dir)

    def test_test_sh_cpp_java_python_sql_and_zero_temp_leaks(self) -> None:
        """Verify test.sh grades C++, Java, and SQL cleanly with zero TMPDIR leaks."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._verify_test_sh_cpp_cases(workspace, temp_probe_dir)
            self._verify_test_sh_java_sql_cases(workspace, temp_probe_dir)

    def test_test_sh_sql_block_comments_and_grep_options_hygiene(self) -> None:
        """Verify test.sh rejects SQL block-comment-only files and ignores GREP_OPTIONS."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()

            block_only = workspace / "practice" / "sql_block_only"
            block_only.mkdir(parents=True)
            (block_only / "test.sql").write_text("/* SELECT 1; */\n", encoding="utf-8")
            block_run = _run_script("test.sh", [str(block_only)], workspace, temp_probe_dir)
            self.assertEqual(block_run.returncode, 1, "block-comment-only SQL must fail")

            multiline_block = workspace / "practice" / "sql_multiline_block"
            multiline_block.mkdir(parents=True)
            (multiline_block / "test.sql").write_text(
                "/*\nCREATE TABLE hidden(id INT);\nSELECT 1;\n*/\n-- INSERT INTO hidden VALUES (1);\n",
                encoding="utf-8",
            )
            multiline_run = _run_script("test.sh", [str(multiline_block)], workspace, temp_probe_dir)
            self.assertEqual(multiline_run.returncode, 1)

            mixed_valid = workspace / "practice" / "sql_mixed_valid"
            mixed_valid.mkdir(parents=True)
            (mixed_valid / "test.sql").write_text("/* header */ SELECT 1;\n", encoding="utf-8")
            self.assertEqual(
                _run_script("test.sh", [str(mixed_valid)], workspace, temp_probe_dir).returncode, 0
            )

            inverted_environment = {"GREP_OPTIONS": "-v"}
            colored_environment = {"NO_COLOR": "1", "GREP_OPTIONS": "--color=always"}
            valid_under_invert = _run_script(
                "test.sh",
                [str(mixed_valid)],
                workspace,
                temp_probe_dir,
                extra_environment=inverted_environment,
            )
            block_under_invert = _run_script(
                "test.sh",
                [str(block_only)],
                workspace,
                temp_probe_dir,
                extra_environment=inverted_environment,
            )
            valid_under_color = _run_script(
                "test.sh",
                [str(mixed_valid)],
                workspace,
                temp_probe_dir,
                extra_environment=colored_environment,
            )
            self.assertEqual(valid_under_invert.returncode, 0, valid_under_invert.stderr)
            self.assertEqual(block_under_invert.returncode, 1)
            self.assertEqual(valid_under_color.returncode, 0)
            self.assertNotIn("\x1b", valid_under_color.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_test_sh_guards_at_argfile_prefix_jep330(self) -> None:
        """Verify run.sh and test.sh prefix leading-@ Java paths to block JEP 330 @argfile."""
        cases = (
            ("run.sh", "@evil.java"),
            ("run.sh", "./@evil.java"),
            ("test.sh", "@evil.java"),
            ("test.sh", "./@evil.java"),
        )
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin_dir = workspace / "mock_bin"
            _make_stub_executable(
                mock_bin_dir,
                "java",
                '#!/usr/bin/env bash\nprintf "JAVA_ARG:%s\\n" "$1"\nexit 0\n',
            )
            (workspace / "@evil.java").write_text("class Evil {}\n", encoding="utf-8")
            for script_name, target_argument in cases:
                run_result = _run_script(
                    script_name,
                    [target_argument],
                    workspace,
                    temp_probe_dir,
                    extra_bin_dir=mock_bin_dir,
                )
                self.assertEqual(run_result.returncode, 0, run_result.stderr)
                self.assertEqual(
                    run_result.stdout,
                    "JAVA_ARG:./@evil.java\n",
                    f"{script_name} failed to guard {target_argument!r}",
                )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_test_sh_sql_word_boundary_rejects_keyword_substrings(self) -> None:
        """Verify test.sh enforces SQL keyword word boundaries against substring identifiers."""
        invalid_payloads = (
            "SELECTOR\n",
            "UNSELECTED\n",
            "MY_SELECT\n",
            "CREATIVE INSERTION UPDATED_AT DROPPED EXPLANATION\n",
            "DELETE_ME ALTERNATIVE\n",
        )
        valid_payloads = (
            "(SELECT 1);\n",
            "EXPLAIN (ANALYZE) VALUES (1);\n",
        )
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            sql_file = workspace / "practice" / "sql_boundary" / "test.sql"
            sql_file.parent.mkdir(parents=True)
            for payload in invalid_payloads:
                sql_file.write_text(payload, encoding="utf-8")
                rejected_run = _run_script("test.sh", [str(sql_file)], workspace, temp_probe_dir)
                self.assertEqual(rejected_run.returncode, 1, f"substring accepted: {payload!r}")
                self.assertNotEqual(rejected_run.stderr.strip(), "")
            for payload in valid_payloads:
                sql_file.write_text(payload, encoding="utf-8")
                accepted_run = _run_script("test.sh", [str(sql_file)], workspace, temp_probe_dir)
                self.assertEqual(accepted_run.returncode, 0, f"valid SQL rejected: {payload!r}")
                self.assertIn("SQL test verified:", accepted_run.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_run_sh_and_test_sh_execute_bash_sh_scripts(self) -> None:
        """Verify run.sh and test.sh execute main.sh and test.sh with exit-code fidelity."""
        track_yaml = (REPO_ROOT / ".doctree-track.yaml").read_text(encoding="utf-8")
        self.assertIn("- bash", track_yaml)
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            shell_kata_dir = workspace / "practice" / "한글 bash 실습"
            shell_kata_dir.mkdir(parents=True)
            (shell_kata_dir / "main.sh").write_text(
                '#!/usr/bin/env bash\nprintf "SH_RUN:%s|%s\\n" "${1:-}" "${2:-}"\n',
                encoding="utf-8",
            )
            (shell_kata_dir / "test.sh").write_text(
                '#!/usr/bin/env bash\nprintf "SH_TEST_OK\\n"\nexit 0\n', encoding="utf-8"
            )
            (shell_kata_dir / "main.sh").chmod(0o644)
            (shell_kata_dir / "test.sh").chmod(0o644)

            run_dir = _run_script("run.sh", [str(shell_kata_dir), "--help", "-v"], workspace, temp_probe_dir)
            run_file = _run_script(
                "run.sh", [str(shell_kata_dir / "main.sh"), "--help", "-v"], workspace, temp_probe_dir
            )
            self.assertEqual(run_dir.returncode, 0, run_dir.stderr)
            self.assertEqual(run_dir.stdout, "SH_RUN:--help|-v\n")
            self.assertEqual(run_dir.stdout, run_file.stdout)

            test_dir = _run_script("test.sh", [str(shell_kata_dir)], workspace, temp_probe_dir)
            test_file = _run_script("test.sh", [str(shell_kata_dir / "test.sh")], workspace, temp_probe_dir)
            self.assertEqual(test_dir.returncode, 0, test_dir.stderr)
            self.assertEqual(test_dir.stdout, "SH_TEST_OK\n")
            self.assertEqual(test_dir.stdout, test_file.stdout)

            fail_dir = workspace / "practice" / "bash_fail"
            fail_dir.mkdir(parents=True)
            (fail_dir / "main.sh").write_text("exit 17\n", encoding="utf-8")
            (fail_dir / "test.sh").write_text("exit 9\n", encoding="utf-8")
            self.assertEqual(_run_script("run.sh", [str(fail_dir)], workspace, temp_probe_dir).returncode, 17)
            self.assertEqual(_run_script("test.sh", [str(fail_dir)], workspace, temp_probe_dir).returncode, 9)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_run_sh_and_test_sh_dispatch_typescript_javascript_and_c_variants(self) -> None:
        """Verify run.sh and test.sh dispatch .ts, .js, .cc, and .cxx entrypoints."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin_dir = workspace / "mock_bin"
            _make_stub_executable(
                mock_bin_dir,
                "tsx",
                '#!/usr/bin/env bash\nprintf "TSX:%s|%s\\n" "$1" "${2:-}"\n',
            )
            _make_stub_executable(
                mock_bin_dir,
                "node",
                '#!/usr/bin/env bash\nprintf "NODE:%s\\n" "$*"\n',
            )

            ts_kata = workspace / "practice" / "ts_kata"
            ts_kata.mkdir(parents=True)
            (ts_kata / "main.ts").write_text("console.log('ts');\n", encoding="utf-8")
            (ts_kata / "test.ts").write_text("console.log('ts test');\n", encoding="utf-8")
            ts_run = _run_script(
                "run.sh", [str(ts_kata), "payload"], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
            )
            ts_test = _run_script(
                "test.sh", [str(ts_kata)], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
            )
            self.assertEqual(ts_run.returncode, 0, ts_run.stderr)
            self.assertIn("main.ts|payload", ts_run.stdout)
            self.assertEqual(ts_test.returncode, 0, ts_test.stderr)
            self.assertIn("test.ts|", ts_test.stdout)

            js_kata = workspace / "practice" / "js_kata"
            js_kata.mkdir(parents=True)
            (js_kata / "main.js").write_text("console.log('js');\n", encoding="utf-8")
            (js_kata / "test.js").write_text("console.log('js test');\n", encoding="utf-8")
            js_run = _run_script(
                "run.sh", [str(js_kata), "arg1"], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
            )
            js_test = _run_script(
                "test.sh", [str(js_kata)], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
            )
            self.assertEqual(js_run.returncode, 0, js_run.stderr)
            self.assertIn("main.js arg1", js_run.stdout)
            self.assertEqual(js_test.returncode, 0, js_test.stderr)
            self.assertIn("test.js", js_test.stdout)

            for extension in ("cc", "cxx"):
                variant_dir = workspace / "practice" / f"cpp_{extension}"
                variant_dir.mkdir(parents=True)
                (variant_dir / f"main.{extension}").write_text(
                    f'#include <cstdio>\nint main(){{std::puts("RUN_{extension}");return 0;}}\n',
                    encoding="utf-8",
                )
                (variant_dir / f"test.{extension}").write_text(
                    f'#include <cstdio>\nint main(){{std::puts("TEST_{extension}");return 0;}}\n',
                    encoding="utf-8",
                )
                run_variant = _run_script("run.sh", [str(variant_dir)], workspace, temp_probe_dir)
                test_variant = _run_script("test.sh", [str(variant_dir)], workspace, temp_probe_dir)
                self.assertEqual((run_variant.returncode, run_variant.stdout), (0, f"RUN_{extension}\n"))
                self.assertEqual((test_variant.returncode, test_variant.stdout), (0, f"TEST_{extension}\n"))
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_run_sh_and_test_sh_tmpdir_validation_and_relative_normalization(self) -> None:
        """Verify run.sh and test.sh reject missing TMPDIR and normalize relative TMPDIR paths."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            relative_temp_dir = workspace / "rel_native_tmp"
            relative_temp_dir.mkdir()
            kata_dir = workspace / "practice" / "cpp_tmpdir"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.cpp").write_text(
                '#include <cstdio>\nint main(){std::puts("TMP_RUN");return 0;}\n',
                encoding="utf-8",
            )
            (kata_dir / "test.cpp").write_text(
                '#include <cstdio>\nint main(){std::puts("TMP_TEST");return 0;}\n',
                encoding="utf-8",
            )
            missing_tmpdir = str(workspace / "does_not_exist_tmpdir")
            for script_name, expected_stdout in (("run.sh", "TMP_RUN\n"), ("test.sh", "TMP_TEST\n")):
                missing_run = _run_script(
                    script_name,
                    [str(kata_dir)],
                    workspace,
                    temp_probe_dir,
                    custom_tmpdir=missing_tmpdir,
                )
                self.assertEqual(missing_run.returncode, 1, f"{script_name} accepted missing TMPDIR")
                self.assertIn("임시 디렉터리 오류", missing_run.stderr)

                for relative_spec in ("rel_native_tmp", "./rel_native_tmp/"):
                    rel_run = _run_script(
                        script_name,
                        [str(kata_dir)],
                        workspace,
                        temp_probe_dir,
                        custom_tmpdir=relative_spec,
                    )
                    self.assertEqual(rel_run.returncode, 0, rel_run.stderr)
                    self.assertEqual(rel_run.stdout, expected_stdout)
                    self.assertEqual(os.listdir(relative_temp_dir), [])
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_test_sh_sql_quotes_all_keywords_and_unreadable_file(self) -> None:
        """Verify test.sh handles SQL single quotes, all 11 keywords individually, and unreadable files."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            sql_file = workspace / "practice" / "sql_deep" / "test.sql"
            sql_file.parent.mkdir(parents=True)
            self._assert_sql_single_quote_cases(sql_file, workspace, temp_probe_dir)
            self._assert_sql_all_eleven_keywords(sql_file, workspace, temp_probe_dir)
            self._assert_sql_unreadable_rejected(sql_file, workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_sql_single_quote_cases(
        self, sql_file: Path, workspace: Path, temp_probe_dir: Path
    ) -> None:
        valid_quoted_payloads = (
            "SET msg = '--'; SELECT 1;\n",
            "SET msg = '/* not a block comment';\nSELECT 1;\n",
            "SET msg = 'it''s /* still a string';\nSELECT 1;\n",
        )
        for payload in valid_quoted_payloads:
            sql_file.write_text(payload, encoding="utf-8")
            result = _run_script("test.sh", [str(sql_file)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 0, f"quoted SQL rejected: {payload!r}: {result.stderr}")

        invalid_after_quote_payloads = (
            "SET msg = 'closed';\n/* SELECT 1; */\n",
            "SET msg = 'closed'; -- SELECT 1;\n",
        )
        for payload in invalid_after_quote_payloads:
            sql_file.write_text(payload, encoding="utf-8")
            result = _run_script("test.sh", [str(sql_file)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 1, f"comment after quote accepted: {payload!r}")

    def _assert_sql_all_eleven_keywords(
        self, sql_file: Path, workspace: Path, temp_probe_dir: Path
    ) -> None:
        isolated_keyword_queries = (
            "select 1;\n",
            "with cte as (1);\n",
            "create table items(id int);\n",
            "insert into items default;\n",
            "update items set count = 1;\n",
            "delete from items;\n",
            "alter table items add col int;\n",
            "drop table items;\n",
            "explain 1;\n",
            "pragma foreign_keys = on;\n",
            "values (1);\n",
        )
        for query in isolated_keyword_queries:
            sql_file.write_text(query, encoding="utf-8")
            result = _run_script("test.sh", [str(sql_file)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 0, f"SQL keyword rejected: {query!r}: {result.stderr}")

    def _assert_sql_unreadable_rejected(
        self, sql_file: Path, workspace: Path, temp_probe_dir: Path
    ) -> None:
        sql_file.write_text("SELECT 1;\n", encoding="utf-8")
        sql_file.chmod(0o000)
        try:
            result = _run_script("test.sh", [str(sql_file)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 1)
            self.assertIn("권한 오류", result.stderr)
            self.assertNotIn("SQL test verified", result.stdout)
        finally:
            sql_file.chmod(0o644)


class TestSearchAndHelpRegression(unittest.TestCase):
    """CLI contracts, NO_COLOR/GREP_OPTIONS hygiene, and FREERIDE_TRACK_ROOT for help/locate/snippets."""

    def test_help_sh_idempotency_and_flags(self) -> None:
        """Verify help.sh outputs deterministic help text for default, -h, and --help."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            for arguments in ([], ["-h"], ["--help"]):
                first_run = _run_script("help.sh", arguments, workspace, temp_probe_dir)
                second_run = _run_script("help.sh", arguments, workspace, temp_probe_dir)
                self.assertEqual(first_run.returncode, 0)
                self.assertEqual(first_run.returncode, second_run.returncode)
                self.assertEqual(first_run.stdout, second_run.stdout)
                self.assertEqual(first_run.stderr, "")
                self.assertEqual(second_run.stderr, "")
                self.assertIn("./scripts/run.sh", first_run.stdout)
                self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_locate_sh_missing_dirs_and_edge_cases(self) -> None:
        """Verify locate.sh handles missing directories, literal -- queries, and bad flags."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()

            empty_run = _run_script("locate.sh", ["--tree"], workspace, temp_probe_dir)
            self.assertEqual(empty_run.returncode, 0)
            self.assertEqual(empty_run.stdout, "")

            kata_dir = workspace / "practice" / "도서 1" / "01 장"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.py").write_text("print('hello -flag [item] fooXbar')\n", encoding="utf-8")

            first_run = _run_script("locate.sh", [], workspace, temp_probe_dir)
            second_run = _run_script("locate.sh", ["--tree"], workspace, temp_probe_dir)
            empty_string_run = _run_script("locate.sh", [""], workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, 0)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertEqual(first_run.stdout, empty_string_run.stdout)
            self.assertIn("practice/도서 1/01 장/main.py", first_run.stdout)

            literal_dot_run = _run_script("locate.sh", ["foo.bar"], workspace, temp_probe_dir)
            self.assertEqual(literal_dot_run.returncode, 0)
            self.assertEqual(literal_dot_run.stdout, "")

            dash_first = _run_script("locate.sh", ["--", "-flag"], workspace, temp_probe_dir)
            dash_second = _run_script("locate.sh", ["--", "-flag"], workspace, temp_probe_dir)
            self.assertEqual(dash_first.returncode, 0)
            self.assertEqual(dash_first.stdout, dash_second.stdout)
            self.assertIn("-flag", dash_first.stdout)
            self.assertEqual(_run_script("locate.sh", ["-flag"], workspace, temp_probe_dir).returncode, 2)
            self.assertEqual(
                _run_script("locate.sh", ["--unknown-flag"], workspace, temp_probe_dir).returncode, 2
            )
            self.assertEqual(_run_script("locate.sh", ["--", ""], workspace, temp_probe_dir).returncode, 2)
            self.assertEqual(_run_script("locate.sh", ["a", "b"], workspace, temp_probe_dir).returncode, 2)
            self.assertEqual(_run_script("locate.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_snippets_sh_fallback_export_flags_and_doctree_delegation(self) -> None:
        """Verify snippets.sh offline flags exit 1 and online calls delegate with FREERIDE_TRACK_ROOT."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()

            self.assertEqual(_run_script("snippets.sh", [], workspace, temp_probe_dir).returncode, 0)

            practice_dir = workspace / "practice" / "한글 책"
            practice_dir.mkdir(parents=True)
            (practice_dir / "main.py").write_text("# @snippet demo_func\n", encoding="utf-8")

            first_run = _run_script("snippets.sh", [], workspace, temp_probe_dir)
            second_run = _run_script("snippets.sh", [""], workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, 0)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertIn("demo_func", first_run.stdout)

            self._assert_snippets_offline_flags(workspace, temp_probe_dir)
            self._assert_snippets_mock_delegation(workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_snippets_offline_flags(self, workspace: Path, temp_probe_dir: Path) -> None:
        for doctree_only_arguments in (
            ["--list"],
            ["--status"],
            ["--verify", "sym"],
            ["--export"],
            ["--export-path", "/tmp/x.md"],
            ["--export-blog"],
            ["--export-blog-dir", "/tmp/blog"],
            ["--include-unverified"],
            ["--path", "."],
            ["--reviewer", "alice"],
        ):
            failed_run = _run_script("snippets.sh", doctree_only_arguments, workspace, temp_probe_dir)
            self.assertEqual(
                failed_run.returncode, 1, f"expected exit 1 offline for {doctree_only_arguments}"
            )
            self.assertNotEqual(failed_run.stderr.strip(), "")

        for usage_error_arguments in (["--"], ["--", ""], ["a", "b"], ["-flag"], ["--unknown-flag"]):
            usage_run = _run_script("snippets.sh", usage_error_arguments, workspace, temp_probe_dir)
            self.assertEqual(usage_run.returncode, 2, f"expected exit 2 for {usage_error_arguments}")
            self.assertNotEqual(usage_run.stderr.strip(), "")

        self.assertEqual(_run_script("snippets.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)

    def _assert_snippets_mock_delegation(self, workspace: Path, temp_probe_dir: Path) -> None:
        mock_bin_dir = workspace / "mock_bin"
        _make_stub_executable(
            mock_bin_dir,
            "doctree",
            "#!/usr/bin/env bash\nprintf 'MOCK:%s\\n' \"$*\"\nexit 7\n",
        )
        delegated_first = _run_script(
            "snippets.sh", ["--verify", "my_sym"], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
        )
        delegated_second = _run_script(
            "snippets.sh", ["--verify", "my_sym"], workspace, temp_probe_dir, extra_bin_dir=mock_bin_dir
        )
        self.assertEqual(delegated_first.returncode, 7)
        self.assertEqual(delegated_first.stdout, "MOCK:snippet --verify my_sym\n")
        self.assertEqual(delegated_first.stdout, delegated_second.stdout)

        custom_track_root = str(workspace / "custom_track")
        delegated_with_root = _run_script(
            "snippets.sh",
            ["--status"],
            workspace,
            temp_probe_dir,
            extra_bin_dir=mock_bin_dir,
            extra_environment={"FREERIDE_TRACK_ROOT": custom_track_root},
        )
        self.assertEqual(delegated_with_root.returncode, 7)
        self.assertEqual(
            delegated_with_root.stdout, f"MOCK:snippet --path={custom_track_root} --status\n"
        )

        delegated_explicit_path = _run_script(
            "snippets.sh",
            ["--path", "/explicit/path", "--status"],
            workspace,
            temp_probe_dir,
            extra_bin_dir=mock_bin_dir,
            extra_environment={"FREERIDE_TRACK_ROOT": custom_track_root},
        )
        self.assertEqual(
            delegated_explicit_path.stdout, "MOCK:snippet --path /explicit/path --status\n"
        )

    def test_locate_and_snippets_no_color_grep_options_and_track_root(self) -> None:
        """Verify locate.sh and snippets.sh honor NO_COLOR, unset GREP_OPTIONS, and FREERIDE_TRACK_ROOT."""
        with tempfile.TemporaryDirectory() as temp_root:
            root_dir = Path(temp_root)
            workspace = root_dir / "cwd_workspace"
            other_track = root_dir / "other_track"
            temp_probe_dir = root_dir / "tmp_probe"
            workspace.mkdir()
            temp_probe_dir.mkdir()
            (workspace / "practice" / "local").mkdir(parents=True)
            (workspace / "practice" / "local" / "item.txt").write_text(
                "MATCH_ME\nOTHER_LINE\n", encoding="utf-8"
            )
            (other_track / "practice" / "remote").mkdir(parents=True)
            (other_track / "practice" / "remote" / "item.txt").write_text(
                "TRACK_ROOT_TOKEN\n", encoding="utf-8"
            )
            (other_track / "tips").mkdir(parents=True)
            (other_track / "tips" / "note.md").write_text(
                "@snippet TRACK_ROOT_TIP\n", encoding="utf-8"
            )
            self._assert_search_environment_hygiene(workspace, other_track, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_search_environment_hygiene(
        self, workspace: Path, other_track: Path, temp_probe_dir: Path
    ) -> None:
        color_environment = {"NO_COLOR": "1", "GREP_OPTIONS": "--color=always"}
        invert_environment = {"GREP_OPTIONS": "-v"}
        track_root_environment = {"FREERIDE_TRACK_ROOT": str(other_track)}

        for script_name in ("locate.sh", "snippets.sh"):
            color_run = _run_script(
                script_name, ["MATCH_ME"], workspace, temp_probe_dir, extra_environment=color_environment
            )
            self.assertEqual(color_run.returncode, 0, color_run.stderr)
            self.assertIn("MATCH_ME", color_run.stdout)
            self.assertNotIn("\x1b", color_run.stdout)

            invert_run = _run_script(
                script_name, ["MATCH_ME"], workspace, temp_probe_dir, extra_environment=invert_environment
            )
            self.assertEqual(invert_run.returncode, 0, invert_run.stderr)
            self.assertIn("MATCH_ME", invert_run.stdout)
            self.assertNotIn("OTHER_LINE", invert_run.stdout)

            track_run = _run_script(
                script_name,
                ["TRACK_ROOT_TOKEN"],
                workspace,
                temp_probe_dir,
                extra_environment=track_root_environment,
            )
            self.assertEqual(track_run.returncode, 0, track_run.stderr)
            self.assertIn("TRACK_ROOT_TOKEN", track_run.stdout)

        tips_run = _run_script(
            "snippets.sh",
            ["TRACK_ROOT_TIP"],
            workspace,
            temp_probe_dir,
            extra_environment=track_root_environment,
        )
        self.assertEqual(tips_run.returncode, 0, tips_run.stderr)
        self.assertIn("TRACK_ROOT_TIP", tips_run.stdout)

    def test_all_scripts_version_two_zero_and_unknown_flag_exit_two(self) -> None:
        """Verify all six scripts report version 2.0.0 and exit 2 on unknown flags."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin_dir = workspace / "mock_bin"
            _make_stub_executable(
                mock_bin_dir,
                "doctree",
                "#!/usr/bin/env bash\nprintf 'SHOULD_NOT_DELEGATE\\n' >&2\nexit 99\n",
            )
            for script_name in SCRIPT_NAMES:
                extra_bin_dir = mock_bin_dir if script_name == "snippets.sh" else None
                for version_flag in ("-V", "--version"):
                    first_run = _run_script(
                        script_name,
                        [version_flag],
                        workspace,
                        temp_probe_dir,
                        extra_bin_dir=extra_bin_dir,
                    )
                    second_run = _run_script(
                        script_name,
                        [version_flag],
                        workspace,
                        temp_probe_dir,
                        extra_bin_dir=extra_bin_dir,
                    )
                    self.assertEqual(first_run.returncode, 0, f"{script_name} {version_flag}")
                    self.assertEqual(first_run.stdout, f"{script_name} 2.0.0\n")
                    self.assertEqual(first_run.stderr, "")
                    self.assertEqual(first_run.stdout, second_run.stdout)
                for bad_flag in ("--unknown-flag", "-z"):
                    bad_run = _run_script(script_name, [bad_flag], workspace, temp_probe_dir)
                    self.assertEqual(bad_run.returncode, 2, f"{script_name} {bad_flag}")
                    self.assertNotEqual(bad_run.stderr.strip(), "")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_locate_and_snippets_propagate_grep_io_error_exit_two(self) -> None:
        """Verify locate.sh and snippets.sh propagate grep I/O errors (exit 2) while no-match exits 0."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            practice_dir = workspace / "practice"
            practice_dir.mkdir()
            (practice_dir / "clean.txt").write_text("hello world\n", encoding="utf-8")

            for script_name in ("locate.sh", "snippets.sh"):
                no_match = _run_script(script_name, ["no_such_token"], workspace, temp_probe_dir)
                self.assertEqual(no_match.returncode, 0, no_match.stderr)
                self.assertEqual(no_match.stdout, "")

            locked_file = practice_dir / "unreadable.txt"
            locked_file.write_text("secret_needle\n", encoding="utf-8")
            locked_file.chmod(0o000)
            try:
                for script_name in ("locate.sh", "snippets.sh"):
                    io_err = _run_script(script_name, ["secret_needle"], workspace, temp_probe_dir)
                    self.assertEqual(
                        io_err.returncode, 2, f"{script_name} failed to propagate grep exit 2"
                    )
                    self.assertNotEqual(io_err.stderr.strip(), "")
            finally:
                locked_file.chmod(0o644)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_snippets_sh_rejects_missing_option_values_exit_two(self) -> None:
        """Verify snippets.sh rejects value-requiring options without values with exit 2."""
        value_options = ("--verify", "--reviewer", "--path", "--export-path", "--export-blog-dir")
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin_dir = workspace / "mock_bin"
            _make_stub_executable(
                mock_bin_dir,
                "doctree",
                "#!/usr/bin/env bash\nprintf 'SHOULD_NOT_RUN\\n' >&2\nexit 99\n",
            )
            for option_flag in value_options:
                for bin_dir in (None, mock_bin_dir):
                    result = _run_script(
                        "snippets.sh",
                        [option_flag],
                        workspace,
                        temp_probe_dir,
                        extra_bin_dir=bin_dir,
                    )
                    self.assertEqual(
                        result.returncode,
                        2,
                        f"expected exit 2 for missing value on {option_flag} (bin={bin_dir})",
                    )
                    self.assertIn("값이 필요합니다", result.stderr)
                    self.assertNotIn("SHOULD_NOT_RUN", result.stderr)

            dash_value_run = _run_script(
                "snippets.sh",
                ["--verify", "-dash-symbol"],
                workspace,
                temp_probe_dir,
                extra_bin_dir=mock_bin_dir,
            )
            self.assertEqual(dash_value_run.returncode, 99)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_help_sh_and_all_scripts_reject_extra_args_exit_two(self) -> None:
        """Verify help.sh and all scripts reject extra trailing arguments on flags with exit 2."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            help_extra_cases = (
                ["-h", "extra"],
                ["--help", "extra"],
                ["-V", "extra"],
                ["--version", "extra"],
                ["foo", "bar"],
            )
            for arguments in help_extra_cases:
                result = _run_script("help.sh", arguments, workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 2, f"help.sh accepted {arguments}")
                self.assertEqual(result.stdout, "")
                self.assertNotEqual(result.stderr.strip(), "")

            for script_name in SCRIPT_NAMES:
                for flag_args in (["-h", "extra"], ["--help", "extra"], ["-V", "extra"], ["--version", "extra"]):
                    result = _run_script(script_name, flag_args, workspace, temp_probe_dir)
                    self.assertEqual(result.returncode, 2, f"{script_name} accepted {flag_args}")
                    self.assertEqual(result.stdout, "")
                    self.assertNotEqual(result.stderr.strip(), "")
            self.assertEqual(os.listdir(temp_probe_dir), [])


class TestResetScriptRegression(unittest.TestCase):
    """Idempotency, special path safety, and CWE-59 workspace confinement for reset.sh."""

    def _prepare_special_reset_workspace(
        self, workspace: Path, special_names: list[str]
    ) -> None:
        for index, name in enumerate(special_names):
            kata_dir = workspace / "practice" / name
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            original_bytes = f"# clean {index}\nprint({index})\n".encode()
            (skeleton_dir / "main.py").write_bytes(original_bytes)
            (skeleton_dir / "test.sql").write_bytes(b"SELECT 1;\n")
            (kata_dir / "main.py").write_bytes(b"BROKEN")
            (kata_dir / "main.py").chmod(0o444)
            outside_file = workspace / f"outside_{index}.txt"
            outside_file.write_text("DO NOT OVERWRITE", encoding="utf-8")
            os.symlink(str(outside_file), kata_dir / "test.sql")

    def test_reset_sh_special_paths_symlinks_and_errors(self) -> None:
        """Verify reset.sh handles spaces, leading dashes, Unicode, newlines, and collisions."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            special_names = [
                " leading space ",
                "-dash-kata",
                "한글 공백 (실습) [1]",
                "line1\nline2",
            ]
            self._prepare_special_reset_workspace(workspace, special_names)

            first_run = _run_script("reset.sh", ["practice/"], workspace, temp_probe_dir)
            first_snapshot = capture_tree_snapshot(workspace / "practice")
            second_run = _run_script("reset.sh", ["practice"], workspace, temp_probe_dir)
            second_snapshot = capture_tree_snapshot(workspace / "practice")

            self.assertEqual(first_run.returncode, 0, first_run.stderr)
            self.assertEqual(second_run.returncode, 0, second_run.stderr)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertEqual(first_snapshot, second_snapshot)

            for index, name in enumerate(special_names):
                kata_dir = workspace / "practice" / name
                self.assertEqual(
                    (kata_dir / "main.py").read_bytes(),
                    f"# clean {index}\nprint({index})\n".encode(),
                )
                self.assertEqual(stat.S_IMODE((kata_dir / "main.py").stat().st_mode), 0o644)
                self.assertFalse((kata_dir / "test.sql").is_symlink())
                self.assertEqual((kata_dir / "test.sql").read_bytes(), b"SELECT 1;\n")
                self.assertEqual(
                    (workspace / f"outside_{index}.txt").read_text(), "DO NOT OVERWRITE"
                )

            dash_result = _run_script("reset.sh", ["--", "-dash-kata"], workspace, temp_probe_dir)
            self.assertEqual(dash_result.returncode, 0, dash_result.stderr)
            self.assertEqual(_run_script("reset.sh", ["-dash-kata"], workspace, temp_probe_dir).returncode, 2)

            collision_kata = workspace / "practice" / "dir_collision"
            (collision_kata / ".skeleton").mkdir(parents=True)
            (collision_kata / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
            (collision_kata / "main.py").mkdir()
            collision_run = _run_script("reset.sh", [str(collision_kata)], workspace, temp_probe_dir)
            self.assertNotEqual(collision_run.returncode, 0)
            self.assertTrue((collision_kata / "main.py").is_dir())

            for usage_error_args in ([], [""], ["practice", "extra"]):
                usage_run = _run_script("reset.sh", usage_error_args, workspace, temp_probe_dir)
                self.assertEqual(usage_run.returncode, 2, f"expected exit 2 for {usage_error_args}")
                self.assertNotEqual(usage_run.stderr.strip(), "")
            missing_run = _run_script("reset.sh", ["nonexistent_xyz"], workspace, temp_probe_dir)
            self.assertEqual(missing_run.returncode, 1, "expected exit 1 for nonexistent target")
            self.assertNotEqual(missing_run.stderr.strip(), "")
            self.assertEqual(_run_script("reset.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_ignores_ds_store_and_preserves_exec_bit(self) -> None:
        """Verify reset.sh skips .DS_Store files and restores 0755 vs 0644 permissions accurately."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "perm_ds_kata"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            (skeleton_dir / "main.py").write_text("print('ok')\n", encoding="utf-8")
            (skeleton_dir / "main.py").chmod(0o444)
            (skeleton_dir / "helper.sh").write_text("#!/usr/bin/env bash\necho hi\n", encoding="utf-8")
            (skeleton_dir / "helper.sh").chmod(0o755)
            ds_store_file = skeleton_dir / ".DS_Store"
            ds_store_file.write_bytes(b"\x00\x00\x00\x01Bud1")

            (kata_dir / "main.py").write_text("dirty\n", encoding="utf-8")
            (kata_dir / "main.py").chmod(0o755)
            (kata_dir / "helper.sh").write_text("dirty\n", encoding="utf-8")
            (kata_dir / "helper.sh").chmod(0o644)

            first_run = _run_script("reset.sh", [str(kata_dir)], workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, 0, first_run.stderr)
            self.assertFalse((kata_dir / ".DS_Store").exists(), ".DS_Store must not be restored")
            self.assertEqual(stat.S_IMODE((kata_dir / "helper.sh").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((kata_dir / "main.py").stat().st_mode), 0o644)

            ds_store_file.chmod(0o000)
            try:
                second_run = _run_script("reset.sh", [str(kata_dir)], workspace, temp_probe_dir)
                self.assertEqual(second_run.returncode, 0, second_run.stderr)
                self.assertFalse((kata_dir / ".DS_Store").exists())
            finally:
                ds_store_file.chmod(0o644)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_tmpdir_validation_and_relative_normalization(self) -> None:
        """Verify reset.sh rejects nonexistent TMPDIR and handles relative and trailing-slash TMPDIR."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            relative_temp_dir = workspace / "rel_reset_tmp"
            relative_temp_dir.mkdir()
            kata_dir = workspace / "practice" / "tmpdir_kata"
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "main.py").write_text("clean\n", encoding="utf-8")

            missing_run = _run_script(
                "reset.sh",
                [str(kata_dir)],
                workspace,
                temp_probe_dir,
                custom_tmpdir=str(workspace / "missing_tmpdir"),
            )
            self.assertEqual(missing_run.returncode, 1)
            self.assertIn("임시 디렉터리 오류", missing_run.stderr)

            for tmpdir_spec in ("rel_reset_tmp", "./rel_reset_tmp/", f"{temp_probe_dir}///"):
                ok_run = _run_script(
                    "reset.sh",
                    [str(kata_dir)],
                    workspace,
                    temp_probe_dir,
                    custom_tmpdir=tmpdir_spec,
                )
                self.assertEqual(ok_run.returncode, 0, ok_run.stderr)
                self.assertEqual((kata_dir / "main.py").read_text(encoding="utf-8"), "clean\n")
                self.assertEqual(os.listdir(relative_temp_dir), [])
                self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_rejects_symlink_target_path_traversal_cwe59(self) -> None:
        """Verify reset.sh rejects symlinked and dangling kata targets with exit 1."""
        with tempfile.TemporaryDirectory() as temp_root:
            parent_root = Path(temp_root)
            workspace = parent_root / "workspace"
            temp_probe_dir = parent_root / "tmp_probe"
            temp_probe_dir.mkdir()
            outside_dir = parent_root / "outside_target"
            (outside_dir / ".skeleton").mkdir(parents=True)
            (outside_dir / ".skeleton" / "main.py").write_text("OVERWRITTEN\n", encoding="utf-8")
            (outside_dir / "main.py").write_text("EXTERNAL_KEEP\n", encoding="utf-8")
            (outside_dir / "sub" / ".skeleton").mkdir(parents=True)
            (outside_dir / "sub" / ".skeleton" / "main.py").write_text("SUB_OVER\n", encoding="utf-8")
            (outside_dir / "sub" / "main.py").write_text("SUB_KEEP\n", encoding="utf-8")
            practice_dir = workspace / "practice"
            practice_dir.mkdir(parents=True)
            real_kata = practice_dir / "real_internal_kata"
            (real_kata / ".skeleton").mkdir(parents=True)
            (real_kata / ".skeleton" / "main.py").write_text("INTERNAL_OVER\n", encoding="utf-8")
            (real_kata / "main.py").write_text("INTERNAL_KEEP\n", encoding="utf-8")
            os.symlink(str(outside_dir), practice_dir / "evil_kata")
            os.symlink(str(outside_dir), practice_dir / "-dash-evil")
            os.symlink(str(parent_root / "missing_target"), practice_dir / "dangling")
            os.symlink(str(practice_dir), workspace / "internal_link_container")
            os.symlink(str(real_kata), practice_dir / "internal_kata_link")

            attack_invocations = (
                ["practice/evil_kata"],
                ["practice/evil_kata/"],
                ["practice/evil_kata/."],
                ["evil_kata"],
                ["practice/evil_kata/sub"],
                ["--", "-dash-evil"],
                [str(practice_dir / "evil_kata")],
                ["practice/dangling"],
                ["internal_link_container"],
                ["practice/internal_kata_link"],
            )
            for arguments in attack_invocations:
                attack_run = _run_script("reset.sh", arguments, workspace, temp_probe_dir)
                self.assertEqual(attack_run.returncode, 1, f"symlink allowed: {arguments}")
                self.assertNotEqual(attack_run.stderr.strip(), "")
            self.assertEqual((outside_dir / "main.py").read_text(encoding="utf-8"), "EXTERNAL_KEEP\n")
            self.assertEqual(
                (outside_dir / "sub" / "main.py").read_text(encoding="utf-8"), "SUB_KEEP\n"
            )
            self.assertEqual((real_kata / "main.py").read_text(encoding="utf-8"), "INTERNAL_KEEP\n")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_blocks_absolute_symlink_and_dotdot_workspace_escape_cwe59(self) -> None:
        """Verify reset.sh blocks absolute symlink and dotdot escapes outside workspace root."""
        with tempfile.TemporaryDirectory() as temp_root:
            parent_root = Path(temp_root)
            workspace = parent_root / "workspace"
            temp_probe_dir = parent_root / "tmp_probe"
            temp_probe_dir.mkdir()
            outside_absolute_dir, outside_dotdot = self._seed_workspace_escape_fixture(
                parent_root, workspace
            )
            valid_kata = workspace / "practice" / "book" / "valid_kata"
            attack_paths = (
                str(workspace / "practice" / "escape_dir" / "kata"),
                "practice/escape_dir/kata",
                "escape_dir/kata",
                "../outside_dotdot/kata",
                "practice/../../outside_dotdot/kata",
                f"{workspace}/../outside_dotdot/kata",
                str(outside_dotdot / "kata"),
                "practice/escape_dir/..",
                "..",
            )
            for attack_argument in attack_paths:
                result = _run_script("reset.sh", [attack_argument], workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 1, f"escape allowed: {attack_argument!r}")
                self.assertNotEqual(result.stderr.strip(), "")
            self.assertEqual(
                (outside_absolute_dir / "kata" / "victim.txt").read_text(encoding="utf-8"),
                "SAFE_ABS\n",
            )
            self.assertEqual(
                (outside_dotdot / "kata" / "victim.txt").read_text(encoding="utf-8"),
                "SAFE_DOTDOT\n",
            )
            for valid_argument in (
                str(valid_kata),
                "practice/book/../book/valid_kata",
                f"{workspace}/practice/./book/valid_kata",
            ):
                ok_run = _run_script("reset.sh", [valid_argument], workspace, temp_probe_dir)
                self.assertEqual(
                    ok_run.returncode, 0, f"valid rejected {valid_argument!r}: {ok_run.stderr}"
                )
            self.assertEqual((valid_kata / "main.py").read_text(encoding="utf-8"), "CLEAN\n")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_blocks_sibling_prefix_workspace_escape_cwe22(self) -> None:
        """Verify reset.sh blocks sibling-prefix path traversal outside workspace root (CWE-22)."""
        with tempfile.TemporaryDirectory() as temp_root:
            parent_root = Path(temp_root)
            workspace = parent_root / "workspace"
            (workspace / "practice").mkdir(parents=True)
            temp_probe_dir = parent_root / "tmp_probe"
            temp_probe_dir.mkdir()
            sibling_workspace = parent_root / "workspace_sibling"
            (sibling_workspace / "kata" / ".skeleton").mkdir(parents=True)
            (sibling_workspace / "kata" / ".skeleton" / "victim.txt").write_text(
                "OVERWRITTEN_SIBLING\n", encoding="utf-8"
            )
            (sibling_workspace / "kata" / "victim.txt").write_text(
                "SAFE_SIBLING\n", encoding="utf-8"
            )
            os.symlink(str(sibling_workspace), workspace / "practice" / "sibling_link")
            sibling_attacks = (
                "../workspace_sibling/kata",
                str(sibling_workspace / "kata"),
                f"{workspace}/../workspace_sibling/kata",
                "practice/sibling_link/kata",
                str(workspace / "practice" / "sibling_link" / "kata"),
            )
            for attack_argument in sibling_attacks:
                attack_run = _run_script("reset.sh", [attack_argument], workspace, temp_probe_dir)
                self.assertEqual(
                    attack_run.returncode,
                    1,
                    f"CWE-22 sibling-prefix allowed: {attack_argument!r}",
                )
                self.assertNotEqual(attack_run.stderr.strip(), "")
            self.assertEqual(
                (sibling_workspace / "kata" / "victim.txt").read_text(encoding="utf-8"),
                "SAFE_SIBLING\n",
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _seed_workspace_escape_fixture(
        self, parent_root: Path, workspace: Path
    ) -> tuple[Path, Path]:
        outside_absolute_dir = parent_root / "outside_absolute"
        (outside_absolute_dir / "kata" / ".skeleton").mkdir(parents=True)
        (outside_absolute_dir / "kata" / ".skeleton" / "victim.txt").write_text(
            "OVERWRITTEN_ABS\n", encoding="utf-8"
        )
        (outside_absolute_dir / "kata" / "victim.txt").write_text("SAFE_ABS\n", encoding="utf-8")

        outside_dotdot = parent_root / "outside_dotdot"
        (outside_dotdot / "kata" / ".skeleton").mkdir(parents=True)
        (outside_dotdot / "kata" / ".skeleton" / "victim.txt").write_text(
            "OVERWRITTEN_DOTDOT\n", encoding="utf-8"
        )
        (outside_dotdot / "kata" / "victim.txt").write_text("SAFE_DOTDOT\n", encoding="utf-8")

        valid_kata = workspace / "practice" / "book" / "valid_kata"
        (valid_kata / ".skeleton").mkdir(parents=True)
        (valid_kata / ".skeleton" / "main.py").write_text("CLEAN\n", encoding="utf-8")
        (valid_kata / "main.py").write_text("DIRTY\n", encoding="utf-8")

        os.symlink(str(outside_absolute_dir), workspace / "practice" / "escape_dir")
        return outside_absolute_dir, outside_dotdot


class TestScriptsPropertyBased(unittest.TestCase):
    """Dual Hypothesis and seeded stdlib property-based tests for all six scripts."""

    @_dual_property(
        strategies_factory=lambda: {
            "arguments": strategies.lists(
                strategies.text(alphabet=KEYWORD_ALPHABET, min_size=0, max_size=12),
                min_size=1,
                max_size=3,
            ).filter(lambda values: values not in (["-h"], ["--help"], ["-V"], ["--version"]))
        },
        fallback_generator=lambda generator: {
            "arguments": [
                _random_keyword(generator, {"-h", "--help", "-V", "--version"})
                for _ in range(generator.randint(1, 3))
            ]
        },
        max_examples=30,
        seed=101,
    )
    def test_pbt_help_rejects_arbitrary_non_help_arguments(self, arguments: list[str]) -> None:
        """Verify help.sh deterministically rejects arbitrary unsupported arguments."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            first_run = _run_script("help.sh", arguments, workspace, temp_probe_dir)
            second_run = _run_script("help.sh", arguments, workspace, temp_probe_dir)
            self.assertNotEqual(first_run.returncode, 0)
            self.assertEqual(
                (first_run.returncode, first_run.stdout, first_run.stderr),
                (second_run.returncode, second_run.stdout, second_run.stderr),
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        strategies_factory=lambda: {
            "directory_name": _hypothesis_directory_name(),
            "keyword": _hypothesis_keyword({"-h", "--help", "-V", "--version", "--tree", "--"}),
        },
        fallback_generator=lambda generator: {
            "directory_name": _random_directory_name(generator),
            "keyword": _random_keyword(generator, {"-h", "--help", "-V", "--version", "--tree", "--"}),
        },
        max_examples=30,
        seed=202,
    )
    def test_pbt_locate_fixed_string_and_idempotency(
        self, directory_name: str, keyword: str
    ) -> None:
        """Verify locate.sh finds arbitrary fixed-string keywords idempotently."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / directory_name
            kata_dir.mkdir(parents=True)
            (kata_dir / "note.txt").write_text(f"prefix {keyword} suffix\n", encoding="utf-8")

            query_arguments = ["--", keyword] if keyword.startswith("-") else [keyword]
            first_run = _run_script("locate.sh", query_arguments, workspace, temp_probe_dir)
            second_run = _run_script("locate.sh", query_arguments, workspace, temp_probe_dir)
            self.assertEqual(
                first_run.returncode, 0, f"failed for keyword={keyword!r}: {first_run.stderr}"
            )
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertIn(keyword, first_run.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        strategies_factory=lambda: {
            "directory_name": _hypothesis_directory_name(),
            "keyword": _hypothesis_keyword(RESERVED_SNIPPET_FLAGS),
        },
        fallback_generator=lambda generator: {
            "directory_name": _random_directory_name(generator),
            "keyword": _random_keyword(generator, RESERVED_SNIPPET_FLAGS),
        },
        max_examples=30,
        seed=303,
    )
    def test_pbt_snippets_fallback_fixed_string_and_idempotency(
        self, directory_name: str, keyword: str
    ) -> None:
        """Verify snippets.sh offline search matches arbitrary literal keywords idempotently."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / directory_name
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.py").write_text(f"# token: {keyword}\n", encoding="utf-8")

            query_arguments = ["--", keyword] if keyword.startswith("-") else [keyword]
            first_run = _run_script("snippets.sh", query_arguments, workspace, temp_probe_dir)
            second_run = _run_script("snippets.sh", query_arguments, workspace, temp_probe_dir)
            self.assertEqual(
                first_run.returncode, 0, f"failed for keyword={keyword!r}: {first_run.stderr}"
            )
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertIn(keyword, first_run.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        strategies_factory=lambda: {
            "directory_names": strategies.lists(
                _hypothesis_directory_name(), min_size=1, max_size=3, unique=True
            ),
            "skeleton_payloads": strategies.fixed_dictionaries(
                {
                    "main.py": strategies.binary(min_size=0, max_size=80),
                    "test.py": strategies.binary(min_size=0, max_size=80),
                    "main.sql": strategies.binary(min_size=0, max_size=80),
                }
            ),
            "mutation_kind": strategies.sampled_from(["overwrite", "delete", "readonly", "symlink"]),
            "corrupt_bytes": strategies.binary(min_size=0, max_size=60),
        },
        fallback_generator=lambda generator: {
            "directory_names": list(
                dict.fromkeys(_random_directory_name(generator) for _ in range(generator.randint(1, 3)))
            ),
            "skeleton_payloads": {
                "main.py": generator.randbytes(generator.randint(0, 80)),
                "test.py": generator.randbytes(generator.randint(0, 80)),
                "main.sql": generator.randbytes(generator.randint(0, 80)),
            },
            "mutation_kind": generator.choice(["overwrite", "delete", "readonly", "symlink"]),
            "corrupt_bytes": generator.randbytes(generator.randint(0, 60)),
        },
        max_examples=30,
        seed=404,
    )
    def test_pbt_reset_idempotency_and_corruption_recovery(
        self,
        directory_names: list[str],
        skeleton_payloads: dict[str, bytes],
        mutation_kind: str,
        corrupt_bytes: bytes,
    ) -> None:
        """Verify reset.sh recovers corrupted katas idempotently without touching sentinels."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            sentinel_file = workspace / "sentinel.txt"
            sentinel_file.write_bytes(b"SENTINEL")

            for directory_name in directory_names:
                kata_dir = workspace / "practice" / directory_name
                skeleton_dir = kata_dir / ".skeleton"
                skeleton_dir.mkdir(parents=True, exist_ok=True)
                for file_name, payload in skeleton_payloads.items():
                    (skeleton_dir / file_name).write_bytes(payload)
                    _corrupt_kata_file(
                        kata_dir / file_name, sentinel_file, mutation_kind, corrupt_bytes
                    )

            first_run = _run_script("reset.sh", ["practice"], workspace, temp_probe_dir)
            first_snapshot = capture_tree_snapshot(workspace / "practice")
            second_run = _run_script("reset.sh", ["practice"], workspace, temp_probe_dir)
            second_snapshot = capture_tree_snapshot(workspace / "practice")

            self.assertEqual(first_run.returncode, 0, first_run.stderr)
            self.assertEqual(second_run.returncode, 0, second_run.stderr)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertEqual(first_run.stderr, second_run.stderr)
            self.assertEqual(first_snapshot, second_snapshot, "reset(reset(x)) != reset(x)")
            self.assertEqual(sentinel_file.read_bytes(), b"SENTINEL")
            for directory_name in directory_names:
                kata_dir = workspace / "practice" / directory_name
                for file_name, payload in skeleton_payloads.items():
                    destination_file = kata_dir / file_name
                    self.assertFalse(destination_file.is_symlink())
                    self.assertEqual(destination_file.read_bytes(), payload)
                    self.assertEqual(stat.S_IMODE(destination_file.stat().st_mode), 0o644)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        strategies_factory=lambda: {
            "directory_name": _hypothesis_directory_name(),
            "kind": strategies.sampled_from(["sql", "sql", "py"]),
            "payload": strategies.text(alphabet=KEYWORD_ALPHABET, min_size=1, max_size=40),
            "exit_code": strategies.integers(min_value=0, max_value=125),
        },
        fallback_generator=lambda generator: {
            "directory_name": _random_directory_name(generator),
            "kind": "py" if generator.random() < PYTHON_FALLBACK_PROBABILITY else "sql",
            "payload": _random_keyword(generator, set()),
            "exit_code": generator.randint(0, 125),
        },
        max_examples=25,
        seed=505,
    )
    def test_pbt_run_sh_idempotency_and_exit_code(
        self, directory_name: str, kind: str, payload: str, exit_code: int
    ) -> None:
        """Verify run.sh preserves stdout and exit codes idempotently for SQL and Python."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / directory_name
            kata_dir.mkdir(parents=True)
            if kind == "sql":
                content = f"-- {payload}\nSELECT 1;\n"
                (kata_dir / "main.sql").write_text(content, encoding="utf-8")
                expected_exit_code = 0
                expected_stdout = content
                arguments = [str(kata_dir)]
            else:
                (kata_dir / "main.py").write_text(
                    "import sys\n"
                    "print(sys.argv[1])\n"
                    f"sys.exit({exit_code})\n",
                    encoding="utf-8",
                )
                expected_exit_code = exit_code
                expected_stdout = f"{payload}\n"
                arguments = [str(kata_dir), payload]

            first_run = _run_script("run.sh", arguments, workspace, temp_probe_dir)
            second_run = _run_script("run.sh", arguments, workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, expected_exit_code)
            self.assertEqual(first_run.stdout, expected_stdout)
            self.assertEqual(
                (first_run.returncode, first_run.stdout, first_run.stderr),
                (second_run.returncode, second_run.stdout, second_run.stderr),
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        strategies_factory=lambda: {
            "directory_name": _hypothesis_directory_name(),
            "mode": strategies.sampled_from(["sql_valid", "sql_invalid", "py"]),
            "keyword": strategies.sampled_from(
                ["SELECT", "select", "CREATE", "INSERT", "EXPLAIN", "Explain"]
            ),
            "exit_code": strategies.integers(min_value=0, max_value=125),
        },
        fallback_generator=lambda generator: {
            "directory_name": _random_directory_name(generator),
            "mode": "py"
            if generator.random() < PYTHON_FALLBACK_PROBABILITY
            else generator.choice(["sql_valid", "sql_invalid"]),
            "keyword": generator.choice(
                ["SELECT", "select", "CREATE", "INSERT", "EXPLAIN", "Explain"]
            ),
            "exit_code": generator.randint(0, 125),
        },
        max_examples=25,
        seed=606,
    )
    def test_pbt_test_sh_idempotency_and_verdict(
        self, directory_name: str, mode: str, keyword: str, exit_code: int
    ) -> None:
        """Verify test.sh grades valid SQL, comment-only SQL, and Python idempotently."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / directory_name
            kata_dir.mkdir(parents=True)
            if mode == "sql_valid":
                (kata_dir / "test.sql").write_text(f"{keyword} 1;\n", encoding="utf-8")
                expected_exit_code = 0
            elif mode == "sql_invalid":
                (kata_dir / "test.sql").write_text(
                    f"-- {keyword} 1;\n/* {keyword} 2; */\n", encoding="utf-8"
                )
                expected_exit_code = 1
            else:
                (kata_dir / "test.py").write_text(
                    f"import sys\nsys.exit({exit_code})\n", encoding="utf-8"
                )
                expected_exit_code = exit_code

            first_run = _run_script("test.sh", [str(kata_dir)], workspace, temp_probe_dir)
            second_run = _run_script("test.sh", [str(kata_dir)], workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, expected_exit_code)
            self.assertEqual(
                (first_run.returncode, first_run.stdout, first_run.stderr),
                (second_run.returncode, second_run.stdout, second_run.stderr),
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])


if __name__ == "__main__":
    sys.exit(unittest.main())
