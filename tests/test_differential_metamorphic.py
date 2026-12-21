# ---
# title: tests/test_differential_metamorphic.py
# description: scripts/*.sh 6종의 bash/zsh 셸 차분·Python 오라클 차분 및 변형(Metamorphic) 관계 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] bash 3.2·bash 5.3·zsh 5.9 간 셸 분기 드리프트와 로캘·경로 표현·NFC/NFD 유니코드 변화에 따른
#   비결정적 출력 회귀를 전용 차분·변형 모듈로 검증해 셸 이식성과 결정론 계약을 영구 고정한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『리팩터링 2판』 Ch.7, 『클린 소프트웨어』 (SRP),
#   『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.11,
#   『Efficient Linux at the Command Line』, PEP 8, PEP 257, POSIX.1-2024 Ch.12.2,
#   MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   ISO/IEC 25010:2023 Portability/Maintainability.
# [동작] 준비: 격리 작업공간에 Python/C++/Bash/SQL 카타·유니코드·워크스페이스 탈출 시나리오 구성 →
#   실행: 가용 셸 전체에 동일 명령 코퍼스를 실행하고 Python 기준 오라클 및 변형 관계(경로 동치·단조성·NFC/NFD) 비교 →
#   단언: 셸 간 종료 코드·stdout·stderr 유무·TMPDIR 상태 100% 일치 및 변형 불변식 성립
# [확인] python3 -B -m unittest, pytest, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] 호스트에 설치된 셸(/bin/bash, /bin/zsh, /opt/homebrew/bin/bash)만 차분 대상으로 포함한다.

"""Differential (bash/zsh/Python oracle) and metamorphic relation tests for scripts/*.sh."""

from __future__ import annotations

import os
import tempfile
import unicodedata
import unittest
from pathlib import Path

from tests.quality_support import (
    ExecutionContext,
    available_shells,
    capture_tree_snapshot,
    execute_script,
    resolve_script,
)


class TestDifferentialBashVsZshAndReference(unittest.TestCase):
    """Advanced Test 3: Differential Testing across bash 3.2, bash 5.3, zsh 5.9, and Python oracle."""

    def test_differential_all_six_scripts_bash_vs_zsh(self) -> None:
        """Verify all six scripts produce identical behavior across available bash and zsh shells."""
        shells = available_shells()
        self.assertIn("/bin/bash", shells)
        self.assertIn("/bin/zsh", shells)
        outcomes_by_shell: dict[str, list[tuple[int, str, bool, list[str]]]] = {}
        for shell_binary in shells:
            outcomes_by_shell[shell_binary] = self._run_differential_corpus(shell_binary)
        baseline_shell = shells[0]
        for other_shell in shells[1:]:
            self.assertEqual(
                outcomes_by_shell[baseline_shell],
                outcomes_by_shell[other_shell],
                f"Differential mismatch: {baseline_shell} vs {other_shell}",
            )

    def _run_differential_corpus(
        self, shell_binary: str
    ) -> list[tuple[int, str, bool, list[str]]]:
        with tempfile.TemporaryDirectory() as temp_root:
            parent_root = Path(temp_root)
            workspace = parent_root / "workspace"
            workspace.mkdir()
            temp_probe_dir = parent_root / "tmp_probe"
            temp_probe_dir.mkdir()
            outside_escape = parent_root / "outside_escape"
            (outside_escape / "kata" / ".skeleton").mkdir(parents=True)
            (outside_escape / "kata" / ".skeleton" / "victim.txt").write_text(
                "CLOBBER\n", encoding="utf-8"
            )
            (outside_escape / "kata" / "victim.txt").write_text("KEEP\n", encoding="utf-8")
            self._seed_differential_workspace(workspace, outside_escape)
            context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
            commands = self._build_differential_commands(workspace)
            records: list[tuple[int, str, bool, list[str]]] = []
            for script_name, arguments in commands:
                result = execute_script(resolve_script(script_name), arguments, context)
                normalized_stdout = result.stdout.replace(str(workspace), "<WS>")
                records.append(
                    (
                        result.returncode,
                        normalized_stdout,
                        bool(result.stderr.strip()),
                        os.listdir(temp_probe_dir),
                    )
                )
            self.assertEqual(
                (outside_escape / "kata" / "victim.txt").read_text(encoding="utf-8"),
                "KEEP\n",
            )
            return records

    def _build_differential_commands(self, workspace: Path) -> list[tuple[str, list[str]]]:
        return [
            ("help.sh", []),
            ("help.sh", ["--version"]),
            ("help.sh", ["--bad-flag"]),
            ("locate.sh", ["--version"]),
            ("locate.sh", ["--bad-flag"]),
            ("locate.sh", ["--tree"]),
            ("locate.sh", ["--", "--tree"]),
            ("locate.sh", ["needle[1]"]),
            ("locate.sh", ["line1\nline2"]),
            ("locate.sh", ["--", ""]),
            ("snippets.sh", ["--version"]),
            ("snippets.sh", ["--bad-flag"]),
            ("snippets.sh", ["--", "--status"]),
            ("snippets.sh", ["--", ""]),
            ("snippets.sh", ["--export-path", "/tmp/x.md"]),
            ("reset.sh", ["--version"]),
            ("reset.sh", ["--bad-flag"]),
            ("reset.sh", ["practice"]),
            ("reset.sh", ["practice/empty_skel"]),
            ("reset.sh", [str(workspace / "practice" / "escape_dir" / "kata")]),
            ("reset.sh", ["../outside_escape/kata"]),
            ("run.sh", ["--version"]),
            ("run.sh", ["--bad-flag"]),
            ("run.sh", ["practice/py_kata", "argA"]),
            ("run.sh", ["practice/sh_kata", "argB"]),
            ("test.sh", ["--version"]),
            ("test.sh", ["--bad-flag"]),
            ("test.sh", ["practice/py_kata"]),
            ("test.sh", ["practice/sh_kata"]),
            ("test.sh", ["practice/sql_comment/test.sql"]),
            ("test.sh", ["practice/sql_block_comment/test.sql"]),
            ("test.sh", ["practice/sql_valid/test.sql"]),
            ("run.sh", ["practice/cpp_kata"]),
        ]

    def _seed_differential_workspace(self, workspace: Path, outside_escape: Path) -> None:
        (workspace / "practice" / "empty_skel" / ".skeleton").mkdir(parents=True)
        os.symlink(str(outside_escape), workspace / "practice" / "escape_dir")
        py_kata = workspace / "practice" / "py_kata"
        (py_kata / ".skeleton").mkdir(parents=True)
        (py_kata / ".skeleton" / "helper.py").write_text("VALUE = 7\n", encoding="utf-8")
        (py_kata / ".skeleton" / "main.py").write_text(
            "import sys, helper\nprint(f'{helper.VALUE}:{sys.argv[1]}')\n", encoding="utf-8"
        )
        (py_kata / ".skeleton" / "test.py").write_text(
            "import helper\nassert helper.VALUE == 7\nprint('PY_OK')\n", encoding="utf-8"
        )
        notes = workspace / "practice" / "notes"
        notes.mkdir(parents=True)
        (notes / "doc.txt").write_text("--tree\n--status\nneedle[1]\n", encoding="utf-8")
        (notes / "bin.png").write_bytes(b"\x89PNG\x00needle[1]\x00")
        sql_comment = workspace / "practice" / "sql_comment"
        sql_comment.mkdir(parents=True)
        (sql_comment / "test.sql").write_text(
            "-- TODO: unselected creative insertion explanation\n", encoding="utf-8"
        )
        sql_block_comment = workspace / "practice" / "sql_block_comment"
        sql_block_comment.mkdir(parents=True)
        (sql_block_comment / "test.sql").write_text(
            "/* SELECT 1; */\n", encoding="utf-8"
        )
        sql_valid = workspace / "practice" / "sql_valid"
        sql_valid.mkdir(parents=True)
        (sql_valid / "test.sql").write_text(
            "WITH cte AS (VALUES (1)) UPDATE items SET count = 2;\n", encoding="utf-8"
        )
        cpp_kata = workspace / "practice" / "cpp_kata"
        cpp_kata.mkdir(parents=True)
        (cpp_kata / "main.cpp").write_text(
            '#include <cstdio>\nint main(){ std::puts("DIFF_CPP"); return 0; }\n',
            encoding="utf-8",
        )
        sh_kata = workspace / "practice" / "sh_kata"
        sh_kata.mkdir(parents=True)
        (sh_kata / "main.sh").write_text(
            '#!/usr/bin/env bash\nprintf "DIFF_SH:%s\\n" "${1:-}"\n',
            encoding="utf-8",
        )
        (sh_kata / "test.sh").write_text(
            '#!/usr/bin/env bash\nprintf "DIFF_SH_TEST\\n"\n',
            encoding="utf-8",
        )

    def test_differential_locate_and_snippets_vs_python_oracle(self) -> None:
        """Verify locate.sh and snippets.sh match a pure Python fixed-string search oracle."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            for relative_file, content in (
                ("practice/b/item.txt", "alpha [x]+ beta\nsecond line\n"),
                ("practice/a/한글.txt", "prefix alpha [x]+ suffix\n"),
                ("content_data/page.txt", "alpha [x]+ in content\n"),
                ("tips/tip.md", "# @snippet alpha [x]+\n"),
            ):
                target = workspace / relative_file
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            (workspace / "content_data" / "img.png").write_bytes(b"\x89PNG\x00alpha [x]+\x00")

            context = ExecutionContext(workspace, temp_probe_dir)
            query = "alpha [x]+"
            locate_out = execute_script(resolve_script("locate.sh"), [query], context).stdout
            snippets_out = execute_script(resolve_script("snippets.sh"), [query], context).stdout

            expected_locate = self._python_reference_grep(
                workspace, ("practice", "content_data"), query
            )
            expected_snippets = self._python_reference_grep(workspace, ("practice", "tips"), query)
            self.assertEqual(locate_out.splitlines(), expected_locate)
            self.assertEqual(snippets_out.splitlines(), expected_snippets)

    def _python_reference_grep(
        self, workspace: Path, roots: tuple[str, ...], literal_query: str
    ) -> list[str]:
        matches: list[str] = []
        for root_name in roots:
            root_path = workspace / root_name
            for current_dir, _, file_names in os.walk(root_path):
                self._collect_file_matches(
                    workspace, Path(current_dir), file_names, literal_query, matches
                )
        return sorted(matches, key=lambda line: line.encode("utf-8"))

    def _collect_file_matches(
        self,
        workspace: Path,
        current_dir: Path,
        file_names: list[str],
        literal_query: str,
        matches: list[str],
    ) -> None:
        for file_name in file_names:
            file_path = current_dir / file_name
            raw_bytes = file_path.read_bytes()
            if b"\x00" in raw_bytes:
                continue
            relative_posix_path = file_path.relative_to(workspace).as_posix()
            for line_no, line in enumerate(raw_bytes.decode("utf-8").splitlines(), 1):
                if literal_query in line:
                    matches.append(f"{relative_posix_path}:{line_no}:{line}")


class TestMetamorphicRelations(unittest.TestCase):
    """Advanced Test 4: Metamorphic Testing (MM-02..MM-06, EC-12, EC-22)."""

    def test_metamorphic_path_equivalence_and_single_file_symmetry(self) -> None:
        """Verify equivalent target path forms produce identical reset, run, and test outcomes."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "book" / "k1"
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "helper_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
            (kata_dir / ".skeleton" / "main.py").write_text(
                "import sys, helper_mod\n"
                "assert sys.dont_write_bytecode is True\n"
                "VALUE = helper_mod.VALUE\n"
                "print(VALUE)\n",
                encoding="utf-8",
            )
            (kata_dir / ".skeleton" / "test.py").write_text(
                "import sys, main\n"
                "assert sys.dont_write_bytecode is True\n"
                "assert main.VALUE == 42\n"
                "print('OK')\n",
                encoding="utf-8",
            )
            context = ExecutionContext(workspace, temp_probe_dir)
            equivalent_targets = [
                "practice/book/k1",
                "book/k1",
                "practice/book/k1/",
                "./practice/book/k1",
                str(kata_dir),
            ]

            baseline_tree = None
            for target_argument in equivalent_targets:
                reset_run = execute_script(resolve_script("reset.sh"), [target_argument], context)
                self.assertEqual(reset_run.returncode, 0, reset_run.stderr)
                tree_now = capture_tree_snapshot(workspace / "practice")
                if baseline_tree is None:
                    baseline_tree = tree_now
                else:
                    self.assertEqual(tree_now, baseline_tree)

            before_run_tree = capture_tree_snapshot(workspace / "practice")
            run_dir = execute_script(resolve_script("run.sh"), ["practice/book/k1"], context)
            run_file = execute_script(resolve_script("run.sh"), ["practice/book/k1/main.py"], context)
            test_dir = execute_script(resolve_script("test.sh"), ["practice/book/k1"], context)
            test_file = execute_script(resolve_script("test.sh"), ["practice/book/k1/test.py"], context)
            after_run_tree = capture_tree_snapshot(workspace / "practice")

            self.assertEqual(run_dir.returncode, 0, run_dir.stderr)
            self.assertEqual(test_dir.returncode, 0, test_dir.stderr)
            self.assertEqual(
                (run_dir.returncode, run_dir.stdout), (run_file.returncode, run_file.stdout)
            )
            self.assertEqual(
                (test_dir.returncode, test_dir.stdout), (test_file.returncode, test_file.stdout)
            )
            self.assertEqual(before_run_tree, after_run_tree, "__pycache__ or side effect detected")

    def test_metamorphic_search_monotonicity_permutation_and_locale(self) -> None:
        """Verify search results remain locale-invariant, order-invariant, and monotonic."""
        file_definitions = [
            ("practice/z_dir/item.txt", "shared_key z\n"),
            ("practice/a_dir/item.txt", "shared_key a\n"),
            ("practice/m_dir/item.txt", "shared_key m\n"),
        ]
        with tempfile.TemporaryDirectory() as first_root, tempfile.TemporaryDirectory() as second_root:
            workspace_forward = Path(first_root)
            workspace_reverse = Path(second_root)
            for workspace_dir, ordered in (
                (workspace_forward, file_definitions),
                (workspace_reverse, list(reversed(file_definitions))),
            ):
                (workspace_dir / "tmp_probe").mkdir()
                for relative_path, content in ordered:
                    target = workspace_dir / relative_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")

            context_c = ExecutionContext(
                workspace_forward, workspace_forward / "tmp_probe", locale="C"
            )
            context_utf8 = ExecutionContext(
                workspace_reverse, workspace_reverse / "tmp_probe", locale="en_US.UTF-8"
            )
            self.assertEqual(
                execute_script(resolve_script("locate.sh"), ["--tree"], context_c).stdout,
                execute_script(resolve_script("locate.sh"), ["--tree"], context_utf8).stdout,
            )
            before_hits = set(
                execute_script(resolve_script("locate.sh"), ["shared_key"], context_c).stdout.splitlines()
            )
            extra_file = workspace_forward / "practice" / "b_dir" / "added.txt"
            extra_file.parent.mkdir(parents=True)
            extra_file.write_text("shared_key added\n", encoding="utf-8")
            after_hits = set(
                execute_script(resolve_script("locate.sh"), ["shared_key"], context_c).stdout.splitlines()
            )
            self.assertTrue(before_hits.issubset(after_hits))
            self.assertGreater(len(after_hits), len(before_hits))

    def test_metamorphic_unicode_nfc_nfd_equivalence(self) -> None:
        """Verify NFC and NFD Unicode target paths yield identical reset and run results."""
        nfc_name = unicodedata.normalize("NFC", "실습과제")
        nfd_name = unicodedata.normalize("NFD", "실습과제")
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / nfc_name
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "main.py").write_text(
                "print('UNICODE_OK')\n", encoding="utf-8"
            )
            context = ExecutionContext(workspace, temp_probe_dir)

            nfc_reset = execute_script(resolve_script("reset.sh"), [f"practice/{nfc_name}"], context)
            nfd_reset = execute_script(resolve_script("reset.sh"), [f"practice/{nfd_name}"], context)
            self.assertEqual(nfc_reset.returncode, 0)
            self.assertEqual(nfd_reset.returncode, 0)

            nfc_run = execute_script(resolve_script("run.sh"), [f"practice/{nfc_name}"], context)
            nfd_run = execute_script(resolve_script("run.sh"), [f"practice/{nfd_name}"], context)
            self.assertEqual(
                (nfc_run.returncode, nfc_run.stdout), (nfd_run.returncode, nfd_run.stdout)
            )


if __name__ == "__main__":
    unittest.main()
