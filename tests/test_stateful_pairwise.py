# ---
# title: tests/test_stateful_pairwise.py
# description: scripts/*.sh 상태 기반(Stateful) 모델 테스트 및 NIST SP 800-142 쌍대 조합(2-way Pairwise) 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 단일 호출 테스트만으로는 잡기 어려운 카타 생성·편집·심링크 주입·초기화 연속 상태 전이 불변식과
#   다차원 인자 조합(스크립트×경로형식×특수문자×언어×TMPDIR) 상호작용 결함 및 stdout 출력 오라클을
#   전용 모듈로 검증하고 모듈 결합도(FF-06 <=15 imports)를 준수한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『리팩터링 2판』 Ch.7, 『클린 소프트웨어』 (SRP),
#   『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.11, ISTQB CTFL v4.0.1 §4.3, PEP 8, PEP 257,
#   NIST SP 800-142 (https://csrc.nist.gov/publications/detail/sp/800-142/final),
#   MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   ISO/IEC 25010:2023 Reliability/Maintainability.
# [동작] 준비: KataModelEngine 오라클 및 2-way 탐욕 커버링 배열 생성 →
#   실행: Hypothesis RuleBasedStateMachine(또는 stdlib 시드 폴백) 상태 전이와 run/test·locate/snippets 쌍대 행렬 실행 →
#   단언: 워크스페이스 내부·외부 감시 파일 불변, 임시 파일 누수 0건, 2-way 쌍 100% 커버리지
# [확인] python3 -B -m unittest, pytest+Hypothesis, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] Hypothesis 미설치 환경에서는 결정적 시드(2026~2028) stdlib 상태 전이 루프로 폴백한다.

"""Stateful model-based and NIST SP 800-142 2-way pairwise tests for scripts/*.sh."""

from __future__ import annotations

import os
import random
import stat
import tempfile
import unittest
from pathlib import Path

from tests.quality_support import (
    ExecutionContext,
    execute_script,
    resolve_script,
)

try:
    from hypothesis import settings, strategies
    from hypothesis.stateful import (
        RuleBasedStateMachine,
        invariant,
        rule,
        run_state_machine_as_test,
    )

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


def generate_pairwise_cases(
    factor_levels: dict[str, tuple[str, ...]],
) -> list[dict[str, str]]:
    """Greedy 2-way covering array generator (NIST SP 800-142)."""
    factor_names = list(factor_levels.keys())
    uncovered_pairs = _enumerate_all_pairs(factor_names, factor_levels)
    covering_cases: list[dict[str, str]] = []
    while uncovered_pairs:
        seed_pair = next(iter(uncovered_pairs))
        candidate = _complete_pairwise_row(
            factor_names, factor_levels, seed_pair, uncovered_pairs
        )
        covering_cases.append(candidate)
        uncovered_pairs -= _pairs_covered_by_row(factor_names, candidate)
    return covering_cases


def _enumerate_all_pairs(
    factor_names: list[str],
    factor_levels: dict[str, tuple[str, ...]],
) -> set[tuple[str, str, str, str]]:
    pairs: set[tuple[str, str, str, str]] = set()
    for first_index, first_name in enumerate(factor_names):
        for second_name in factor_names[first_index + 1 :]:
            _add_factor_product_pairs(
                pairs,
                first_name,
                factor_levels[first_name],
                second_name,
                factor_levels[second_name],
            )
    return pairs


def _add_factor_product_pairs(
    pairs: set[tuple[str, str, str, str]],
    first_name: str,
    first_values: tuple[str, ...],
    second_name: str,
    second_values: tuple[str, ...],
) -> None:
    for first_value in first_values:
        for second_value in second_values:
            pairs.add((first_name, first_value, second_name, second_value))


def _pairs_covered_by_row(
    factor_names: list[str], row: dict[str, str]
) -> set[tuple[str, str, str, str]]:
    covered: set[tuple[str, str, str, str]] = set()
    for first_index, first_name in enumerate(factor_names):
        for second_name in factor_names[first_index + 1 :]:
            covered.add((first_name, row[first_name], second_name, row[second_name]))
    return covered


def _complete_pairwise_row(
    factor_names: list[str],
    factor_levels: dict[str, tuple[str, ...]],
    seed_pair: tuple[str, str, str, str],
    uncovered_pairs: set[tuple[str, str, str, str]],
) -> dict[str, str]:
    first_name, first_value, second_name, second_value = seed_pair
    row = {first_name: first_value, second_name: second_value}
    for factor_name in factor_names:
        if factor_name in row:
            continue
        best_level = factor_levels[factor_name][0]
        best_gain = -1
        for level in factor_levels[factor_name]:
            gain = _count_new_pair_hits(row, factor_name, level, uncovered_pairs)
            if gain > best_gain:
                best_gain = gain
                best_level = level
        row[factor_name] = best_level
    return row


def _count_new_pair_hits(
    partial_row: dict[str, str],
    candidate_factor: str,
    candidate_level: str,
    uncovered_pairs: set[tuple[str, str, str, str]],
) -> int:
    hits = 0
    for existing_factor, existing_level in partial_row.items():
        forward_pair = (existing_factor, existing_level, candidate_factor, candidate_level)
        reverse_pair = (candidate_factor, candidate_level, existing_factor, existing_level)
        if forward_pair in uncovered_pairs or reverse_pair in uncovered_pairs:
            hits += 1
    return hits


class KataModelEngine:
    """Shared stateful oracle for Hypothesis RuleBasedStateMachine and stdlib fallback."""

    def __init__(self, root_dir: Path) -> None:
        """Initialize an isolated workspace, TMPDIR probe, and outside sentinel file."""
        self.workspace = root_dir / "workspace"
        self.workspace.mkdir(exist_ok=True)
        self.temp_probe_dir = root_dir / "tmp_probe"
        self.temp_probe_dir.mkdir(exist_ok=True)
        self.sentinel_file = root_dir / "outside_sentinel.txt"
        self.sentinel_bytes = b"OUTSIDE_SENTINEL_UNTOUCHED"
        self.sentinel_file.write_bytes(self.sentinel_bytes)
        self.sentinel_mode = stat.S_IMODE(self.sentinel_file.stat().st_mode)
        self.skeleton_model: dict[str, dict[str, tuple[bytes, int]]] = {}
        self.untracked_files: dict[str, bytes] = {}
        self.restored_katas: set[str] = set()
        self.context = ExecutionContext(self.workspace, self.temp_probe_dir)

    def create_kata(self, kata_name: str, payload: bytes, executable: bool) -> None:
        """Create or update a kata skeleton file and record its expected bytes and mode."""
        kata_dir = self.workspace / "practice" / kata_name
        skeleton_dir = kata_dir / ".skeleton"
        skeleton_dir.mkdir(parents=True, exist_ok=True)
        file_name = "helper.sh" if executable else "main.py"
        skeleton_file = skeleton_dir / file_name
        if skeleton_file.exists():
            skeleton_file.chmod(0o644)
        skeleton_file.write_bytes(payload)
        skeleton_file.chmod(0o755 if executable else 0o444)
        expected_mode = 0o755 if executable else 0o644
        self.skeleton_model.setdefault(kata_name, {})[file_name] = (payload, expected_mode)
        self.restored_katas.discard(kata_name)

    def edit_working_file(self, kata_name: str, file_name: str, content: bytes) -> None:
        """Overwrite a working kata file with user edits."""
        working_file = self.workspace / "practice" / kata_name / file_name
        if working_file.is_symlink():
            working_file.unlink()
        elif working_file.exists():
            working_file.chmod(0o644)
        working_file.write_bytes(content)
        self.restored_katas.discard(kata_name)

    def delete_working_file(self, kata_name: str, file_name: str) -> None:
        """Delete a working kata file if present."""
        working_file = self.workspace / "practice" / kata_name / file_name
        if working_file.exists() or working_file.is_symlink():
            working_file.unlink()
        self.restored_katas.discard(kata_name)

    def chmod_working_readonly(self, kata_name: str, file_name: str) -> None:
        """Mark an existing working kata file read-only (0o444)."""
        working_file = self.workspace / "practice" / kata_name / file_name
        if working_file.is_file() and not working_file.is_symlink():
            working_file.chmod(0o444)
            self.restored_katas.discard(kata_name)

    def inject_destination_symlink(self, kata_name: str, file_name: str) -> None:
        """Replace a working kata file with a symlink pointing to the outside sentinel."""
        working_file = self.workspace / "practice" / kata_name / file_name
        if working_file.exists() or working_file.is_symlink():
            working_file.unlink()
        os.symlink(str(self.sentinel_file), working_file)
        self.restored_katas.discard(kata_name)

    def add_untracked_file(self, kata_name: str, note_bytes: bytes) -> None:
        """Write an untracked user note file that reset.sh must preserve."""
        note_path = self.workspace / "practice" / kata_name / "user_notes.txt"
        note_path.write_bytes(note_bytes)
        self.untracked_files[f"{kata_name}/user_notes.txt"] = note_bytes

    def run_reset(self, target_kata: str | None) -> None:
        """Invoke reset.sh on one kata or the entire practice tree."""
        if not self.skeleton_model:
            return
        target_argument = f"practice/{target_kata}" if target_kata else "practice"
        result = execute_script(resolve_script("reset.sh"), [target_argument], self.context)
        assert result.returncode == 0, f"reset failed: {result.stderr}"
        if target_kata:
            self.restored_katas.add(target_kata)
        else:
            self.restored_katas.update(self.skeleton_model.keys())

    def assert_all_invariants(self) -> None:
        """Assert sentinel integrity, empty TMPDIR, untracked files, and restored katas."""
        assert self.sentinel_file.read_bytes() == self.sentinel_bytes
        assert stat.S_IMODE(self.sentinel_file.stat().st_mode) == self.sentinel_mode
        assert os.listdir(self.temp_probe_dir) == []
        for relative_note, expected_bytes in self.untracked_files.items():
            assert (self.workspace / "practice" / relative_note).read_bytes() == expected_bytes
        for kata_name, files_map in self.skeleton_model.items():
            self._assert_kata_invariant(kata_name, files_map)

    def _assert_kata_invariant(
        self, kata_name: str, files_map: dict[str, tuple[bytes, int]]
    ) -> None:
        kata_dir = self.workspace / "practice" / kata_name
        temp_leftovers = [entry for entry in os.listdir(kata_dir) if entry.startswith(".reset.")]
        assert temp_leftovers == [], f"leaked reset temp files: {temp_leftovers}"
        for file_name, (expected_bytes, expected_mode) in files_map.items():
            assert (kata_dir / ".skeleton" / file_name).read_bytes() == expected_bytes
            if kata_name in self.restored_katas:
                restored_file = kata_dir / file_name
                assert not restored_file.is_symlink()
                assert restored_file.read_bytes() == expected_bytes
                assert stat.S_IMODE(restored_file.stat().st_mode) == expected_mode


class TestStatefulKataWorkspace(unittest.TestCase):
    """Advanced Test 5: Stateful / Model-Based Testing (Hypothesis RuleBasedStateMachine + stdlib)."""

    def test_stateful_kata_workspace_model(self) -> None:
        """Run stateful workspace transition checks via Hypothesis or stdlib fallback."""
        if HAS_HYPOTHESIS:
            self._run_hypothesis_state_machine()
            return
        self._run_stdlib_state_machine()

    def _run_hypothesis_state_machine(self) -> None:
        kata_names = strategies.sampled_from(["alpha", "-dash-kata", "한글 실습"])
        payloads = strategies.binary(min_size=1, max_size=40)

        class KataWorkspaceStateMachine(RuleBasedStateMachine):
            def __init__(self) -> None:
                super().__init__()
                self._temp_dir = tempfile.TemporaryDirectory()
                self.engine = KataModelEngine(Path(self._temp_dir.name))

            def teardown(self) -> None:
                self._temp_dir.cleanup()

            @rule(kata_name=kata_names, payload=payloads, executable=strategies.booleans())
            def create_kata(self, kata_name: str, payload: bytes, executable: bool) -> None:
                self.engine.create_kata(kata_name, payload, executable)

            @rule(kata_name=kata_names, content=payloads)
            def edit_working(self, kata_name: str, content: bytes) -> None:
                if kata_name in self.engine.skeleton_model:
                    file_name = next(iter(self.engine.skeleton_model[kata_name]))
                    self.engine.edit_working_file(kata_name, file_name, content)

            @rule(kata_name=kata_names)
            def symlink_working(self, kata_name: str) -> None:
                if kata_name in self.engine.skeleton_model:
                    file_name = next(iter(self.engine.skeleton_model[kata_name]))
                    self.engine.inject_destination_symlink(kata_name, file_name)

            @rule(kata_name=kata_names, note=payloads)
            def add_user_note(self, kata_name: str, note: bytes) -> None:
                if kata_name in self.engine.skeleton_model:
                    self.engine.add_untracked_file(kata_name, note)

            @rule(single=strategies.booleans(), kata_name=kata_names)
            def run_reset(self, single: bool, kata_name: str) -> None:
                target = kata_name if (single and kata_name in self.engine.skeleton_model) else None
                self.engine.run_reset(target)

            @invariant()
            def check_model(self) -> None:
                self.engine.assert_all_invariants()

        run_state_machine_as_test(
            KataWorkspaceStateMachine,
            settings=settings(max_examples=8, stateful_step_count=12, deadline=None, database=None),
        )

    def _run_stdlib_state_machine(self) -> None:
        kata_pool = ("alpha", "-dash-kata", "한글 실습")
        for seed in (2026, 2027, 2028):
            generator = random.Random(seed)
            with tempfile.TemporaryDirectory() as temp_root:
                engine = KataModelEngine(Path(temp_root))
                for _ in range(15):
                    self._execute_random_step(engine, generator, kata_pool)
                    engine.assert_all_invariants()

    def _execute_random_step(
        self,
        engine: KataModelEngine,
        generator: random.Random,
        kata_pool: tuple[str, ...],
    ) -> None:
        kata_name = generator.choice(kata_pool)
        action = generator.choice(
            ["create", "edit", "delete", "readonly", "symlink", "untracked", "reset_one", "reset_all"]
        )
        if action == "create" or kata_name not in engine.skeleton_model:
            engine.create_kata(kata_name, generator.randbytes(16), generator.choice([True, False]))
            return
        file_name = next(iter(engine.skeleton_model[kata_name]))
        if action == "edit":
            engine.edit_working_file(kata_name, file_name, generator.randbytes(12))
        elif action == "delete":
            engine.delete_working_file(kata_name, file_name)
        elif action == "readonly":
            engine.chmod_working_readonly(kata_name, file_name)
        elif action == "symlink":
            engine.inject_destination_symlink(kata_name, file_name)
        elif action == "untracked":
            engine.add_untracked_file(kata_name, generator.randbytes(10))
        elif action == "reset_one":
            engine.run_reset(kata_name)
        else:
            engine.run_reset(None)


class TestCombinatorialPairwise(unittest.TestCase):
    """Advanced Test 6: Combinatorial 2-Way Pairwise Testing (PW-01, PW-03)."""

    def test_pairwise_run_and_test_matrix(self) -> None:
        """Verify 2-way pairwise combinations of script, target form, path style, language, and TMPDIR."""
        factors = {
            "script": ("run.sh", "test.sh"),
            "target_form": ("dir", "single_file", "shortcut_rel", "trailing_slash"),
            "path_style": ("ascii", "space_unicode", "leading_dash", "leading_at"),
            "language": ("py", "sql", "cpp", "c", "sh"),
            "tmpdir_form": ("normal", "trailing_slashes", "leading_dash_dir"),
        }
        cases = generate_pairwise_cases(factors)
        self._assert_full_pairwise_coverage(factors, cases)
        for index, case in enumerate(cases):
            with self.subTest(case_index=index, **case):
                self._run_pairwise_execution_case(case)

    def _run_pairwise_execution_case(self, case: dict[str, str]) -> None:
        dir_names = {
            "ascii": "kata_ascii",
            "space_unicode": "한글 공백 실습",
            "leading_dash": "-dash-kata",
            "leading_at": "@at-kata",
        }
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir, custom_tmpdir = self._prepare_pairwise_tmpdir(
                workspace, case["tmpdir_form"]
            )
            kata_relative_name = dir_names[case["path_style"]]
            kata_dir = workspace / "practice" / kata_relative_name
            kata_dir.mkdir(parents=True)
            source_file = self._seed_pairwise_source(kata_dir, case["script"], case["language"])
            target_argument = self._format_pairwise_target(
                kata_relative_name, source_file, case["target_form"]
            )
            context = ExecutionContext(workspace, temp_probe_dir, custom_tmpdir=custom_tmpdir)
            script_arguments = (
                ["--", target_argument] if target_argument.startswith("-") else [target_argument]
            )
            result = execute_script(resolve_script(case["script"]), script_arguments, context)
            self.assertEqual(result.returncode, 0, f"failed case={case}: {result.stderr}")
            self._assert_pairwise_execution_stdout(case["script"], case["language"], result.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_pairwise_execution_stdout(
        self, script_name: str, language: str, stdout: str
    ) -> None:
        if language == "sql" and script_name == "test.sh":
            self.assertTrue(
                stdout.startswith("SQL test verified: "), f"unexpected stdout: {stdout!r}"
            )
            self.assertTrue(stdout.endswith("test.sql\n"), f"unexpected stdout: {stdout!r}")
            return
        expected_stdout = {
            "py": "PAIR_PY\n",
            "sql": "SELECT 1;\n",
            "cpp": "PAIR_CPP\n",
            "c": "PAIR_C\n",
            "sh": "PAIR_SH\n",
        }[language]
        self.assertEqual(stdout, expected_stdout)

    def _prepare_pairwise_tmpdir(self, workspace: Path, tmpdir_form: str) -> tuple[Path, str]:
        if tmpdir_form == "leading_dash_dir":
            probe_dir = workspace / "-dash-tmp"
            probe_dir.mkdir()
            return probe_dir, str(probe_dir)
        probe_dir = workspace / "tmp_probe"
        probe_dir.mkdir()
        if tmpdir_form == "trailing_slashes":
            return probe_dir, f"{probe_dir}///"
        return probe_dir, str(probe_dir)

    def _seed_pairwise_source(self, kata_dir: Path, script_name: str, language: str) -> Path:
        prefix = "main" if script_name == "run.sh" else "test"
        sources = {
            "py": "print('PAIR_PY')\n",
            "sql": "SELECT 1;\n",
            "cpp": '#include <cstdio>\nint main(){ std::puts("PAIR_CPP"); return 0; }\n',
            "c": '#include <stdio.h>\nint main(void){ puts("PAIR_C"); return 0; }\n',
            "sh": "#!/usr/bin/env bash\nprintf 'PAIR_SH\\n'\n",
        }
        source_file = kata_dir / f"{prefix}.{language}"
        source_file.write_text(sources[language], encoding="utf-8")
        return source_file

    def _format_pairwise_target(
        self, kata_relative_name: str, source_file: Path, target_form: str
    ) -> str:
        if target_form == "single_file":
            return f"practice/{kata_relative_name}/{source_file.name}"
        if target_form == "shortcut_rel":
            return kata_relative_name
        if target_form == "trailing_slash":
            return f"practice/{kata_relative_name}/"
        return f"practice/{kata_relative_name}"

    def test_pairwise_locate_and_snippets_matrix(self) -> None:
        """Verify 2-way pairwise combinations of search scripts, roots, queries, and content kinds."""
        factors = {
            "script": ("locate.sh", "snippets.sh"),
            "roots_state": ("both", "first_only", "second_only", "neither"),
            "query_kind": (
                "default",
                "unicode",
                "leading_dash",
                "regex_meta",
                "end_of_options",
                "unknown_flag",
                "empty",
                "newline",
            ),
            "content_kind": ("text_only", "binary_mixed"),
        }
        cases = generate_pairwise_cases(factors)
        self._assert_full_pairwise_coverage(factors, cases)
        for index, case in enumerate(cases):
            with self.subTest(case_index=index, **case):
                self._run_pairwise_search_case(case)

    def _run_pairwise_search_case(self, case: dict[str, str]) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            second_root = "content_data" if case["script"] == "locate.sh" else "tips"
            self._seed_pairwise_search_tree(
                workspace, second_root, case["roots_state"], case["content_kind"]
            )
            arguments, expect_error = self._build_search_arguments(
                case["script"], case["query_kind"]
            )
            context = ExecutionContext(workspace, temp_probe_dir)
            result = execute_script(resolve_script(case["script"]), arguments, context)
            if expect_error:
                self.assertNotEqual(result.returncode, 0)
                self.assertNotEqual(result.stderr.strip(), "")
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self._assert_pairwise_search_stdout(case, result.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_pairwise_search_stdout(self, case: dict[str, str], stdout: str) -> None:
        self.assertNotIn("Binary file", stdout)
        if case["roots_state"] == "neither":
            self.assertEqual(stdout, "")
            return
        self.assertIn("doc.txt", stdout)
        is_tree_mode = case["script"] == "locate.sh" and case["query_kind"] == "default"
        if not is_tree_mode:
            self.assertNotIn("bin.png", stdout)

    def _seed_pairwise_search_tree(
        self, workspace: Path, second_root: str, roots_state: str, content_kind: str
    ) -> None:
        active_roots: list[str] = []
        if roots_state in ("both", "first_only"):
            active_roots.append("practice")
        if roots_state in ("both", "second_only"):
            active_roots.append(second_root)
        sample_line = "@snippet 한글토큰 -dash [meta] --tree --status\n"
        for root_name in active_roots:
            root_dir = workspace / root_name
            root_dir.mkdir(parents=True)
            (root_dir / "doc.txt").write_text(sample_line, encoding="utf-8")
            if content_kind == "binary_mixed":
                (root_dir / "bin.png").write_bytes(b"\x89PNG\x00" + sample_line.encode("utf-8"))

    def _build_search_arguments(
        self, script_name: str, query_kind: str
    ) -> tuple[list[str], bool]:
        flag_token = "--tree" if script_name == "locate.sh" else "--status"
        query_map: dict[str, tuple[list[str], bool]] = {
            "default": ([], False),
            "unicode": (["한글토큰"], False),
            "leading_dash": (["--", "-dash"], False),
            "regex_meta": (["[meta]"], False),
            "end_of_options": (["--", flag_token], False),
            "unknown_flag": (["--unknown-flag"], True),
            "empty": (["--", ""], True),
        }
        return query_map.get(query_kind, (["line1\nline2"], True))

    def _assert_full_pairwise_coverage(
        self, factor_levels: dict[str, tuple[str, ...]], cases: list[dict[str, str]]
    ) -> None:
        factor_names = list(factor_levels.keys())
        expected_pairs = _enumerate_all_pairs(factor_names, factor_levels)
        covered_pairs: set[tuple[str, str, str, str]] = set()
        for row in cases:
            covered_pairs |= _pairs_covered_by_row(factor_names, row)
        self.assertEqual(covered_pairs, expected_pairs)


if __name__ == "__main__":
    unittest.main()
