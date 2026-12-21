# ---
# title: tests/test_advanced_quality.py
# description: scripts/*.sh 동시성·TOCTOU 경합 및 결함 주입·시그널 카오스 고급 품질 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 단위 테스트가 놓친 동시 reset.sh 68.3% EACCES 경합 실패(CWE-367), TOCTOU 라이브 심링크 교체,
#   bash/zsh SIGTERM 임시 디렉토리 누수 및 자식 고아화, zsh ERR_EXIT(ZERR) 중도 실패·mv 실패·chmod 000 임시 파일 누수,
#   심링크 탈출(CWE-59), .skeleton/실습 디렉터리 권한 사전 거부, FIFO 블로킹 결함,
#   pipefail 기반 help.sh SIGPIPE/출력 오라클 계약을
#   전용 동시성·결함주입 모듈로 격리 검증하고 모듈 결합도(FF-06 <=15 imports)를 준수한다.
#   참고: 『리팩터링 2판』, 『소프트웨어 아키텍처 The Hard Parts』 Ch.1–2, 『클린 소프트웨어』 (SRP),
#   『Code Complete 2』 Ch.7·8·11, 『읽기 쉬운 코드』 Ch.2–3, 『유닛 테스팅 단위 테스트』 Ch.1·4,
#   『데이터 중심 어플리케이션 설계』 Ch.7–8, 『Efficient Linux at the Command Line』,
#   Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4,
#   ISTQB CTFL v4.0.1 §4.3, POSIX.1-2024 pipefail / trap EXIT/ZERR, PEP 8, PEP 257,
#   ISO/IEC 25010:2023 Maintainability/Security,
#   MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html), MITRE CWE-367.
# [동작] 준비: 격리 임시 작업공간·TMPDIR·스켈레톤·C++ 테스트 소스 생성 →
#   실행: 8프로세스 동시 reset/run/test, 라이브 심링크 TOCTOU 교체, bash/zsh SIGTERM·FIFO·권한 결함 주입 →
#   단언: 동시 경합 실패 0건, 외부 피해 파일 불변, 고아 프로세스·임시 파일 누수 0건
# [확인] python3 -B -m unittest, pytest, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] 차분·변형·상태기반·쌍대·변이·아키텍처 피트니스 검증은 각 전용 테스트 모듈로 분리되어 실행된다.

"""Concurrency, TOCTOU race, fault-injection, and signal-chaos tests for scripts/*.sh."""

from __future__ import annotations

import concurrent.futures
import hashlib
import os
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.quality_support import (
    ExecutionContext,
    available_shells,
    build_isolated_env,
    execute_script,
    resolve_script,
)

HELP_BANNER_LINE = "=" * 70 + "\n"
SIGPIPE_EXIT_CODE = 128 + signal.SIGPIPE


class TestConcurrencyAndToctou(unittest.TestCase):
    """Advanced Test 1: Concurrency & TOCTOU Race Testing (CC-01, CC-02, CC-04)."""

    def test_concurrent_eight_processes_reset_sh_zero_failures(self) -> None:
        """Verify eight concurrent reset.sh processes finish with zero failures or leftovers."""
        worker_count = 8
        rounds = 5
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "concurrent_kata"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            expected_hashes: dict[str, str] = {}
            for index in range(15):
                payload = f"# kata file {index}\nprint({index})\n".encode()
                skeleton_file = skeleton_dir / f"file_{index:02d}.py"
                skeleton_file.write_bytes(payload)
                skeleton_file.chmod(0o444)
                expected_hashes[skeleton_file.name] = hashlib.sha256(payload).hexdigest()

            context = ExecutionContext(workspace, temp_probe_dir)
            failures: list[str] = []
            for _ in range(rounds):
                self._corrupt_readonly_targets(kata_dir, expected_hashes)
                failures.extend(self._run_parallel_reset_wave(context, worker_count))

            self.assertEqual(failures, [], f"concurrent reset failures: {failures[:5]}")
            for file_name, expected_digest in expected_hashes.items():
                restored = kata_dir / file_name
                self.assertEqual(hashlib.sha256(restored.read_bytes()).hexdigest(), expected_digest)
                self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o644)
            leftovers = [name for name in os.listdir(kata_dir) if name.startswith(".reset.")]
            self.assertEqual(leftovers, [])

    def _corrupt_readonly_targets(
        self, kata_dir: Path, expected_hashes: dict[str, str]
    ) -> None:
        for file_name in expected_hashes:
            target_file = kata_dir / file_name
            if target_file.exists():
                target_file.chmod(0o644)
            target_file.write_bytes(b"CORRUPTED")
            target_file.chmod(0o444)

    def _run_parallel_reset_wave(
        self, context: ExecutionContext, worker_count: int
    ) -> list[str]:
        barrier = threading.Barrier(worker_count)

        def invoke_reset(_worker_id: int) -> str | None:
            barrier.wait(timeout=5.0)
            result = execute_script(resolve_script("reset.sh"), ["concurrent_kata"], context)
            if result.returncode != 0:
                return f"rc={result.returncode}: {result.stderr.strip()}"
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            outcomes = list(pool.map(invoke_reset, range(worker_count)))
        return [error for error in outcomes if error is not None]

    def test_toctou_live_symlink_swap_never_clobbers_outside_victim(self) -> None:
        """Verify live destination symlink races never overwrite files outside the kata."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            victim_file = workspace / "outside_victim.txt"
            victim_file.write_bytes(b"IMMUTABLE_VICTIM")
            victim_mode = stat.S_IMODE(victim_file.stat().st_mode)

            kata_dir = workspace / "practice" / "toctou_kata"
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "main.py").write_bytes(b"CLEAN_BODY\n")
            target_file = kata_dir / "main.py"
            stop_event = threading.Event()
            context = ExecutionContext(workspace, temp_probe_dir)
            attacker = threading.Thread(
                target=self._swap_symlink_until_stopped,
                args=(target_file, victim_file, stop_event),
                daemon=True,
            )
            attacker.start()
            try:
                for _ in range(12):
                    execute_script(resolve_script("reset.sh"), [str(kata_dir)], context)
            finally:
                stop_event.set()
                attacker.join(timeout=2.0)

            final_run = execute_script(resolve_script("reset.sh"), [str(kata_dir)], context)
            self.assertEqual(final_run.returncode, 0, final_run.stderr)
            self.assertEqual(victim_file.read_bytes(), b"IMMUTABLE_VICTIM")
            self.assertEqual(stat.S_IMODE(victim_file.stat().st_mode), victim_mode)
            self.assertFalse(target_file.is_symlink())
            self.assertEqual(target_file.read_bytes(), b"CLEAN_BODY\n")

    def _swap_symlink_until_stopped(
        self, target_file: Path, victim_file: Path, stop_event: threading.Event
    ) -> None:
        while not stop_event.is_set():
            try:
                if target_file.exists() or target_file.is_symlink():
                    target_file.unlink()
                os.symlink(str(victim_file), target_file)
            except OSError:
                pass
            time.sleep(0.002)

    def test_concurrent_cpp_run_and_test_zero_temp_leaks(self) -> None:
        """Verify parallel C++ run.sh and test.sh invocations leave TMPDIR empty."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "cpp_race"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.cpp").write_text(
                '#include <cstdio>\nint main() { std::puts("RUN_OK"); return 0; }\n',
                encoding="utf-8",
            )
            (kata_dir / "test.cpp").write_text(
                '#include <cstdio>\nint main() { std::puts("TEST_OK"); return 0; }\n',
                encoding="utf-8",
            )
            context = ExecutionContext(workspace, temp_probe_dir)
            tasks = [("run.sh", "RUN_OK\n")] * 4 + [("test.sh", "TEST_OK\n")] * 4
            barrier = threading.Barrier(len(tasks))

            def worker(pair: tuple[str, str]) -> tuple[int, str, str]:
                script_name, expected = pair
                barrier.wait(timeout=5.0)
                result = execute_script(resolve_script(script_name), [str(kata_dir)], context)
                return result.returncode, result.stdout, expected

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
                outcomes = list(pool.map(worker, tasks))
            for returncode, stdout, expected in outcomes:
                self.assertEqual(returncode, 0)
                self.assertEqual(stdout, expected)
            self.assertEqual(os.listdir(temp_probe_dir), [])


class TestFaultInjectionAndSignalChaos(unittest.TestCase):
    """Advanced Test 2: Fault-Injection & Signal Chaos Testing (FI-01..FI-05, EC-03, EC-06)."""

    def test_sigterm_during_cpp_run_and_test_zero_leaks_and_orphans(self) -> None:
        """Verify SIGTERM during C++ execution reaps child processes and temp dirs."""
        sleeper_cpp = (
            "#include <cstdio>\n"
            "#include <unistd.h>\n"
            "int main() {\n"
            '  std::printf("READY:%d\\n", static_cast<int>(getpid()));\n'
            "  std::fflush(stdout);\n"
            "  for (int tick = 0; tick < 20; ++tick) { sleep(1); }\n"
            "  return 0;\n"
            "}\n"
        )
        for shell_binary in available_shells():
            for script_name, source_name in (("run.sh", "main.cpp"), ("test.sh", "test.cpp")):
                with self.subTest(shell=shell_binary, script=script_name):
                    self._assert_sigterm_reaps_child_and_temp_dir(
                        shell_binary, script_name, source_name, sleeper_cpp
                    )

    def _assert_sigterm_reaps_child_and_temp_dir(
        self,
        shell_binary: str,
        script_name: str,
        source_name: str,
        cpp_source: str,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "sigterm_cpp"
            kata_dir.mkdir(parents=True)
            (kata_dir / source_name).write_text(cpp_source, encoding="utf-8")
            context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
            with subprocess.Popen(
                [shell_binary, str(resolve_script(script_name)), str(kata_dir)],
                cwd=str(workspace),
                env=build_isolated_env(context),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as process:
                assert process.stdout is not None
                ready_line = process.stdout.readline().strip()
                self.assertTrue(ready_line.startswith("READY:"), f"unexpected line: {ready_line!r}")
                child_pid = int(ready_line.split(":", 1)[1])
                self.assertEqual(
                    len(os.listdir(temp_probe_dir)),
                    1,
                    "Negative control failed: TMPDIR was not used by mktemp -d",
                )
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=3.0)
            time.sleep(0.05)
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks(self) -> None:
        """Verify reset.sh rejects skeleton symlinks and permission errors in isolated workspaces."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            secret_file = workspace / "outside_secret.txt"
            secret_file.write_text("TOP_SECRET", encoding="utf-8")
            outside_dir = workspace / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "leak.py").write_text("LEAKED", encoding="utf-8")
            context = ExecutionContext(workspace, temp_probe_dir)
            self._assert_symlink_escape_blocked(workspace, secret_file, outside_dir, context)
            self.assertEqual(os.listdir(temp_probe_dir), [])

        with tempfile.TemporaryDirectory() as perm_root:
            perm_workspace = Path(perm_root)
            perm_temp_dir = perm_workspace / "tmp_probe"
            perm_temp_dir.mkdir()
            self._assert_readonly_kata_rejected(perm_workspace, perm_temp_dir)
            self._assert_skeleton_dir_permissions_rejected(perm_workspace, perm_temp_dir)
            self._assert_unreadable_skeleton_file_clean(perm_workspace, perm_temp_dir)

    def _assert_symlink_escape_blocked(
        self,
        workspace: Path,
        secret_file: Path,
        outside_dir: Path,
        context: ExecutionContext,
    ) -> None:
        source_symlink_kata = workspace / "practice" / "source_symlink"
        (source_symlink_kata / ".skeleton").mkdir(parents=True)
        os.symlink(str(secret_file), source_symlink_kata / ".skeleton" / "main.py")
        source_symlink_run = execute_script(
            resolve_script("reset.sh"), [str(source_symlink_kata)], context
        )
        self.assertEqual(source_symlink_run.returncode, 1)
        self.assertFalse((source_symlink_kata / "main.py").exists())

        directory_symlink_kata = workspace / "practice" / "directory_symlink"
        directory_symlink_kata.mkdir(parents=True)
        os.symlink(str(outside_dir), directory_symlink_kata / ".skeleton")
        directory_symlink_run = execute_script(
            resolve_script("reset.sh"), [str(directory_symlink_kata)], context
        )
        self.assertEqual(directory_symlink_run.returncode, 1)
        self.assertFalse((directory_symlink_kata / "leak.py").exists())

        destination_link_kata = workspace / "practice" / "destination_directory_symlink"
        (destination_link_kata / ".skeleton").mkdir(parents=True)
        (destination_link_kata / ".skeleton" / "main.py").write_text("SAFE\n", encoding="utf-8")
        empty_outside = workspace / "empty_outside_dir"
        empty_outside.mkdir()
        os.symlink(str(empty_outside), destination_link_kata / "main.py")
        destination_symlink_run = execute_script(
            resolve_script("reset.sh"), [str(destination_link_kata)], context
        )
        self.assertEqual(destination_symlink_run.returncode, 0, destination_symlink_run.stderr)
        self.assertEqual(os.listdir(empty_outside), [])
        self.assertFalse((destination_link_kata / "main.py").is_symlink())

    def _assert_readonly_kata_rejected(self, workspace: Path, temp_probe_dir: Path) -> None:
        for kata_name, seed_file in (("readonly_with_file", True), ("readonly_empty_skel", False)):
            readonly_kata = workspace / "practice" / kata_name
            (readonly_kata / ".skeleton").mkdir(parents=True)
            if seed_file:
                (readonly_kata / ".skeleton" / "main.py").write_text("x\n", encoding="utf-8")
            readonly_kata.chmod(0o555)
            try:
                readonly_run = execute_script(
                    resolve_script("reset.sh"),
                    [str(readonly_kata)],
                    ExecutionContext(workspace, temp_probe_dir),
                )
                self.assertEqual(readonly_run.returncode, 1, f"readonly accepted: {kata_name}")
                self.assertIn("권한 오류", readonly_run.stderr)
                self.assertEqual(os.listdir(temp_probe_dir), [])
            finally:
                readonly_kata.chmod(0o755)

    def _assert_skeleton_dir_permissions_rejected(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        for label, mode in (("mode_000", 0o000), ("mode_111", 0o111), ("mode_444", 0o444)):
            kata_dir = workspace / "practice" / f"locked_skel_{label}"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            (skeleton_dir / "main.py").write_text("x\n", encoding="utf-8")
            skeleton_dir.chmod(mode)
            try:
                result = execute_script(
                    resolve_script("reset.sh"),
                    [str(kata_dir)],
                    ExecutionContext(workspace, temp_probe_dir),
                )
                self.assertEqual(result.returncode, 1, f".skeleton {label} must fail")
                self.assertIn("권한 오류", result.stderr, f"expected 권한 오류 for {label}")
                self.assertEqual(os.listdir(temp_probe_dir), [])
            finally:
                skeleton_dir.chmod(0o755)

    def _assert_unreadable_skeleton_file_clean(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        unreadable_kata = workspace / "practice" / "unreadable_source"
        (unreadable_kata / ".skeleton").mkdir(parents=True)
        (unreadable_kata / ".skeleton" / "a_first.py").write_text("ok\n", encoding="utf-8")
        unreadable_file = unreadable_kata / ".skeleton" / "z_locked.py"
        unreadable_file.write_text("x\n", encoding="utf-8")
        unreadable_file.chmod(0o000)
        try:
            for shell_binary in available_shells():
                context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
                failed = execute_script(resolve_script("reset.sh"), [str(unreadable_kata)], context)
                self.assertEqual(failed.returncode, 1)
                self.assertIn("권한 오류", failed.stderr)
                self.assertFalse((unreadable_kata / "a_first.py").exists())
                leftovers = [
                    name for name in os.listdir(unreadable_kata) if name.startswith(".reset.")
                ]
                self.assertEqual(leftovers, [], f"temp file leaked under {shell_binary}")
                self.assertEqual(
                    os.listdir(temp_probe_dir), [], f"TMPDIR leaked under {shell_binary}"
                )
        finally:
            unreadable_file.chmod(0o644)

    def test_reset_sh_recursive_locked_subdir_zero_leaks_all_shells(self) -> None:
        """Verify recursive reset.sh propagates find errors and leaks nothing under bash and zsh."""
        for shell_binary in available_shells():
            with self.subTest(shell=shell_binary), tempfile.TemporaryDirectory() as temp_root:
                workspace = Path(temp_root)
                temp_probe_dir = workspace / "tmp_probe"
                temp_probe_dir.mkdir()
                good_kata = workspace / "practice" / "a_good_kata"
                (good_kata / ".skeleton").mkdir(parents=True)
                (good_kata / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
                locked_subdir = workspace / "practice" / "locked_recursive_subdir"
                locked_subdir.mkdir(parents=True)
                locked_subdir.chmod(0o000)
                try:
                    context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
                    failed = execute_script(resolve_script("reset.sh"), ["practice"], context)
                    self.assertEqual(failed.returncode, 1)
                    self.assertIn("탐색 오류", failed.stderr)
                    self.assertFalse((good_kata / "main.py").exists())
                    self.assertEqual(
                        os.listdir(temp_probe_dir),
                        [],
                        f"recursive reset TMPDIR leaked under {shell_binary}",
                    )
                finally:
                    locked_subdir.chmod(0o755)

    def test_reset_sh_midloop_and_mv_failure_zero_leaks_all_shells(self) -> None:
        """Verify reset.sh leaves zero temp files on mid-loop and mv failures under bash and zsh."""
        for shell_binary in available_shells():
            with self.subTest(shell=shell_binary, case="midloop"):
                self._assert_midloop_recursive_failure_clean(shell_binary)
            with self.subTest(shell=shell_binary, case="mv_failure"):
                self._assert_mv_failure_clean(shell_binary)

    def _assert_midloop_recursive_failure_clean(self, shell_binary: str) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            first_kata = workspace / "practice" / "a_good"
            (first_kata / ".skeleton").mkdir(parents=True)
            (first_kata / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
            second_kata = workspace / "practice" / "b_bad"
            (second_kata / ".skeleton").mkdir(parents=True)
            secret_file = workspace / "secret.txt"
            secret_file.write_text("SECRET\n", encoding="utf-8")
            os.symlink(str(secret_file), second_kata / ".skeleton" / "main.py")
            context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
            failed = execute_script(resolve_script("reset.sh"), ["practice"], context)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("보안 오류", failed.stderr)
            self.assertEqual(
                os.listdir(temp_probe_dir),
                [],
                f"mid-loop reset TMPDIR leaked under {shell_binary}",
            )

    def _assert_mv_failure_clean(self, shell_binary: str) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            stub_bin = workspace / "stub_bin"
            stub_bin.mkdir()
            mv_stub = stub_bin / "mv"
            mv_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            mv_stub.chmod(0o755)
            kata_dir = workspace / "practice" / "mv_fail_kata"
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
            context = ExecutionContext(
                workspace, temp_probe_dir, shell_binary=shell_binary, extra_bin=stub_bin
            )
            failed = execute_script(resolve_script("reset.sh"), [str(kata_dir)], context)
            self.assertNotEqual(failed.returncode, 0)
            leftovers = [name for name in os.listdir(kata_dir) if name.startswith(".reset.")]
            self.assertEqual(leftovers, [], f".reset.* leaked on mv failure under {shell_binary}")
            self.assertEqual(
                os.listdir(temp_probe_dir),
                [],
                f"TMPDIR leaked on mv failure under {shell_binary}",
            )

    def test_fifo_broken_symlink_and_binary_safety(self) -> None:
        """Verify reset.sh, locate.sh, and snippets.sh handle FIFOs, dangling links, and binaries."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "fault_items"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            (skeleton_dir / "main.py").write_text("# @snippet needle_token\n", encoding="utf-8")
            os.mkfifo(skeleton_dir / "fifo_entry")
            (kata_dir / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00needle_token\x00")
            os.symlink(str(workspace / "nonexistent_target"), kata_dir / "dangling_link")

            context = ExecutionContext(workspace, temp_probe_dir)
            reset_run = execute_script(resolve_script("reset.sh"), [str(kata_dir)], context, timeout=3.0)
            self.assertEqual(reset_run.returncode, 0, reset_run.stderr)
            self.assertTrue((kata_dir / "main.py").is_file())

            for script_name in ("locate.sh", "snippets.sh"):
                search_run = execute_script(
                    resolve_script(script_name), ["needle_token"], context, timeout=3.0
                )
                self.assertEqual(search_run.returncode, 0, search_run.stderr)
                self.assertIn("main.py", search_run.stdout)
                self.assertNotIn("Binary file", search_run.stdout)
                self.assertNotIn("image.png", search_run.stdout)

    def test_missing_compiler_and_sigpipe_clean_failure(self) -> None:
        """Verify missing compilers fail cleanly without leaks and help.sh handles SIGPIPE."""
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "no_compiler"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
            (kata_dir / "test.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")

            minimal_environment = {
                "PATH": "/bin",
                "TMPDIR": str(temp_probe_dir),
                "LC_ALL": "C",
            }
            for script_name in ("run.sh", "test.sh"):
                result = subprocess.run(
                    ["/bin/bash", str(resolve_script(script_name)), str(kata_dir)],
                    cwd=str(workspace),
                    env=minimal_environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("clang++", result.stderr)
                self.assertEqual(os.listdir(temp_probe_dir), [])

            pipe_run = subprocess.run(
                [
                    "/bin/bash",
                    "-c",
                    'set -o pipefail; "$1" | head -n 1',
                    "--",
                    str(resolve_script("help.sh")),
                ],
                cwd=str(workspace),
                env=build_isolated_env(ExecutionContext(workspace, temp_probe_dir)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn(pipe_run.returncode, (0, SIGPIPE_EXIT_CODE))
            self.assertEqual(pipe_run.stdout, HELP_BANNER_LINE)
            self.assertEqual(pipe_run.stderr, "")
            self.assertEqual(os.listdir(temp_probe_dir), [])


if __name__ == "__main__":
    unittest.main()
