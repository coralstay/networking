# ---
# title: tests/test_scripts_idempotency.py
# description: scripts/*.sh 6종의 실행·멱등성·임시 파일 무누수·회귀·프로퍼티 기반 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 7개 handcrafted 트랙 공통 scripts/*.sh에서 발생한 mktemp 임시 디렉토리 누수,
#   공백·특수문자 경로 처리 결함, 옵션 주입·pipefail 실패, .book-sources/ 무시 누락을
#   회귀·프로퍼티 테스트로 영구 고정한다.
# [동작] 준비: 격리된 임시 작업 공간·TMPDIR·스텁 PATH 생성 → 실행: scripts/*.sh 6종을
#   실제 subprocess로 2회 연속 실행 및 bash -n/shellcheck/git check-ignore 수행 →
#   단언: 종료 코드·출력·파일 바이트/권한 멱등성(f(f(x))==f(x))과 TMPDIR 누수 0건 검증
# [확인] python3 -m unittest(stdlib 100회 시드 폴백) 및 pytest+Hypothesis 양쪽 통과 확인
# [한계] 격리 실행 환경에서 java 런타임 직접 실행이 제한되므로 main.java/test.java는 격리 PATH의 스텁 java로 위임 동작만 검증한다.

from __future__ import annotations

import json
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

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
SCRIPT_NAMES = (
    "help.sh",
    "locate.sh",
    "reset.sh",
    "run.sh",
    "snippets.sh",
    "test.sh",
)
FALLBACK_ITERATIONS = 100

SAFE_DIR_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-()[]가나다라마바사실습과제"
)
KEYWORD_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-.*+?[]()가나다실습"
)


def _clean_env(tmp_probe: Path, extra_bin: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    base_path = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
    env["PATH"] = f"{extra_bin}:{base_path}" if extra_bin else base_path
    env["TMPDIR"] = str(tmp_probe)
    env["LC_ALL"] = "C"
    return env


def _run_script(
    name: str,
    args: list[str],
    cwd: Path,
    tmp_probe: Path,
    extra_bin: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(SCRIPTS_DIR / name), *args],
        cwd=str(cwd),
        env=_clean_env(tmp_probe, extra_bin=extra_bin),
        capture_output=True,
        text=True,
        check=False,
    )


def _snapshot_tree(root: Path) -> dict[str, tuple[str, bytes | str, int]]:
    snap: dict[str, tuple[str, bytes | str, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for dname in dirnames:
            p = base / dname
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                snap[rel] = ("symlink", os.readlink(p), 0)
            else:
                snap[rel] = ("dir", b"", stat.S_IMODE(p.lstat().st_mode))
        for fname in filenames:
            p = base / fname
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                snap[rel] = ("symlink", os.readlink(p), 0)
            else:
                snap[rel] = (
                    "file",
                    p.read_bytes(),
                    stat.S_IMODE(p.lstat().st_mode),
                )
    return snap


def _make_stub_executable(bin_dir: Path, name: str, body: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / name
    stub.write_text(body, encoding="utf-8")
    stub.chmod(0o755)
    return stub


def _rand_dir_name(rng: random.Random) -> str:
    prefixes = ["", " ", "-", "한글 ", "kata "]
    suffixes = ["", " ", " 실습", "_01"]
    core = "".join(rng.choice(SAFE_DIR_ALPHABET) for _ in range(rng.randint(2, 10)))
    name = f"{rng.choice(prefixes)}{core}{rng.choice(suffixes)}"
    name = name.replace("/", "_").replace("\x00", "")
    if not name.strip() or name in {".", "..", ".skeleton"} or name.startswith("."):
        name = f"kata {rng.randint(1, 9999)}"
    return name


def _rand_keyword(rng: random.Random, forbidden: set[str]) -> str:
    prefixes = ["", "-", "--", "[", "한글-"]
    for _ in range(50):
        core = "".join(
            rng.choice(KEYWORD_ALPHABET) for _ in range(rng.randint(2, 12))
        )
        kw = f"{rng.choice(prefixes)}{core}".strip("\r\n")
        if kw and kw not in forbidden:
            return kw
    return "fallback-token"


def _dual_property(
    *,
    strategies_fn: Callable[[], dict[str, object]],
    fallback_gen: Callable[[random.Random], dict[str, object]],
    max_examples: int = 25,
    seed: int = 20261211,
) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Run with Hypothesis @given when available, else seeded stdlib loop."""

    def decorator(fn: Callable[..., None]) -> Callable[..., None]:
        if HAS_HYPOTHESIS:
            strat_kwargs = strategies_fn()

            @settings(max_examples=max_examples, deadline=None, database=None)
            @given(**strat_kwargs)
            def wrapped_hypothesis(self: unittest.TestCase, **kwargs: object) -> None:
                fn(self, **kwargs)

            wrapped_hypothesis.__name__ = fn.__name__
            return wrapped_hypothesis

        def wrapped_fallback(self: unittest.TestCase) -> None:
            rng = random.Random(seed)
            for idx in range(FALLBACK_ITERATIONS):
                kwargs = fallback_gen(rng)
                with self.subTest(iteration=idx):
                    fn(self, **kwargs)

        wrapped_fallback.__name__ = fn.__name__
        return wrapped_fallback

    return decorator


def _hyp_dir_name() -> object:
    return (
        st.text(alphabet=SAFE_DIR_ALPHABET, min_size=1, max_size=14)
        .filter(lambda s: s not in {".", "..", ".skeleton"})
        .filter(lambda s: not s.startswith(".") and bool(s.strip()))
    )


def _hyp_keyword(forbidden: set[str]) -> object:
    return st.text(alphabet=KEYWORD_ALPHABET, min_size=1, max_size=14).filter(
        lambda s: s not in forbidden
    )


class TestScriptsStaticAndMetadata(unittest.TestCase):
    def test_all_scripts_exist_executable_and_pass_bash_n(self) -> None:
        for name in SCRIPT_NAMES:
            path = SCRIPTS_DIR / name
            self.assertTrue(path.is_file(), f"missing script: {path}")
            self.assertTrue(
                os.access(path, os.X_OK), f"script not executable: {path}"
            )
            res = subprocess.run(
                ["bash", "-n", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"bash -n failed for {name}: {res.stderr}")

    def test_all_scripts_pass_shellcheck(self) -> None:
        shellcheck = Path.home() / "githubs" / "bin" / "shellcheck"
        if not shellcheck.exists():
            found = shutil.which("shellcheck")
            if not found:
                self.skipTest("shellcheck not found")
            shellcheck = Path(found)
        res = subprocess.run(
            [str(shellcheck), *(str(SCRIPTS_DIR / n) for n in SCRIPT_NAMES)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"shellcheck reported issues:\n{res.stdout}\n{res.stderr}",
        )

    def test_gitignore_ignores_book_sources(self) -> None:
        gitignore = REPO_ROOT / ".gitignore"
        self.assertTrue(gitignore.is_file(), ".gitignore missing")
        lines = [line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(
            any(".book-sources/" in line and not line.startswith("#") for line in lines),
            ".gitignore must ignore .book-sources/",
        )
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(
                ["git", "init", "-q"],
                cwd=str(repo),
                check=True,
                capture_output=True,
            )
            shutil.copy2(gitignore, repo / ".gitignore")
            bs = repo / ".book-sources"
            bs.mkdir()
            target = repo / "dummy_target"
            target.mkdir()
            os.symlink(str(target), bs / "sample-book")
            chk = subprocess.run(
                ["git", "check-ignore", "-q", ".book-sources/sample-book"],
                cwd=str(repo),
                check=False,
            )
            self.assertEqual(chk.returncode, 0, ".book-sources symlink not ignored by .gitignore")

    def test_migrated_book_sources_manifest_clean(self) -> None:
        if REPO_ROOT.name not in {"handcrafted-cpp", "handcrafted-java"}:
            return
        migrated = {"ostep-code", "tlpi-dist", "Pro-Spring-7"}
        oss_dir = REPO_ROOT / ".opensource"
        actual_symlinks = sorted(
            p.name for p in oss_dir.iterdir() if p.is_symlink()
        )
        for fname in ("MANIFEST.json", "BOOK_OSS_MAP.json"):
            fpath = oss_dir / fname
            self.assertTrue(fpath.is_file(), f"missing {fpath}")
            data = json.loads(fpath.read_text(encoding="utf-8"))
            slugs = sorted(pkg["slug"] for pkg in data["linked_packages"])
            self.assertEqual(data["linked_packages_count"], len(data["linked_packages"]))
            self.assertTrue(migrated.isdisjoint(slugs), f"migrated slug left in {fname}")
            self.assertEqual(slugs, actual_symlinks)
            for pkg in data["linked_packages"]:
                self.assertTrue((REPO_ROOT / pkg["symlink"]).exists(), pkg["symlink"])
                self.assertTrue((oss_dir / pkg["target"]).exists(), pkg["target"])
                for dp in pkg.get("doc_paths", []):
                    self.assertTrue((REPO_ROOT / dp).exists(), dp)
            for book, binfo in data.get("book_oss_bindings", {}).items():
                for pkg in binfo.get("oss_packages", []):
                    self.assertNotIn(pkg["slug"], migrated, f"{book} still references {pkg['slug']}")
                    self.assertTrue((REPO_ROOT / pkg["local_path"]).exists(), pkg["local_path"])
                    self.assertTrue((oss_dir / pkg["central_path"]).exists(), pkg["central_path"])
                    for dp in pkg.get("doc_paths", []):
                        self.assertTrue((REPO_ROOT / dp).exists(), dp)


class TestScriptsRegressionAndIdempotency(unittest.TestCase):
    def test_help_sh_idempotency_and_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            for args in ([], ["-h"], ["--help"]):
                r1 = _run_script("help.sh", args, ws, tmp_probe)
                r2 = _run_script("help.sh", args, ws, tmp_probe)
                self.assertEqual(r1.returncode, 0)
                self.assertEqual(r1.returncode, r2.returncode)
                self.assertEqual(r1.stdout, r2.stdout)
                self.assertEqual(r1.stderr, "")
                self.assertEqual(r2.stderr, "")
                self.assertIn("./scripts/run.sh", r1.stdout)
                self.assertEqual(os.listdir(tmp_probe), [])

    def test_locate_sh_missing_dirs_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()

            # Neither practice nor content_data exists
            r_empty = _run_script("locate.sh", ["--tree"], ws, tmp_probe)
            self.assertEqual(r_empty.returncode, 0)
            self.assertEqual(r_empty.stdout, "")

            # Only practice exists (regression for pipefail failure)
            kdir = ws / "practice" / "도서 1" / "01 장"
            kdir.mkdir(parents=True)
            (kdir / "main.py").write_text("print('hello -flag [item]')\n", encoding="utf-8")

            r1 = _run_script("locate.sh", [], ws, tmp_probe)
            r2 = _run_script("locate.sh", ["--tree"], ws, tmp_probe)
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertIn("practice/도서 1/01 장/main.py", r1.stdout)

            # Leading-dash query & regex chars must not inject options or fail
            d1 = _run_script("locate.sh", ["-flag"], ws, tmp_probe)
            d2 = _run_script("locate.sh", ["-flag"], ws, tmp_probe)
            self.assertEqual(d1.returncode, 0)
            self.assertEqual(d1.stdout, d2.stdout)
            self.assertIn("-flag", d1.stdout)

            # Empty arg & extra args fail cleanly
            self.assertNotEqual(_run_script("locate.sh", [""], ws, tmp_probe).returncode, 0)
            self.assertNotEqual(_run_script("locate.sh", ["a", "b"], ws, tmp_probe).returncode, 0)
            self.assertEqual(_run_script("locate.sh", ["--help"], ws, tmp_probe).returncode, 0)
            self.assertEqual(os.listdir(tmp_probe), [])

    def test_snippets_sh_fallback_and_doctree_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()

            # Missing practice & tips exits 0 cleanly
            self.assertEqual(_run_script("snippets.sh", [], ws, tmp_probe).returncode, 0)

            pdir = ws / "practice" / "한글 책"
            pdir.mkdir(parents=True)
            (pdir / "main.py").write_text("# @snippet demo_func\n", encoding="utf-8")

            r1 = _run_script("snippets.sh", [], ws, tmp_probe)
            r2 = _run_script("snippets.sh", [], ws, tmp_probe)
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertIn("demo_func", r1.stdout)

            # doctree-only flags fail loudly when doctree is not in PATH
            for flag_args in (
                ["--status"],
                ["--verify", "sym"],
                ["--export"],
                ["--export-blog"],
                [""],
                ["a", "b"],
            ):
                bad = _run_script("snippets.sh", flag_args, ws, tmp_probe)
                self.assertNotEqual(bad.returncode, 0, f"expected error for {flag_args}")
                self.assertNotEqual(bad.stderr.strip(), "")

            self.assertEqual(_run_script("snippets.sh", ["--help"], ws, tmp_probe).returncode, 0)

            # With mock doctree in PATH, delegates cleanly and preserves exit code
            mock_bin = ws / "mock_bin"
            _make_stub_executable(
                mock_bin,
                "doctree",
                "#!/usr/bin/env bash\nprintf 'MOCK:%s\\n' \"$*\"\nexit 7\n",
            )
            m1 = _run_script(
                "snippets.sh", ["--verify", "my_sym"], ws, tmp_probe, extra_bin=mock_bin
            )
            m2 = _run_script(
                "snippets.sh", ["--verify", "my_sym"], ws, tmp_probe, extra_bin=mock_bin
            )
            self.assertEqual(m1.returncode, 7)
            self.assertEqual(m1.stdout, "MOCK:snippet --verify my_sym\n")
            self.assertEqual(m1.stdout, m2.stdout)
            self.assertEqual(os.listdir(tmp_probe), [])

    def test_reset_sh_special_paths_symlinks_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()

            special_names = [
                " leading space ",
                "-dash-kata",
                "한글 공백 (실습) [1]",
                "line1\nline2",
            ]
            for idx, name in enumerate(special_names):
                kdir = ws / "practice" / name
                skel = kdir / ".skeleton"
                skel.mkdir(parents=True)
                orig = f"# clean {idx}\nprint({idx})\n".encode()
                (skel / "main.py").write_bytes(orig)
                (skel / "test.sql").write_bytes(b"SELECT 1;\n")
                # Corrupt in different ways: overwrite+chmod 444, symlink, delete
                (kdir / "main.py").write_bytes(b"BROKEN")
                (kdir / "main.py").chmod(0o444)
                outside = ws / f"outside_{idx}.txt"
                outside.write_text("DO NOT OVERWRITE", encoding="utf-8")
                os.symlink(str(outside), kdir / "test.sql")

            r1 = _run_script("reset.sh", ["practice/"], ws, tmp_probe)
            snap1 = _snapshot_tree(ws / "practice")
            r2 = _run_script("reset.sh", ["practice"], ws, tmp_probe)
            snap2 = _snapshot_tree(ws / "practice")

            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertEqual(snap1, snap2)

            for idx, name in enumerate(special_names):
                kdir = ws / "practice" / name
                self.assertEqual(
                    (kdir / "main.py").read_bytes(),
                    f"# clean {idx}\nprint({idx})\n".encode(),
                )
                self.assertEqual(stat.S_IMODE((kdir / "main.py").stat().st_mode), 0o644)
                self.assertFalse((kdir / "test.sql").is_symlink())
                self.assertEqual((kdir / "test.sql").read_bytes(), b"SELECT 1;\n")
                # Outside symlink target was NOT clobbered
                self.assertEqual((ws / f"outside_{idx}.txt").read_text(), "DO NOT OVERWRITE")

            # Direct shortcut target & leading-dash relative target
            dash_rel = _run_script("reset.sh", ["-dash-kata"], ws, tmp_probe)
            self.assertEqual(dash_rel.returncode, 0, dash_rel.stderr)

            # Destination replaced by directory must fail safely without deleting dir
            bad_kata = ws / "practice" / "dir_collision"
            (bad_kata / ".skeleton").mkdir(parents=True)
            (bad_kata / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
            (bad_kata / "main.py").mkdir()
            r_col = _run_script("reset.sh", [str(bad_kata)], ws, tmp_probe)
            self.assertNotEqual(r_col.returncode, 0)
            self.assertTrue((bad_kata / "main.py").is_dir())

            # Error cases
            for bad_args in ([], [""], ["nonexistent_xyz"], ["practice", "extra"]):
                self.assertNotEqual(_run_script("reset.sh", bad_args, ws, tmp_probe).returncode, 0)
            self.assertEqual(_run_script("reset.sh", ["--help"], ws, tmp_probe).returncode, 0)
            self.assertEqual(os.listdir(tmp_probe), [])

    def test_run_sh_cpp_java_py_sql_and_zero_tmp_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()

            # 1. C++ success with spaces/Unicode path & CLI args -> 0 TMPDIR leaks
            cpp_ok = ws / "practice" / "한글 C++ 실습"
            cpp_ok.mkdir(parents=True)
            (cpp_ok / "main.cpp").write_text(
                '#include <cstdio>\n'
                'int main(int argc, char** argv) {\n'
                '  std::printf("CPP:%s\\n", argc > 1 ? argv[1] : "none");\n'
                '  return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            r1 = _run_script("run.sh", [str(cpp_ok), "arg 1"], ws, tmp_probe)
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after run.sh cpp ok")
            r2 = _run_script("run.sh", [str(cpp_ok), "arg 1"], ws, tmp_probe)
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after 2nd run.sh cpp ok")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, "CPP:arg 1\n")
            self.assertEqual((r1.returncode, r1.stdout, r1.stderr), (r2.returncode, r2.stdout, r2.stderr))

            # 2. C++ non-zero exit code -> preserved & 0 TMPDIR leaks
            cpp_rc = ws / "practice" / "-cpp-rc"
            cpp_rc.mkdir(parents=True)
            (cpp_rc / "main.cpp").write_text("int main() { return 19; }\n", encoding="utf-8")
            rc1 = _run_script("run.sh", ["-cpp-rc"], ws, tmp_probe)
            rc2 = _run_script("run.sh", [str(cpp_rc / "main.cpp")], ws, tmp_probe)
            self.assertEqual(rc1.returncode, 19)
            self.assertEqual(rc2.returncode, 19)
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after run.sh cpp rc")

            # 3. C++ compile error -> fails & 0 TMPDIR leaks
            cpp_err = ws / "practice" / "cpp broken"
            cpp_err.mkdir(parents=True)
            (cpp_err / "main.cpp").write_text("int main( { BROKEN\n", encoding="utf-8")
            e1 = _run_script("run.sh", [str(cpp_err)], ws, tmp_probe)
            self.assertNotEqual(e1.returncode, 0)
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after run.sh compile error")

            # 4. Java via stub java in isolated PATH
            mock_bin = ws / "mock_bin"
            _make_stub_executable(
                mock_bin,
                "java",
                "#!/usr/bin/env bash\nprintf 'JAVA:%s|%s\\n' \"$1\" \"${2:-}\"\nexit 0\n",
            )
            java_dir = ws / "practice" / "자바 실습"
            java_dir.mkdir(parents=True)
            (java_dir / "main.java").write_text("class Main {}\n", encoding="utf-8")
            j1 = _run_script("run.sh", [str(java_dir), "hello"], ws, tmp_probe, extra_bin=mock_bin)
            j2 = _run_script("run.sh", [str(java_dir), "hello"], ws, tmp_probe, extra_bin=mock_bin)
            self.assertEqual(j1.returncode, 0)
            self.assertEqual(j1.stdout, j2.stdout)
            self.assertIn("main.java|hello", j1.stdout)

            # 5. Python direct file & flag forwarding (--help goes to main.py when 2nd arg)
            py_dir = ws / "practice" / "파이썬 실습"
            py_dir.mkdir(parents=True)
            (py_dir / "main.py").write_text(
                "import sys\nprint('PY:' + ','.join(sys.argv[1:]))\n", encoding="utf-8"
            )
            p1 = _run_script("run.sh", [str(py_dir), "--help", "-v"], ws, tmp_probe)
            p2 = _run_script("run.sh", [str(py_dir / "main.py"), "--help", "-v"], ws, tmp_probe)
            self.assertEqual(p1.returncode, 0)
            self.assertEqual(p1.stdout, "PY:--help,-v\n")
            self.assertEqual(p1.stdout, p2.stdout)

            # 6. SQL & invalid inputs
            sql_dir = ws / "practice" / "SQL 실습"
            sql_dir.mkdir(parents=True)
            (sql_dir / "main.sql").write_text("SELECT 42;\n", encoding="utf-8")
            s1 = _run_script("run.sh", [str(sql_dir)], ws, tmp_probe)
            s2 = _run_script("run.sh", [str(sql_dir) + "/"], ws, tmp_probe)
            self.assertEqual(s1.returncode, 0)
            self.assertEqual(s1.stdout, "SELECT 42;\n")
            self.assertEqual(s1.stdout, s2.stdout)

            empty_dir = ws / "practice" / "empty_dir"
            empty_dir.mkdir()
            (empty_dir / "README.txt").write_text("not runnable", encoding="utf-8")
            for bad in ([], [""], ["missing_dir"], [str(empty_dir)], [str(empty_dir / "README.txt")]):
                self.assertNotEqual(_run_script("run.sh", bad, ws, tmp_probe).returncode, 0)
            self.assertEqual(_run_script("run.sh", ["--help"], ws, tmp_probe).returncode, 0)
            self.assertEqual(os.listdir(tmp_probe), [])

    def test_test_sh_cpp_java_py_sql_and_zero_tmp_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()

            # 1. C++ pass, fail, compile error -> 0 TMPDIR leaks
            cpp_pass = ws / "practice" / "한글 C++ 테스트"
            cpp_pass.mkdir(parents=True)
            (cpp_pass / "test.cpp").write_text(
                '#include <cstdio>\nint main() { std::puts("PASS"); return 0; }\n',
                encoding="utf-8",
            )
            t1 = _run_script("test.sh", [str(cpp_pass)], ws, tmp_probe)
            t2 = _run_script("test.sh", [str(cpp_pass) + "/"], ws, tmp_probe)
            self.assertEqual(t1.returncode, 0, t1.stderr)
            self.assertEqual((t1.returncode, t1.stdout, t1.stderr), (t2.returncode, t2.stdout, t2.stderr))
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after test.sh cpp pass")

            cpp_fail = ws / "practice" / "cpp fail"
            cpp_fail.mkdir(parents=True)
            (cpp_fail / "test.cpp").write_text("int main() { return 5; }\n", encoding="utf-8")
            f1 = _run_script("test.sh", [str(cpp_fail)], ws, tmp_probe)
            self.assertEqual(f1.returncode, 5)
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after test.sh cpp fail")

            cpp_err = ws / "practice" / "cpp syntax err"
            cpp_err.mkdir(parents=True)
            (cpp_err / "test.cpp").write_text("syntax error ;;;\n", encoding="utf-8")
            ce = _run_script("test.sh", [str(cpp_err)], ws, tmp_probe)
            self.assertNotEqual(ce.returncode, 0)
            self.assertEqual(os.listdir(tmp_probe), [], "TMPDIR leaked after test.sh compile error")

            # 2. Java via stub
            mock_bin = ws / "mock_bin"
            _make_stub_executable(
                mock_bin,
                "java",
                "#!/usr/bin/env bash\nprintf 'JTEST:%s\\n' \"$1\"\nexit 0\n",
            )
            java_dir = ws / "practice" / "자바 테스트"
            java_dir.mkdir(parents=True)
            (java_dir / "test.java").write_text("class Test {}\n", encoding="utf-8")
            jt1 = _run_script("test.sh", [str(java_dir)], ws, tmp_probe, extra_bin=mock_bin)
            jt2 = _run_script("test.sh", [str(java_dir)], ws, tmp_probe, extra_bin=mock_bin)
            self.assertEqual(jt1.returncode, 0)
            self.assertEqual(jt1.stdout, jt2.stdout)

            # 3. SQL valid vs invalid & trailing slash normalization
            sql_ok = ws / "practice" / "SQL 테스트"
            sql_ok.mkdir(parents=True)
            (sql_ok / "test.sql").write_text("explain select 1;\n", encoding="utf-8")
            sq1 = _run_script("test.sh", [str(sql_ok)], ws, tmp_probe)
            sq2 = _run_script("test.sh", [str(sql_ok) + "/"], ws, tmp_probe)
            self.assertEqual(sq1.returncode, 0)
            self.assertEqual(sq1.stdout, sq2.stdout)
            self.assertNotIn("//test.sql", sq2.stdout)

            sql_bad = ws / "practice" / "SQL 실패"
            sql_bad.mkdir(parents=True)
            (sql_bad / "test.sql").write_text("-- empty comment only\n", encoding="utf-8")
            sb = _run_script("test.sh", [str(sql_bad)], ws, tmp_probe)
            self.assertNotEqual(sb.returncode, 0)
            self.assertNotEqual(sb.stderr.strip(), "")

            # 4. Invalid args
            for bad in ([], [""], ["missing_xyz"], [str(sql_ok), "extra"]):
                self.assertNotEqual(_run_script("test.sh", bad, ws, tmp_probe).returncode, 0)
            self.assertEqual(_run_script("test.sh", ["--help"], ws, tmp_probe).returncode, 0)
            self.assertEqual(os.listdir(tmp_probe), [])


class TestScriptsPropertyBased(unittest.TestCase):
    @_dual_property(
        strategies_fn=lambda: {
            "args": st.lists(
                st.text(alphabet=KEYWORD_ALPHABET, min_size=0, max_size=12),
                min_size=1,
                max_size=3,
            ).filter(lambda xs: xs not in (["-h"], ["--help"]))
        },
        fallback_gen=lambda rng: {
            "args": [
                _rand_keyword(rng, {"-h", "--help"})
                for _ in range(rng.randint(1, 3))
            ]
        },
        max_examples=30,
        seed=101,
    )
    def test_pbt_help_rejects_arbitrary_non_help_args(self, args: list[str]) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            r1 = _run_script("help.sh", args, ws, tmp_probe)
            r2 = _run_script("help.sh", args, ws, tmp_probe)
            self.assertNotEqual(r1.returncode, 0)
            self.assertEqual((r1.returncode, r1.stdout, r1.stderr), (r2.returncode, r2.stdout, r2.stderr))
            self.assertEqual(os.listdir(tmp_probe), [])

    @_dual_property(
        strategies_fn=lambda: {
            "dir_name": _hyp_dir_name(),
            "keyword": _hyp_keyword({"-h", "--help", "--tree"}),
        },
        fallback_gen=lambda rng: {
            "dir_name": _rand_dir_name(rng),
            "keyword": _rand_keyword(rng, {"-h", "--help", "--tree"}),
        },
        max_examples=30,
        seed=202,
    )
    def test_pbt_locate_fixed_string_and_idempotency(
        self, dir_name: str, keyword: str
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            kdir = ws / "practice" / dir_name
            kdir.mkdir(parents=True)
            (kdir / "note.txt").write_text(f"prefix {keyword} suffix\n", encoding="utf-8")

            r1 = _run_script("locate.sh", [keyword], ws, tmp_probe)
            r2 = _run_script("locate.sh", [keyword], ws, tmp_probe)
            self.assertEqual(r1.returncode, 0, f"failed for kw={keyword!r}: {r1.stderr}")
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertIn(keyword, r1.stdout)
            self.assertEqual(os.listdir(tmp_probe), [])

    @_dual_property(
        strategies_fn=lambda: {
            "dir_name": _hyp_dir_name(),
            "keyword": _hyp_keyword(
                {"-h", "--help", "--status", "--verify", "--export", "--export-blog"}
            ),
        },
        fallback_gen=lambda rng: {
            "dir_name": _rand_dir_name(rng),
            "keyword": _rand_keyword(
                rng, {"-h", "--help", "--status", "--verify", "--export", "--export-blog"}
            ),
        },
        max_examples=30,
        seed=303,
    )
    def test_pbt_snippets_fallback_fixed_string_and_idempotency(
        self, dir_name: str, keyword: str
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            kdir = ws / "practice" / dir_name
            kdir.mkdir(parents=True)
            (kdir / "main.py").write_text(f"# token: {keyword}\n", encoding="utf-8")

            r1 = _run_script("snippets.sh", [keyword], ws, tmp_probe)
            r2 = _run_script("snippets.sh", [keyword], ws, tmp_probe)
            self.assertEqual(r1.returncode, 0, f"failed for kw={keyword!r}: {r1.stderr}")
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertIn(keyword, r1.stdout)
            self.assertEqual(os.listdir(tmp_probe), [])

    @_dual_property(
        strategies_fn=lambda: {
            "dir_names": st.lists(_hyp_dir_name(), min_size=1, max_size=3, unique=True),
            "skel_payloads": st.fixed_dictionaries(
                {
                    "main.py": st.binary(min_size=0, max_size=80),
                    "test.py": st.binary(min_size=0, max_size=80),
                    "main.sql": st.binary(min_size=0, max_size=80),
                }
            ),
            "mutation_kind": st.sampled_from(["overwrite", "delete", "readonly", "symlink"]),
            "corrupt_bytes": st.binary(min_size=0, max_size=60),
        },
        fallback_gen=lambda rng: {
            "dir_names": list(
                dict.fromkeys(_rand_dir_name(rng) for _ in range(rng.randint(1, 3)))
            ),
            "skel_payloads": {
                "main.py": rng.randbytes(rng.randint(0, 80)),
                "test.py": rng.randbytes(rng.randint(0, 80)),
                "main.sql": rng.randbytes(rng.randint(0, 80)),
            },
            "mutation_kind": rng.choice(["overwrite", "delete", "readonly", "symlink"]),
            "corrupt_bytes": rng.randbytes(rng.randint(0, 60)),
        },
        max_examples=30,
        seed=404,
    )
    def test_pbt_reset_idempotency_and_corruption_recovery(
        self,
        dir_names: list[str],
        skel_payloads: dict[str, bytes],
        mutation_kind: str,
        corrupt_bytes: bytes,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            sentinel = ws / "sentinel.txt"
            sentinel.write_bytes(b"SENTINEL")

            for dname in dir_names:
                kdir = ws / "practice" / dname
                skel = kdir / ".skeleton"
                skel.mkdir(parents=True, exist_ok=True)
                for fname, payload in skel_payloads.items():
                    (skel / fname).write_bytes(payload)
                    dest = kdir / fname
                    if mutation_kind == "overwrite":
                        dest.write_bytes(corrupt_bytes)
                    elif mutation_kind == "readonly":
                        dest.write_bytes(corrupt_bytes)
                        dest.chmod(0o444)
                    elif mutation_kind == "symlink":
                        if dest.exists() or dest.is_symlink():
                            dest.unlink()
                        os.symlink(str(sentinel), dest)
                    elif mutation_kind == "delete" and (dest.exists() or dest.is_symlink()):
                        dest.unlink()

            r1 = _run_script("reset.sh", ["practice"], ws, tmp_probe)
            snap1 = _snapshot_tree(ws / "practice")
            r2 = _run_script("reset.sh", ["practice"], ws, tmp_probe)
            snap2 = _snapshot_tree(ws / "practice")

            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertEqual(r1.stderr, r2.stderr)
            self.assertEqual(snap1, snap2, "reset(reset(x)) != reset(x)")
            self.assertEqual(sentinel.read_bytes(), b"SENTINEL")
            for dname in dir_names:
                kdir = ws / "practice" / dname
                for fname, payload in skel_payloads.items():
                    dest = kdir / fname
                    self.assertFalse(dest.is_symlink())
                    self.assertEqual(dest.read_bytes(), payload)
                    self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o644)
            self.assertEqual(os.listdir(tmp_probe), [])

    @_dual_property(
        strategies_fn=lambda: {
            "dir_name": _hyp_dir_name(),
            "kind": st.sampled_from(["sql", "sql", "py"]),
            "payload": st.text(alphabet=KEYWORD_ALPHABET, min_size=1, max_size=40),
            "exit_code": st.integers(min_value=0, max_value=125),
        },
        fallback_gen=lambda rng: {
            "dir_name": _rand_dir_name(rng),
            "kind": "py" if rng.random() < 0.1 else "sql",
            "payload": _rand_keyword(rng, set()),
            "exit_code": rng.randint(0, 125),
        },
        max_examples=25,
        seed=505,
    )
    def test_pbt_run_sh_idempotency_and_exit_code(
        self, dir_name: str, kind: str, payload: str, exit_code: int
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            kdir = ws / "practice" / dir_name
            kdir.mkdir(parents=True)
            if kind == "sql":
                content = f"-- {payload}\nSELECT 1;\n"
                (kdir / "main.sql").write_text(content, encoding="utf-8")
                expected_rc = 0
                expected_out = content
                args = [str(kdir)]
            else:
                (kdir / "main.py").write_text(
                    "import sys\n"
                    "print(sys.argv[1])\n"
                    f"sys.exit({exit_code})\n",
                    encoding="utf-8",
                )
                expected_rc = exit_code
                expected_out = f"{payload}\n"
                args = [str(kdir), payload]

            r1 = _run_script("run.sh", args, ws, tmp_probe)
            r2 = _run_script("run.sh", args, ws, tmp_probe)
            self.assertEqual(r1.returncode, expected_rc)
            self.assertEqual(r1.stdout, expected_out)
            self.assertEqual((r1.returncode, r1.stdout, r1.stderr), (r2.returncode, r2.stdout, r2.stderr))
            self.assertEqual(os.listdir(tmp_probe), [])

    @_dual_property(
        strategies_fn=lambda: {
            "dir_name": _hyp_dir_name(),
            "mode": st.sampled_from(["sql_valid", "sql_invalid", "py"]),
            "keyword": st.sampled_from(["SELECT", "select", "CREATE", "INSERT", "EXPLAIN", "Explain"]),
            "exit_code": st.integers(min_value=0, max_value=125),
        },
        fallback_gen=lambda rng: {
            "dir_name": _rand_dir_name(rng),
            "mode": "py"
            if rng.random() < 0.1
            else rng.choice(["sql_valid", "sql_invalid"]),
            "keyword": rng.choice(["SELECT", "select", "CREATE", "INSERT", "EXPLAIN", "Explain"]),
            "exit_code": rng.randint(0, 125),
        },
        max_examples=25,
        seed=606,
    )
    def test_pbt_test_sh_idempotency_and_verdict(
        self, dir_name: str, mode: str, keyword: str, exit_code: int
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            tmp_probe = ws / "tmp_probe"
            tmp_probe.mkdir()
            kdir = ws / "practice" / dir_name
            kdir.mkdir(parents=True)
            if mode == "sql_valid":
                (kdir / "test.sql").write_text(f"{keyword} 1;\n", encoding="utf-8")
                expected_rc = 0
            elif mode == "sql_invalid":
                (kdir / "test.sql").write_text("-- no ddl or dml here\n", encoding="utf-8")
                expected_rc = 1
            else:
                (kdir / "test.py").write_text(
                    f"import sys\nsys.exit({exit_code})\n", encoding="utf-8"
                )
                expected_rc = exit_code

            r1 = _run_script("test.sh", [str(kdir)], ws, tmp_probe)
            r2 = _run_script("test.sh", [str(kdir)], ws, tmp_probe)
            self.assertEqual(r1.returncode, expected_rc)
            self.assertEqual((r1.returncode, r1.stdout, r1.stderr), (r2.returncode, r2.stdout, r2.stderr))
            self.assertEqual(os.listdir(tmp_probe), [])


if __name__ == "__main__":
    sys.exit(unittest.main())
