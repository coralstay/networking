# ---
# title: tests/quality_support.py
# description: scripts/*.sh 고급 품질 테스트 모듈이 공유하는 격리 실행 컨텍스트·스냅샷·셸 탐색 유틸리티
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 1,880줄 단일 test_advanced_quality.py(22 imports > 15 FF-06 위반)를 책임별 모듈로 분해하면서
#   공통 격리 실행·환경변수 주입(NO_COLOR·GREP_OPTIONS·FREERIDE_TRACK_ROOT)·트리 스냅샷·셸 탐지·
#   실제 테스트 스위트 변이 실행용 scripts 디렉터리 오버라이드(override_scripts_dir)를
#   단일 리프 모듈(DAG 말단, 순환 import 0건)로 분리한다.
#   참고: 『리팩터링 2판』 Ch.6(함수 추출)·Ch.7(클래스 추출), 『클린 소프트웨어』 (SRP/ADP),
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.1–2, Building Evolutionary Architectures 2nd Ed.,
#   Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015),
#   PEP 8, PEP 257, ISO/IEC 25010:2023 Maintainability, dev-toolchain decision-26.
# [동작] 입력: ExecutionContext(작업 디렉토리·TMPDIR·셸·PATH·로캘·추가 환경변수)와 스크립트 경로·인자 →
#   처리: 격리 환경 변수 구성 후 subprocess.run 실행 및 결정적 디렉토리 스냅샷 수집 →
#   출력: CompletedProcess 또는 상대 경로→(종류, 바이트/링크대상, 모드) 매핑
# [확인] tests/test_*.py 전수, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] 격리 PATH는 표준 macOS/POSIX 경로와 선택적 extra_bin_dir만 노출한다.

"""Shared isolated execution helpers and deterministic tree snapshots for script tests."""

from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TESTS_DIR = REPO_ROOT / "tests"
_SCRIPTS_DIR_OVERRIDES: list[Path] = []
SCRIPT_NAMES = (
    "help.sh",
    "locate.sh",
    "reset.sh",
    "run.sh",
    "snippets.sh",
    "test.sh",
)


def get_scripts_dir() -> Path:
    """Return the active directory containing scripts/*.sh (or its mutation override)."""
    if _SCRIPTS_DIR_OVERRIDES:
        return _SCRIPTS_DIR_OVERRIDES[-1]
    return SCRIPTS_DIR


def resolve_script(script_name: str) -> Path:
    """Resolve a canonical script filename against the active scripts directory."""
    return get_scripts_dir() / script_name


@contextmanager
def override_scripts_dir(scripts_dir: Path) -> Iterator[Path]:
    """Temporarily redirect script resolution to scripts_dir for real-suite mutation runs."""
    _SCRIPTS_DIR_OVERRIDES.append(scripts_dir)
    try:
        yield scripts_dir
    finally:
        _SCRIPTS_DIR_OVERRIDES.pop()


@dataclass(frozen=True)
class ExecutionContext:
    """Isolated shell execution parameters (Fowler: Introduce Parameter Object)."""

    working_dir: Path
    temp_probe_dir: Path
    shell_binary: str = "/bin/bash"
    extra_bin: Path | None = None
    locale: str = "C"
    custom_tmpdir: str | None = None
    extra_environment: dict[str, str] | None = None


def build_isolated_env(context: ExecutionContext) -> dict[str, str]:
    """Construct a clean environment mapping with explicit TMPDIR, PATH, LC_ALL, and overrides."""
    environment = os.environ.copy()
    environment.pop("PYTHONDONTWRITEBYTECODE", None)
    environment.pop("PYTHONPYCACHEPREFIX", None)
    environment.pop("GREP_OPTIONS", None)
    environment.pop("FREERIDE_TRACK_ROOT", None)
    environment.pop("NO_COLOR", None)
    base_path = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
    environment["PATH"] = f"{context.extra_bin}:{base_path}" if context.extra_bin else base_path
    environment["TMPDIR"] = (
        context.custom_tmpdir if context.custom_tmpdir is not None else str(context.temp_probe_dir)
    )
    environment["LC_ALL"] = context.locale
    if context.extra_environment:
        environment.update(context.extra_environment)
    return environment


def execute_script(
    script_path: Path,
    arguments: list[str],
    context: ExecutionContext,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Run one shell script under an isolated ExecutionContext."""
    return subprocess.run(
        [context.shell_binary, str(script_path), *arguments],
        cwd=str(context.working_dir),
        env=build_isolated_env(context),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def available_shells() -> list[str]:
    """Return executable POSIX/bash/zsh shells available on the host."""
    candidates = ["/bin/bash", "/bin/zsh", "/opt/homebrew/bin/bash"]
    return [shell for shell in candidates if os.path.isfile(shell) and os.access(shell, os.X_OK)]


def capture_tree_snapshot(root_dir: Path) -> dict[str, tuple[str, bytes | str, int]]:
    """Capture a deterministic (kind, payload_or_link, mode) snapshot of root_dir."""
    snapshot: dict[str, tuple[str, bytes | str, int]] = {}
    if not root_dir.exists():
        return snapshot
    for dirpath, directory_names, file_names in os.walk(root_dir):
        directory_names.sort()
        file_names.sort()
        base_dir = Path(dirpath)
        for name in directory_names:
            _snapshot_one_entry(root_dir, base_dir / name, True, snapshot)
        for name in file_names:
            _snapshot_one_entry(root_dir, base_dir / name, False, snapshot)
    return snapshot


def _snapshot_one_entry(
    root_dir: Path,
    entry_path: Path,
    is_directory: bool,
    snapshot: dict[str, tuple[str, bytes | str, int]],
) -> None:
    relative_path = entry_path.relative_to(root_dir).as_posix()
    if entry_path.is_symlink():
        snapshot[relative_path] = ("symlink", os.readlink(entry_path), 0)
        return
    file_mode = stat.S_IMODE(entry_path.lstat().st_mode)
    entry_kind = "dir" if is_directory else "file"
    payload = b"" if is_directory else entry_path.read_bytes()
    snapshot[relative_path] = (entry_kind, payload, file_mode)
