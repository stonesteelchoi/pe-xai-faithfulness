"""Shared pytest fixtures."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture()
def iso_dir() -> Iterator[Path]:
    """A temp directory OUTSIDE any repo/sync tree, for isolated-path guard tests.

    The repo's pytest config sets ``--basetemp=.pytest_tmp`` (inside the repo), so
    the built-in ``tmp_path`` lives inside the repository tree and would trip the
    SOREL isolated-path guards (``ua_sahi_mal.sorel.paths``). This fixture yields an
    OS-temp directory (outside the repo and any sync folder) so those guards behave
    as they would in real operator use.
    """
    d = Path(tempfile.mkdtemp(prefix="sorel-iso-"))
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _in_git_checkout() -> bool:
    return shutil.which("git") is not None and (Path(__file__).resolve().parents[1] / ".git").exists()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip tests that read git history when run from an export without ``.git``.

    The Docker image copies the sources without ``.git`` (see ``.dockerignore``), so a
    test that calls ``git show HEAD:...`` cannot run there. It still runs in a checkout.
    """
    if _in_git_checkout():
        return
    skip = pytest.mark.skip(reason="needs a git checkout (reads HEAD); this export has no .git")
    for item in items:
        if item.name == "test_v11_output_bit_identical_to_head":
            item.add_marker(skip)
