"""Path resolution, because getting it wrong fails silently.

A multi-component absolute path used to be treated as repository-relative, so a
``/tmp/pytest-0/knowledge`` root resolved to ``<repo>/tmp/pytest-0/knowledge``.
The knowledge source was never registered, and the only symptom was an agent
answering every policy question with "no actionable steps" -- the failure this
module's own docstring warns about. CI on Linux caught it, which is the reason the
suite runs on two platforms.
"""

from __future__ import annotations

from pathlib import Path

from app.core.paths import REPO_ROOT, data_root, is_accidentally_absolute, resolve_config_path


def test_wheel_and_source_use_distinct_data_roots(tmp_path):
    source = tmp_path / "clone/apps/api/app/core/paths.py"
    installed = tmp_path / "python/lib/site-packages/app/core/paths.py"
    cwd = tmp_path / "runtime"
    assert data_root(source, cwd) == tmp_path / "clone"
    assert data_root(installed, cwd) == cwd.resolve()


def test_evaluation_and_service_agree_on_the_root():
    from app.evals.evaluator import SCENARIOS_PATH
    from app.evals.runner import BASELINE_PATH

    assert SCENARIOS_PATH == REPO_ROOT / "evals/scenarios.json"
    assert BASELINE_PATH == REPO_ROOT / "evals/baseline.json"
    assert SCENARIOS_PATH.is_file() and BASELINE_PATH.is_file()


def test_a_relative_path_resolves_against_the_repository_root():
    assert resolve_config_path("knowledge") == REPO_ROOT / "knowledge"


def test_a_multi_component_absolute_path_is_honoured():
    """The case that broke CI: a real absolute path must not be folded back in."""

    resolved = resolve_config_path("/tmp/pytest-0/knowledge")

    assert resolved.name == "knowledge"
    assert "pytest-0" in str(resolved)
    assert not str(resolved).startswith(str(REPO_ROOT))


def test_only_a_bare_root_counts_as_accidentally_absolute():
    assert is_accidentally_absolute(Path("/sandbox")) is True
    assert is_accidentally_absolute(Path("/tmp/pytest-0/knowledge")) is False
    assert is_accidentally_absolute(Path("sandbox")) is False


def test_a_drive_letter_is_never_accidental():
    assert is_accidentally_absolute(Path("C:/sandbox")) is False
    assert resolve_config_path("C:/sandbox").name == "sandbox"
