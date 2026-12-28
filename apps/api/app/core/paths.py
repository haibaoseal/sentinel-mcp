"""One root for runtime data, independent of the Python installation directory.

Editable checkouts use the repository tree. A wheel uses the starting working
directory (in the image, /app). Policy and guardrail files ship as package data.
"""

from __future__ import annotations

from pathlib import Path


def data_root(module: Path, working_directory: Path) -> Path:
    """Only walk up five levels when the file actually has the source layout."""
    if module.parts[-5:] == ("apps", "api", "app", "core", "paths.py"):
        return module.parents[4]
    return working_directory.resolve()


REPO_ROOT = data_root(Path(__file__).resolve(), Path.cwd())

KNOWLEDGE_DIR = REPO_ROOT / "knowledge"
SANDBOX_DIR = REPO_ROOT / "sandbox"
EVALS_DIR = REPO_ROOT / "evals"
SCENARIOS_FILE = EVALS_DIR / "scenarios.json"
BASELINE_FILE = EVALS_DIR / "baseline.json"


def is_accidentally_absolute(path: Path) -> bool:
    """Whether an absolute path is a bare root such as ``/sandbox``.

    A single-component rooted path is what a config author usually means as
    repository-relative: on Windows ``/sandbox`` reads as ``C:\\sandbox``, which
    nobody intends, and the module docstring's examples are exactly this shape.
    Anything deeper is honoured as written. Reading ``/tmp/pytest-0/knowledge`` as
    ``<repo>/tmp/pytest-0/knowledge`` is how a knowledge root silently disappeared
    -- the knowledge source was never registered and every policy question came back
    with "no actionable steps", which is the failure this module exists to prevent.
    """
    if path.drive or not path.root:
        return False
    return len([part for part in path.parts if part not in ("/", "\\")]) == 1


def resolve_config_path(value: str) -> Path:
    """Resolve a configured path against the runtime data root.

    An absolute path is honoured unless it is a bare root (see
    ``is_accidentally_absolute``), in which case it is read as repository-relative.
    A relative path is always data-root relative, which is what ``./sandbox`` in
    ``.env.example`` means.
    """
    raw = value.strip()
    path = Path(raw).expanduser()
    if path.is_absolute():
        if is_accidentally_absolute(path):
            return (REPO_ROOT / str(path).lstrip("/\\")).resolve()
        return path.resolve()
    return (REPO_ROOT / path).resolve()
