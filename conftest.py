from fnmatch import fnmatch
from pathlib import Path


def pytest_ignore_collect(collection_path: Path, config):
    try:
        rel = collection_path.resolve().relative_to(Path(config.rootpath).resolve())
    except ValueError:
        return False
    return fnmatch(rel.as_posix(), "artifacts/pqc_run_*") or fnmatch(
        rel.as_posix(), "artifacts/pqc_run_*/*"
    )
