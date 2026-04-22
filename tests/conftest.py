import shutil
import uuid
from pathlib import Path

import pytest


@pytest.fixture
def local_tmp_path() -> Path:
    root = Path.cwd() / ".test-work"
    root.mkdir(exist_ok=True)
    path = root / f"ppa-{uuid.uuid4().hex}"
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
