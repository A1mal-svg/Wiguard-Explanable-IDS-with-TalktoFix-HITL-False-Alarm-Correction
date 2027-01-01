import os, sys, pytest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """An empty database in a temporary folder, so tests never touch the real wiguard.db."""
    from wiguard import db
    monkeypatch.setattr(db, 'path', lambda: str(tmp_path / 'test.db'))
    monkeypatch.setattr(db, '_import_old_files', lambda con: None)
    monkeypatch.setattr(db, '_ready', False)
    yield db
    db._ready = False


def need(*files):
    missing = [f for f in files if not os.path.exists(os.path.join(ROOT, f))]
    return pytest.mark.skipif(bool(missing), reason=f"needs {missing}")
