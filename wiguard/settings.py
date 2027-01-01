"""Reads the settings/ files. Installs small helper libraries the first time if missing."""
import os
import sys
import glob
import subprocess
import importlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = os.path.join(ROOT, 'settings')


def import_or_install(module, package=None, quiet=False):
    """Import a library, installing it automatically the first time if it is missing."""
    try:
        return importlib.import_module(module)
    except ImportError:
        package = package or module.split('.')[0]
        print(f"📦 '{package}' not found -> installing it now (one-time)...")
        try:
            subprocess.check_call([sys.executable, '-m', 'pip', 'install', package],
                                  stdout=subprocess.DEVNULL if quiet else None)
            importlib.invalidate_caches()
            return importlib.import_module(module)
        except Exception as e:
            print(f"   ⚠️ Could not install '{package}' ({e}).")
            return None


yaml = import_or_install('yaml', 'pyyaml')


def path(p):
    """Turn a path written in the settings (relative to the project folder) into a full path."""
    return p if os.path.isabs(p) else os.path.join(ROOT, p)


def _load(file):
    with open(file, encoding='utf-8') as f:
        return yaml.safe_load(f)


def main():
    return _load(os.path.join(SETTINGS, 'wiguard.yaml'))


def models():
    return _load(os.path.join(SETTINGS, 'models.yaml')) or []


def soar_rules():
    return _load(os.path.join(SETTINGS, 'soar_rules.yaml'))


def feature_labels():
    f = os.path.join(SETTINGS, 'feature_labels.yaml')
    return _load(f) if os.path.exists(f) else {}


def dataset(name):
    f = os.path.join(SETTINGS, 'datasets', f'{name}.yaml')
    if not os.path.exists(f):
        sys.exit(f"❌ Dataset settings not found: settings/datasets/{name}.yaml")
    d = _load(f)
    d['_id'] = name
    return d


def all_datasets():
    out = []
    for f in sorted(glob.glob(os.path.join(SETTINGS, 'datasets', '*.yaml'))):
        name = os.path.splitext(os.path.basename(f))[0]
        if not name.startswith('_'):
            out.append(dataset(name))
    return out


def branch(name):
    b = main()['branches'].get(name)
    if b is None:
        sys.exit(f"❌ Branch '{name}' is not in settings/wiguard.yaml")
    if name == 'wired':                       # a saved place (Home, University, ...) replaces the
        from . import places                  # final wired model while it is the active place
        place = places.active()
        if place:
            b = dict(b, final_model=places.model_path(place), place=place)
    return b
