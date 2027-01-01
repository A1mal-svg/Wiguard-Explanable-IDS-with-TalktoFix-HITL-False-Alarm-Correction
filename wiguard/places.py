"""Saved places for 'learn my network'.

Every place you teach WiGuard (e.g. Home, University) gets its own folder:

    places/<name>/model.pkl          the model that learned this place's normal traffic
    places/<name>/model_info.pkl     what it learned from (used by the before/after test)
    places/<name>/recordings/        copies of the normal-traffic recordings it learned from

The name, date, recordings and attack check of each place, and which place WiGuard is using
right now, are kept in the database (wiguard.db, see db.py).
When no place is active, WiGuard uses the final wired model from settings/wiguard.yaml.
"""
import os
import re
import shutil
from datetime import datetime

import joblib

from . import settings

FOLDER = 'places'
ACTIVE_FILE = 'active_place.txt'


def _full(*parts):
    return settings.path(os.path.join(FOLDER, *parts))


def clean_name(text):
    """Keep only letters, numbers, spaces, - and _ so the name works as a folder name."""
    return re.sub(r'\s+', ' ', re.sub(r'[^A-Za-z0-9 _-]', '', text or '')).strip()


def model_path(name):
    """Path of a place's model, written relative to the project folder (like the settings)."""
    return f"{FOLDER}/{name}/model.pkl"


def exists(name):
    return os.path.exists(settings.path(model_path(name)))


def info(name):
    from . import db
    return db.place(name) or {'name': name}


def all_places():
    """Every saved place (only folders that really contain a model), A to Z."""
    root = _full()
    if not os.path.isdir(root):
        return []
    names = [n for n in os.listdir(root) if os.path.isdir(os.path.join(root, n)) and exists(n)]
    return [info(n) for n in sorted(names, key=str.lower)]


def recordings(name):
    """Full paths of the recordings this place's model learned from (nothing is ever deleted)."""
    folder = _full(name, 'recordings')
    return [os.path.join(folder, f) for f in info(name).get('recordings', [])
            if os.path.exists(os.path.join(folder, f))]


def active():
    """Name of the place WiGuard is using now, or None."""
    from . import db
    name = (db.get('active_place') or '').strip()
    return name if name and exists(name) else None


def set_active(name):
    """Switch to a saved place; None = go back to the default model from the settings."""
    from . import db
    db.put('active_place', name or '')


def save(name, model, recording_paths, connections, attack_check):
    """Save a newly learned place: its model, its recordings and a short description."""
    folder = _full(name)
    rec_folder = os.path.join(folder, 'recordings')
    os.makedirs(rec_folder, exist_ok=True)
    kept = []
    for p in recording_paths:
        target = os.path.join(rec_folder, os.path.basename(p))
        if os.path.abspath(p) != os.path.abspath(target):
            shutil.copy2(p, target)
        kept.append(os.path.basename(p))
    model_file = settings.path(model_path(name))
    joblib.dump(model, model_file)
    joblib.dump({'learned_from': kept, 'flows': connections, 'local_share': 0.15},
                os.path.splitext(model_file)[0] + '_info.pkl')
    from . import db
    db.save_place({'name': name, 'learned_on': datetime.now().strftime('%Y-%m-%d %H:%M'),
                   'recordings': kept, 'connections': int(connections), 'attack_check': attack_check})
    set_active(name)
