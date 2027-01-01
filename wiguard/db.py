"""WiGuard's local database: one file, wiguard.db, in the project folder (SQLite, built into Python).

What is kept here (the master copy):
    checks        every recording WiGuard checked: when, which place, how many connections / flagged / fixed
    connections   every connection of every check, with its score and whether it was flagged
    scans         port scans / network sweeps found by the device check
    explanations  the written explanations of the alerts, with the exact facts the AI was given
    fixes         Talk-to-fix fixes (per place), with the admin's words, the safety check and undos
    places        saved places (Home, University, ...) and which one is in use
    tests         results of 'learn my network' and the before/after test

What stays as files (too big, or needed as files): recordings (.pcapng), trained models (.pkl),
figures (.png), settings (.yaml) and the datasets. The database only remembers where they are.

WiGuard still writes readable copies to results/ (CSV and text) so they can be opened in Excel
or Notepad; the dashboard and the menu read from the database.
"""
import os
import re
import json
import glob
import shutil
import sqlite3
import threading
from datetime import datetime

import pandas as pd

from . import settings

DB_FILE = 'wiguard.db'
DB_TEMPLATE = 'database/wiguard_template.db'
_lock = threading.RLock()
_ready = False

# columns of a connection, in the order WiGuard writes them (anything else is ignored)
CONN_COLS = ['src', 'dst', 'proto', 'packets', 'flow_duration', 'rate', 'pkt_len_min', 'pkt_len_max',
             'pkt_len_avg', 'pkt_len_std', 'tot_bytes', 'fin_flag_ratio', 'syn_flag_ratio', 'rst_flag_ratio',
             'psh_flag_ratio', 'ack_flag_ratio', 'ece_flag_ratio', 'cwr_flag_ratio', 'is_tcp', 'is_udp',
             'fixed_by', 'attack_prob_before_fix', 'attack_prob', 'flagged', 'kind']
TEXT_COLS = {'src', 'dst', 'proto', 'fixed_by', 'kind'}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS checks (
    name TEXT PRIMARY KEY, recording_file TEXT, place TEXT, checked_at TEXT,
    connections INTEGER, flagged INTEGER, fixed INTEGER, scans INTEGER,
    explanations TEXT DEFAULT 'none');
CREATE TABLE IF NOT EXISTS connections (
    check_name TEXT, row INTEGER, src TEXT, dst TEXT, proto TEXT, packets REAL,
    flow_duration REAL, rate REAL, pkt_len_min REAL, pkt_len_max REAL, pkt_len_avg REAL, pkt_len_std REAL,
    tot_bytes REAL, fin_flag_ratio REAL, syn_flag_ratio REAL, rst_flag_ratio REAL, psh_flag_ratio REAL,
    ack_flag_ratio REAL, ece_flag_ratio REAL, cwr_flag_ratio REAL, is_tcp REAL, is_udp REAL,
    fixed_by TEXT, attack_prob_before_fix REAL, attack_prob REAL, flagged INTEGER, kind TEXT);
CREATE INDEX IF NOT EXISTS conn_by_check ON connections(check_name);
CREATE TABLE IF NOT EXISTS scans (check_name TEXT, device TEXT, kind TEXT, targets INTEGER, what TEXT);
CREATE TABLE IF NOT EXISTS explanations (
    check_name TEXT, position INTEGER, title TEXT, text TEXT, note TEXT, facts TEXT, rejected TEXT,
    written_at TEXT, PRIMARY KEY (check_name, title));
CREATE TABLE IF NOT EXISTS fixes (
    place TEXT, id INTEGER, words TEXT, scope TEXT, reasons TEXT, example TEXT, safety TEXT,
    recording TEXT, status TEXT, created TEXT, undone TEXT, PRIMARY KEY (place, id));
CREATE TABLE IF NOT EXISTS places (
    name TEXT PRIMARY KEY, learned_on TEXT, recordings TEXT, connections INTEGER, attack_check TEXT);
CREATE TABLE IF NOT EXISTS tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, place TEXT, recording TEXT, made_at TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS wifi_frames (check_name TEXT PRIMARY KEY, frames TEXT);
CREATE TABLE IF NOT EXISTS wifi_fixes (
    id INTEGER PRIMARY KEY, words TEXT, scope TEXT, reasons TEXT, example TEXT, safety TEXT,
    recording TEXT, status TEXT, created TEXT, undone TEXT);
CREATE TABLE IF NOT EXISTS wifi_checks (
    name TEXT PRIMARY KEY, recording_file TEXT, place TEXT, checked_at TEXT,
    frames INTEGER, inspected INTEGER, data_encrypted INTEGER, flagged INTEGER, verdict TEXT, result TEXT);
"""


def path():
    return settings.path(DB_FILE)


def connect():
    """A new connection each time (safe from the dashboard's background work)."""
    global _ready
    db_path = path()
    # The tracked template stays empty. All new history is written only to the ignored runtime DB.
    if os.path.abspath(db_path) == os.path.abspath(settings.path(DB_FILE)):
        with _lock:
            template = settings.path(DB_TEMPLATE)
            if not os.path.exists(db_path) and os.path.isfile(template):
                shutil.copyfile(template, db_path)
    con = sqlite3.connect(db_path, timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    if not _ready:
        with _lock:
            if not _ready:
                con.executescript(SCHEMA)
                con.commit()
                _ready = True
                _import_old_files(con)
    return con


def _now():
    return datetime.now().strftime('%Y-%m-%d %H:%M')


def _rows(sql, args=()):
    con = connect()
    try:
        return [dict(r) for r in con.execute(sql, args).fetchall()]
    finally:
        con.close()


def _run(sql, args=(), many=False):
    with _lock:
        con = connect()
        try:
            (con.executemany if many else con.execute)(sql, args)
            con.commit()
        finally:
            con.close()


# ================================================================== meta (small settings)
def get(key, default=None):
    r = _rows("SELECT value FROM meta WHERE key=?", (key,))
    return r[0]['value'] if r else default


def put(key, value):
    _run("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
         (key, value))


# ================================================================== checks of recordings
def save_check(name, recording_file, flows, scanners, place):
    """Save one checked recording (replaces an older check of the same recording)."""
    f = flows.reindex(columns=CONN_COLS)
    for c in CONN_COLS:
        if c not in TEXT_COLS:
            f[c] = pd.to_numeric(f[c], errors='coerce')
    f['fixed_by'] = f['fixed_by'].fillna('').astype(str)
    f['flagged'] = f['flagged'].fillna(0).astype(bool).astype(int)
    f = f.astype(object).where(pd.notna(f), None)
    rows = [(name, i, *vals) for i, vals in enumerate(f.itertuples(index=False, name=None))]
    scans = [(name, s.get('device'), s.get('kind'), int(s.get('targets', 0) or 0), s.get('what'))
             for s in scanners]
    n_fixed = int((f['fixed_by'] != '').sum())
    with _lock:
        con = connect()
        try:
            con.execute("DELETE FROM connections WHERE check_name=?", (name,))
            con.execute("DELETE FROM scans WHERE check_name=?", (name,))
            con.executemany(f"INSERT INTO connections(check_name, row, {', '.join(CONN_COLS)}) "
                            f"VALUES ({', '.join('?' * (len(CONN_COLS) + 2))})", rows)
            con.executemany("INSERT INTO scans VALUES (?, ?, ?, ?, ?)", scans)
            con.execute("INSERT INTO checks(name, recording_file, place, checked_at, connections, flagged, fixed, "
                        "scans, explanations) VALUES (?, ?, ?, ?, ?, ?, ?, ?, "
                        "COALESCE((SELECT explanations FROM checks WHERE name=?), 'none')) "
                        "ON CONFLICT(name) DO UPDATE SET recording_file=excluded.recording_file, "
                        "place=excluded.place, checked_at=excluded.checked_at, connections=excluded.connections, "
                        "flagged=excluded.flagged, fixed=excluded.fixed, scans=excluded.scans",
                        (name, recording_file, place, _now(), len(f), int(f['flagged'].sum()), n_fixed,
                         len(scans), name))
            con.commit()
        finally:
            con.close()


def checks():
    """Every check, newest first (the History page)."""
    return _rows("SELECT * FROM checks ORDER BY checked_at DESC, name")


def check(name):
    r = _rows("SELECT * FROM checks WHERE name=?", (name,))
    return r[0] if r else None


def connections(name):
    """One check's connections as a table, in the same shape as results/recording_<name>.csv."""
    con = connect()
    try:
        df = pd.read_sql_query(f"SELECT {', '.join(CONN_COLS)} FROM connections WHERE check_name=? ORDER BY row",
                               con, params=(name,))
    finally:
        con.close()
    if df.empty:
        return df
    df['flagged'] = df['flagged'].astype(bool)
    df['fixed_by'] = df['fixed_by'].fillna('')
    if df['attack_prob_before_fix'].isna().all():
        df = df.drop(columns=['attack_prob_before_fix'])
    return df


def scans(name):
    return pd.DataFrame(_rows("SELECT device, kind, targets, what FROM scans WHERE check_name=?", (name,)),
                        columns=['device', 'kind', 'targets', 'what'])


def set_explanations_status(name, status):
    _run("UPDATE checks SET explanations=? WHERE name=?", (status, name))


# ================================================================== written explanations
def save_explanations(name, blocks, replace=True):
    """blocks: list of dicts with title, text, note, facts, rejected (in the order shown)."""
    rows = [(name, i, b['title'], b.get('text', ''), b.get('note', ''), b.get('facts', ''),
             b.get('rejected', ''), _now()) for i, b in enumerate(blocks)]
    with _lock:
        con = connect()
        try:
            if replace:
                con.execute("DELETE FROM explanations WHERE check_name=?", (name,))
            con.executemany("INSERT OR REPLACE INTO explanations VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
            con.commit()
        finally:
            con.close()


def explanations(name):
    """{title: {'text', 'note', 'facts'}} in the order they were written."""
    return {r['title']: r for r in _rows("SELECT title, text, note, facts FROM explanations WHERE check_name=? "
                                         "ORDER BY position", (name,))}


def keep_explanations(name, titles):
    """After a re-check: drop explanations of alerts that are no longer in the top list."""
    titles = list(titles)
    marks = ', '.join('?' * len(titles)) or "''"
    _run(f"DELETE FROM explanations WHERE check_name=? AND title NOT IN ({marks})", (name, *titles))


# ================================================================== fixes (Talk-to-fix)
def _fix_out(r):
    out = {'words': r['words'], 'scope': json.loads(r['scope'] or '{}'), 'reasons': json.loads(r['reasons'] or '[]'),
           'example': r['example'], 'check': json.loads(r['safety'] or '{}'), 'recording': r['recording'],
           'id': r['id'], 'status': r['status'], 'created': r['created']}
    if r.get('undone'):
        out['undone'] = r['undone']
    return out


def fixes(place):
    return [_fix_out(r) for r in _rows("SELECT * FROM fixes WHERE place=? ORDER BY id", (place,))]


def all_fixes_every_place():
    return [dict(_fix_out(r), place=r['place']) for r in _rows("SELECT * FROM fixes ORDER BY place, id")]


def save_fix(place, fix):
    _run("INSERT OR REPLACE INTO fixes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
         (place, int(fix['id']), fix.get('words', ''), json.dumps(fix.get('scope', {})),
          json.dumps(fix.get('reasons', [])), fix.get('example', ''), json.dumps(fix.get('check', {})),
          fix.get('recording', ''), fix.get('status', 'active'), fix.get('created', _now()), fix.get('undone')))


# ================================================================== places
def _place_out(r):
    return {'name': r['name'], 'learned_on': r['learned_on'], 'recordings': json.loads(r['recordings'] or '[]'),
            'connections': r['connections'], 'attack_check': json.loads(r['attack_check'] or '{}')}


def place(name):
    r = _rows("SELECT * FROM places WHERE name=?", (name,))
    return _place_out(r[0]) if r else None


def places():
    return [_place_out(r) for r in _rows("SELECT * FROM places ORDER BY name COLLATE NOCASE")]


def save_place(info):
    _run("INSERT OR REPLACE INTO places VALUES (?, ?, ?, ?, ?)",
         (info['name'], info.get('learned_on', _now()), json.dumps(info.get('recordings', [])),
          int(info.get('connections', 0) or 0), json.dumps(info.get('attack_check', {}))))


# ================================================================== Wi-Fi checks (wireless, per-frame)
def save_wifi_check(name, recording_file, place, res):
    """Store one wireless recording's result (the whole result dict goes in as JSON)."""
    _run("INSERT OR REPLACE INTO wifi_checks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
         (name, recording_file or '', place or '', _now(), int(res.get('frames', 0)),
          int(res.get('inspected', 0)), int(res.get('data_encrypted', 0)),
          int(res.get('flagged_frames', 0)), res.get('verdict', 'normal'),
          json.dumps(res, default=float)))


def wifi_check(name):
    r = _rows("SELECT * FROM wifi_checks WHERE name=?", (name,))
    if not r:
        return None
    out = dict(r[0]); out['result'] = json.loads(out['result'] or '{}')
    return out


def wifi_checks():
    rows = _rows("SELECT * FROM wifi_checks ORDER BY checked_at DESC, name")
    out = []
    for r in rows:
        d = dict(r); d['result'] = json.loads(d['result'] or '{}')
        out.append(d)
    return out


def save_wifi_frames(name, frames):
    """The attack-looking frames of one Wi-Fi recording (so fixes can be applied without the file)."""
    _run("INSERT OR REPLACE INTO wifi_frames VALUES (?, ?)", (name, frames.to_json(orient='split')))


def wifi_frames(name):
    r = _rows("SELECT frames FROM wifi_frames WHERE check_name=?", (name,))
    if not r:
        return None
    import io
    df = pd.read_json(io.StringIO(r[0]['frames']), orient='split')
    for c in ('sender', 'frame_kind'):
        if c in df:
            df[c] = df[c].astype(str)
    return df


def wifi_fixes():
    out = []
    for r in _rows("SELECT * FROM wifi_fixes ORDER BY id"):
        d = dict(r)
        d['scope'] = json.loads(d['scope'] or '{}')
        d['reasons'] = json.loads(d['reasons'] or '[]')
        d['check'] = json.loads(d.pop('safety') or '{}')
        out.append(d)
    return out


def save_wifi_fix(fix):
    _run("INSERT OR REPLACE INTO wifi_fixes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
         (fix['id'], fix.get('words', ''), json.dumps(fix.get('scope', {})), json.dumps(fix.get('reasons', [])),
          fix.get('example', ''), json.dumps(fix.get('check', {}), default=float), fix.get('recording', ''),
          fix.get('status', 'active'), fix.get('created', ''), fix.get('undone')))


# ================================================================== tests (learn my network, before/after)
def save_test(kind, place, recording, result):
    _run("INSERT INTO tests(kind, place, recording, made_at, result) VALUES (?, ?, ?, ?, ?)",
         (kind, place, recording, _now(), json.dumps(result, default=float)))


def tests(kind=None):
    rows = _rows("SELECT * FROM tests" + (" WHERE kind=?" if kind else "") + " ORDER BY id DESC",
                 (kind,) if kind else ())
    for r in rows:
        r['result'] = json.loads(r['result'] or 'null')
    return rows


# ================================================================== one-time import of the old files
def _plain_blocks(file):
    """results/plain_<name>.txt -> list of blocks (same format WiGuard writes)."""
    with open(file, encoding='utf-8') as fh:
        raw = fh.read()
    out = []
    for part in raw.split('-' * 60):
        part = part.strip()
        if not part:
            continue
        title, _, rest = part.partition('\n')
        facts = rest.split('Facts given to the AI:', 1)
        body = facts[0]
        rejected = ''
        if 'What the AI wrote (NOT shown' in body:
            body, rejected = body.split('What the AI wrote (NOT shown', 1)
            rejected = 'What the AI wrote (NOT shown' + rejected
        body = body.strip()
        m = re.search(r'\n\((.*?)\)\s*$', body, re.S)
        out.append({'title': title.strip(), 'text': body[:m.start()].strip() if m else body,
                    'note': m.group(1).strip() if m else '', 'facts': facts[1].strip() if len(facts) > 1 else '',
                    'rejected': rejected.strip()})
    return out


def _move_old(file, why='moved_to_database'):
    """Move a file that now lives in the database to old_files/ (it is tiny; nothing is deleted)."""
    rel = os.path.relpath(file, settings.path('.'))
    target = settings.path(os.path.join('old_files', why, rel))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    try:
        shutil.move(file, target)
    except OSError:
        pass


def _import_old_files(con):
    """The first time: bring places, fixes and earlier results into the database."""
    if con.execute("SELECT value FROM meta WHERE key='imported_old_files'").fetchone():
        return
    root = settings.path('.')
    moved = []
    # places
    for info in glob.glob(os.path.join(root, 'places', '*', 'info.json')):
        try:
            with open(info, encoding='utf-8') as fh:
                d = json.load(fh)
            d.setdefault('name', os.path.basename(os.path.dirname(info)))
            con.execute("INSERT OR REPLACE INTO places VALUES (?, ?, ?, ?, ?)",
                        (d['name'], d.get('learned_on', ''), json.dumps(d.get('recordings', [])),
                         int(d.get('connections', 0) or 0), json.dumps(d.get('attack_check', {}))))
            moved.append(info)
        except Exception:
            pass
    act = os.path.join(root, 'places', 'active_place.txt')
    if os.path.exists(act):
        with open(act, encoding='utf-8') as fh:
            con.execute("INSERT OR REPLACE INTO meta VALUES ('active_place', ?)", (fh.read().strip(),))
        moved.append(act)
    # fixes
    for ff in glob.glob(os.path.join(root, 'fixes', '*.json')):
        place_name = os.path.splitext(os.path.basename(ff))[0]
        try:
            with open(ff, encoding='utf-8') as fh:
                for x in json.load(fh):
                    con.execute("INSERT OR REPLACE INTO fixes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (place_name, int(x['id']), x.get('words', ''), json.dumps(x.get('scope', {})),
                                 json.dumps(x.get('reasons', [])), x.get('example', ''),
                                 json.dumps(x.get('check', {})), x.get('recording', ''), x.get('status', 'active'),
                                 x.get('created', ''), x.get('undone')))
            moved.append(ff)
        except Exception:
            pass
    con.commit()
    # earlier checks of recordings (the CSV/text copies stay where they are)
    for rec in glob.glob(os.path.join(root, 'results', 'recording_*.csv')):
        name = os.path.basename(rec)[len('recording_'):-len('.csv')]
        try:
            flows = pd.read_csv(rec)
            scan_f = os.path.join(root, 'results', f'scan_check_{name}.csv')
            sc = pd.read_csv(scan_f).to_dict('records') if os.path.exists(scan_f) else []
            con.commit()
            _save_check_with(con, name, flows, sc, datetime.fromtimestamp(os.path.getmtime(rec)))
            pl = os.path.join(root, 'results', f'plain_{name}.txt')
            if os.path.exists(pl):
                for i, b in enumerate(_plain_blocks(pl)):
                    con.execute("INSERT OR REPLACE INTO explanations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (name, i, b['title'], b['text'], b['note'], b['facts'], b['rejected'], ''))
                con.execute("UPDATE checks SET explanations='done' WHERE name=?", (name,))
        except Exception:
            pass
    gb = os.path.join(root, 'results', 'plain_glassbox_wired.txt')
    for gb in glob.glob(os.path.join(root, 'results', 'plain_glassbox_*.txt')):
        name = os.path.basename(gb)[len('plain_'):-len('.txt')]
        for i, b in enumerate(_plain_blocks(gb)):
            con.execute("INSERT OR REPLACE INTO explanations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (name, i, b['title'], b['text'], b['note'], b['facts'], b['rejected'], ''))
    # earlier tests
    lm = os.path.join(root, 'results', 'learn_my_network.csv')
    if os.path.exists(lm):
        con.execute("INSERT INTO tests(kind, place, recording, made_at, result) VALUES (?, ?, ?, ?, ?)",
                    ('learn_my_network', '', '',
                     datetime.fromtimestamp(os.path.getmtime(lm)).strftime('%Y-%m-%d %H:%M'),
                     pd.read_csv(lm).to_json(orient='records')))
    for ba in glob.glob(os.path.join(root, 'results', 'before_after_*.csv')):
        con.execute("INSERT INTO tests(kind, place, recording, made_at, result) VALUES (?, ?, ?, ?, ?)",
                    ('before_after', '', os.path.basename(ba)[len('before_after_'):-len('.csv')],
                     datetime.fromtimestamp(os.path.getmtime(ba)).strftime('%Y-%m-%d %H:%M'),
                     pd.read_csv(ba).to_json(orient='records')))
    _guess_places(con)
    con.execute("INSERT OR REPLACE INTO meta VALUES ('imported_old_files', ?)", (_now(),))
    con.commit()
    for f in moved:                           # places' info.json, active_place.txt and fixes/*.json
        _move_old(f)
    old_fix_folder = os.path.join(root, 'fixes')
    if os.path.isdir(old_fix_folder) and not os.listdir(old_fix_folder):
        os.rmdir(old_fix_folder)


def _local_net(con, name):
    """The home/office network a check was recorded on, e.g. '192.168.1' or '10.1' (from its addresses)."""
    import ipaddress
    from collections import Counter
    nets = Counter()
    for (addr,) in con.execute("SELECT src FROM connections WHERE check_name=? UNION ALL "
                               "SELECT dst FROM connections WHERE check_name=?", (name, name)):
        ip = str(addr).rsplit(':', 1)[0] if str(addr).count(':') == 1 else str(addr).rsplit(':', 1)[0]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and a.is_private and not str(ip).endswith('.255'):
            parts = ip.split('.')
            nets['.'.join(parts[:2]) if parts[0] == '10' else '.'.join(parts[:3])] += 1
    return nets.most_common(1)[0][0] if nets else None


def _guess_places(con):
    """Older checks were saved before WiGuard stored the place with each check. Work it out once:
    a Talk-to-fix fix names its recording and place; every other check recorded on the same
    network (same local addresses) belongs to the same place."""
    known = {}
    for name, pl in con.execute("SELECT recording, place FROM fixes WHERE recording != ''"):
        known[name] = pl
    net_place = {}
    for name, pl in known.items():
        net = _local_net(con, name)
        if net:
            net_place[net] = pl
    for (name,) in con.execute("SELECT name FROM checks WHERE place IS NULL OR place = ''").fetchall():
        pl = known.get(name) or net_place.get(_local_net(con, name))
        if pl:
            con.execute("UPDATE checks SET place=? WHERE name=?", (pl, name))
    for tid, kind, rec, res in con.execute("SELECT id, kind, recording, result FROM tests "
                                           "WHERE place IS NULL OR place = ''").fetchall():
        pl = None
        if kind == 'before_after':
            pl = con.execute("SELECT place FROM checks WHERE name=?", (rec,)).fetchone()
            pl = pl[0] if pl else None
        elif kind == 'learn_my_network':        # the place whose saved attack check matches this result
            try:
                rows = json.loads(res or '[]')
                after = round(float(rows[1]['attacks_caught']), 4)
                for name, chk in con.execute("SELECT name, attack_check FROM places"):
                    if round(float(json.loads(chk or '{}').get('attacks_caught_after', -1)), 4) == after:
                        pl = name
            except Exception:
                pass
        if pl:
            con.execute("UPDATE tests SET place=? WHERE id=?", (pl, tid))
            if kind == 'learn_my_network' and not rec:          # the recordings that place learned from
                r = con.execute("SELECT recordings FROM places WHERE name=?", (pl,)).fetchone()
                if r:
                    con.execute("UPDATE tests SET recording=? WHERE id=?", (', '.join(json.loads(r[0] or '[]')), tid))


def _save_check_with(con, name, flows, scanners, when):
    """Same as save_check, on an open connection, with a given time (for the one-time import)."""
    f = flows.reindex(columns=CONN_COLS)
    for c in CONN_COLS:
        if c not in TEXT_COLS:
            f[c] = pd.to_numeric(f[c], errors='coerce')
    f['fixed_by'] = f['fixed_by'].fillna('').astype(str)
    f['flagged'] = f['flagged'].fillna(0).astype(bool).astype(int)
    f = f.astype(object).where(pd.notna(f), None)
    con.execute("DELETE FROM connections WHERE check_name=?", (name,))
    con.execute("DELETE FROM scans WHERE check_name=?", (name,))
    con.executemany(f"INSERT INTO connections(check_name, row, {', '.join(CONN_COLS)}) "
                    f"VALUES ({', '.join('?' * (len(CONN_COLS) + 2))})",
                    [(name, i, *v) for i, v in enumerate(f.itertuples(index=False, name=None))])
    con.executemany("INSERT INTO scans VALUES (?, ?, ?, ?, ?)",
                    [(name, s.get('device'), s.get('kind'), int(s.get('targets', 0) or 0), s.get('what'))
                     for s in scanners])
    nothing = int(f['flagged'].sum()) == 0 and not scanners
    con.execute("INSERT OR REPLACE INTO checks(name, recording_file, place, checked_at, connections, flagged, fixed, "
                "scans, explanations) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, '', '', when.strftime('%Y-%m-%d %H:%M'), len(f), int(f['flagged'].sum()),
                 int((f['fixed_by'] != '').sum()), len(scanners), 'done' if nothing else 'none'))
