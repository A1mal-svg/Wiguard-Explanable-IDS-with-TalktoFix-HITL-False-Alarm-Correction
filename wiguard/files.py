"""My files: find, fetch and arrange WiGuard's own files.

WiGuard's own files are the recordings, result tables, figures and plain-words reports in this
project. You can ask in plain words ("figures from the nmap test", "biggest recordings",
"everything from yesterday") or pick from the menu.

Safety:
  * Nothing is ever deleted.
  * Fetching COPIES files into one new folder (fetched/...); the originals stay where they are.
  * Arranging MOVES files only after you see the full list and say yes, and every move is
    written to files_moved_log.csv so 'Undo the last arrange' can put everything back.
  * Files that WiGuard reads back itself (training tables, settings, models, places) are never moved.
"""
import os
import re
import csv
import json
import shutil
from datetime import datetime, timedelta

from . import settings

RECORDING_EXT = ('.pcap', '.pcapng', '.cap')       # .cap = Wi-Fi (monitor mode) captures
KINDS = {'recording': 'recording', 'table': 'result table', 'figure': 'figure', 'report': 'plain-words report',
         'other': 'other file'}
FETCH_FOLDER = 'fetched'
LOG = 'files_moved_log.csv'
RECORD = 'files_record.csv'
# result tables that WiGuard itself reads back later - never moved
KEEP_IN_PLACE = re.compile(r'^(train_|check_|learn_my_network|results_glassbox_vs_blackbox|results_learn_my_network)')


# ------------------------------------------------------------------ collecting the files
def _root():
    return settings.path('.')


def _rel(p):
    return os.path.relpath(p, _root())


def _walk(folder, exts=None):
    folder = settings.path(folder)
    if not os.path.isdir(folder):
        return []
    out = []
    for dirpath, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in ('old_files', FETCH_FOLDER, '__pycache__')]
        for n in names:
            if exts is None or n.lower().endswith(exts):
                out.append(os.path.join(dirpath, n))
    return out


def recording_names():
    return sorted({os.path.splitext(os.path.basename(p))[0] for p in _recording_paths()}, key=len, reverse=True)


def _recording_paths():
    paths = []
    for folder in settings.main().get('recordings_folders', ['.']):
        f = settings.path(folder)
        if os.path.isdir(f):
            paths += [os.path.join(f, n) for n in os.listdir(f) if n.lower().endswith(RECORDING_EXT)]
    paths += _walk('places', RECORDING_EXT)
    return sorted(set(os.path.abspath(p) for p in paths))


def _kind(path):
    n = os.path.basename(path).lower()
    if n.endswith(RECORDING_EXT):
        return 'recording'
    if n.startswith('plain_') and n.endswith('.txt'):
        return 'report'
    if n.endswith(('.png', '.jpg', '.jpeg', '.svg', '.pdf')):
        return 'figure'
    if n.endswith(('.csv', '.txt', '.xlsx', '.json')):
        return 'table'
    return 'other'


def _belongs_to(path, recs):
    """Which recording a result/figure came from, read from its file name (e.g. alert_recording_nmap_test_1)."""
    n = os.path.splitext(os.path.basename(path))[0]
    if path.lower().endswith(RECORDING_EXT):
        return n
    for r in recs:                      # longest names first, so 'my_browsing_2' wins over 'my_browsing'
        if re.search(rf'(^|_){re.escape(r)}(_\d+)?$', n):
            return r
    return ''


def _place_of(path):
    parts = _rel(path).split(os.sep)
    return parts[1] if len(parts) > 2 and parts[0] == 'places' else ''


def save_record(files=None):
    """Keep a record of every recording and result: what it is, how big, when it was made, which
    recording it came from and which place it belongs to. Saved as results/files_record.csv."""
    files = all_files() if files is None else files
    out = settings.path(os.path.join('results', RECORD))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', newline='', encoding='utf-8') as fh:
        w = csv.writer(fh)
        w.writerow(['name', 'kind', 'size_mb', 'date', 'time', 'from_recording', 'place', 'folder'])
        for x in sorted(files, key=lambda x: x['time'], reverse=True):
            w.writerow([x['name'], KINDS[x['kind']], f"{x['size'] / 1e6:.3f}", f"{x['time']:%Y-%m-%d}",
                        f"{x['time']:%H:%M}", x['recording'], _place_of(x['path']), x['folder']])
    return out


def all_files():
    """Every WiGuard file worth finding: recordings, result tables, figures and reports."""
    recs = recording_names()
    paths = _recording_paths() + [os.path.abspath(p) for p in _walk('results') + _walk('figures') + _walk('added')]
    paths += [os.path.join(_root(), n) for n in os.listdir(_root())
              if n.startswith('results_') and n.endswith('.csv')]
    out = []
    paths = [p for p in paths if os.path.basename(p) not in (LOG, RECORD, 'last_error.txt')]
    for p in sorted(set(paths)):
        st = os.stat(p)
        out.append({'name': os.path.basename(p), 'path': p, 'folder': os.path.dirname(_rel(p)) or '.',
                    'kind': _kind(p), 'size': st.st_size, 'time': datetime.fromtimestamp(st.st_mtime),
                    'recording': _belongs_to(p, recs)})
    return out


# ------------------------------------------------------------------ understanding a request
REMOVE_WORDS = r'\b(delete|remove|erase|trash|bin|get rid|throw away|clear out|clean up)\b'
ADD_WORDS = r'\b(add|import|bring in|put in|load|upload|copy in)\b'

EMPTY = {'action': 'find', 'words': [], 'kind': 'any', 'from': None, 'to': None,
         'min_mb': None, 'max_mb': None, 'sort': 'date', 'newest_first': True,
         'arrange_by': 'recording', 'limit': None}

ASK_SYSTEM = (
    "You turn a request about files into JSON. Reply with JSON only, with these keys:\n"
    '  "action": "find", "arrange", "remove" or "add"  (arrange = put files into tidy folders; '
    'remove = the user wants a file deleted or removed; add = the user wants to add or import a new file)\n'
    '  "words": list of words the file name must contain (e.g. ["nmap"]), [] if none\n'
    '  "kind": "recording", "table", "figure", "report" or "any"\n'
    '  "from": first date "YYYY-MM-DD HH:MM" or null;  "to": last date "YYYY-MM-DD HH:MM" or null\n'
    '  "min_mb": number or null;  "max_mb": number or null\n'
    '  "sort": "date", "name" or "size";  "newest_first": true or false (for size: true = biggest first)\n'
    '  "arrange_by": "recording" or "date"\n'
    '  "limit": number of files wanted, or null\n'
    "Words like figure/picture/chart/graph/plot = figure; recording/capture/pcap = recording; "
    "table/csv/result = table; report/explanation/plain words = report. "
    "Do not put those kind words, or words like 'files', 'all', 'show', 'my', into \"words\"."
)


def _today_hint():
    now = datetime.now()
    return (f"Now is {now:%Y-%m-%d %H:%M} ({now:%A}). Yesterday was {now - timedelta(days=1):%Y-%m-%d}.")


def understand(request):
    """Plain words -> a filter. Uses the local AI if it is running, otherwise simple keyword rules.
    Either way the result is only a filter: WiGuard itself does the finding, and shows what it understood."""
    from . import plain
    if plain.available():
        try:
            cfg = plain.config()
            reply = plain._post('/api/chat', {
                'model': cfg['model'], 'stream': False, 'format': 'json',
                'keep_alive': f"{cfg['keep_loaded_minutes']}m", 'options': {'temperature': 0},
                'messages': [{'role': 'system', 'content': ASK_SYSTEM},
                             {'role': 'user', 'content': _today_hint() + "\nRequest: " + request}]},
                cfg['timeout_seconds'])
            got = json.loads((reply.get('message') or {}).get('content', '{}'))
            return _clean(got, request), 'understood by the local AI'
        except Exception:
            pass
    return _keywords(request), 'understood by simple keyword rules (local AI not running)'


def _date(v):
    if not v:
        return None
    for fmt in ('%Y-%m-%d %H:%M', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d'):
        try:
            return datetime.strptime(str(v).strip(), fmt)
        except ValueError:
            pass
    return None


def _num(v):
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _clean(got, request):
    """Accept only known keys and sensible values from the AI."""
    f = dict(EMPTY)
    f['action'] = got.get('action') if got.get('action') in ('arrange', 'remove', 'add') else 'find'
    f['words'] = [w.lower() for w in got.get('words') or [] if isinstance(w, str) and w.strip()][:5]
    f['kind'] = got.get('kind') if got.get('kind') in KINDS else 'any'
    f['from'], f['to'] = _date(got.get('from')), _date(got.get('to'))
    if f['to'] and f['to'].hour == 0 and f['to'].minute == 0:
        f['to'] = f['to'] + timedelta(days=1) - timedelta(seconds=1)     # a whole day
    f['min_mb'], f['max_mb'] = _num(got.get('min_mb')), _num(got.get('max_mb'))
    f['sort'] = got.get('sort') if got.get('sort') in ('date', 'name', 'size') else 'date'
    f['newest_first'] = bool(got.get('newest_first', True))
    f['arrange_by'] = 'date' if got.get('arrange_by') == 'date' else 'recording'
    lim = _num(got.get('limit'))
    f['limit'] = int(lim) if lim and lim > 0 else None
    # safety net: the AI may only use what the request really mentions
    t = request.lower()
    f['words'] = [w for w in f['words'] if w in t]
    if not re.search(r'today|yesterday|tonight|morning|evening|afternoon|night|week|month|year|day|date|'
                     r'ago|since|before|after|recent|latest|newest|oldest|last|\d|monday|tuesday|wednesday|'
                     r'thursday|friday|saturday|sunday|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec', t):
        f['from'] = f['to'] = None
    if not re.search(r'\d\s*(mb|gb|kb)|mb|gb|kb', t):
        f['min_mb'] = f['max_mb'] = None
    if not re.search(r'big|large|small|tiny|size|heav|light', t) and f['sort'] == 'size':
        f['sort'], f['newest_first'] = 'date', True
    if not re.search(r'name|alphabet|a to z|a-z', t) and f['sort'] == 'name':
        f['sort'], f['newest_first'] = 'date', True
    if f['sort'] == 'date' and not re.search(r'old|first|earliest', t):
        f['newest_first'] = True
    f['limit'] = _limit(t)
    # kind words or filler words are never part of a file name search
    f['words'] = [w for w in f['words'] if w not in _STOP and len(w) > 1]
    # plain date words are worked out by WiGuard itself (exact days), not by the AI
    d_from, d_to = _plain_dates(t)
    if d_from:
        f['from'], f['to'] = d_from, d_to
    if f['action'] == 'arrange' and not re.search(r'arrange|organi[sz]e|tidy|sort .* into|put .* (together|into)', t):
        f['action'] = 'find'
    if f['action'] == 'remove' and not re.search(REMOVE_WORDS, t):
        f['action'] = 'find'
    if f['action'] == 'add' and not re.search(ADD_WORDS, t):
        f['action'] = 'find'
    if f['action'] == 'find' and re.search(REMOVE_WORDS, t):
        f['action'] = 'remove'
    return f


_STOP = set('a an the all any my me show find get fetch give list files file of from in on at by and or '
            'to for with please everything every that this these those which what is are was were i want '
            'arrange organise organize sort put together tidy recordings recording captures capture pcap pcaps '
            'figures figure pictures picture charts chart graphs graph plots plot tables table csv results result '
            'reports report explanations explanation plain words today yesterday newest latest oldest biggest '
            'largest smallest small big large last recent first top name date size time week day days hours ago since '
            'minutes month one two three four five six seven eight nine ten most past this before after until '
            'between morning evening night tonight afternoon need see open delete remove erase trash bin rid throw '
            'away clear clean add import bring put load upload copy new where take go'.split())


_NUMBERS = {'one': 1, 'two': 2, 'three': 3, 'four': 4, 'five': 5, 'six': 6, 'seven': 7, 'eight': 8,
            'nine': 9, 'ten': 10}


def _limit(t):
    """How many files were asked for: '3 biggest', 'top five', 'the latest' (= 1). None = all."""
    m = re.search(r'\b(?:top|first|last|latest|newest|biggest|largest|smallest|oldest)?\s*(\d{1,3}|'
                  + '|'.join(_NUMBERS) + r')\s+(?:\w+\s+){0,3}?(?:files?|recordings?|figures?|tables?|reports?|'
                  r'pictures?|captures?|pcaps?|results?|csvs?|charts?|graphs?|biggest|largest|smallest|latest|newest|oldest)\b', t)
    if m:
        v = m.group(1)
        return int(v) if v.isdigit() else _NUMBERS[v]
    m = re.search(r'\btop\s+(\d{1,3}|' + '|'.join(_NUMBERS) + r')\b', t)
    if m:
        v = m.group(1)
        return int(v) if v.isdigit() else _NUMBERS[v]
    if re.search(r'\bthe (latest|newest|last|biggest|largest|smallest|oldest|most recent)\b'
                 r'(?!\s+(\d|one|two|three|four|five|six|seven|eight|nine|ten)\b)'
                 r'(?!.*\b(files|recordings|figures|tables|reports|pictures|captures|results)\b)', t):
        return 1
    return None


def _plain_dates(t):
    """Exact time ranges for everyday words. Returns (from, to) or (None, None)."""
    now = datetime.now()
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if 'day before yesterday' in t:
        return midnight - timedelta(days=2), midnight - timedelta(days=1, seconds=1)
    if 'yesterday' in t:
        return midnight - timedelta(days=1), midnight - timedelta(seconds=1)
    if 'today' in t or 'this morning' in t or 'tonight' in t:
        return midnight, now
    m = re.search(r'(?:last|past)\s+(\d{1,3}|' + '|'.join(_NUMBERS) + r')\s+days?', t)
    if m:
        v = m.group(1)
        return now - timedelta(days=int(v) if v.isdigit() else _NUMBERS[v]), now
    if 'this week' in t or 'last week' in t or 'past week' in t:
        return now - timedelta(days=7), now
    if 'this month' in t or 'last month' in t or 'past month' in t:
        return now - timedelta(days=30), now
    return None, None


def loosen(f):
    """When nothing matches: keep only the name words, drop every other filter."""
    g = dict(EMPTY)
    g['words'] = f['words']
    return g


def _keywords(request):
    """Simple rules for when the local AI is not running."""
    t = request.lower()
    f = dict(EMPTY)
    if re.search(REMOVE_WORDS, t):
        f['action'] = 'remove'
    elif re.search(ADD_WORDS, t):
        f['action'] = 'add'
    elif re.search(r'\b(arrange|organi[sz]e|tidy|put .* together|sort .* into)\b', t):
        f['action'] = 'arrange'
        f['arrange_by'] = 'date' if re.search(r'\b(date|day)\b', t) else 'recording'
    for kind, pat in (('recording', r'recording|capture|pcap'), ('figure', r'figure|picture|chart|graph|plot|png'),
                      ('report', r'report|explanation|plain'), ('table', r'table|csv|result')):
        if re.search(pat, t):
            f['kind'] = kind
            break
    f['from'], f['to'] = _plain_dates(t)
    if f['action'] == 'arrange' and f['kind'] == 'table' and not re.search(r'table|csv', t):
        f['kind'] = 'any'                          # "arrange my results" = all result files
    if re.search(r'biggest|largest|big|large', t):
        f['sort'], f['newest_first'] = 'size', True
    elif re.search(r'smallest|small', t):
        f['sort'], f['newest_first'] = 'size', False
    elif re.search(r'oldest|first', t):
        f['sort'], f['newest_first'] = 'date', False
    elif re.search(r'\bname\b|alphabet', t):
        f['sort'], f['newest_first'] = 'name', False
    f['limit'] = _limit(t)
    m = re.search(r'(?:bigger|larger|more|over|above)\s+than\s+(\d+(?:\.\d+)?)\s*mb|over\s+(\d+(?:\.\d+)?)\s*mb', t)
    if m:
        f['min_mb'] = float(m.group(1) or m.group(2))
    m = re.search(r'(?:smaller|less|under|below)\s+than\s+(\d+(?:\.\d+)?)\s*mb|under\s+(\d+(?:\.\d+)?)\s*mb', t)
    if m:
        f['max_mb'] = float(m.group(1) or m.group(2))
    f['words'] = [w for w in re.findall(r'[a-z0-9_]+', t) if w not in _STOP and not w.isdigit() and len(w) > 1][:5]
    return f


def describe(f):
    """What WiGuard understood, in plain words, so you can see it before anything happens."""
    what = KINDS.get(f['kind'], 'files') + 's' if f['kind'] != 'any' else 'files'
    verb = {'arrange': 'arrange ', 'remove': 'remove (move to old_files) ', 'add': 'add '}.get(f['action'], 'find ')
    parts = [verb + what]
    if f['words']:
        parts.append(f"with '{' '.join(f['words'])}' in the name")
    if f['from'] and f['to']:
        parts.append(f"from {f['from']:%Y-%m-%d %H:%M} to {f['to']:%Y-%m-%d %H:%M}")
    elif f['from']:
        parts.append(f"since {f['from']:%Y-%m-%d %H:%M}")
    elif f['to']:
        parts.append(f"until {f['to']:%Y-%m-%d %H:%M}")
    if f['min_mb'] is not None:
        parts.append(f"bigger than {f['min_mb']:g} MB")
    if f['max_mb'] is not None:
        parts.append(f"smaller than {f['max_mb']:g} MB")
    if f['action'] == 'arrange':
        parts.append('into one folder per recording' if f['arrange_by'] == 'recording' else 'into one folder per day')
    else:
        order = {'date': ('newest first', 'oldest first'), 'name': ('Z to A', 'A to Z'),
                 'size': ('biggest first', 'smallest first')}[f['sort']]
        parts.append('sorted ' + (order[0] if f['newest_first'] else order[1]))
    if f['limit']:
        parts.append(f"(top {f['limit']})")
    return ', '.join(parts)


def search(f, files=None):
    files = all_files() if files is None else files
    out = []
    for x in files:
        name = x['name'].lower() + ' ' + x['recording'].lower()
        if f['kind'] != 'any' and x['kind'] != f['kind']:
            continue
        if f['words'] and not all(w in name for w in f['words']):
            continue
        if f['from'] and x['time'] < f['from']:
            continue
        if f['to'] and x['time'] > f['to']:
            continue
        if f['min_mb'] is not None and x['size'] < f['min_mb'] * 1e6:
            continue
        if f['max_mb'] is not None and x['size'] > f['max_mb'] * 1e6:
            continue
        out.append(x)
    key = {'date': lambda x: x['time'], 'name': lambda x: x['name'].lower(), 'size': lambda x: x['size']}[f['sort']]
    reverse = f['newest_first']                # date: newest first, size: biggest first, name: Z to A
    out.sort(key=key, reverse=reverse)
    return out[:f['limit']] if f['limit'] else out


# ------------------------------------------------------------------ showing, fetching, arranging
def size_text(b):
    for unit, n in (('GB', 1e9), ('MB', 1e6), ('KB', 1e3)):
        if b >= n:
            return f"{b / n:.1f} {unit}"
    return f"{b} B"


def show(files, max_rows=40):
    if not files:
        print("   (no files match)")
        return
    print(f"\n   {'#':>3}  {'name':<44} {'kind':<19} {'size':>9}  {'date & time':<16}  folder")
    for i, x in enumerate(files[:max_rows], 1):
        print(f"   {i:>3}  {x['name'][:44]:<44} {KINDS[x['kind']]:<19} {size_text(x['size']):>9}  "
              f"{x['time']:%Y-%m-%d %H:%M}  {x['folder']}")
    if len(files) > max_rows:
        print(f"   ... and {len(files) - max_rows} more")
    print(f"   {len(files)} file(s), {size_text(sum(x['size'] for x in files))} in total")


def fetch(files, label):
    """COPY the files into one new folder; the originals are not touched."""
    name = re.sub(r'[^A-Za-z0-9_-]+', '_', label).strip('_')[:40] or 'files'
    dest = settings.path(os.path.join(FETCH_FOLDER, f"{name}_{datetime.now():%Y%m%d_%H%M}"))
    os.makedirs(dest, exist_ok=True)
    for x in files:
        target = os.path.join(dest, x['name'])
        if os.path.exists(target):                       # same name from two folders
            target = os.path.join(dest, f"{os.path.basename(x['folder'])}_{x['name']}")
        shutil.copy2(x['path'], target)
    return dest


def plan_arrange(files, by):
    """Where each file would go. Recordings and files WiGuard reads back stay where they are."""
    moves = []
    for x in files:
        if x['kind'] == 'recording' or KEEP_IN_PLACE.match(x['name']):
            continue
        parts = _rel(x['path']).split(os.sep)
        top = parts[0]
        if top not in ('results', 'figures') or len(parts) != 2:
            continue                                      # only loose files, not ones already in a folder
        group = x['recording'] if by == 'recording' else f"{x['time']:%Y-%m-%d}"
        if not group:
            continue                                      # not from a recording: leave it alone
        target = os.path.join(_root(), top, group, x['name'])
        if os.path.abspath(target) != os.path.abspath(x['path']) and not os.path.exists(target):
            moves.append((x['path'], target))
    return moves


def arrange(moves):
    log = settings.path(os.path.join('results', LOG))
    os.makedirs(os.path.dirname(log), exist_ok=True)
    new = not os.path.exists(log)
    stamp = f"{datetime.now():%Y-%m-%d %H:%M:%S}"
    with open(log, 'a', newline='', encoding='utf-8') as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(['when', 'from', 'to'])
        for src, dst in moves:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
            w.writerow([stamp, _rel(src), _rel(dst)])
    return len(moves)


def undo_last_arrange():
    """Put back the files moved by the last arrange."""
    log = settings.path(os.path.join('results', LOG))
    if not os.path.exists(log):
        return 0
    with open(log, encoding='utf-8') as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        return 0
    last = rows[-1]['when']
    back, keep = 0, []
    for r in rows:
        if r['when'] != last:
            keep.append(r)
            continue
        src, dst = settings.path(r['to']), settings.path(r['from'])
        if os.path.exists(src) and not os.path.exists(dst):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
            back += 1
            folder = os.path.dirname(src)
            if os.path.isdir(folder) and not os.listdir(folder):
                os.rmdir(folder)                         # remove the now-empty folder it made
        else:
            keep.append(r)
    with open(log, 'w', newline='', encoding='utf-8') as fh:
        w = csv.DictWriter(fh, fieldnames=['when', 'from', 'to'])
        w.writeheader()
        w.writerows(keep)
    return back


# ------------------------------------------------------------------ spelling
def fix_spelling(f, files=None):
    """A name word that matches no file is swapped for the closest real word (e.g. 'nmpa' -> 'nmap').
    Returns the list of guesses so they can be shown."""
    import difflib
    files = all_files() if files is None else files
    tokens = set()
    for x in files:
        tokens |= set(re.findall(r'[a-z]+|\d+', (x['name'] + ' ' + x['recording']).lower()))
    guesses, words = [], []
    for w in f['words']:
        if any(w in (x['name'] + ' ' + x['recording']).lower() for x in files):
            words.append(w)
            continue
        close = difflib.get_close_matches(w, list(tokens), n=1, cutoff=0.7)
        if close:
            guesses.append((w, close[0]))
            words.append(close[0])
        else:
            words.append(w)
    f['words'] = words
    return guesses


# ------------------------------------------------------------------ show where a file is, open it
def where(x, files=None):
    """Print the folder the file is in, with the file marked, plus its related files."""
    files = all_files() if files is None else files
    same = sorted((y for y in files if y['folder'] == x['folder']), key=lambda y: y['name'].lower())
    here = 'the main project folder' if x['folder'] == '.' else x['folder'] + os.sep
    print(f"\n   📍 {x['name']}  is in  {here}")
    print(f"      {KINDS[x['kind']]}, {size_text(x['size'])}, made {x['time']:%Y-%m-%d %H:%M}"
          + (f", place: {_place_of(x['path'])}" if _place_of(x['path']) else ''))
    print(f"\n   Files in {here}  (▶ = your file)")
    k = next(i for i, y in enumerate(same) if y['path'] == x['path'])
    lo, hi = max(0, k - 5), min(len(same), k + 6)         # the file with a few neighbours around it
    if lo > 0:
        print(f"        ... {lo} file(s) above")
    for y in same[lo:hi]:
        mark = '▶' if y['path'] == x['path'] else ' '
        print(f"      {mark} {y['name'][:50]:<50} {size_text(y['size']):>9}  {y['time']:%Y-%m-%d %H:%M}")
    if hi < len(same):
        print(f"        ... {len(same) - hi} file(s) below")
    if x['recording']:
        rel = [y for y in files if y['recording'] == x['recording'] and y['path'] != x['path']]
        if rel:
            print(f"\n   Related to the recording '{x['recording']}':")
            for y in sorted(rel, key=lambda y: y['kind']):
                print(f"        {KINDS[y['kind']]:<19} {y['name']}   ({y['folder']})")


def open_in_explorer(x):
    """Open File Explorer with the file selected (Windows). Elsewhere just print the path."""
    import subprocess
    if os.name == 'nt':
        subprocess.run(['explorer', '/select,', os.path.normpath(x['path'])])
        return True
    print(f"   {x['path']}")
    return False


# ------------------------------------------------------------------ remove (never delete) and add
REMOVED = os.path.join('old_files', 'removed')


def can_remove(x):
    """Files WiGuard depends on are never removed."""
    parts = _rel(x['path']).split(os.sep)
    if parts[0] in ('places', 'settings', 'models', 'wiguard', 'data'):
        return False, "a place uses it" if parts[0] == 'places' else "WiGuard needs it"
    if KEEP_IN_PLACE.match(x['name']):
        return False, "WiGuard reads this table back"
    return True, ''


def remove(chosen):
    """'Delete' = move into old_files/removed/, logged so Undo can bring the files back."""
    moves = [(x['path'], settings.path(os.path.join(REMOVED, _rel(x['path'])))) for x in chosen]
    moves = [(a, b) for a, b in moves if not os.path.exists(b)]
    return arrange(moves)


def add(path_text):
    """Copy a file from anywhere on this computer into the project.
    Recordings go to recordings/ (where the menu finds them); other files go to added/."""
    src = path_text.strip().strip('"').strip("'").strip()
    if not os.path.isfile(src):
        return None, "That file was not found - check the path (tip: drag the file into this window)."
    folder = 'recordings' if src.lower().endswith(RECORDING_EXT) else 'added'
    dest = settings.path(os.path.join(folder, os.path.basename(src)))
    if os.path.exists(dest):
        return None, f"A file called {os.path.basename(src)} is already in {folder}{os.sep} - rename it first."
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.copy2(src, dest)
    return dest, ''
