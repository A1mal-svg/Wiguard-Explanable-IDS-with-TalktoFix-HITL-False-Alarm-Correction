"""Dataset readers. Each dataset in settings/datasets/ names a 'format', and the
reader for that format below turns it into the same shape:

    Data(train X/y, test X/y, attack type of each test row, feature list, ...)

Adding a dataset in an EXISTING format needs only a settings file.
A brand-new format needs one new reader function here (register it in READERS).
"""
import os
import re
import sys
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from . import settings

SEED = 42
MISSING = -999.0        # filler for Wi-Fi fields that are absent from a frame


@dataclass
class Data:
    name: str
    branch: str
    X_train: pd.DataFrame
    y_train: np.ndarray
    X_test: pd.DataFrame
    y_test: np.ndarray
    type_test: np.ndarray                 # attack name of each test row ('Normal' for normal rows)
    features: list
    categorical: list = field(default_factory=list)
    train_groups: pd.DataFrame = None     # columns used to take fair sub-samples (wireless)
    type_train: np.ndarray = None         # attack name of each training row (for the dataset figures)


def _is_normal(labels, normal_labels):
    norm = {str(x).strip().lower() for x in normal_labels}
    return labels.astype(str).str.strip().str.lower().isin(norm)


# ============================================================ CICFlowMeter (wired)
FLAGS = ['fin', 'syn', 'rst', 'psh', 'ack', 'ece', 'cwr']


def cicflowmeter_to_wiguard(ux):
    """CICFlowMeter columns -> WiGuard's wired features (same maths as Step 10)."""
    total_pkts = (ux['Total Fwd Packet'] + ux['Total Bwd packets']).replace(0, np.nan)
    out = pd.DataFrame({
        'flow_duration': ux['Flow Duration'],
        'rate': ux['Flow Packets/s'],
        'pkt_len_min': ux['Packet Length Min'],
        'pkt_len_max': ux['Packet Length Max'],
        'pkt_len_avg': ux['Average Packet Size'],
        'pkt_len_std': ux['Packet Length Std'],
        'tot_bytes': ux['Total Length of Fwd Packet'] + ux['Total Length of Bwd Packet'],
        **{f'{f}_flag_ratio': (ux[f'{f.upper()} Flag Count'] / total_pkts).fillna(0).clip(0, 1)
           for f in FLAGS},
    }).astype('float32')
    proto = pd.to_numeric(ux['Protocol'], errors='coerce').fillna(0).values
    out['is_tcp'] = (proto == 6).astype('float32')
    out['is_udp'] = (proto == 17).astype('float32')
    return out


def _build_cicflowmeter_split(cfg, feats):
    """First day = training, later days = testing (Step 10), then cached."""
    rng = np.random.default_rng(SEED)
    needed = {cfg['timestamp_column'], cfg['label_column'], 'Protocol', 'Flow Duration', 'Flow Packets/s',
              'Packet Length Min', 'Packet Length Max', 'Average Packet Size', 'Packet Length Std',
              'Total Length of Fwd Packet', 'Total Length of Bwd Packet', 'Total Fwd Packet',
              'Total Bwd packets', *[f'{f.upper()} Flag Count' for f in FLAGS]}
    parts, scanned = [], 0
    src = settings.path(cfg['file'])
    print(f"⏳ Reading {cfg['file']} (first time only; later runs use the saved split)...")
    for chunk in pd.read_csv(src, usecols=lambda c: c.strip() in needed, chunksize=500_000, low_memory=False):
        chunk.columns = chunk.columns.str.strip()
        scanned += len(chunk)
        benign = _is_normal(chunk[cfg['label_column']], cfg['normal_labels']).values
        chunk = chunk[~benign | (rng.random(len(chunk)) < cfg.get('benign_keep_fraction', 1.0))]
        f = cicflowmeter_to_wiguard(chunk)[feats]
        f['binary_label'] = (~_is_normal(chunk[cfg['label_column']], cfg['normal_labels'])).astype(int).values
        f['meta_attack_type'] = chunk[cfg['label_column']].astype(str).values
        f['meta_time'] = pd.to_datetime(chunk[cfg['timestamp_column']], format=cfg.get('timestamp_format'),
                                        errors='coerce').values
        parts.append(f)
        print(f"   scanned {scanned:,} rows", flush=True)
    df = pd.concat(parts, ignore_index=True)
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=feats + ['meta_time'])
    days = df['meta_time'].dt.date
    train_mask = (days == days.value_counts().sort_index().index[0]).values

    def dedup(d):
        key = pd.util.hash_pandas_object(d[feats].round(4), index=False)
        d = d.assign(_h=key.values)
        d = d[~(d.groupby('_h')['binary_label'].transform('nunique') > 1)]
        return d.drop_duplicates('_h')

    tr, te = dedup(df[train_mask]), dedup(df[~train_mask])
    te = te[~te['_h'].isin(set(tr['_h']))]
    caps = cfg.get('max_rows', {})
    cap = {0: caps.get('normal', 10**9), 1: caps.get('attack', 10**9)}

    def limit(d):
        return pd.concat([d[d['binary_label'] == l].sample(n=min(cap[l], int((d['binary_label'] == l).sum())),
                                                            random_state=SEED) for l in (0, 1)])
    tr, te = limit(tr).drop(columns='_h'), limit(te).drop(columns='_h')
    for d, p in ((tr, cfg['cache_train']), (te, cfg['cache_test'])):
        os.makedirs(os.path.dirname(settings.path(p)), exist_ok=True)
        d.to_csv(settings.path(p), index=False)
    print(f"   💾 Saved the split: {cfg['cache_train']}, {cfg['cache_test']}")
    return tr, te


def read_cicflowmeter(cfg):
    feats = list(cfg['features'])
    ct, cs = cfg.get('cache_train'), cfg.get('cache_test')
    if ct and cs and os.path.exists(settings.path(ct)) and os.path.exists(settings.path(cs)):
        print(f"✅ Using the saved train/test split ({ct})")
        tr, te = pd.read_csv(settings.path(ct)), pd.read_csv(settings.path(cs))
    else:
        tr, te = _build_cicflowmeter_split(cfg, feats)
    types = te['meta_attack_type'].astype(str) if 'meta_attack_type' in te else te['binary_label'].astype(str)
    types = np.where(te['binary_label'].values == 0, 'Normal', types)
    tr_types = tr['meta_attack_type'].astype(str) if 'meta_attack_type' in tr else tr['binary_label'].astype(str)
    tr_types = np.where(tr['binary_label'].values == 0, 'Normal', tr_types)
    return Data(cfg['name'], cfg['branch'], tr[feats], tr['binary_label'].values,
                te[feats], te['binary_label'].values, types, feats, type_train=tr_types)


# ============================================================ AWID3 (wireless)
_NUM_RE = re.compile(r'^\s*(-?(?:0x[0-9a-f]+|\d+(?:\.\d+)?))', re.IGNORECASE)
META = ['Label', 'meta_folder', 'meta_file', 'meta_row']
# yes/no frame-kind features (802.11 type 0 = management frame, subtype numbers from the standard)
FRAME_KIND = {
    'wlan.fc.subtype_is_deauth':       (0, [12]),
    'wlan.fc.subtype_is_disassoc':     (0, [10]),
    'wlan.fc.subtype_is_assoc':        (0, [0, 1, 2, 3]),
    'wlan.fc.subtype_is_auth':         (0, [11]),
    'wlan.fc.subtype_is_beacon_probe': (0, [4, 5, 8]),
}


def _parse_col(s):
    s = s.astype('string').str.strip()
    low = s.str.lower()
    s = s.mask((low == 'true').fillna(False), '1').mask((low == 'false').fillna(False), '0')
    tok = s.str.extract(_NUM_RE, expand=False)
    is_hex = tok.str.contains('0x', case=False, na=False)
    out = pd.to_numeric(tok.where(~is_hex), errors='coerce').astype('float64')
    if is_hex.any():
        h = tok[is_hex]
        vals = h.str.replace('-', '', regex=False).apply(lambda x: int(x, 16)).astype('float64')
        out[is_hex] = np.where(h.str.startswith('-'), -vals, vals)
    return out.astype('float32')


def _natural_key(name):
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r'(\d+)', str(name))]


def add_frame_kind_flags(df):
    for name, (ftype, subs) in FRAME_KIND.items():
        df[name] = ((df['wlan.fc.type'] == ftype) & df['wlan.fc.subtype'].isin(subs)).astype('float32')
    return df


def read_awid3(cfg):
    """Same preparation as Steps 13-15, so the train/test split is identical."""
    cache = settings.path(cfg['cache'])
    if os.path.exists(cache):
        print(f"✅ Using the saved parsed data ({cfg['cache']})")
        df = pd.read_pickle(cache)
    else:
        src = settings.path(cfg['file'])
        if not os.path.exists(src):
            sys.exit(f"❌ {cfg['file']} not found.")
        header = pd.read_csv(src, nrows=0).columns
        present = [f for f in cfg['columns'] if f in header]
        parts, n = [], 0
        print(f"⏳ Reading & parsing {cfg['file']} (first time only)...")
        for ch in pd.read_csv(src, usecols=present + META, dtype=str, chunksize=100_000, low_memory=False):
            out = pd.DataFrame({f: _parse_col(ch[f]) for f in present})
            for m in META:
                out[m] = ch[m].values
            parts.append(out)
            n += len(ch)
            print(f"   parsed {n:,} rows", flush=True)
        df = pd.concat(parts, ignore_index=True)
        df['meta_row'] = pd.to_numeric(df['meta_row'], errors='coerce')
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        df.to_pickle(cache)

    feats = [f for f in cfg['columns'] if f in df.columns]
    normal = cfg['normal_labels']

    # keep Normal + each scenario's real attack label (drops broken rows)
    keep = pd.Series(False, index=df.index)
    for _, g in df.groupby('meta_folder'):
        norm = _is_normal(g['Label'], normal)
        counts = g.loc[~norm, 'Label'].value_counts()
        if counts.empty:
            keep[g.index[norm]] = True
            continue
        keep[g.index[norm | (g['Label'] == counts.index[0])]] = True
    df = df[keep].copy()
    df['y'] = (~_is_normal(df['Label'], normal)).astype(int)
    df['attack_type'] = np.where(df['y'] == 1, df['meta_folder'].str.replace(r'^\d+\.', '', regex=True),
                                 'Normal')

    # drop fields that only exist in some capture setups, then fill empty fields
    presence = df[df.y == 0].groupby('meta_folder')[feats].apply(lambda g: g.notna().mean())
    spread = presence.max() - presence.min()
    feats = [f for f in feats if f not in set(spread[spread > 0.5].index)]
    if cfg.get('add_frame_kind_flags'):
        df = add_frame_kind_flags(df)
    df[feats] = df[feats].fillna(MISSING)
    feats = [f for f in feats if df[f].nunique() > 1]

    # split by capture file
    frac = cfg.get('test_fraction', 0.30)
    test_mask = pd.Series(False, index=df.index)
    for _, g in df.groupby('meta_folder'):
        files = sorted(g['meta_file'].unique(), key=_natural_key)
        att = sorted(g.loc[g.y == 1, 'meta_file'].unique(), key=_natural_key)
        other = [f for f in files if f not in att]
        n_o = int(round(frac * len(other)))
        test_files = other[-n_o:] if n_o else []
        if len(att) >= 2:
            test_files += att[-max(1, int(round(frac * len(att)))):]
            m = g['meta_file'].isin(test_files)
        elif len(att) == 1:
            cut = g.loc[(g.meta_file == att[0]) & (g.y == 1), 'meta_row'].quantile(1 - frac)
            m = g['meta_file'].isin(test_files) | ((g.meta_file == att[0]) & (g.meta_row > cut))
        else:
            m = g['meta_file'].isin(test_files)
        test_mask[g.index[m.values]] = True
    tr, te = df[~test_mask], df[test_mask]
    cap = cfg.get('max_train_rows')
    if cap and len(tr) > cap:
        tr = tr.groupby(['meta_folder', 'y']).sample(frac=cap / len(tr), random_state=SEED)

    never = never_use_columns(cfg)
    use = [f for f in feats if f not in never]
    if cfg.get('add_frame_kind_flags'):
        use += list(FRAME_KIND)
    all_cols = feats + (list(FRAME_KIND) if cfg.get('add_frame_kind_flags') else [])
    return Data(cfg['name'], cfg['branch'], tr[all_cols].reset_index(drop=True), tr['y'].values,
                te[all_cols].reset_index(drop=True), te['y'].values, te['attack_type'].values, use,
                [c for c in cfg.get('categorical', []) if c in use],
                tr[['meta_folder', 'y']].reset_index(drop=True), tr['attack_type'].values)


def never_use_columns(cfg):
    """Columns listed under never_use (either a list of {reason, columns} or the older {group: [columns]})."""
    nu = cfg.get('never_use') or []
    if isinstance(nu, dict):
        return {c for cols in nu.values() for c in cols}
    return {c for g in nu for c in g.get('columns', [])}


# ============================================================ simple CSV (template)
def read_csv_table(cfg):
    src = settings.path(cfg['file'])
    if not os.path.exists(src):
        sys.exit(f"❌ {cfg['file']} not found.")
    mapping = cfg['features']
    usecols = set(mapping) | {cfg['label_column'], cfg.get('attack_type_column', cfg['label_column'])}
    for k in ('time_column', 'group_column'):
        if cfg.get('split') in ('time', 'by_group') and cfg.get(k):
            usecols.add(cfg[k])
    df = pd.read_csv(src, usecols=lambda c: c.strip() in usecols, low_memory=False)
    df.columns = df.columns.str.strip()
    X = df[list(mapping)].rename(columns=mapping).apply(pd.to_numeric, errors='coerce')
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0).astype('float32')
    y = (~_is_normal(df[cfg['label_column']], cfg['normal_labels'])).astype(int).values
    types = np.where(y == 0, 'Normal', df[cfg.get('attack_type_column', cfg['label_column'])].astype(str))
    frac = cfg.get('test_fraction', 0.30)
    split = cfg.get('split', 'random')
    if split == 'time':
        t = pd.to_datetime(df[cfg['time_column']], errors='coerce')
        test = (t >= t.quantile(1 - frac)).values
    elif split == 'by_group':
        groups = sorted(df[cfg['group_column']].astype(str).unique(), key=_natural_key)
        test = df[cfg['group_column']].astype(str).isin(groups[-max(1, int(round(frac * len(groups)))):]).values
    else:
        print("⚠️  Random split: the least honest test. Use 'time' or 'by_group' if the data allows it.")
        test = np.random.default_rng(SEED).random(len(df)) < frac
    feats = list(mapping.values())
    return Data(cfg['name'], cfg['branch'], X[~test].reset_index(drop=True), y[~test],
                X[test].reset_index(drop=True), y[test], types[test], feats, type_train=types[~test])


READERS = {'cicflowmeter': read_cicflowmeter, 'awid3': read_awid3, 'csv': read_csv_table}


def load(dataset_name):
    cfg = settings.dataset(dataset_name)
    fmt = cfg.get('format')
    if fmt not in READERS:
        sys.exit(f"❌ Unknown format '{fmt}' in settings/datasets/{dataset_name}.yaml "
                 f"(known: {', '.join(READERS)})")
    print(f"📂 Dataset: {cfg['name']}  ({cfg['branch']} branch)")
    return READERS[fmt](cfg)
