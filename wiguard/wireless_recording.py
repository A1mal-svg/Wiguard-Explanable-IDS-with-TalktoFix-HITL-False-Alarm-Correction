"""Reads a Wi-Fi recording (monitor-mode .pcap/.pcapng of 802.11 frames) and checks it with the
wireless model.

How it differs from the wired side (recording.py):
  - The wired model looks at CONNECTIONS (flows of TCP/UDP packets).
  - The wireless model looks at each 802.11 FRAME on its own.

What a live Wi-Fi monitor can and cannot see
  A monitor-mode capture hears every frame in the air, but the DATA frames are encrypted with the
  Wi-Fi password, so their inside (the websites, the IP traffic) cannot be read without that password.
  What IS readable is the "management" and "control" frames - the join / leave / announce messages -
  and that is exactly where Wi-Fi disruption attacks live (deauthentication, disassociation and
  association floods). So WiGuard inspects management and control frames, and marks encrypted data
  frames as "not inspected".

The model was trained (data.py, AWID3) on the fields that are readable this way, with no radiotap
header and no decryption, so what it learned matches what we capture live.
"""
import os
from collections import defaultdict, Counter

import numpy as np
import pandas as pd

from . import settings

MISSING = -999.0                       # same filler the training used for absent fields
ALERT_PROB = 0.5                       # a frame at/above this is "attack-looking"
FLOOD_MIN = 20                         # this many attack-looking frames of one kind = a flood (an alert)

MODEL_FILE = 'models/wireless_live_ebm.pkl'
FEATURES_FILE = 'models/wireless_live_feature_names.pkl'

# 802.11 management subtypes -> readable names
SUBTYPE_NAME = {0: 'Association request', 1: 'Association response', 2: 'Reassociation request',
                3: 'Reassociation response', 4: 'Probe request', 5: 'Probe response', 8: 'Beacon',
                10: 'Disassociation', 11: 'Authentication', 12: 'Deauthentication', 13: 'Action'}

# the frame-kind yes/no features (same as data.py)
FRAME_KIND = {'wlan.fc.subtype_is_deauth': (0, [12]), 'wlan.fc.subtype_is_disassoc': (0, [10]),
              'wlan.fc.subtype_is_assoc': (0, [0, 1, 2, 3]), 'wlan.fc.subtype_is_auth': (0, [11]),
              'wlan.fc.subtype_is_beacon_probe': (0, [4, 5, 8])}

# plain-English, per attack kind (what it is + what to do)
ATTACK_INFO = {
    'Deauthentication': ("fake 'you are disconnected' messages that kick devices off the Wi-Fi",
                         "This is a Wi-Fi denial-of-service attack. Turn on Protected Management Frames "
                         "(802.11w / PMF) on your router, and if it keeps happening, locate the device sending them."),
    'Disassociation': ("fake 'disassociate' messages that drop devices from the access point",
                       "Same family as a deauth attack. Enable Protected Management Frames (802.11w / PMF) on your router."),
    'Association request': ("a flood of fake 'join' messages that confuse the access point",
                            "An association flood. Enable client limits / rate-limiting on the access point if available."),
    'Reassociation request': ("a flood of fake 're-join' messages aimed at the access point",
                              "An association flood. Enable client limits / rate-limiting on the access point if available."),
    'Authentication': ("a flood of fake 'authenticate' messages aimed at the access point",
                       "An authentication flood. Enable client limits / rate-limiting on the access point if available."),
}


def _scapy():
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    mod = settings.import_or_install('scapy.all', 'scapy')
    if mod is None:
        raise SystemExit("❌ The 'scapy' library is needed to read recordings.")
    return mod


# ------------------------------------------------------------------ is this a Wi-Fi recording?
def is_wireless(path):
    """True if the capture holds raw 802.11 frames (monitor mode), False for a normal IP capture."""
    scapy = _scapy()
    try:
        with scapy.PcapReader(path) as r:
            lt = getattr(r, 'linktype', None)
            if lt in (105, 127, 163, 192):          # 802.11, 802.11+radiotap, 802.11+avs, ppi
                return True
            for i, pkt in enumerate(r):             # fall back: look at the first few frames
                if pkt.haslayer(scapy.Dot11):
                    return True
                if i > 20:
                    break
    except Exception:
        return False
    return False


# ------------------------------------------------------------------ one frame -> model features
def _rsn_mfpc(pkt, Dot11Elt):
    el = pkt.getlayer(Dot11Elt)
    while el is not None:
        if el.ID == 48:                              # RSN information element
            info = bytes(el.info)
            try:
                i = 2 + 4
                pwc = int.from_bytes(info[i:i + 2], 'little'); i += 2 + 4 * pwc
                akc = int.from_bytes(info[i:i + 2], 'little'); i += 2 + 4 * akc
                cap = int.from_bytes(info[i:i + 2], 'little')
                return 1.0 if (cap & 0x0080) else 0.0     # bit 7 = management-frame-protection capable
            except Exception:
                return MISSING
        el = el.payload.getlayer(Dot11Elt)
    return MISSING


def _frame_features(pkt, S):
    """Everything the wireless model reads from one frame (absent fields -> MISSING, as in training)."""
    f = defaultdict(lambda: MISSING)
    d = pkt.getlayer(S.Dot11)
    if d is None:
        return None
    fc = int(d.FCfield)
    f['wlan.fc.ds'] = float(fc & 0x3)
    f['wlan.fc.frag'] = float((fc >> 2) & 1)
    f['wlan.fc.retry'] = float((fc >> 3) & 1)
    f['wlan.fc.pwrmgt'] = float((fc >> 4) & 1)
    f['wlan.fc.moredata'] = float((fc >> 5) & 1)
    f['wlan.fc.protected'] = float((fc >> 6) & 1)
    f['wlan.fc.order'] = float((fc >> 7) & 1)
    f['wlan.fc.type'] = float(d.type)
    f['wlan.fc.subtype'] = float(d.subtype)
    if pkt.haslayer(S.Dot11Deauth):
        f['wlan.fixed.reason_code'] = float(pkt[S.Dot11Deauth].reason)
    elif pkt.haslayer(S.Dot11Disas):
        f['wlan.fixed.reason_code'] = float(pkt[S.Dot11Disas].reason)
    cap_layer = next((pkt[L] for L in (S.Dot11Beacon, S.Dot11ProbeResp, S.Dot11AssoReq, S.Dot11AssoResp)
                      if pkt.haslayer(L)), None)
    if cap_layer is not None and hasattr(cap_layer, 'cap'):
        s = str(cap_layer.cap)
        f['wlan.fixed.capabilities.ess'] = 1.0 if 'ESS' in s else 0.0
        f['wlan.fixed.capabilities.ibss'] = 1.0 if 'IBSS' in s else 0.0
    if pkt.haslayer(S.Dot11Beacon):
        f['wlan.fixed.beacon'] = float(pkt[S.Dot11Beacon].beacon_interval)
    el = pkt.getlayer(S.Dot11Elt)
    tot, seen = 0, False
    while el is not None:
        try:
            tot += int(el.len); seen = True
        except Exception:
            pass
        el = el.payload.getlayer(S.Dot11Elt)
    if seen:
        f['wlan.tag.length'] = float(tot)
    f['wlan.rsn.capabilities.mfpc'] = _rsn_mfpc(pkt, S.Dot11Elt)
    if pkt.haslayer(S.EAPOL):
        try:
            f['eapol.type'] = float(pkt[S.EAPOL].type)
            f['eapol.len'] = float(pkt[S.EAPOL].len)
        except Exception:
            pass
    for name, (t, subs) in FRAME_KIND.items():
        f[name] = 1.0 if (d.type == t and d.subtype in subs) else 0.0
    return f


class _S:
    """Holds the scapy layer classes we need, looked up once."""
    def __init__(self):
        s = _scapy()
        for n in ['Dot11', 'Dot11Deauth', 'Dot11Disas', 'Dot11Beacon', 'Dot11Auth', 'Dot11AssoReq',
                  'Dot11AssoResp', 'Dot11ProbeResp', 'Dot11ProbeReq', 'Dot11Elt', 'EAPOL', 'PcapReader']:
            setattr(self, n, getattr(s, n))


# ------------------------------------------------------------------ read a whole recording
def read_frames(path):
    """Returns a DataFrame: one row per 802.11 frame, with the model's features plus
    the sender address, a readable frame-kind name and the time it was heard."""
    S = _S()
    feats = list(joblib_load(settings.path(FEATURES_FILE)))
    rows, senders, receivers, kinds, times = [], [], [], [], []
    with S.PcapReader(path) as r:
        for pkt in r:
            f = _frame_features(pkt, S)
            if f is None:
                continue
            rows.append({k: f[k] for k in feats})
            d = pkt.getlayer(S.Dot11)
            senders.append(d.addr2 or '(no sender)')
            receivers.append(d.addr1 or '(no receiver)')
            times.append(float(pkt.time))
            ty, st = int(d.type), int(d.subtype)
            kinds.append(SUBTYPE_NAME.get(st, f'subtype {st}') if ty == 0
                         else ('control frame' if ty == 1 else 'data frame'))
    df = pd.DataFrame(rows, columns=feats).astype('float32')
    df['sender'] = senders
    df['receiver'] = receivers
    df['frame_kind'] = kinds
    df['time'] = times
    return df, feats


def joblib_load(path):
    import joblib
    return joblib.load(path)


def load_model():
    import joblib
    return joblib.load(settings.path(MODEL_FILE)), list(joblib.load(settings.path(FEATURES_FILE)))


# ------------------------------------------------------------------ check a recording
def check(path, with_frames=False):
    """Classify a Wi-Fi recording. Returns a result dict the dashboard / menu can show
    (and, with with_frames=True, also the attack-looking frames, so fixes can be applied later
    without reading the recording again).
    Only management & control frames are judged; encrypted data frames are counted but not inspected."""
    model, _ = load_model()
    df, feats = read_frames(path)
    if df.empty:
        res = {'kind': 'wireless', 'frames': 0, 'alerts': [], 'fixed': [], 'verdict': 'empty', 'stats': {}}
        return (res, pd.DataFrame()) if with_frames else res

    ftype = df['wlan.fc.type'].values
    inspect = ftype != 2                                  # management (0) + control (1)
    prob = np.zeros(len(df))
    if inspect.any():
        prob[inspect] = model.predict_proba(df.loc[inspect, feats])[:, 1]
    t0 = float(df['time'].min())
    df['sec'] = (df['time'] - t0).astype(int)
    ins = df[inspect]
    stats = {
        'frames': len(df), 'management': int((ftype == 0).sum()), 'control': int((ftype == 1).sum()),
        'data_encrypted': int((~inspect).sum()), 'inspected': int(inspect.sum()),
        'start': t0, 'duration': float(df['time'].max() - t0),
        'per_second': {int(k): int(v) for k, v in ins['sec'].value_counts().items()},
        'frame_types': {k: int(v) for k, v in df['frame_kind'].value_counts().items()},
        'senders': {k: int(v) for k, v in ins['sender'].value_counts().head(40).items()},
        'sender_kind': ins.groupby('sender')['frame_kind'].agg(lambda x: x.value_counts().index[0])
                          .reindex(list(ins['sender'].value_counts().head(40).index)).to_dict(),
    }
    # who sent frames to whom (the Wi-Fi map): every frame that names its sender, data frames included -
    # their inside is encrypted, but the two device addresses are not
    named = df[df['sender'] != '(no sender)']
    links = named.groupby(['sender', 'receiver']).size().sort_values(ascending=False).head(120)
    stats['links'] = [[a, b, int(n)] for (a, b), n in links.items()]
    ds = df['wlan.fc.ds'].values
    ap = Counter(df.loc[df['frame_kind'].isin(['Beacon', 'Probe response']), 'sender'])
    ap.update(df.loc[(ftype == 2) & (ds == 1), 'receiver'])          # data going TO the access point
    ap.update(df.loc[(ftype == 2) & (ds == 2), 'sender'])            # data coming FROM the access point
    stats['aps'] = {k: int(v) for k, v in ap.most_common(10) if k not in ('(no sender)', '(no receiver)')}
    cand = df[inspect & (prob >= ALERT_PROB)].copy()      # attack-looking frames (before any fix)
    cand['base_prob'] = prob[inspect & (prob >= ALERT_PROB)]
    cand = cand[feats + ['sender', 'receiver', 'frame_kind', 'sec', 'base_prob']].reset_index(drop=True)
    res = finish(stats, cand, model, feats, active_fixes())
    return (res, cand) if with_frames else res


def finish(stats, cand, model, feats, fixes):
    """Turn the attack-looking frames into the result: floods (alerts), what your fixes cleared,
    the timeline and the tables. Used by check() and again after a fix is saved or undone."""
    stats = dict(stats)
    base = cand['base_prob'].values if len(cand) else np.zeros(0)
    prob, fixed_by = apply_fixes(model, cand, feats, fixes) if len(cand) else (base, np.array([], dtype=object))
    flagged = prob >= ALERT_PROB
    mgmt = (cand['wlan.fc.type'].values == 0) if len(cand) else np.zeros(0, dtype=bool)

    def groups(mask):
        g = defaultdict(list)
        for i in np.flatnonzero(mask):
            g[(cand['frame_kind'].iat[i], cand['sender'].iat[i])].append(i)
        return sorted(g.items(), key=lambda kv: -len(kv[1]))

    alerts, small = [], 0
    for (kind, sender), rows in groups(flagged & mgmt):
        if len(rows) < FLOOD_MIN:
            small += len(rows)
            continue
        sub = cand.iloc[rows]
        what, action = ATTACK_INFO.get(kind, (f"a flood of {kind.lower()} frames",
                                              "Review this device on your network."))
        per = sub['sec'].value_counts()
        rc = sub['wlan.fixed.reason_code']
        alerts.append({
            'status': 'Attack', 'kind': kind, 'sender': sender, 'count': len(rows),
            'sure': f"{float(prob[rows].mean()):.0%} sure",
            'what': what, 'action': action, 'reasons': _reasons(model, sub[feats]),
            'reason_codes': {int(k): int(v) for k, v in rc[rc != MISSING].value_counts().items()},
            'first': int(sub['sec'].min()), 'last': int(sub['sec'].max()), 'peak': int(per.max()),
            'features': [f for f in attack_features(model, sub[feats])][:6],
        })
    fixed = []
    for (kind, sender), rows in groups((~flagged) & mgmt & (base >= ALERT_PROB)):
        ids = sorted({x for r in rows for x in str(fixed_by[r]).split(',') if x})
        fixed.append({'status': 'Normal', 'kind': kind, 'sender': sender, 'count': len(rows),
                      'was': f"was {float(base[rows].mean()):.0%}", 'fix_ids': ids})
    fl = cand[flagged] if len(cand) else cand
    stats_out = {k: v for k, v in stats.items()}
    attack_links, fixed_links = {}, {}
    if len(cand) and 'receiver' in cand:
        for (a, b), n in fl.groupby(['sender', 'receiver']).size().items():
            attack_links[f"{a}|{b}"] = int(n)
        cleared = cand[(~flagged) & (base >= ALERT_PROB)]
        for (a, b), n in cleared.groupby(['sender', 'receiver']).size().items():
            fixed_links[f"{a}|{b}"] = int(n)
    return {
        'kind': 'wireless',
        'frames': stats.get('frames', 0), 'management': stats.get('management', 0),
        'control': stats.get('control', 0), 'data_encrypted': stats.get('data_encrypted', 0),
        'inspected': stats.get('inspected', 0),
        'flagged_frames': int(flagged.sum()), 'loose_flagged': int(small),
        'alerts': alerts, 'fixed': fixed,
        'verdict': 'attack' if alerts else 'normal',
        'attack_per_second': {int(k): int(v) for k, v in fl['sec'].value_counts().items()} if len(fl) else {},
        'flagged_by_kind': {k: int(v) for k, v in fl['frame_kind'].value_counts().items()} if len(fl) else {},
        'flagged_by_sender': {k: int(v) for k, v in fl['sender'].value_counts().items()} if len(fl) else {},
        'attack_links': attack_links, 'fixed_links': fixed_links,
        'stats': stats_out,
    }


def rescore(name):
    """Apply the current Wi-Fi fixes to a checked Wi-Fi recording again, from the database."""
    from . import db
    w = db.wifi_check(name)
    cand = db.wifi_frames(name)
    if not w or cand is None:
        return None
    model, feats = load_model()
    res = finish(w['result'].get('stats', {}), cand, model, feats, active_fixes())
    db.save_wifi_check(name, w['recording_file'], w['place'], res)
    return res


# ------------------------------------------------------------------ Talk-to-fix for Wi-Fi
# A Wi-Fi fix covers frames of ONE kind (e.g. deauthentication), optionally only from one sender
# address and/or with one reason code. Like the wired fixes, it turns down only the reasons the
# admin agreed are normal, and only for the covered frames.
KIND_SUBTYPES = {'Deauthentication': [12], 'Disassociation': [10], 'Association request': [0],
                 'Association response': [1], 'Reassociation request': [2], 'Reassociation response': [3],
                 'Authentication': [11], 'Probe request': [4], 'Probe response': [5], 'Beacon': [8],
                 'Action': [13]}


def active_fixes():
    from . import db
    return [x for x in db.wifi_fixes() if x.get('status') == 'active']


def matches(cand, scope):
    m = cand['frame_kind'].values == scope['kind']
    if scope.get('sender'):
        m &= cand['sender'].values == scope['sender']
    if scope.get('reason_code') is not None:
        m &= cand['wlan.fixed.reason_code'].values == float(scope['reason_code'])
    return m


def apply_fixes(model, cand, feats, fixes):
    """Attack probability of each frame with the fixes applied, and which fix covered it."""
    from . import fixes as FX
    base = cand['base_prob'].values.astype(float)
    prob = base.copy()
    labels = np.array([''] * len(cand), dtype=object)
    covered = [set() for _ in range(len(cand))]
    for fx in fixes:
        idx = FX.terms_for(model, fx['reasons'])
        for r in np.flatnonzero(matches(cand, fx['scope'])):
            covered[r] |= set(idx)
            labels[r] = (labels[r] + ',' if labels[r] else '') + f"#{fx['id']}"
    grp = defaultdict(list)
    for r, idx in enumerate(covered):
        if idx:
            grp[tuple(sorted(idx))].append(r)
    for idx, rows in grp.items():
        prob[rows] = FX._sigmoid(FX._adjusted_logit(model, cand.iloc[rows][feats], list(idx)))
    return prob, labels


def attack_features(model, X):
    """Single features that pushed these frames towards ATTACK (averaged), strongest first."""
    terms = np.asarray(model.eval_terms(X)).mean(axis=0)
    return [t for t, v in sorted(zip(model.term_names_, terms), key=lambda kv: -kv[1])
            if ' & ' not in t and v > 1e-3]


def describe_scope(scope):
    out = f"{scope['kind'].lower()} frames"
    out += f" from {scope['sender']}" if scope.get('sender') else " from any sender"
    if scope.get('reason_code') is not None:
        out += f" with reason code {int(scope['reason_code'])}"
    return out


def propose(alert, words):
    """Turn the admin's words about one Wi-Fi alert into a fix (simple, checkable rules):
    always the alert's frame kind; its sender unless the words say 'any/all/every'; one reason
    code if the words name one ('reason 3') or if every frame of the alert carries the same one."""
    import re
    t = words.lower()
    scope = {'kind': alert['kind'], 'sender': None, 'reason_code': None}
    if not re.search(r'\b(any|all|every)\b', t) or str(alert['sender']).lower() in t:
        scope['sender'] = alert['sender']
    m = re.search(r'reason(?: code)?\s*(\d+)', t)
    codes = alert.get('reason_codes') or {}
    if m:
        scope['reason_code'] = int(m.group(1))
    elif len(codes) == 1:
        scope['reason_code'] = int(next(iter(codes)))
    reasons = [f for f in alert.get('features', []) if f != 'wlan.fc.type'][:3] or alert.get('features', [])[:3]
    return {'words': words, 'scope': scope, 'reasons': reasons,
            'example': f"{alert['kind']} from {alert['sender']} ({alert['count']} frames)"}


def preview(name, fix):
    """What the fix would change in one checked Wi-Fi recording."""
    from . import db
    cand = db.wifi_frames(name)
    model, feats = load_model()
    if cand is None or cand.empty:
        return {'covered': 0, 'flagged_before': 0, 'flagged_after': 0, 'cleared': 0}
    before, _ = apply_fixes(model, cand, feats, active_fixes())
    after, _ = apply_fixes(model, cand, feats, active_fixes() + [dict(fix, id=0)])
    return {'covered': int(matches(cand, fix['scope']).sum()),
            'flagged_before': int((before >= ALERT_PROB).sum()), 'flagged_after': int((after >= ALERT_PROB).sum()),
            'cleared': int(((before >= ALERT_PROB) & (after < ALERT_PROB)).sum())}


_TEST = {}


def awid3_split():
    """The AWID3 data split exactly as the live Wi-Fi model was trained: normal frames plus the main
    attack of every folder; the last 30% of each folder's files are the test part (never trained on);
    training uses 100,000 frames, sampled evenly per folder. Returns (X_train, y_train, X_test, y_test,
    attack_name_test)."""
    import re
    _, feats = load_model()
    df = pd.read_pickle(settings.path('data/processed/awid3_parsed.pkl'))
    normal = ['normal', '0', 'benign']

    def is_norm(x):
        return x.astype(str).str.strip().str.lower().isin(normal)
    keep = pd.Series(False, index=df.index)
    for _, g in df.groupby('meta_folder'):
        nm = is_norm(g['Label'])
        counts = g.loc[~nm, 'Label'].value_counts()
        keep[g.index[nm if counts.empty else (nm | (g['Label'] == counts.index[0]))]] = True
    df = df[keep].copy()
    df['y'] = (~is_norm(df['Label'])).astype(int)
    df['attack'] = np.where(df['y'] == 1, df['meta_folder'].astype(str).str.replace(r'^\d+\.', '', regex=True), 'Normal')

    def nk(x):
        return [int(p) if p.isdigit() else p.lower() for p in re.split(r'(\d+)', str(x))]
    test = pd.Series(False, index=df.index)
    for _, g in df.groupby('meta_folder'):
        files = sorted(g['meta_file'].unique(), key=nk)
        n = max(1, int(round(.3 * len(files))))
        test[g.index[g['meta_file'].isin(files[-n:])]] = True
    for n_, (t, subs) in FRAME_KIND.items():
        df[n_] = ((df['wlan.fc.type'] == t) & df['wlan.fc.subtype'].isin(subs)).astype('float32')
    df[feats] = df[feats].fillna(MISSING).astype('float32')
    tr, te = df[~test], df[test]
    if len(tr) > 100000:
        tr = tr.groupby(['meta_folder', 'y']).sample(frac=100000 / len(tr), random_state=42)
    return (tr[feats].reset_index(drop=True), tr['y'].values, te[feats].reset_index(drop=True), te['y'].values,
            te['attack'].values)


def awid3_test():
    """The AWID3 frames the Wi-Fi model never trained on, with the model's scores. Loaded once."""
    if 'data' in _TEST:
        return _TEST['data']
    model, _ = load_model()
    _, _, X, y, _ = awid3_split()
    _TEST['data'] = (X, y, np.asarray(model.predict_proba(X))[:, 1])
    return _TEST['data']


def safety_check(fix):
    """Wi-Fi attack detection on the AWID3 test frames, before and after the fix.

    A sender address is easy to fake - a real deauthentication attack pretends to be your router -
    so the test treats EVERY test frame of the fix's kind (and reason code, if it names one) as
    covered, whatever its sender. Two things must hold: attacks caught overall may not drop by more
    than the Talk-to-fix limit, and attacks of this frame kind may not drop by more than 1 point."""
    from . import fixes as FX
    model, feats = load_model()
    X, y, before = awid3_test()
    sc = fix['scope']
    m = (X['wlan.fc.type'].values == 0) & np.isin(X['wlan.fc.subtype'].values, KIND_SUBTYPES.get(sc['kind'], []))
    if sc.get('reason_code') is not None:
        m &= X['wlan.fixed.reason_code'].values == float(sc['reason_code'])
    after = before.copy()
    idx = FX.terms_for(model, fix['reasons'])
    if m.any() and idx:
        after[m] = FX._sigmoid(FX._adjusted_logit(model, X[m], idx))
    att, nor = y == 1, y == 0
    kind = att & (X['wlan.fc.type'].values == 0) & np.isin(X['wlan.fc.subtype'].values,
                                                           KIND_SUBTYPES.get(sc['kind'], []))
    t = ALERT_PROB
    res = {'caught_before': float((before[att] >= t).mean()), 'caught_after': float((after[att] >= t).mean()),
           'kind_before': float((before[kind] >= t).mean()) if kind.any() else None,
           'kind_after': float((after[kind] >= t).mean()) if kind.any() else None,
           'false_alarms_before': float((before[nor] >= t).mean()),
           'false_alarms_after': float((after[nor] >= t).mean()),
           'frames_tried': int(m.sum()), 'attack_frames_covered': int((m & att).sum())}
    res['drop'] = res['caught_before'] - res['caught_after']
    res['kind_drop'] = (res['kind_before'] - res['kind_after']) if kind.any() else 0.0
    limit = FX.config()['max_recall_drop']
    res['passed'] = res['drop'] <= limit + 1e-12 and res['kind_drop'] <= 0.01 + 1e-12
    return res


def save_fix(fix, safety, recording):
    from . import db
    from datetime import datetime
    items = db.wifi_fixes()
    fix = dict(fix, id=max([x['id'] for x in items] or [0]) + 1, status='active',
               created=datetime.now().strftime('%Y-%m-%d %H:%M'), recording=recording,
               check={k: safety[k] for k in ('caught_before', 'caught_after', 'kind_before', 'kind_after',
                                             'false_alarms_before', 'false_alarms_after')})
    db.save_wifi_fix(fix)
    return fix['id']


def undo_fix(fix_id):
    from . import db
    from datetime import datetime
    for x in db.wifi_fixes():
        if x['id'] == fix_id and x['status'] == 'active':
            x['status'] = 'undone'
            x['undone'] = datetime.now().strftime('%Y-%m-%d %H:%M')
            db.save_wifi_fix(x)
            return x
    return None


def rescore_all():
    """After a Wi-Fi fix is saved or undone: every checked Wi-Fi recording, again."""
    from . import db
    for w in db.wifi_checks():
        rescore(w['name'])


def _reasons(model, X):
    """The glass-box reasons (which features pushed these frames towards 'attack'), plain and averaged."""
    terms = np.asarray(model.eval_terms(X)).mean(axis=0)
    names = model.term_names_
    order = np.argsort(-terms)                            # most towards attack first
    out = []
    for i in order:
        if terms[i] <= 0.05 or ' & ' in names[i] or names[i] not in _PRETTY:
            continue
        out.append({'name': _PRETTY[names[i]], 'push': float(terms[i])})
        if len(out) >= 4:
            break
    return out


_PRETTY = {
        'wlan.fixed.reason_code': "the 'reason' code these frames carry",
        'wlan.fc.subtype_is_deauth': "they are deauthentication frames",
        'wlan.fc.subtype_is_disassoc': "they are disassociation frames",
        'wlan.fc.subtype_is_assoc': "they are association frames",
        'wlan.fc.subtype': "the frame subtype",
        'wlan.fc.protected': "whether the frame is protected",
        'wlan.fc.retry': "the retry flag",
        'wlan.rsn.capabilities.mfpc': "management-frame protection not in use",
        'wlan.tag.length': "the extra details attached to the frame",
        'wlan.fc.type': "the frame category (management / control / data)",
        'wlan.fixed.beacon': "the beacon-interval value",
        'eapol.type': "the handshake-message type",
    }


def _nice(feature):
    return _PRETTY.get(feature, feature)
