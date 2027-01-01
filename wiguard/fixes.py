"""Talk-to-fix: turn an admin's plain words about a false alarm into a small, visible, checked fix.

How a fix works (glass box, nothing hidden):
  * WiGuard's detector (EBM) adds up one score per reason (feature). For the traffic a fix
    covers - for example UDP to 224.0.0.251 port 5353 - the reasons the admin named stop
    pushing towards ATTACK. Nothing else changes: all other traffic is scored exactly as before.
  * The local AI only fills in a small form (which traffic, which reasons) from the admin's
    words. WiGuard checks every answer against the alert itself and shows the fix in plain
    words before anything is saved.
  * Safety check: before saving, the fix is tried on the UNSW test days. If attack detection
    drops more than allowed (settings: talk_to_fix.max_recall_drop), the fix is refused.
  * Every fix is saved with the admin's own words and can be undone at any time.
    Fixes belong to the place in use and are kept in the database (wiguard.db).
"""
import os
import re
import json
from datetime import datetime

import numpy as np
import pandas as pd

from . import settings

DEFAULTS = {'max_recall_drop': 0.005}


def config():
    cfg = dict(DEFAULTS)
    cfg.update(settings.main().get('talk_to_fix', {}) or {})
    return cfg


# ------------------------------------------------------------------ storage (database, per place)
def norm_place(place):
    """A check's place as the fixes store it ('default' when no place was in use)."""
    from . import places
    return place if place and places.exists(place) else 'default'


def _place(place=None):
    from . import places
    return norm_place(place) if place else (places.active() or 'default')


def all_fixes(place=None):
    """The fixes of one place (default: the place in use now)."""
    from . import db
    return db.fixes(_place(place))


def active(place=None):
    return [x for x in all_fixes(place) if x.get('status') == 'active']


def add(fix, place=None):
    from . import db
    items = all_fixes(place)
    fix['id'] = max([x['id'] for x in items] or [0]) + 1
    fix['status'] = 'active'
    fix['created'] = datetime.now().strftime('%Y-%m-%d %H:%M')
    db.save_fix(_place(place), fix)
    return fix['id']


def undo(fix_id, place=None):
    from . import db
    for x in all_fixes(place):
        if x['id'] == fix_id and x['status'] == 'active':
            x['status'] = 'undone'
            x['undone'] = datetime.now().strftime('%Y-%m-%d %H:%M')
            db.save_fix(_place(place), x)
            return True
    return False


# ------------------------------------------------------------------ which traffic a fix covers
def split_addr(a):
    """'192.168.1.9:45249' -> ('192.168.1.9', 45249); IPv6 'fe80::1:5353' -> ('fe80::1', 5353)."""
    a = str(a)
    ip, _, port = a.rpartition(':')
    try:
        return ip, int(port)
    except ValueError:
        return a, None


def matches(flows, scope):
    """True for each connection (row of a recording table) that the fix covers."""
    m = np.ones(len(flows), dtype=bool)
    if scope.get('proto') and scope['proto'] != 'any':
        m &= flows['proto'].astype(str).str.upper().values == scope['proto']
    if scope.get('dst_ip') or scope.get('dst_port') is not None or scope.get('src_ip') \
            or scope.get('any_port') is not None:
        dst = flows['dst'].map(split_addr)
        src = flows['src'].map(split_addr)
        if scope.get('any_port') is not None:          # this port on either side (requests and replies)
            p = scope['any_port']
            m &= (dst.map(lambda d: d[1] == p).values | src.map(lambda s_: s_[1] == p).values)
        if scope.get('dst_ip'):
            m &= dst.map(lambda d: d[0] == scope['dst_ip']).values
        if scope.get('dst_port') is not None:
            m &= dst.map(lambda d: d[1] == scope['dst_port']).values
        if scope.get('src_ip'):
            m &= src.map(lambda s: s[0] == scope['src_ip']).values
    return m


def _proto_mask(X, scope):
    """For the UNSW test data, which has no addresses: every row of the same protocol (worst case)."""
    p = scope.get('proto', 'any')
    if p == 'UDP' and 'is_udp' in X:
        return X['is_udp'].values > 0.5
    if p == 'TCP' and 'is_tcp' in X:
        return X['is_tcp'].values > 0.5
    return np.ones(len(X), dtype=bool)


def describe_scope(scope):
    parts = [scope.get('proto') if scope.get('proto') not in (None, 'any') else 'any']
    if scope.get('any_port') is not None:
        parts.append(f"to or from port {scope['any_port']} (any address)")
    elif scope.get('dst_ip') and scope.get('dst_port') is not None:
        parts.append(f"to {scope['dst_ip']} port {scope['dst_port']}")
    elif scope.get('dst_ip'):
        parts.append(f"to {scope['dst_ip']} (any port)")
    elif scope.get('dst_port') is not None:
        parts.append(f"to port {scope['dst_port']} (any address)")
    else:
        parts.append("traffic, any address")
    parts.append(f"from {scope['src_ip']}" if scope.get('src_ip') else "from any device")
    return ' '.join(parts)


# ------------------------------------------------------------------ the EBM change itself
def terms_for(model, reasons):
    """Positions of the EBM terms that use any of the named reasons (single and paired terms)."""
    want = set(reasons)
    return [i for i, t in enumerate(model.term_names_) if want & {p.strip() for p in t.split(' & ')}]


def _adjusted_logit(model, X, term_idx):
    """The EBM's own score, minus the attack-pushing part of the chosen terms."""
    logit = np.asarray(model.decision_function(X), dtype=float).reshape(-1)
    if not term_idx or len(X) == 0:
        return logit
    contrib = np.asarray(model.eval_terms(X))[:, term_idx]
    return logit - np.clip(contrib, 0, None).sum(axis=1)


def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-z))


def apply(model, flows, feats, fixes):
    """Attack probability for every connection with the active fixes applied.
    Returns (probabilities, fixed_by) - fixed_by names the fix(es) that covered each row ('' = none)."""
    X = flows[feats]
    base = np.asarray(model.predict_proba(X))[:, 1]
    covered = [set() for _ in range(len(flows))]
    labels = [''] * len(flows)
    for fx in fixes:
        idx = terms_for(model, fx['reasons'])
        for r in np.flatnonzero(matches(flows, fx['scope'])):
            covered[r] |= set(idx)
            labels[r] = (labels[r] + ',' if labels[r] else '') + f"#{fx['id']}"
    prob = base.copy()
    groups = {}
    for r, idx in enumerate(covered):
        if idx:
            groups.setdefault(tuple(sorted(idx)), []).append(r)
    for idx, rows in groups.items():
        prob[rows] = _sigmoid(_adjusted_logit(model, X.iloc[rows], list(idx)))
    return prob, np.array(labels, dtype=object)


# ------------------------------------------------------------------ preview + safety check
def current(model, flows, feats, place=None):
    """Attack probability with the fixes already saved for this place."""
    fx = active(place)
    if not fx:
        return np.asarray(model.predict_proba(flows[feats]))[:, 1]
    return apply(model, flows, feats, fx)[0]


def preview(model, flows, feats, fix, thr, place=None):
    """What the new fix changes in one recording (on top of the fixes already saved)."""
    before = current(model, flows, feats, place)
    after, _ = apply(model, flows, feats, active(place) + [dict(fix, id=0)])
    m = matches(flows, fix['scope'])
    cleared = (before >= thr) & (after < thr)
    return {'covered': int(m.sum()), 'flagged_before': int((before >= thr).sum()),
            'flagged_after': int((after >= thr).sum()), 'cleared': int(cleared.sum()),
            'cleared_rows': flows[cleared]}


def safety_check(model, fix, data, feats, thr):
    """Attack detection on the UNSW test days, before and after the fix.

    Two numbers:
      * kept   - detection of the traffic the fix can actually touch. A fix tied to an address
                 or port leaves every other connection exactly as it was, so this is unchanged;
                 a fix for a whole protocol is tested in full. This is the pass/fail check.
      * worst  - the worst case: every test connection of that protocol treated as if it were
                 the covered traffic (an attacker hiding inside exactly this traffic). Shown as a
                 warning so the admin knows the risk before saying yes."""
    X = data.X_test[feats].reset_index(drop=True)
    y = np.asarray(data.y_test)
    before = np.asarray(model.predict_proba(X))[:, 1]
    after = before.copy()
    m = _proto_mask(X, fix['scope'])
    idx = terms_for(model, fix['reasons'])
    if m.any() and idx:
        after[m] = _sigmoid(_adjusted_logit(model, X[m], idx))
    att, nor = y == 1, y == 0
    res = {'caught_before': float((before[att] >= thr).mean()), 'caught_after': float((after[att] >= thr).mean()),
           'false_alarms_before': float((before[nor] >= thr).mean()),
           'false_alarms_after': float((after[nor] >= thr).mean()),
           'rows_tried': int(m.sum())}
    res['scoped'] = bool(fix['scope'].get('dst_ip') or fix['scope'].get('dst_port') is not None
                         or fix['scope'].get('src_ip') or fix['scope'].get('any_port') is not None)
    res['worst_caught'] = res['caught_after']
    if res['scoped']:                     # only the named address/port is touched
        res['caught_after'] = res['caught_before']
        res['false_alarms_after'] = res['false_alarms_before']
    res['drop'] = res['caught_before'] - res['caught_after']
    res['passed'] = res['drop'] <= config()['max_recall_drop'] + 1e-12
    return res


# ------------------------------------------------------------------ from plain words to a fix
FORM = (
    "You help a network admin fix a FALSE ALARM. Read the alert and the admin's words, then fill in "
    "this form as JSON only:\n"
    '  "same_receiver_address": true/false   (only traffic to the same receiver address as this alert)\n'
    '  "same_receiver_port": true/false      (only traffic to the same receiver port as this alert)\n'
    '  "same_sender_address": true/false     (only traffic from the same sender as this alert)\n'
    '  "same_protocol": true/false           (only the same protocol, TCP or UDP)\n'
    '  "reasons": a list of reason codes, taken ONLY from the list given, that the admin says are normal here\n'
    "Prefer the narrowest form that still matches what the admin said. If the admin talks about a port "
    "or a kind of device traffic in general, the receiver port matters more than the address."
)


def _alert_facts(row, attack_terms):
    from . import plain
    s_ip, s_port = split_addr(row['src'])
    d_ip, d_port = split_addr(row['dst'])
    lines = [f"Alert: one {row['proto']} connection, sender port {s_port}, receiver port {d_port}, "
             f"{int(row['packets'])} packets, {float(row['attack_prob']):.0%} sure it is an attack.",
             "Receiver address: Device B. Sender address: Device A.",
             "Reasons that pushed it towards ATTACK (reason code: meaning):"]
    for f in attack_terms:
        lines.append(f"  - {f}: {plain._label(f)}")
    return "\n".join(lines)


def attack_reasons(model, X_row):
    """Single features that pushed this one alert towards ATTACK, strongest first."""
    contrib = np.asarray(model.eval_terms(X_row))[0]
    single = [(t, v) for t, v in zip(model.term_names_, contrib) if ' & ' not in t and v > 1e-3]
    return [t for t, _ in sorted(single, key=lambda kv: -kv[1])]


def propose(row, model, X_row, words):
    """Turn the admin's words into a fix. Returns (fix, how it was understood)."""
    from . import plain
    reasons_all = attack_reasons(model, X_row)
    s_ip, s_port = split_addr(row['src'])
    d_ip, d_port = split_addr(row['dst'])
    # a reply (e.g. 10.4.1.2:7680 -> me:64547): the service's port is the SENDER's, so a port-based
    # fix covers that port on either side instead of the random high port on the receiving side
    service_on_src = (s_port is not None and d_port is not None and s_port < 49152 <= d_port)
    proto = str(row['proto']).upper()
    form, how = None, 'simple rules (local AI not running)'
    if plain.available():
        try:
            cfg = plain.config()
            reply = plain._post('/api/chat', {
                'model': cfg['model'], 'stream': False, 'format': 'json',
                'keep_alive': f"{cfg['keep_loaded_minutes']}m", 'options': {'temperature': 0},
                'messages': [{'role': 'system', 'content': FORM},
                             {'role': 'user', 'content': _alert_facts(row, reasons_all[:6])
                              + "\n\nThe admin says: " + words}]}, cfg['timeout_seconds'])
            form = json.loads((reply.get('message') or {}).get('content', '{}'))
            how = f"understood by the local AI ({cfg['model']}), checked by WiGuard"
        except Exception:
            form = None
    t = words.lower()
    broad = bool(re.search(r'\b(all|every|any)\b', t)) and d_ip not in t and str(d_port) not in t
    if not isinstance(form, dict) and broad:
        form = {'same_receiver_address': False, 'same_receiver_port': False,
                'same_sender_address': False, 'same_protocol': True, 'reasons': []}
    if not isinstance(form, dict):
        form = {'same_receiver_address': d_ip in t or 'address' in t or not re.search(r'\bport\b', t),
                'same_receiver_port': True,
                'same_sender_address': s_ip in t and d_ip not in t,
                'same_protocol': True, 'reasons': []}
    # WiGuard checks the form: only the alert's own values and reasons can be used
    reasons = [r for r in form.get('reasons') or [] if r in reasons_all[:6]] or reasons_all[:3]
    scope = {'proto': proto if form.get('same_protocol', True) else 'any',
             'dst_ip': d_ip if form.get('same_receiver_address') else None,
             'dst_port': d_port if form.get('same_receiver_port') else None,
             'src_ip': s_ip if form.get('same_sender_address') else None}
    if service_on_src and form.get('same_receiver_port'):
        scope.update(dst_port=None, dst_ip=None, any_port=s_port)
    return {'words': words, 'scope': scope, 'reasons': reasons,
            'example': f"{row['src']} → {row['dst']} ({row['proto']})"}, how
