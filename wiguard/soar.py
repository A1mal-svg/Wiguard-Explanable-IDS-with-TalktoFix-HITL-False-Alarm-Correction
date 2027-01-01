"""SOAR engine: turns the explainable model's reasons into actions, using settings/soar_rules.yaml."""
import math
from . import settings

MGMT_SUBTYPES = {0: 'association request', 1: 'association response', 2: 'reassociation request',
                 3: 'reassociation response', 4: 'probe request', 5: 'probe response',
                 8: 'beacon', 10: 'disassociation', 11: 'authentication', 12: 'deauthentication'}
_RULES = None


def _rules():
    global _RULES
    if _RULES is None:
        _RULES = settings.soar_rules()
    return _RULES


def _num(row, k, empty_below=None):
    if k not in row.index:
        return float('nan')
    try:
        v = float(row[k])
    except (TypeError, ValueError):
        return float('nan')
    if empty_below is not None and v <= empty_below:
        return float('nan')
    return v


def _fits(rule, feat, val, ctx):
    f = feat.lower()
    if 'feature_is' in rule and feat not in rule['feature_is']:
        return False
    if 'feature_contains' in rule and not any(w.lower() in f for w in rule['feature_contains']):
        return False
    if any(w.lower() in f for w in rule.get('feature_not_contains', [])):
        return False
    want = str(rule.get('value', 'any')).lower()
    if want == 'zero' and not val == 0:
        return False
    if want == 'not_zero' and (val == 0 or val != val):
        return False
    if 'frame_kind' in rule and ctx.get('frame_kind') not in rule['frame_kind']:
        return False
    if rule.get('frame_type') == 'data' and ctx.get('frame_type') != 2:
        return False
    return True


def _text(template, values):
    try:
        return template.format(**values)
    except (ValueError, KeyError, TypeError):
        return template


def recommend(branch, top_features, row, confidence, proto='TCP'):
    """top_features: the reasons pushing towards ATTACK, strongest first.
    row: the connection's / frame's values (pandas Series). Returns a list of
    'SEVERITY | message | Action: ...' strings."""
    cfg = _rules()
    b = cfg[branch]
    severity = "CRITICAL" if confidence > cfg['severity']['critical_above'] else "HIGH"
    ctx = {}
    empty_below = None
    if branch == 'wireless':
        empty_below = -998 if b.get('skip_empty_values') else None
        ftype, fsub = _num(row, 'wlan.fc.type', -998), _num(row, 'wlan.fc.subtype', -998)
        ctx['frame_type'] = ftype
        ctx['frame_kind'] = (MGMT_SUBTYPES.get(int(fsub)) if ftype == 0 and fsub == fsub else None)
        ctx['reason_code'] = _num(row, 'wlan.fixed.reason_code', -998)

    feats = list(top_features)
    if branch != 'wireless':
        feats = [f for f in feats
                 if not any(f.startswith(p) for p in b.get('ignore_features_starting_with', []))
                 and not ('flag' in f and proto != 'TCP' and b.get('ignore_flag_features_if_not_tcp'))]
        if not feats:
            feats = ['behaviour']

    recs = []
    for feat in feats:
        if branch == 'wireless':
            val = _num(row, feat, empty_below)
            fl = feat.lower()
            if val != val and b.get('skip_empty_values') and 'subtype' not in fl and 'fc.type' not in fl:
                continue
        else:
            val = _num(row, feat)
            val = 0.0 if val != val else val
        values = {'feature': feat, 'value': val, 'flag': feat.split('_')[0].upper(),
                  'severity': severity, **ctx}
        rule = next((r for r in b['rules'] if _fits(r, feat, val, ctx)), b['fallback'])
        recs.append((severity, _text(rule['message'], values), _text(rule['action'], values)))
    if not recs:
        recs.append((severity, b['fallback']['message'], b['fallback']['action']))

    out, seen = [], set()
    for sev, msg, act in recs:
        if act not in seen:
            seen.add(act)
            out.append(f"[{sev}] {msg} Action: {act}")
    return out[:b.get('max_actions', 3)]
