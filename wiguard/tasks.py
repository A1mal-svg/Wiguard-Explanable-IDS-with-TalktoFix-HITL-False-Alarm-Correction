"""The jobs behind each menu option."""
import os
import re
import time
import json
import shutil
from datetime import datetime

import numpy as np
import pandas as pd
import joblib

from . import settings, soar, figures
from . import data as D
from . import models as M
from .metrics import score, per_attack

RESULTS = settings.path('results')
LINE = "=" * 65


def _safe(name):
    return re.sub(r'[^A-Za-z0-9]+', '_', str(name)).strip('_').lower()


def _save_table(df, name):
    os.makedirs(RESULTS, exist_ok=True)
    df.to_csv(os.path.join(RESULTS, name), index=False)
    print(f"   💾 results/{name}")


def _features_for(b, data):
    p = settings.path(b['final_model_features']) if b.get('final_model_features') else None
    return list(joblib.load(p)) if p and os.path.exists(p) else data.features


def _print_scores(label, s):
    print(f"   {label:<34} balanced accuracy {s['balanced_acc']:.4f} | attacks caught {s['attacks_caught']:.1%}"
          f" | false alarms {s['false_alarm_rate']:.1%}")


# ================================================================== 1. quick check
def check_final_models(branch):
    print(f"\n{LINE}\n🔎 QUICK CHECK OF THE FINAL {branch.upper()} MODEL (no training)\n{LINE}")
    b = settings.branch(branch)
    thr = settings.main().get('alert_threshold', 0.5)
    model = M.load(b['final_model'])
    if model is None:
        print(f"❌ Final model not found: {b['final_model']}")
        return
    print(f"🧠 Model: {b['final_model']}")
    data = D.load(b['dataset'])
    feats = _features_for(b, data)
    missing = [f for f in feats if f not in data.X_test.columns]
    if missing:
        print(f"❌ The dataset does not have these features the model needs: {missing[:5]}")
        return
    X = data.X_test[feats]
    print(f"⏳ Testing on {len(X):,} rows the model never saw ...")
    prob = M.attack_probability(model, X)
    pred = (prob >= thr).astype(int)
    s = score(data.y_test, prob, thr)
    print()
    _print_scores("Result", s)
    exp = b.get('expected_balanced_accuracy')
    if exp is not None:
        diff = s['balanced_acc'] - exp
        if abs(diff) <= 0.005:
            print(f"   ✅ Matches the earlier result ({exp:.3f}) - the new system is set up correctly.")
        else:
            print(f"   ⚠️ Earlier result was {exp:.3f} (difference {diff:+.3f}). Tell Claude.")
    per = per_attack(data.type_test, data.y_test, pred)
    print("\n   Attack types (share caught):")
    for _, r in per.sort_values('rate', ascending=False).iterrows():
        print(f"     {r['attack']:<22} {r['rate']:>6.1%}   ({int(r['caught']):,} of {int(r['total']):,})")
    _save_table(pd.DataFrame([{'branch': branch, 'model': b['final_model'], **s}]), f'check_{branch}.csv')
    _save_table(per, f'check_{branch}_per_attack.csv')
    print("\n🖼️  Making figures ...")
    figures.report_card(per, branch, s['false_alarm_rate'], f'report_card_{branch}.png')
    _alert_cards(model, data, feats, prob, branch, thr, per)


def _alert_cards(model, data, feats, prob, branch, thr, per, how_many=3):
    picked = per[per['caught'] > 0].sort_values('caught', ascending=False).head(how_many)['attack']
    for n, attack in enumerate(picked, 1):
        idx = np.flatnonzero((data.type_test == attack) & (prob >= thr))
        i = int(idx[np.argmax(prob[idx])])
        row = data.X_test.iloc[i]
        terms, how = M.explain(model, data.X_test[feats].iloc[[i]])
        proto = 'UDP' if row.get('is_udp', 0) == 1 else 'TCP'
        actions = soar.recommend(branch, M.drivers(terms), row, prob[i], proto)
        where = ("a connection from the UNSW-NB15 test days" if branch == 'wired'
                 else "a Wi-Fi frame from an AWID3 capture the model never saw")
        figures.alert_card(terms, how, actions,
                           {'title': f"Why WiGuard flagged this {attack} attack ({prob[i]:.0%} sure)",
                            'subtitle': f"Example: {where}. Left = the reasons, right = what SOAR recommends."},
                           f'alert_{branch}_{n}_{_safe(attack)}.png')


# ================================================================== 2. test a recording
def _print_scan_check(scanners, path):
    """Device-level check: a scan is many tiny knocks, so we judge each DEVICE, not each connection."""
    cfg = settings.main().get('scan_check', {}) or {}
    window = cfg.get('window_seconds', 60)
    print(f"\n🔍 DEVICE CHECK (port scans): did any device knock on many doors within {window} s?")
    if not scanners:
        print("   ✅ No - no device behaved like a scanner.")
        return
    for s in scanners:
        print(f"   🚨 {s['device']}: {s['kind']} - {s['what']} within {window} s")
    print("   🛡️ Recommended: Enable port-scan detection & temporarily block the source IP.")
    name = _safe(os.path.splitext(os.path.basename(path))[0])
    _save_table(pd.DataFrame(scanners), f'scan_check_{name}.csv')


def test_recording(path, explain=True):
    """Check one recording. explain=False skips the written explanations (the dashboard writes
    them afterwards in the background with write_explanations)."""
    from .recording import flows_from_recording, traffic_kind
    print(f"\n{LINE}\n📼 TESTING A RECORDING: {os.path.basename(path)}\n{LINE}")
    b = settings.branch('wired')
    thr = settings.main().get('alert_threshold', 0.5)
    model = M.load(b['final_model'])
    if model is None:
        print(f"❌ Final wired model not found: {b['final_model']}")
        return
    feats = list(joblib.load(settings.path(b['final_model_features'])))
    place = f"  (📍 place: {b['place']})" if b.get('place') else ''
    print(f"🧠 Model: {b['final_model']}{place}\n⏳ Reading the recording ...")
    flows, skipped, not_covered = flows_from_recording(path)
    scanners = {s['device']: s for s in flows.attrs.get('scanners', [])}
    _print_scan_check(list(scanners.values()), path)
    if flows.empty:
        print("❌ No usable TCP/UDP connections found in this recording.")
        return
    print(f"\n   Connections checked: {len(flows)} | too short to judge: {skipped} | "
          f"other protocols (not covered): {not_covered}")
    prob = M.attack_probability(model, flows[feats])
    from . import fixes as FX
    my_fixes = FX.active() if M.is_ebm(model) else []
    flows['fixed_by'] = ''
    if my_fixes:
        flows['attack_prob_before_fix'] = prob
        new_prob, fixed_by = FX.apply(model, flows, feats, my_fixes)
        cleared = (prob >= thr) & (new_prob < thr)
        flows['fixed_by'] = np.where(cleared, fixed_by, '')
        print(f"\n   🛠️ Your Talk-to-fix fixes ({len(my_fixes)} active): {int(cleared.sum())} connection(s) "
              f"no longer flagged because of them (undo in option 12)")
        prob = new_prob
    flows['attack_prob'] = prob
    flows['flagged'] = prob >= thr
    flows['kind'] = flows.apply(traffic_kind, axis=1)
    n = int(flows['flagged'].sum())
    print(f"\n📊 RESULT: {n} of {len(flows)} connections flagged as ATTACK ({n / len(flows):.1%})")
    flows['src_ip'] = flows['src'].str.rsplit(':', n=1).str[0]
    summary = flows.groupby('src_ip').agg(conns=('flagged', 'size'), flagged=('flagged', 'sum'))
    summary['scanner'] = summary.index.isin(list(scanners))        # scanners from the device check go first
    summary = summary.sort_values(['scanner', 'flagged'], ascending=False).head(10)
    print("\n   Who started the flagged connections (top 10):")
    for ip, r in summary.iterrows():
        if r['scanner']:
            verdict = f"🚨 {scanners[ip]['kind'].lower()} (device check)"
        else:
            verdict = '⚠️ SUSPICIOUS' if r['flagged'] / r['conns'] >= 0.5 else '✅ looks normal'
        print(f"     {ip:<40} {int(r['flagged']):>4} of {int(r['conns']):<4} {verdict}")
    name = _safe(os.path.splitext(os.path.basename(path))[0])
    flows = flows.drop(columns=['src_ip'])
    _save_table(flows, f'recording_{name}.csv')
    from . import db
    db.save_check(name, os.path.abspath(path), flows, list(scanners.values()),
                  b.get('place') or 'Default model (no place)')
    print(f"   🗄️  Saved in the database (wiguard.db) as '{name}'")
    print("\n🖼️  Making figures ...")
    figures.recording_summary(flows, f'recording_{name}.png', os.path.basename(path))
    alerts = _top_alerts(model, flows, feats, name, os.path.basename(path), make_figures=True)
    _save_facts_first(name, list(scanners.values()), alerts)
    if explain:
        _print_plain(list(scanners.values()), alerts, name)
    return name


def _save_facts_first(name, scanners, alerts):
    """Save each top alert's exact facts (reasons + recommended actions) straight away, so the
    dashboard can show them at once. The written text is added later by the local AI.
    Explanations already written for the same alert (e.g. before a Talk-to-fix re-check) are kept."""
    from . import db, plain
    cfg = plain.config()
    alerts = alerts[:int(cfg.get('max_alerts', 3))]
    window = (settings.main().get('scan_check', {}) or {}).get('window_seconds', 60)
    titles = [_scan_title(s) for s in scanners] + [_alert_title(a[0]) for a in alerts]
    have = {t for t, b in db.explanations(name).items() if b['text']}
    db.keep_explanations(name, titles)
    blocks = [{'title': _scan_title(s), 'text': '', 'note': '', 'facts': plain.scan_facts(s, window)}
              for s in scanners if _scan_title(s) not in have]
    blocks += [{'title': _alert_title(r), 'text': '', 'note': '', 'facts': plain.connection_facts(r, t, a, h)}
               for r, t, a, h in alerts if _alert_title(r) not in have]
    db.save_explanations(name, blocks, replace=False)
    for i, t in enumerate(titles):
        _set_position(name, t, i)
    missing = len(blocks) > 0
    db.set_explanations_status(name, 'off' if missing and not cfg['use'] else ('waiting' if missing else 'done'))


def _top_alerts(model, flows, feats, name, label, make_figures=False):
    """The 3 most sure flagged connections, with the model's exact reasons and the SOAR actions."""
    top = flows[flows['flagged'].astype(bool)].sort_values('attack_prob', ascending=False).head(3)
    alerts = []
    for k, (i, r) in enumerate(top.iterrows(), 1):
        terms, how = M.explain(model, flows[feats].loc[[i]])
        actions = soar.recommend('wired', M.drivers(terms), r, r['attack_prob'], r['proto'])
        if make_figures:
            figures.alert_card(terms, how, actions,
                               {'title': f"Why WiGuard flagged {r['src']} → {r['dst']} ({r['attack_prob']:.0%} sure)",
                                'subtitle': f"{r['proto']} connection, {r['packets']} packets, from '{label}'"},
                               f'alert_recording_{name}_{k}.png')
        alerts.append((r, terms, actions, how))
    return alerts


def _alert_title(r):
    return f"Alert: {r['src']} → {r['dst']} ({float(r['attack_prob']):.0%} sure)"


def _scan_title(s):
    return f"Device {s['device']} ({str(s['kind']).lower()})"


def write_explanations(name, only_missing=False):
    """Write the missing explanations of an already checked recording (the dashboard runs this in
    the background). Explanations already written for the same alert are kept, so after a
    Talk-to-fix re-check only new alerts are written."""
    from . import db, plain
    cfg = plain.config()
    if not cfg['use']:
        return
    b = settings.branch('wired')
    model = M.load(b['final_model'])
    feats = list(joblib.load(settings.path(b['final_model_features'])))
    flows = db.connections(name)
    scanners = db.scans(name).to_dict('records')
    if flows.empty and not scanners:
        return
    alerts = _top_alerts(model, flows, feats, name, name) if not flows.empty else []
    alerts = alerts[:int(cfg.get('max_alerts', 3))]
    titles = [_scan_title(s) for s in scanners] + [_alert_title(a[0]) for a in alerts]
    have = {t for t, b in db.explanations(name).items() if b['text']}    # already written: kept
    window = (settings.main().get('scan_check', {}) or {}).get('window_seconds', 60)
    jobs = [(_scan_title(s), lambda s=s: plain.explain_scan(s, window)) for s in scanners if _scan_title(s) not in have]
    jobs += [(_alert_title(r), lambda a=(r, terms, actions, how): plain.explain_connection(*a))
             for r, terms, actions, how in alerts if _alert_title(r) not in have]
    if not jobs:
        db.set_explanations_status(name, 'done')
        return
    db.set_explanations_status(name, 'writing')
    try:
        _plain_header(len(jobs))
        _run_plain_jobs(jobs, name, order=titles, replace=False)
    finally:
        db.set_explanations_status(name, 'done')


def wifi_title(a):
    return f"Wi-Fi: {a['kind']} flood from {a['sender']}"


def wifi_explanations_state(name):
    from . import db
    return db.get(f'wifi_expl:{name}') or 'none'


def write_wifi_explanations(name):
    """Plain-English explanations of a Wi-Fi recording's alerts, by the local AI - checked against
    WiGuard's facts, with WiGuard's own text if the AI fails. Already written ones are kept."""
    from . import db, plain
    cfg = plain.config()
    w = db.wifi_check(name)
    if not w:
        return
    alerts = w['result'].get('alerts', [])[:int(cfg.get('max_alerts', 3))]
    titles = [wifi_title(a) for a in alerts]
    db.keep_explanations(name, titles)
    if not cfg['use']:
        db.put(f'wifi_expl:{name}', 'off')
        return
    have = {t for t, b in db.explanations(name).items() if b['text']}
    jobs = [(wifi_title(a), lambda a=a: plain.explain_wifi(a)) for a in alerts if wifi_title(a) not in have]
    if not jobs:
        db.put(f'wifi_expl:{name}', 'done')
        return
    db.put(f'wifi_expl:{name}', 'writing')
    try:
        _plain_header(len(jobs))
        _run_plain_jobs(jobs, name, order=titles, replace=False)
    finally:
        db.put(f'wifi_expl:{name}', 'done')


def _print_plain(scanners, alerts, name):
    """Plain-language explanations of the scans and the top alerts, by the local AI (Ollama)."""
    from . import plain
    cfg = plain.config()
    if not cfg['use'] or not (scanners or alerts):
        return
    alerts = alerts[:int(cfg.get('max_alerts', 3))]
    window = (settings.main().get('scan_check', {}) or {}).get('window_seconds', 60)
    _plain_header(len(scanners) + len(alerts))
    jobs = [(_scan_title(s), lambda s=s: plain.explain_scan(s, window)) for s in scanners]
    jobs += [(_alert_title(r), lambda a=(r, terms, actions, how): plain.explain_connection(*a))
             for r, terms, actions, how in alerts]
    from . import db
    db.set_explanations_status(name, 'writing')
    try:
        _run_plain_jobs(jobs, name)
    finally:
        db.set_explanations_status(name, 'done')


def _run_plain_jobs(jobs, name, order=None, replace=True):
    """Print each explanation and save them (database + a readable copy in results/plain_<name>.txt),
    with the facts the AI was given. Each one is saved as soon as it is written."""
    from . import plain, db
    if replace:
        db.save_explanations(name, [], replace=True)
    for title, job in jobs:
        text, note, facts = job()
        print(f"\n   📌 {title}")
        for line in _wrap(text):
            print(f"      {line}")
        print(f"      ({note})")
        raw = plain.last_raw if plain.last_raw and plain.last_raw != text else None
        rejected = f"What the AI wrote (NOT shown, failed the check):\n{raw}" if raw else ''
        pos = order.index(title) if order and title in order else len(db.explanations(name))
        db.save_explanations(name, [{'title': title, 'text': text, 'note': note, 'facts': facts,
                                     'rejected': rejected}], replace=False)
        _set_position(name, title, pos)
    blocks = db.explanations(name)
    report = [f"{t}\n\n{b['text']}\n\n({b['note']})\n\nFacts given to the AI:\n{b['facts']}\n\n{'-' * 60}\n"
              for t, b in blocks.items()]
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, f'plain_{name}.txt'), 'w', encoding='utf-8') as fh:
        fh.write("\n".join(report))
    print(f"\n   💾 results/plain_{name}.txt  (each explanation + the exact facts the AI was given)")


def _set_position(name, title, pos):
    from . import db
    db._run("UPDATE explanations SET position=? WHERE check_name=? AND title=?", (pos, name, title))


def _plain_header(count):
    from . import plain
    cfg = plain.config()
    print(f"\n{LINE}\n🗣️  IN PLAIN WORDS  (for people who are not network experts)\n{LINE}")
    if plain.available():
        print(f"⏳ Loading the local AI ({cfg['model']}) - the first time after a break takes a minute ...")
        plain.warm_up()
        print(f"⏳ Writing {count} explanation(s) ...")


def _wrap(text, width=88):
    import textwrap
    out = []
    for para in text.split('\n'):
        out += textwrap.wrap(para, width) or ['']
    return out


# ================================================================== 3. learn my network
def learn_my_network(paths, place=None):
    """Learn what NORMAL traffic looks like on your network.
    paths: one recording or a list of recordings - each must contain only normal traffic.
    place: name of the place (e.g. 'Home'). The model and its recordings are then saved in
           places/<place>/ and WiGuard switches to that place."""
    from .recording import flows_from_recording
    from . import places
    paths = [paths] if isinstance(paths, str) else list(paths)
    names = [os.path.basename(p) for p in paths]
    where = f" for 📍 {place}" if place else ""
    print(f"\n{LINE}\n🏠 LEARN MY NETWORK{where} from {len(paths)} recording(s): {', '.join(names)}\n{LINE}")
    b = settings.branch('wired')
    if not place and os.path.abspath(settings.path(b['final_model'])) == os.path.abspath(
            settings.path(b.get('original_model', b['final_model']))):
        print("❌ The public benchmark model must remain unchanged. Learn a named place instead.")
        return
    orig = M.load(b.get('original_model', b['final_model']))
    if orig is None:
        print(f"❌ Original wired model not found: {b.get('original_model')}")
        return
    spec = next((m for m in settings.models() if m['class'] == 'ExplainableBoostingClassifier'), None)
    if spec is None:
        print("❌ EBM is not listed in settings/models.yaml")
        return
    print("⏳ Reading your normal traffic ...")
    parts = []
    for p, n in zip(paths, names):
        flows, _, _ = flows_from_recording(p)
        print(f"   {n:<40} {len(flows):>5} usable connections")
        scanners = flows.attrs.get('scanners', [])
        if scanners:
            print(f"   ⚠️ Skipping {n}: it contains a port scan from {scanners[0]['device']} - "
                  f"learn only from NORMAL traffic.")
            continue
        if len(flows) < 30:
            print(f"   ⚠️ Skipping {n}: fewer than 30 usable connections (record 3-5 minutes).")
            continue
        flows['recording'] = n
        parts.append(flows)
    if not parts:
        print("❌ No recording had enough usable connections.")
        return
    local = pd.concat(parts, ignore_index=True)
    data = D.load(b['dataset'])
    feats = data.features
    share = 0.15
    y = data.y_train
    w = M.balanced_weights(y)
    total_local = share * w[y == 0].sum() / (1 - share)
    # every recording gets the same total weight, so a long one cannot drown out a short one
    per_rec = total_local / len(parts)
    w_local = local['recording'].map(per_rec / local['recording'].value_counts()).values
    X_all = pd.concat([data.X_train[feats], local[feats]], ignore_index=True).astype('float32')
    y_all = np.concatenate([y, np.zeros(len(local), dtype=int)])
    print(f"   Normal connections from your network(s): {len(local)} from {len(parts)} recording(s), "
          f"together {share:.0%} of the 'normal' weight, split equally between recordings")
    print("⏳ Training (same settings as Step 10 - this takes a while, leave it running) ...")
    ebm = M.build(spec, 'wired', data)
    ebm.fit(X_all, y_all, sample_weight=np.concatenate([w, w_local]))

    print("\n🔎 Does it still catch attacks? (UNSW test days, never seen in training)")
    rows = []
    for label, mdl in (("Before (trained on 2015 lab only)", orig), ("After (learned my network)", ebm)):
        s = score(data.y_test, M.attack_probability(mdl, data.X_test[feats]))
        _print_scores(label, s)
        rows.append({'model': label, **s})
    if rows[0]['attacks_caught'] - rows[1]['attacks_caught'] > 0.05:
        print("   ⚠️ It now misses noticeably more attacks. Tell Claude before using it.")
    else:
        print("   ✅ Attack detection is kept.")
    _save_table(pd.DataFrame(rows), 'learn_my_network.csv')
    used = sorted(local['recording'].unique())
    from . import db
    db.save_test('learn_my_network', place or 'Default model (no place)', ', '.join(used), rows)

    if place:
        kept = [p for p, n in zip(paths, names) if n in used]
        check = {'attacks_caught_before': round(float(rows[0]['attacks_caught']), 4),
                 'attacks_caught_after': round(float(rows[1]['attacks_caught']), 4)}
        places.save(place, ebm, kept, len(local), check)
        print(f"   💾 Saved place '{place}': {places.model_path(place)}  (learned from: {', '.join(used)})")
        print(f"   📁 Its recordings are kept in places/{place}/recordings/")
        print(f"   📍 WiGuard now uses '{place}'. Switch places any time with option 10.")
        print("\n👉 Next: make a NEW recording here and use option 4 (before/after test) on it.")
        return

    final = settings.path(b['final_model'])
    if os.path.exists(final):
        arch = settings.path('models/archive')
        os.makedirs(arch, exist_ok=True)
        keep = os.path.join(arch, f"{os.path.splitext(os.path.basename(final))[0]}_{datetime.now():%Y%m%d_%H%M}.pkl")
        shutil.copy2(final, keep)
        print(f"   🗄️  Previous model kept in models/archive/{os.path.basename(keep)}")
    joblib.dump(ebm, final)
    joblib.dump({'learned_from': used, 'flows': len(local), 'local_share': share},
                os.path.splitext(final)[0] + '_info.pkl')
    print(f"   💾 New final wired model: {b['final_model']}  (learned from: {', '.join(used)})")
    print("\n👉 Next: make a NEW recording and use option 4 (before/after test) on it.")


# ================================================================== 4. before / after
def before_after_test(path):
    from .recording import flows_from_recording, traffic_kind
    print(f"\n{LINE}\n⚖️  BEFORE vs AFTER LEARNING MY NETWORK on {os.path.basename(path)}\n{LINE}")
    b = settings.branch('wired')
    if b.get('place'):
        print(f"📍 Place: {b['place']}")
    before, after = M.load(b.get('original_model', '')), M.load(b['final_model'])
    if before is None or after is None:
        print("❌ Need both the original and the learned wired model (run option 3 first).")
        return
    info_p = os.path.splitext(settings.path(b['final_model']))[0] + '_info.pkl'
    learned = joblib.load(info_p).get('learned_from') if os.path.exists(info_p) else []
    learned = [learned] if isinstance(learned, str) else list(learned or [])
    if os.path.basename(path) in learned:
        print("⚠️  The model LEARNED from this same recording - that is not a fair test.")
        print("   Make a new recording and use that instead.\n")
    feats = list(joblib.load(settings.path(b['final_model_features'])))
    flows, _, not_covered = flows_from_recording(path)
    if flows.empty:
        print("❌ No usable TCP/UDP connections found.")
        return
    flows['kind'] = flows.apply(traffic_kind, axis=1)
    thr = settings.main().get('alert_threshold', 0.5)
    for label, mdl in (('before', before), ('after', after)):
        flows[f'flagged_{label}'] = M.attack_probability(mdl, flows[feats]) >= thr
    rows = []
    for kind, g in [('ALL normal traffic', flows)] + list(flows.groupby('kind')):
        rows.append({'traffic': kind, 'connections': len(g),
                     'false_alarms_before': int(g['flagged_before'].sum()),
                     'false_alarms_after': int(g['flagged_after'].sum())})
    res = pd.DataFrame(rows)
    print(f"\n   {'Traffic':<26}{'Connections':>12}{'Before':>10}{'After':>10}")
    for _, r in res.iterrows():
        print(f"   {r['traffic']:<26}{r['connections']:>12}{r['false_alarms_before']:>10}{r['false_alarms_after']:>10}")
    fb, fa = flows['flagged_before'].mean(), flows['flagged_after'].mean()
    print(f"\n   👉 False alarms: {fb:.0%} before -> {fa:.0%} after learning your network")
    _save_table(res, f'before_after_{_safe(os.path.splitext(os.path.basename(path))[0])}.csv')
    from . import db
    db.save_test('before_after', b.get('place') or 'Default model (no place)', os.path.basename(path),
                 res.to_dict('records'))
    unsw = None
    for p in (os.path.join(RESULTS, 'learn_my_network.csv'), settings.path('results_learn_my_network.csv')):
        if os.path.exists(p):
            u = pd.read_csv(p)
            col = 'attacks_caught'
            unsw = (float(u.loc[0, col]), float(u.loc[1, col]))
            break
    figures.before_after(fb, fa, len(flows), unsw, 'live_test_before_after.png')


# ================================================================== 5/6. train & compare
def train_and_compare(branch):
    print(f"\n{LINE}\n🏋️  TRAIN & COMPARE MODELS - {branch.upper()} BRANCH\n{LINE}")
    b = settings.branch(branch)
    specs = M.specs_for(branch)
    if not specs:
        print("❌ No models with  use: yes  for this branch in settings/models.yaml")
        return
    print("Models switched on: " + ", ".join(s['name'] for s in specs))
    data = D.load(b['dataset'])
    folder = settings.path(settings.main().get('new_models_folder', 'models/trained_by_menu'))
    os.makedirs(folder, exist_ok=True)
    thr = settings.main().get('alert_threshold', 0.5)
    rows, per_rows = [], []
    for spec in specs:
        print(f"\n⏳ {spec['name']} ({spec.get('type', '?')}) ...", flush=True)
        model = M.build(spec, branch, data)
        if model is None:
            continue
        t0 = time.time()
        try:
            M.fit(model, spec, branch, data)
            prob = M.attack_probability(model, data.X_test[data.features])
        except Exception as e:
            print(f"   ⚠️ {spec['name']} failed: {e}")
            continue
        s = score(data.y_test, prob, thr)
        _print_scores(spec['name'], s)
        print(f"      (took {time.time() - t0:.0f} s)")
        rows.append({'model': spec['name'], 'type': spec.get('type', 'black-box'), **s})
        per = per_attack(data.type_test, data.y_test, (prob >= thr).astype(int))
        per.insert(0, 'model', spec['name'])
        per_rows.append(per)
        base = os.path.join(folder, f"{branch}_{_safe(spec['name'])}")
        joblib.dump(model, base + '.pkl')
        joblib.dump(data.features, base + '_features.pkl')
    if not rows:
        return
    res = pd.DataFrame(rows).sort_values('balanced_acc', ascending=False)
    print(f"\n{LINE}\n📊 SUMMARY ({branch}, unseen test data)\n{LINE}")
    print(res[['model', 'type', 'balanced_acc', 'attacks_caught', 'false_alarm_rate']].round(4).to_string(index=False))
    _save_table(res, f'train_{branch}.csv')
    _save_table(pd.concat(per_rows), f'train_{branch}_per_attack.csv')
    print(f"   🧠 Models saved in {os.path.relpath(folder, settings.ROOT)}/ (the final models were NOT changed)")
    print("\n🖼️  Making figures ...")
    figures.model_comparison(res, branch, f'model_comparison_{branch}.png')


# ================================================================== 7. glass-box evidence
def glass_box_evidence(branch):
    print(f"\n{LINE}\n🔍 GLASS-BOX EVIDENCE - {branch.upper()} BRANCH\n{LINE}")
    b = settings.branch(branch)
    model = M.load(b['final_model'])
    data = D.load(b['dataset'])
    feats = _features_for(b, data)
    folder = settings.main().get('new_models_folder', 'models/trained_by_menu')
    print("🖼️  Making figures ...")
    from . import plain
    plain_jobs = []
    if model is not None and M.is_ebm(model):
        facts = plain.ebm_facts(model, branch)
        if facts:
            plain_jobs.append((f"How the EBM ({branch}) decides", lambda f=facts: plain.explain_model(
                f, f"The EBM adds up a separate score for each reason. Its most important reasons are listed "
                   f"in the facts file.")))
        ref = data.X_train[feats]
        ref = ref.sample(min(len(ref), 20000), random_state=42)
        figures.ebm_curves(model, ref, f'glassbox_{branch}_ebm_curves.png', branch, data.categorical)
    else:
        print("   ⚠️ The final model is not an EBM - skipping the EBM curves.")

    figs = M.load(f'{folder}/{branch}_figs.pkl')
    if figs is None and branch == 'wired':          # Step 10's FIGS uses the same wired features
        figs = M.load('models/wired_figs.pkl')
    if figs is not None:
        figures.figs_rules(figs, f'glassbox_{branch}_figs_rules.png', branch)
        facts = plain.figs_facts(figs, branch)
        if facts:
            plain_jobs.append((f"What the FIGS rules ({branch}) say", lambda f=facts: plain.explain_model(
                f, "FIGS is a short list of yes/no rules, and that list is the whole model. "
                   "The main rules are listed in the facts file.")))
    else:
        print("   ⚠️ No trained FIGS model found - run 'Train & compare' first.")

    xgb = None
    for p in (f'{folder}/{branch}_xgboost.pkl', f'models/{branch}_xgboost.pkl'):
        cand = M.load(p)
        if cand is not None and getattr(cand, 'n_features_in_', len(feats)) == len(feats):
            xgb = cand
            break
    if model is None or xgb is None or not M.is_ebm(model):
        print("   ⚠️ No XGBoost model with the same features - skipping EBM vs SHAP "
              "(run 'Train & compare' for this branch first).")
        _glass_box_plain(plain_jobs, branch)
        return
    prob = M.attack_probability(model, data.X_test[feats])
    i = int(np.argmax(np.where(data.y_test == 1, prob, -1)))
    row = data.X_test[feats].iloc[[i]]
    e_terms, _ = M.explain(model, row)
    s_terms, how = M.explain(xgb, row)
    if 'SHAP' not in how:
        print("   ⚠️ SHAP is not available - skipping EBM vs SHAP.")
        _glass_box_plain(plain_jobs, branch)
        return
    figures.ebm_vs_shap(e_terms, s_terms, f'glassbox_{branch}_ebm_vs_shap.png', branch)
    facts = plain.shap_facts(e_terms, s_terms, branch)
    if facts:
        plain_jobs.append((f"Do EBM and SHAP agree? ({branch})", lambda f=facts: plain.explain_model(
            f, "The same attack was explained by the EBM (exact) and by SHAP (an estimate for a black-box). "
               "The facts file shows where they agree.")))
    _glass_box_plain(plain_jobs, branch)


def wifi_glass_box():
    """Glass-box evidence for the LIVE Wi-Fi model (the one that checks your .cap recordings):
    trains FIGS (glass-box) and XGBoost (black-box) on exactly the same AWID3 frames and features
    as the live EBM, scores all three on the frames none of them trained on, draws the same three
    figures as the wired part (EBM curves, FIGS rules, EBM vs SHAP on a real attack frame from your
    own recording when there is one) and lets the local AI explain them (checked, with fallback)."""
    from . import db, plain
    from . import wireless_recording as wr
    print(f"\n{LINE}\n🔍 GLASS-BOX EVIDENCE - LIVE WI-FI MODEL\n{LINE}")
    db.put('glassbox_wireless', 'making')
    try:
        ebm, feats = wr.load_model()
        Xtr, ytr, Xte, yte, kind = wr.awid3_split()
        w = M.balanced_weights(ytr)
        figs = M.load('models/wireless_live_figs.pkl')
        if figs is None:
            print("⏳ Training FIGS (glass-box) on the same frames ...", flush=True)
            mod = settings.import_or_install('imodels', 'imodels')
            figs = mod.FIGSClassifier(max_rules=12, random_state=42)
            figs.fit(Xtr.values, ytr, feature_names=list(Xtr.columns), sample_weight=w)
            joblib.dump(figs, settings.path('models/wireless_live_figs.pkl'))
        xgb = M.load('models/wireless_live_xgboost.pkl')
        if xgb is None:
            print("⏳ Training XGBoost (black-box) on the same frames ...", flush=True)
            mod = settings.import_or_install('xgboost', 'xgboost')
            xgb = mod.XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.1, subsample=0.8,
                                    random_state=42, scale_pos_weight=float((ytr == 0).sum() / max(ytr.sum(), 1)))
            xgb.fit(Xtr, ytr)
            joblib.dump(xgb, settings.path('models/wireless_live_xgboost.pkl'))
        thr = 0.5
        scores = []
        is_deauth = np.char.find(np.asarray(kind, dtype=str), 'Deauth') >= 0
        for name, model, typ in [('EBM', ebm, 'glass-box'), ('FIGS', figs, 'glass-box'), ('XGBoost', xgb, 'black-box')]:
            pred = M.attack_probability(model, Xte) >= thr
            att, nor = yte == 1, yte == 0
            scores.append({'Model': name, 'Type': typ,
                           'Attacks caught': float(pred[att].mean()),
                           'Deauth attacks caught': float(pred[is_deauth].mean()) if is_deauth.any() else None,
                           'False alarms': float(pred[nor].mean())})
            print(f"   {name:8s} attacks caught {scores[-1]['Attacks caught']:.1%} | false alarms "
                  f"{scores[-1]['False alarms']:.1%}")
        db.put('glassbox_wireless_scores', json.dumps(scores))
        _save_table(pd.DataFrame(scores), 'glassbox_wireless_scores.csv')

        print("🖼️  Making figures ...")
        jobs = []
        ref = Xtr.sample(min(len(Xtr), 20000), random_state=42)
        figures.ebm_curves(ebm, ref, 'glassbox_wireless_ebm_curves.png', 'wireless',
                           categorical=('wlan.fc.type', 'wlan.fc.subtype'))
        facts = plain.ebm_facts(ebm, 'Wi-Fi')
        if facts:
            jobs.append(("How the EBM (wireless) decides", lambda f=facts: plain.explain_model(
                f, "The EBM adds up a separate score for each reason. Its most important reasons are listed "
                   "in the facts.")))
        figures.figs_rules(figs, 'glassbox_wireless_figs_rules.png', 'wireless')
        facts = plain.figs_facts(figs, 'Wi-Fi')
        if facts:
            jobs.append(("What the FIGS rules (wireless) say", lambda f=facts: plain.explain_model(
                f, "FIGS is a short list of yes/no rules, and that list is the whole model.")))
        # the same attack frame explained both ways: one of YOUR captured attack frames if there is one
        row, where = None, ''
        for wc in db.wifi_checks():
            fr = db.wifi_frames(wc['name'])
            if fr is not None and len(fr) and wc['result'].get('alerts'):
                row, where = fr[feats].iloc[[int(fr['base_prob'].values.argmax())]].astype('float32'), wc['name']
                break
        if row is None:
            p_ = M.attack_probability(ebm, Xte)
            i = int(np.argmax(np.where(is_deauth, p_, -1)))
            row, where = Xte.iloc[[i]], 'AWID3 test data'
        e_terms, _ = M.explain(ebm, row)
        s_terms, how = M.explain(xgb, row)
        db.put('glassbox_wireless_frame', where)
        if 'SHAP' in how:
            figures.ebm_vs_shap(e_terms, s_terms, 'glassbox_wireless_ebm_vs_shap.png', 'wireless')
            facts = plain.shap_facts(e_terms, s_terms, 'Wi-Fi')
            if facts:
                facts += f"\nThe frame explained: one deauthentication attack frame from {where}."
                jobs.append(("Do EBM and SHAP agree? (wireless)", lambda f=facts: plain.explain_model(
                    f, "The same attack frame was explained by the EBM (exact) and by SHAP (an estimate for a "
                       "black-box). The facts show where they agree.")))
        else:
            print("   ⚠️ SHAP is not available - skipping EBM vs SHAP.")
        db.put('glassbox_wireless', 'figures')
        if jobs and plain.config()['use']:
            _plain_header(len(jobs))
            _run_plain_jobs(jobs, 'glassbox_wireless')
        db.put('glassbox_wireless', 'done')
    except Exception as e:
        db.put('glassbox_wireless', f'failed: {e}')
        raise


def _glass_box_plain(jobs, branch):
    from . import plain
    if not jobs or not plain.config()['use']:
        return
    _plain_header(len(jobs))
    _run_plain_jobs(jobs, f'glassbox_{branch}')


# ================================================================== 9. explanation figures
def explain_datasets_and_models():
    from . import explainers
    print(f"\n{LINE}\n📚 DATASET & MODEL EXPLANATION FIGURES\n{LINE}")
    for d in settings.all_datasets():
        data = D.load(d['_id'])
        explainers.dataset_figures(d, data)
    explainers.model_figures()
    print("\n   Saved in figures/datasets/ and figures/models/")


# ================================================================== 8. show settings
def show_settings():
    main = settings.main()
    print(f"\n{LINE}\n⚙️  WHAT IS IN THE SETTINGS\n{LINE}")
    for name, b in main['branches'].items():
        ok = '✅' if os.path.exists(settings.path(b['final_model'])) else '❌ missing'
        print(f"  Branch '{name}': dataset = {b['dataset']}, final model = {b['final_model']} {ok}")
    print("\n  Datasets (settings/datasets/):")
    for d in settings.all_datasets():
        print(f"    - {d['_id']:<14} {d['name']}  ({d['branch']}, format: {d['format']})")
    print("\n  Models (settings/models.yaml):")
    for m in settings.models():
        print(f"    - {m['name']:<24} {m.get('type', ''):<10} use: {'yes' if m.get('use') else 'no'}")
    r = settings.soar_rules()
    print(f"\n  SOAR rules (settings/soar_rules.yaml): wired {len(r['wired']['rules'])}, "
          f"wireless {len(r['wireless']['rules'])}")


# =============================================================================== 12. Talk-to-fix
def ttf_recordings():
    """Recordings already checked with option 2 (their result tables), newest first."""
    from . import db
    return [c['name'] for c in db.checks()]


def model_for_place(place):
    """The wired model of one place (its own learned model), or the final wired model when the
    place has none. Returns (model, features)."""
    from . import places
    b = settings.main()['branches']['wired']
    path = places.model_path(place) if place and places.exists(place) else b['final_model']
    return M.load(path), list(joblib.load(settings.path(b['final_model_features'])))


def place_of(name):
    """The place a checked recording belongs to (None = the default model)."""
    from . import db, places
    c = db.check(name) or {}
    p = c.get('place')
    return p if p and places.exists(p) else None


def rescore_check(name):
    """Score a checked recording again from the database (the recording file is not read again):
    the model of the recording's own place plus that place's active Talk-to-fix fixes. Used after a
    fix is saved or undone. Scans are kept; explanations already written are kept."""
    from . import db, fixes as FX
    c = db.check(name)
    flows = db.connections(name)
    if not c or flows.empty:
        return None
    place = place_of(name)
    model, feats = model_for_place(place)
    thr = settings.main().get('alert_threshold', 0.5)
    prob = M.attack_probability(model, flows[feats])
    my_fixes = FX.active(FX.norm_place(place)) if M.is_ebm(model) else []
    flows['fixed_by'] = ''
    flows['attack_prob_before_fix'] = np.nan
    if my_fixes:
        flows['attack_prob_before_fix'] = prob
        new_prob, fixed_by = FX.apply(model, flows, feats, my_fixes)
        cleared = (prob >= thr) & (new_prob < thr)
        flows['fixed_by'] = np.where(cleared, fixed_by, '')
        prob = new_prob
    flows['attack_prob'] = prob
    flows['flagged'] = prob >= thr
    scanners = db.scans(name).to_dict('records')
    db.save_check(name, c['recording_file'], flows, scanners, c['place'])
    label = os.path.basename(c['recording_file'] or name)
    alerts = _top_alerts(model, flows, feats, name, label, make_figures=True)
    _save_facts_first(name, scanners, alerts)
    print(f"Re-scored '{name}': {int(flows['flagged'].sum())} of {len(flows)} flagged, "
          f"{int((flows['fixed_by'] != '').sum())} cleared by fixes")
    return name


def ttf_load(name):
    """The model of the recording's place, its features and the recording's table."""
    b = settings.branch('wired')
    model, feats = model_for_place(place_of(name))
    from . import db
    flows = db.connections(name)
    if flows.empty:
        flows = pd.read_csv(os.path.join(RESULTS, f'recording_{name}.csv'))
    if 'attack_prob_before_fix' in flows:            # judge alerts without fixes, to choose one
        flows['attack_prob'] = flows['attack_prob_before_fix']
    return b, model, feats, flows


def ttf_reasons_text(model, X_row):
    from . import plain
    contrib = np.asarray(model.eval_terms(X_row))[0]
    terms = sorted(zip(model.term_names_, contrib), key=lambda kv: -kv[1])
    lines = []
    for t, v in terms[:5]:
        if v > 1e-3:
            parts = [p.strip() for p in t.split(' & ')]
            vals = ', '.join(f"{plain._label(p)} = {plain._value_text(p, X_row.iloc[0][p])}" for p in parts)
            lines.append(f"      {'+' if v > 0 else ''}{v:.2f}  {vals}")
    return lines


def ttf_safety(model, fix):
    b = settings.branch('wired')
    feats = list(joblib.load(settings.path(b['final_model_features'])))
    data = D.load(b['dataset'])
    from . import fixes as FX
    return FX.safety_check(model, fix, data, feats, settings.main().get('alert_threshold', 0.5))
