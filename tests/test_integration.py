"""Integration tests: several modules together, with the real trained models and recordings."""
import json, os, time
import numpy as np, pandas as pd, pytest
from conftest import need, ROOT
from wiguard import recording as R, models as M, soar, wireless_recording as WR, tasks, fixes as FX

BROWSE, DEAUTH, QUIET, SCAN = 'my_browsing_2.pcapng', 'deauth_wifi-02_home.cap', 'normal_wifi-01_home.cap', 'nmap_test.pcapng'


@need(BROWSE, 'places/Home/model.pkl')
def test_recording_to_model_to_reasons_to_actions():
    flows, _, _ = R.flows_from_recording(BROWSE)
    model, feats = tasks.model_for_place('Home')
    p = M.attack_probability(model, flows[feats])
    assert len(flows) == 329 and ((p >= 0) & (p <= 1)).all() and (p >= .5).mean() < .05
    row = flows.iloc[[int(p.argmax())]]
    terms, how = M.explain(model, row[feats])
    assert 'exact' in how and soar.recommend('wired', M.drivers(terms), row.iloc[0], float(p.max()), row.iloc[0]['proto'])


@need(BROWSE, 'places/Home/model.pkl')
def test_ebm_reasons_add_up_to_the_score():
    flows, _, _ = R.flows_from_recording(BROWSE)
    model, feats = tasks.model_for_place('Home')
    X = flows[feats].head(50)
    logit = model.eval_terms(X).sum(axis=1) + float(np.ravel(model.intercept_)[0])
    assert np.allclose(1 / (1 + np.exp(-logit)), model.predict_proba(X)[:, 1], atol=1e-6)


@need(SCAN)
def test_real_port_scan_is_reported():
    s = R.flows_from_recording(SCAN)[0].attrs['scanners']
    assert s[0]['device'] and s[0]['targets'] == 310


@need(DEAUTH, BROWSE)
def test_wifi_and_wired_files_are_told_apart():
    assert WR.is_wireless(DEAUTH) and not WR.is_wireless(BROWSE)


@need(DEAUTH)
def test_wifi_attack_saved_loaded_and_rescored(temp_db):
    res, frames = WR.check(DEAUTH, with_frames=True)
    assert res['verdict'] == 'attack' and res['alerts'][0]['count'] == 16268
    temp_db.save_wifi_check('t', DEAUTH, 'Home', res); temp_db.save_wifi_frames('t', frames)
    assert temp_db.wifi_check('t')['result']['alerts'][0]['kind'] == 'Deauthentication'
    assert WR.rescore('t')['alerts'][0]['count'] == 16268


@need(QUIET)
def test_normal_wifi_gives_no_alert():
    res = WR.check(QUIET)
    assert res['verdict'] == 'normal' and res['flagged_frames'] == 0


@need('data/processed/awid3_parsed.pkl')
def test_wifi_fix_that_hides_a_faked_router_is_refused(temp_db):
    alert = {'kind': 'Deauthentication', 'sender': 'aa:bb:cc:00:11:22', 'count': 16268, 'reason_codes': {'7': 16268},
             'features': ['wlan.fixed.reason_code', 'wlan.fc.protected', 'wlan.fc.subtype_is_deauth']}
    chk = WR.safety_check(WR.propose(alert, 'these come from my router, it is normal'))
    print(chk)
    assert not chk['passed'] and chk['kind_after'] < chk['kind_before'] - .5


def test_fix_is_saved_applied_and_undone(temp_db):
    n = FX.add({'words': 'mDNS is normal', 'scope': {'proto': 'UDP', 'dst_port': 5353}, 'reasons': ['psh_flag_ratio'], 'example': 'x', 'check': {}}, 'default')
    assert [x['id'] for x in FX.active('default')] == [n]
    assert FX.undo(n, 'default') and FX.active('default') == []


def test_wired_check_survives_a_database_round_trip(temp_db):
    f = R.build_flows([(0, 'a', 'b', 1, 2, 17, 10, 0), (1, 'a', 'b', 1, 2, 17, 20, 0)])
    f['fixed_by'] = ''; f['attack_prob_before_fix'] = np.nan; f['attack_prob'] = .7; f['flagged'] = True
    temp_db.save_check('t', 't.pcapng', f, [{'device': 'a', 'kind': 'PORT SCAN', 'targets': 25, 'what': 'x'}], 'Home')
    assert temp_db.check('t')['flagged'] == 1 and len(temp_db.connections('t')) == 1 and len(temp_db.scans('t')) == 1
