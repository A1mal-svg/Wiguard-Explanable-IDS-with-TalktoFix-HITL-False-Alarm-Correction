"""Unit tests: one function at a time. Run with:  python -m pytest tests -v"""
import numpy as np, pandas as pd, pytest
from wiguard import recording as R, soar, metrics, plain, fixes as FX, wireless_recording as WR

SYN, ACK, PSH = 0x02, 0x10, 0x08


# ---------------- recording.py
def test_packets_of_both_directions_form_one_connection():
    pk = [(0.0, 'a', 'b', 1000, 80, 6, 0, SYN), (0.5, 'b', 'a', 80, 1000, 6, 0, SYN | ACK), (1.0, 'a', 'b', 1000, 80, 6, 100, PSH | ACK)]
    f = R.build_flows(pk)
    assert len(f) == 1 and f.loc[0, 'packets'] == 3 and f.loc[0, 'src'] == 'a:1000'

def test_feature_values_are_correct():
    pk = [(0.0, 'a', 'b', 1, 2, 6, 100, PSH | ACK), (2.0, 'a', 'b', 1, 2, 6, 300, ACK)]
    r = R.build_flows(pk).iloc[0]
    assert r['rate'] == 1.0 and r['tot_bytes'] == 400 and r['pkt_len_avg'] == 200
    assert r['psh_flag_ratio'] == 0.5 and r['ack_flag_ratio'] == 1.0 and r['is_tcp'] == 1.0

def test_connection_ends_after_120_seconds_of_silence():
    pk = [(0, 'a', 'b', 1, 2, 17, 10, 0), (1, 'a', 'b', 1, 2, 17, 10, 0), (200, 'a', 'b', 1, 2, 17, 10, 0), (201, 'a', 'b', 1, 2, 17, 10, 0)]
    assert len(R.build_flows(pk)) == 2

def test_port_scan_is_found():
    s = R.find_scanners([(i * 0.1, '10.0.0.9', '10.0.0.1', 1000 + i) for i in range(30)])
    assert s[0]['kind'] == 'PORT SCAN' and s[0]['targets'] == 30

def test_network_sweep_is_found():
    s = R.find_scanners([(i, '10.0.0.9', f'10.0.0.{i + 20}', 445) for i in range(25)])
    assert s[0]['kind'] == 'NETWORK SWEEP' and s[0]['targets'] == 25

def test_normal_browsing_is_not_a_scan():
    assert R.find_scanners([(i, '10.0.0.9', f'93.184.216.{i}', 443) for i in range(60)]) == []

def test_slow_attempts_outside_the_window_are_not_a_scan():
    assert R.find_scanners([(i * 30, '10.0.0.9', '10.0.0.1', 1000 + i) for i in range(30)]) == []


# ---------------- soar.py
def _row(**k):
    return pd.Series({'psh_flag_ratio': 0.0, 'rate': 900.0, 'pkt_len_std': 0.0, **k})

def test_severity_follows_confidence():
    assert soar.recommend('wired', ['rate'], _row(), 0.95)[0].startswith('[CRITICAL]')
    assert soar.recommend('wired', ['rate'], _row(), 0.60)[0].startswith('[HIGH]')

def test_tcp_flag_reasons_are_ignored_for_udp():
    out = ' '.join(soar.recommend('wired', ['psh_flag_ratio', 'rate'], _row(), 0.9, proto='UDP'))
    assert 'PSH' not in out and 'rate' in out

def test_deauthentication_recommends_protected_management_frames():
    row = pd.Series({'wlan.fc.type': 0, 'wlan.fc.subtype': 12, 'wlan.fixed.reason_code': 7})
    out = ' '.join(soar.recommend('wireless', ['wlan.fc.subtype', 'wlan.fixed.reason_code'], row, 0.99))
    assert '802.11w' in out


# ---------------- metrics.py
def test_scores_on_a_known_example():
    s = metrics.score([0, 0, 0, 0, 1, 1], [.1, .2, .9, .3, .8, .7])
    assert s['attacks_caught'] == 1.0 and s['false_alarm_rate'] == 0.25 and s['balanced_acc'] == 0.875


# ---------------- plain.py (checking the local AI)
FACTS = "Connection from 192.168.1.5 to 192.168.1.9 with 21 packets, 72% sure."

def test_correct_answer_passes():
    assert plain.check("Device 192.168.1.5 sent 21 packets; WiGuard is 72% sure.", FACTS) == []

@pytest.mark.parametrize('text', ["It sent 450 packets.", "The sender was 10.0.0.7.", "The sender was 192.168. 1.5."])
def test_invented_or_broken_facts_are_caught(text):
    assert plain.check(text, FACTS) != []

def test_ai_notes_and_lists_are_refused():
    assert plain.problems_with_form("Okay, let me explain this alert.")
    assert plain.problems_with_form("- first point\n- second point.")
    assert plain.problems_with_form("This connection looks unusual.") is None

def test_addresses_are_hidden_from_the_ai_and_put_back():
    hidden, names = plain.hide_addresses(FACTS)
    assert '192.168.1.5' not in hidden and 'Device A' in hidden
    assert '192.168.1.5' in plain.show_addresses("Device A sent 21 packets.", names)

def test_fallback_text_when_the_ai_is_off(monkeypatch):
    monkeypatch.setattr(plain, 'available', lambda: False)
    text, note = plain.explain(FACTS, "Built-in text.")
    assert text == "Built-in text." and note.startswith('simple built-in text')


# ---------------- fixes.py
FLOWS = pd.DataFrame({'proto': ['UDP', 'UDP', 'TCP'], 'src': ['10.0.0.2:5353', '1.1.1.1:443', '10.0.0.2:50000'],
                      'dst': ['224.0.0.251:5353', '10.0.0.2:60000', '1.1.1.1:443']})

def test_fix_covers_only_its_address_and_port():
    m = FX.matches(FLOWS, {'proto': 'UDP', 'dst_ip': '224.0.0.251', 'dst_port': 5353, 'src_ip': None})
    assert m.tolist() == [True, False, False]

def test_port_on_either_side_covers_replies():
    assert FX.matches(FLOWS, {'proto': 'UDP', 'any_port': 443}).tolist() == [False, True, False]

def test_ipv6_address_is_split_correctly():
    assert FX.split_addr('ff02::fb:5353') == ('ff02::fb', 5353)


# ---------------- wireless_recording.py
ALERT = {'kind': 'Deauthentication', 'sender': 'aa:bb:cc:00:11:22', 'count': 500, 'reason_codes': {'7': 500},
         'features': ['wlan.fixed.reason_code', 'wlan.fc.protected']}

def test_wifi_fix_is_limited_to_kind_sender_and_reason():
    s = WR.propose(ALERT, "my router sends reason 3 when it restarts")['scope']
    assert s == {'kind': 'Deauthentication', 'sender': 'aa:bb:cc:00:11:22', 'reason_code': 3}
