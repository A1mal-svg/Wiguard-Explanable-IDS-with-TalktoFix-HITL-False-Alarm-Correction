"""Plain-language explanations.

WiGuard's glass-box model (EBM) already says exactly WHY it flagged something, and the SOAR
rules say what to do. This file turns those facts into a few plain sentences that a person
with no networking background can follow, using a small AI model that runs on this laptop
(Ollama + qwen3:4b - nothing is sent to the internet).

Safety:
  * The AI only gets the facts WiGuard already computed and is told to use nothing else.
  * After it answers, every IP address and number in its answer is checked against those
    facts. Anything it made up is reported, and the plain fallback text is shown instead.
  * If Ollama is not running, a simple built-in sentence is used, so WiGuard never breaks.
"""
import re
import json
import urllib.request

import numpy as np

from . import settings

DEFAULTS = {'use': True, 'model': 'qwen3:4b-instruct', 'thinking': False,
            'url': 'http://localhost:11434', 'timeout_seconds': 300, 'keep_loaded_minutes': 30}

SYSTEM = (
    "You explain network security alerts to people with NO technical background, "
    "for example a shop owner or a student. Rules:\n"
    "1. Use ONLY the facts you are given. Do not guess, add causes, or invent numbers.\n"
    "2. Write 3 to 5 short sentences in simple English. No bullet points, no headings.\n"
    "3. Avoid jargon. If you must use a technical word, explain it in a few words.\n"
    "4. Say what was noticed, why it looks suspicious, and what to do next.\n"
    "5. If the facts say the system is only partly sure, say so honestly.\n"
    "6. Devices are called Device A, Device B and so on. Use exactly those names and never "
    "write IP addresses. Copy numbers exactly as written in the facts. Never round, "
    "add up or change a number (99% stays 99%, never 100%).\n"
    "7. If the facts say this may be a false alarm, say that clearly.\n"
    "8. Do not say a reason is normal or harmless unless the facts say so for that reason."
)

_last_error = None
last_raw = None          # the AI's own answer, kept even when it is rejected (saved in the report)
last_seconds = None      # how long the AI took


def config():
    cfg = dict(DEFAULTS)
    cfg.update(settings.main().get('plain_explanations', {}) or {})
    return cfg


# ------------------------------------------------------------------ talking to Ollama
def _post(path, body, timeout):
    cfg = config()
    req = urllib.request.Request(cfg['url'].rstrip('/') + path, data=json.dumps(body).encode(),
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def available():
    """True when Ollama is running and the chosen model is downloaded."""
    global _last_error
    cfg = config()
    if not cfg['use']:
        _last_error = "switched off in settings/wiguard.yaml"
        return False
    try:
        with urllib.request.urlopen(cfg['url'].rstrip('/') + '/api/tags', timeout=3) as r:
            names = [m.get('name', '') for m in json.loads(r.read().decode()).get('models', [])]
    except Exception:
        _last_error = "Ollama is not running (open the Ollama app, then try again)"
        return False
    want = cfg['model'] if ':' in cfg['model'] else cfg['model'] + ':latest'
    if want not in names:
        _last_error = f"model '{cfg['model']}' not downloaded (run: ollama pull {cfg['model']})"
        return False
    return True


def warm_up():
    """Load the model into memory before the first explanation (the first load is the slow part)."""
    cfg = config()
    try:
        _post('/api/generate', {'model': cfg['model'], 'prompt': '', 'stream': False,
                                'keep_alive': f"{cfg['keep_loaded_minutes']}m"}, cfg['timeout_seconds'])
        return True
    except Exception:
        return False


def ask(facts_text, instruction="Explain this alert in plain words."):
    """Send the facts to the local model; returns its answer or None."""
    global _last_error, last_seconds
    import time
    cfg = config()
    t0 = time.time()
    body = {'model': cfg['model'], 'stream': False,
            'keep_alive': f"{cfg['keep_loaded_minutes']}m",
            'options': {'temperature': 0.2, 'num_predict': 1500 if cfg['thinking'] else 450},
            'messages': [{'role': 'system', 'content': SYSTEM},
                         {'role': 'user', 'content': "FACTS:\n" + facts_text +
                          "\n\n" + instruction}]}
    if cfg['thinking']:            # only sent when asked for: models without thinking reject it
        body['think'] = True
    try:
        reply = _post('/api/chat', body, cfg['timeout_seconds'])
    except Exception as e:
        last_seconds = time.time() - t0
        _last_error = f"the local AI did not answer within {cfg['timeout_seconds']} s ({e})"
        return None
    last_seconds = time.time() - t0
    text = (reply.get('message') or {}).get('content', '')
    text = re.sub(r'<think>.*?</think>', '', text, flags=re.S).strip()   # in case thinking leaks in
    return text or None


# ------------------------------------------------------------------ checking the answer
_IP = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}\b')
_NUM = re.compile(r'(?<![\w.])\d+(?:[.,]\d+)?(?![\w.])')


def _numbers(text):
    return {n.replace(',', '') for n in _NUM.findall(_IP.sub(' ', text))}


_THINKING = re.compile(r"^\s*(hmm|okay|ok,|alright|let me|let's|we are given|we have|the user|i need|i should|first,)", re.I)


def problems_with_form(answer):
    """The answer must be a short plain explanation - not the AI's own notes or reasoning."""
    words = len(answer.split())
    if _THINKING.search(answer) or re.search(r'\bthe user\b|\bthe facts\b|\bI must\b|\bI need to\b', answer, re.I):
        return "it wrote its own notes instead of an explanation"
    if re.search(r'^\s*(\d+\.|-|\*|#)', answer, re.M):
        return "it used a list or headings instead of short sentences"
    if words > 250:
        return f"it was too long ({words} words)"
    if not answer.rstrip().endswith(('.', '!', '?', '"', "'")):
        return "it stopped in the middle of a sentence"
    return None


def check(answer, facts_text):
    """Every IP address and number in the answer must also be in the facts.
    Returns a list of the things the AI made up or broke (empty = OK)."""
    made_up = [ip for ip in set(_IP.findall(answer)) if ip not in facts_text]
    # every IP-looking piece (digits joined by 2+ dots) must be a complete address from the facts,
    # which catches broken ones such as '192.168. 1.5', '192.168..9' or '104.83.1'
    for piece in re.findall(r'(?<![\d.])\d{1,3}(?:[ \t]*\.[ \t]*\d{0,3}){2,}', answer):
        piece = piece.rstrip(' .')
        if piece.count('.') >= 2 and not _IP.fullmatch(piece):     # wrong-but-whole IPs are reported above
            made_up.append(f"broken address '{piece}'")
    text = re.sub(r'\bnot\s+(?:\w+\s+){0,2}100\s*%', ' ', answer, flags=re.I)   # "not 100% sure" is fine
    allowed = _numbers(facts_text)
    allowed_vals = {float(a) for a in allowed}
    for n in _numbers(_IP.sub(' ', text)):
        try:
            v = float(n)
        except ValueError:
            continue
        # small counting words ("3 sentences") and plain rounding (40.01 s -> 40 s) are fine
        if n in allowed or v <= 10 or (v == int(v) and any(round(a) == v and a != int(a) for a in allowed_vals)):
            continue
        made_up.append(n)
    return sorted(set(made_up))


# ------------------------------------------------------------------ facts for each kind of alert
def _label(feature):
    names = settings.feature_labels().get('features', {})
    return ' & '.join(names.get(p.strip(), p.strip()) for p in feature.split(' & '))


def _meaning(feature):
    text = settings.feature_labels().get('meaning', {}).get(feature, '')
    return re.sub(r'\s*\((?:microseconds|bytes|Mb/s|dBm)\)', '', text)   # values are already converted


def _value_text(feature, value):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return str(value)
    if feature.endswith('_ratio'):
        return f"{v:.0%} of packets"
    if feature == 'flow_duration':
        return f"{v / 1e6:.2f} seconds" if v >= 1e6 else f"{v / 1e3:.1f} milliseconds"
    if feature == 'rate':
        return f"{v:.1f} packets per second"
    if feature == 'pkt_len_std':
        size = 'all packets the same size' if v == 0 else (
            'packets almost the same size' if v < 50 else 'packet sizes differ a lot')
        return f"{v:.0f} bytes ({size})"
    if feature.startswith('pkt_len') or feature == 'tot_bytes':
        return f"{v:.0f} bytes"
    return f"{v:g}"


def _strength(c):
    return 'strongly' if c >= 1 else ('clearly' if c >= 0.3 else 'slightly')


def connection_facts(row, terms, actions, how):
    """row: the connection (pandas Series). terms: EBM reasons [(feature, contribution)]."""
    up, seen = [], set()
    for t, v in terms:                      # strongest reasons, without repeating a feature
        parts = frozenset(p.strip() for p in t.split(' & '))
        if v > 1e-3 and not parts <= seen:
            up.append((t, v))
            seen |= parts
        if len(up) == 3:
            break
    udp = str(row.get('proto', '')).upper() == 'UDP' 
    down = [(t, v) for t, v in terms if v < -1e-3][-1:]
    lines = [
        f"What: one {row.get('proto', '')} connection from {row['src']} to {row['dst']}, "
        f"{int(row.get('packets', 0))} packets.",
        f"How sure the detector is that this is an attack: {float(row['attack_prob']):.0%}.",
        f"Explained by: {how}. These are the detector's exact reasons, not a guess.",
        "Reasons pointing towards ATTACK (strongest first):"]
    for t, v in up:
        parts = [p.strip() for p in t.split(' & ')]
        vals = ', '.join(f"{_label(p)} = {_value_text(p, row.get(p, ''))}" for p in parts)
        extra = f" ({_meaning(parts[0])})" if len(parts) == 1 and _meaning(parts[0]) else ''
        if udp and any(p.endswith('_flag_ratio') for p in parts):
            extra += (" [Note: this is a UDP connection, and UDP never uses TCP flags, so 0% is "
                      "normal here. The detector still counted it, which is why this may be a false alarm.]")
        lines.append(f"  - {vals}: the detector learned this is more common in attacks "
                     f"(pushed {_strength(v)} towards attack){extra}")
    for t, v in down:
        lines.append(f"Reason pointing towards NORMAL: {_label(t)} - the detector learned this is more "
                     f"common in normal traffic, so it made this look a bit less like an attack.")
    if actions:
        lines.append("Recommended actions from WiGuard's response rules:")
        for a in actions:
            lines.append("  - " + re.sub(r'^\[\w+\]\s*', '', a))
    return "\n".join(lines)


def scan_facts(s, window):
    if s['kind'] == 'PORT SCAN':
        what = ("one device tried many different doors (ports) on one computer, the way a burglar "
                "checks every window of a house")
    else:
        what = "one device tried the same door (port) on many computers in this network"
    return "\n".join([
        f"What: {s['device']} did a {s['kind'].lower()}: {s['what']} within {window} seconds.",
        f"Meaning: {what}. Normal apps do not do this; scanning tools do, to find weak spots.",
        "How it was found: WiGuard counts connection attempts per device, not per connection.",
        "Recommended actions: enable port-scan detection and temporarily block "
        f"{s['device']}. If you know this device and someone was testing on purpose, it is safe."])


def _fallback_connection(row, terms, actions):
    up = [t for t, v in terms if v > 1e-3][:2]
    why = ' and '.join(_label(t) for t in up) or 'its overall behaviour'
    act = re.sub(r'^\[\w+\]\s*', '', actions[0]).split('Action:')[-1].strip() if actions else 'look into it'
    return (f"WiGuard is {float(row['attack_prob']):.0%} sure that the connection from {row['src']} "
            f"to {row['dst']} is an attack, mainly because of {why}. Suggested next step: {act}")


def _fallback_scan(s, window):
    doors = 'doors (ports)' if s['kind'] == 'PORT SCAN' else 'computers'
    return (f"Device {s['device']} knocked on {s['targets']} different {doors} within {window} seconds. "
            f"That is what scanning tools do to look for weak spots. Block it for now unless you know "
            f"someone was testing on purpose.")


# ------------------------------------------------------------------ main entry points
_ADDR = re.compile(r'(?<![\w:.])(?:\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?'
                   r'|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,})(?![\w:]|\.\d)')


def hide_addresses(facts_text):
    """Small AI models often garble IP addresses, so they never see them: each address becomes
    'Device A', 'Device B', ... and the real addresses are put back into the answer afterwards."""
    names = {}
    for addr in _ADDR.findall(facts_text):
        if addr.count(':') >= 2 or '.' in addr:
            names.setdefault(addr, f"Device {chr(ord('A') + len(names))}")
    hidden = facts_text
    for addr in sorted(names, key=len, reverse=True):
        hidden = re.sub(rf'(?<![\w:.]){re.escape(addr)}(?![\w:]|\.\d)', names[addr], hidden)
    return hidden, names


def show_addresses(answer, names):
    for addr, name in names.items():
        answer = re.sub(rf'\b{name}\b', f"{name} ({addr})", answer, flags=re.I)
    return answer


def explain(facts_text, fallback_text, instruction="Explain this alert in plain words."):
    """Returns (text, note). note says where the text came from, or what went wrong."""
    global last_raw
    last_raw = None
    if not available():
        return fallback_text, f"simple built-in text - {_last_error}"
    hidden, names = hide_addresses(facts_text)
    answer = ask(hidden, instruction)
    if answer is not None:
        answer = show_addresses(answer, names)
    last_raw = answer
    if answer is None:
        return fallback_text, f"simple built-in text - {_last_error}"
    form = problems_with_form(answer)
    if form:
        return fallback_text, f"simple built-in text - the AI answer was not shown because {form}"
    made_up = check(answer, facts_text)
    if made_up:
        return fallback_text, (f"simple built-in text - the AI answer contained things not in the facts "
                               f"({', '.join(made_up)}), so it was not shown")
    return answer, (f"written by {config()['model']} on this laptop in {last_seconds:.0f} s, "
                    f"checked against WiGuard's facts")


def explain_connection(row, terms, actions, how):
    facts = connection_facts(row, terms, actions, how)
    text, note = explain(facts, _fallback_connection(row, terms, actions))
    return text, note, facts


def explain_scan(s, window):
    facts = scan_facts(s, window)
    text, note = explain(facts, _fallback_scan(s, window))
    return text, note, facts


# ------------------------------------------------------------------ Wi-Fi alerts (floods of frames)
WIFI_REASON_CODES = {1: "no reason given", 2: "the earlier login is no longer valid",
                     3: "the device is leaving the network", 4: "the device was idle for too long",
                     5: "the access point is too busy", 6: "a frame came from a device that had not logged in",
                     7: "a frame came from a device that had not joined the network",
                     8: "the device is leaving the access point"}


def wifi_facts(a):
    """a: one Wi-Fi alert from wireless_recording.check()."""
    when = (f", between second {a['first']} and second {a['last']} of the recording, up to {a['peak']} "
            f"frames a second" if 'first' in a else '')
    lines = [f"What: {int(a['count'])} Wi-Fi {a['kind'].lower()} frames sent from {a['sender']}{when}.",
             f"Meaning: these are {a['what']}.",
             "Important: the sender address of a Wi-Fi frame can be faked. This kind of attack usually "
             "pretends to be the router, so the address may not be the attacker's own device.",
             f"How sure the detector is that these frames are an attack: {a['sure'].replace(' sure', '')}.",
             "Explained by: WiGuard's glass-box model (EBM). These are its exact reasons, not a guess.",
             "Reasons pointing towards ATTACK (strongest first):"]
    lines += [f"  - {r['name']}" for r in a.get('reasons', [])]
    for code, n in (a.get('reason_codes') or {}).items():
        lines.append(f"Reason code written in the frames: {code} ({WIFI_REASON_CODES.get(int(code), 'a rarely used code')}), "
                     f"in {int(n)} frames.")
    lines.append("Data frames are encrypted, so only the Wi-Fi control and management frames were read.")
    lines.append("Recommended action from WiGuard's response rules: " + a['action'])
    return "\n".join(lines)


def _fallback_wifi(a):
    return (f"WiGuard is {a['sure']} that {a['sender']} sent {int(a['count']):,} {a['kind'].lower()} frames: "
            f"{a['what']}. A Wi-Fi sender address can be faked, so this may be someone pretending to be your "
            f"router. {a['action']}")


def explain_wifi(a):
    facts = wifi_facts(a)
    text, note = explain(facts, _fallback_wifi(a))
    return text, note, facts


# ------------------------------------------------------------------ option 7: the models themselves
MODEL_TASK = ("Explain to a non-expert, in 4 to 6 short sentences, what these facts say about how the "
              "detector decides. Mention the most important points first. Use only the facts. "
              "Keep every 'at most' and 'more than' exactly as written - do not flip them. "
              "Do not talk about false alarms unless the facts mention them.")


def _cond(feature, op, t):
    """One rule condition in plain words, e.g. 'share of packets with PSH flag is at most 22%'."""
    name = _label(feature)
    if t <= -498:                                   # -999 is WiGuard's filler for "field is empty"
        return f"{name} is missing" if op == '<=' else f"{name} is present"
    word = 'is at most' if op == '<=' else 'is more than'
    value = _value_text(feature, t).split(' (')[0]  # the number only, no "(almost the same size)" note
    return f"{name} {word} {value}"


def figs_facts(figs, branch, max_rules=4):
    """The FIGS model's rules (its whole decision logic) in plain words. None if it cannot be read."""
    try:
        names = list(figs.feature_names_)
        trees = list(figs.trees_)
    except Exception:
        return None
    leaves = []

    def walk(node, path):
        if getattr(node, 'left', None) is None:
            val = np.ravel(node.value)
            leaves.append((int(getattr(node, 'n_samples_', 0)), float(val[-1]), path))
            return
        f, t = names[int(node.feature)], float(node.threshold)
        walk(node.left, path + [_cond(f, '<=', t)])
        walk(node.right, path + [_cond(f, '>', t)])

    for tree in trees:
        walk(tree, [])
    if not leaves:
        return None
    total = sum(n for n, _, _ in leaves) / max(len(trees), 1)
    first = _label(names[int(trees[0].feature)])
    top = sorted(leaves, key=lambda x: -x[0])[:max_rules]
    covered = sum(n for n, _, _ in top) / total
    lines = [f"Model: FIGS, a small set of yes/no rules for the {branch} part. The full rule list IS the whole model.",
             f"It has {len(leaves)} rules. Its very first question is about: {first}.",
             f"Below are its {len(top)} main rules. Together they decide {covered:.0%} of the training examples; "
             f"the other rules handle rare cases."]
    for k, (n, attack, path) in enumerate(top, 1):
        verdict = 'ATTACK' if attack >= 0.5 else 'NORMAL'
        part = f"{n / total:.0%}" if n / total >= 0.01 else "less than 1%"
        lines.append(f"Rule {k} (used for {part} of examples): the answer is {verdict} when:")
        lines += [f"    * {c}" for c in path]
    if len(trees) > 1:
        lines.append(f"Note: this FIGS has {len(trees)} rule trees whose answers are added together.")
    return "\n".join(lines)


def ebm_facts(ebm, branch, n=5):
    """Which reasons matter most to the EBM overall."""
    try:
        imp = list(zip(ebm.term_names_, ebm.term_importances()))
    except Exception:
        return None
    imp = sorted(imp, key=lambda kv: -kv[1])
    total = sum(v for _, v in imp) or 1
    lines = [f"Model: EBM (Explainable Boosting Machine), WiGuard's main detector for the {branch} part.",
             "How it works: every reason (feature) gets its own score curve, and the scores are simply added up. "
             "So each decision can be split into exact reasons.",
             f"The {n} reasons that matter most overall (share of all importance):"]
    for t, v in imp[:n]:
        lines.append(f"  - {_label(t)}: {v / total:.0%}")
    return "\n".join(lines)


def shap_facts(ebm_terms, shap_terms, branch, n=5):
    """Does SHAP (on XGBoost, a black-box) give the same reasons as the EBM for the same alert?"""
    e, s = dict(ebm_terms), dict(shap_terms)
    feats = [t for t, _ in sorted(ebm_terms, key=lambda kv: -abs(kv[1])) if ' & ' not in t and t in s][:n]
    if not feats:
        return None
    same = [f for f in feats if np.sign(e[f]) == np.sign(s[f])]
    top_e = max(feats, key=lambda f: e[f])
    top_s = max(s, key=lambda f: s[f])
    lines = [f"Check: the same {branch} attack was explained in two ways.",
             "Way 1: EBM, the glass-box detector - its reasons are exact.",
             "Way 2: SHAP on XGBoost, a black-box detector - SHAP can only estimate its reasons.",
             f"Of the EBM's {len(feats)} strongest reasons, both ways agree on the direction "
             f"(towards attack or towards normal) for {len(same)}.",
             f"Strongest reason towards attack - EBM: {_label(top_e)}; SHAP: {_label(top_s)}."]
    for f in feats:
        d = lambda v: 'towards attack' if v > 0 else 'towards normal'
        lines.append(f"  - {_label(f)}: EBM says {d(e[f])}, SHAP says {d(s[f])}")
    lines.append("Why it matters: when both agree, the EBM's reasons can be trusted, and the EBM gives them "
                 "exactly while SHAP only estimates.")
    return "\n".join(lines)


def explain_model(facts, fallback):
    text, note = explain(facts, fallback, MODEL_TASK)
    return text, note, facts
