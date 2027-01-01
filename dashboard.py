"""WiGuard dashboard (Streamlit) - drop a recording in, WiGuard does the rest.

Start command:
    C:\\Python314\\python.exe -m streamlit run dashboard.py

Everything runs: the dashboard calls the same WiGuard code as run.py and reads
everything from WiGuard's database.
"""
import os
import io
import re
import sys
import glob
import html
import json
import threading
import contextlib
from datetime import datetime

import matplotlib
matplotlib.use('Agg')                        # WiGuard draws figures to files, never windows

import pandas as pd
import streamlit as st

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from wiguard import settings, places, db                 # noqa: E402

RESULTS = os.path.join(ROOT, 'results')
FIGURES = os.path.join(ROOT, 'figures')
REC_DIR = os.path.join(ROOT, 'recordings')
ATTACK_AT = 0.90            # a flagged connection this sure or more is shown as "Attack"
TEAL, RED, AMBER, INK, MUTED = '#0F766E', '#B42318', '#B54708', '#1F2937', '#667085'

st.set_page_config(page_title="WiGuard", page_icon="🛡️", layout="wide")

# ------------------------------------------------------------------ pages, each with its own colour
PAGES = ["Home", "Check a recording", "Alerts", "Network map", "Summary report", "History", "My places",
         "Talk-to-fix", "My files"]
ACCENT = {   # (main colour, soft background) - red, amber and green stay reserved for the alert signs
    "Home": ('#334155', '#F1F5F9'), "Check a recording": ('#1D4ED8', '#EFF6FF'),
    "Alerts": ('#6D28D9', '#F5F3FF'), "Network map": ('#0E7490', '#ECFEFF'),
    "Summary report": ('#0F766E', '#F0FDFA'),
    "History": ('#0369A1', '#F0F9FF'), "My places": ('#4338CA', '#EEF2FF'),
    "Talk-to-fix": ('#A21CAF', '#FDF4FF'), "My files": ('#475467', '#F2F4F7')}
_P = ('<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="{c}" stroke-width="1.8" '
      'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{d}</svg>')
ICONS = {
    "Home": '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/><path d="M10 20v-6h4v6"/>',
    "Check a recording": '<path d="M12 16V4"/><path d="M7 9l5-5 5 5"/><path d="M4 16v4h16v-4"/>',
    "Alerts": '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10 20a2 2 0 0 0 4 0"/>',
    "Network map": '<circle cx="12" cy="12" r="2.6"/><circle cx="5" cy="5" r="2"/><circle cx="19" cy="5" r="2"/>'
                   '<circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M6.5 6.5l3.6 3.6M17.5 6.5l-3.6 3.6M6.5 17.5l3.6-3.6M17.5 17.5l-3.6-3.6"/>',
    "Summary report": '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/><path d="M10 13h6M10 17h6"/>',
    "History": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "My places": '<path d="M12 21s-6.5-5.6-6.5-11a6.5 6.5 0 0 1 13 0c0 5.4-6.5 11-6.5 11z"/><circle cx="12" cy="10" r="2.3"/>',
    "Talk-to-fix": '<path d="M4 5h16v11H9l-5 4z"/><path d="M8.5 10.5l2 2 4-4"/>',
    "My files": '<path d="M3 6h6l2 2h10v11H3z"/>',
}
BLURB = {
    "Check a recording": "Drop a recording, WiGuard checks it",
    "Alerts": "Why each alert was flagged, what to do",
    "Network map": "Who talked to whom, at a glance",
    "Summary report": "One recording's report, ready to show",
    "History": "Every recording checked so far",
    "My places": "The networks WiGuard has learned",
    "Talk-to-fix": "False alarms fixed in your words",
    "My files": "Recordings, results and figures",
}


def icon(page, colour=None):
    return _P.format(c=colour or ACCENT[page][0], d=ICONS[page])


# ------------------------------------------------------------------ look: light, clean, one accent per page
st.markdown(f"""
<style>
.block-container {{padding-top: 3.6rem; max-width: 1240px}}
h1, h2, h3 {{letter-spacing: -0.01em}}
h2, h3 {{font-weight: 600 !important}}
.wg-head {{display:flex;align-items:center;gap:14px;background:var(--bg);border:1px solid var(--line);
          border-left:5px solid var(--acc);border-radius:14px;padding:14px 18px;margin-bottom:18px}}
.wg-head .ic {{width:44px;height:44px;border-radius:12px;background:#FFF;display:flex;align-items:center;
              justify-content:center;border:1px solid var(--line);flex:0 0 44px}}
.wg-head .t {{font-size:26px;font-weight:700;letter-spacing:-0.02em;color:{INK};line-height:1.15}}
.wg-head .s {{font-size:13px;color:{MUTED};margin-top:2px}}
.wg-head .s b {{color:{INK};font-weight:600}}

.wg-card {{background:#FFF;border:1px solid #E4E7EC;border-radius:14px;padding:16px 18px;
          box-shadow:0 1px 2px rgba(16,24,40,.04);min-height:104px;box-sizing:border-box;margin-bottom:14px;padding:14px 16px}}
.wg-card .lbl {{font-size:13px;color:{MUTED};white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.wg-card .num {{font-size:30px;font-weight:700;margin-top:2px;letter-spacing:-0.02em}}
.wg-card .sub {{font-size:12px;color:{MUTED};margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.wg-lead {{background:#FFF;border:1px solid #E4E7EC;border-left:4px solid var(--acc, {TEAL});border-radius:12px;
          padding:16px 20px;font-size:17px;line-height:1.6}}
.wg-tile {{display:flex;gap:12px;align-items:flex-start;min-height:92px;margin-bottom:4px}}
.wg-tile .t {{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.wg-tile > div:last-child {{min-width:0}}
.wg-tile .ic {{width:42px;height:42px;border-radius:11px;display:flex;align-items:center;justify-content:center;flex:0 0 42px}}
.wg-tile .t {{font-size:16px;font-weight:600;color:{INK}}}
.wg-tile .s {{font-size:13px;color:{MUTED};margin-top:2px;line-height:1.45}}
.wg-wait {{display:flex;gap:10px;align-items:center;background:#F5F3FF;border:1px solid #DDD6FE;color:#4C1D95;
          border-radius:10px;padding:10px 14px;font-size:14px;margin:6px 0 10px}}
@keyframes wgDots {{0%,100% {{opacity:.25}} 50% {{opacity:1}}}}
.wg-wait .d {{width:8px;height:8px;border-radius:50%;background:#7C3AED;animation:wgDots 1.2s ease-in-out infinite}}

.wg-alert {{background:#FFF;border:1px solid #E4E7EC;border-left:5px solid var(--c);border-radius:14px;
           padding:18px 22px;margin-bottom:14px;box-shadow:0 1px 2px rgba(16,24,40,.04)}}
.wg-alert-head {{display:flex;align-items:center;gap:12px;flex-wrap:wrap}}
.wg-alert-no {{font-size:12px;color:{MUTED};font-weight:600;letter-spacing:.04em;text-transform:uppercase}}
.wg-alert-title {{font-size:19px;font-weight:600;margin:6px 0 2px}}
.wg-sure {{font-size:13px;font-weight:600;padding:2px 10px;border-radius:999px;background:var(--bg);color:var(--c)}}
.wg-sec {{margin-top:16px}}
.wg-sec-lbl {{font-size:12px;font-weight:600;color:{MUTED};letter-spacing:.06em;text-transform:uppercase;
             margin-bottom:6px;display:flex;align-items:center;gap:6px}}
.wg-text {{font-size:15px;line-height:1.65;color:{INK}}}
.wg-ai {{font-size:12px;color:{MUTED};margin-top:6px}}
.wg-reason {{display:flex;gap:10px;padding:9px 0;border-top:1px solid #F2F4F7;font-size:14px;line-height:1.5}}
.wg-reason:first-child {{border-top:none;padding-top:2px}}
.wg-dot {{flex:0 0 8px;height:8px;border-radius:50%;margin-top:7px;background:var(--c)}}
.wg-reason .desc {{font-size:13px;color:{MUTED}}}
.wg-reason .note {{font-size:13px;color:#93370D;background:#FFFAEB;border-radius:6px;padding:4px 8px;margin-top:4px}}
.wg-action {{display:flex;gap:10px;align-items:flex-start;background:#F0FDF9;border:1px solid #CCFBEF;
            border-radius:10px;padding:10px 12px;margin-bottom:8px;font-size:14px;line-height:1.5}}
.wg-action .why {{font-size:13px;color:{MUTED}}}
.wg-hl {{font-weight:600;color:{INK}}}
.wg-num {{font-weight:600;color:#0B4F4A;background:#E6F6F3;border-radius:5px;padding:0 4px}}
.wg-warn {{font-weight:600;color:#93370D;background:#FEF0C7;border-radius:5px;padding:0 4px}}
.wg-bad {{font-weight:600;color:#912018;background:#FEE4E2;border-radius:5px;padding:0 4px}}
.wg-ip {{font-family:'IBM Plex Mono',ui-monospace,Consolas,monospace;font-size:.9em;background:#F2F4F7;
        border-radius:5px;padding:1px 5px;color:#344054;overflow-wrap:anywhere}}
.wg-fixed {{font-size:13px;color:{TEAL};margin-top:4px}}
.wg-status {{display:inline-flex;align-items:center;gap:8px;font-weight:600}}
.wg-row {{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.wg-row .sure {{color:{MUTED};font-size:13px}}
.wg-mono {{font-family:'IBM Plex Mono',ui-monospace,Consolas,monospace;font-size:12.5px;color:{MUTED};overflow-wrap:anywhere}}
.wg-table {{width:100%;border-collapse:separate;border-spacing:0;font-size:14px;background:#FFF;
            border:1.5px solid var(--acc);border-radius:12px;overflow:hidden;margin-bottom:12px}}
.wg-table th {{text-align:left;font-size:12px;color:var(--acc);background:var(--bg);padding:10px 14px;
               border-bottom:1.5px solid var(--acc);font-weight:600;letter-spacing:.04em;text-transform:uppercase}}
.wg-table td {{padding:12px 14px;border-bottom:1px solid #EAECF0;vertical-align:top}}
.wg-table tr:last-child td {{border-bottom:none}}
.wg-model-h {{font-size:18px;font-weight:600;margin-bottom:6px}}
.wg-tbl-wrap {{border:1.5px solid var(--acc);border-radius:12px;overflow:auto;background:#FFF;margin:4px 0 16px;
              box-shadow:0 1px 2px rgba(16,24,40,.04)}}
.wg-tbl {{width:100%;border-collapse:collapse;font-size:13.5px;font-family:'IBM Plex Sans','Segoe UI',sans-serif}}
.wg-tbl thead th {{position:sticky;top:0;background:var(--bg);color:var(--acc);font-size:12px;font-weight:600;
                  letter-spacing:.03em;text-transform:uppercase;text-align:left;padding:9px 10px;white-space:nowrap;
                  border-bottom:1.5px solid var(--acc)}}
.wg-tbl td {{padding:9px 10px;border:none !important;border-bottom:1px solid #EEF0F3 !important;color:{INK};vertical-align:top}}
.wg-tbl th {{border-left:none !important;border-right:none !important;border-top:none !important}}
.wg-tbl {{border:none !important;margin:0 !important}}
.wg-tbl tr:last-child td {{border-bottom:none !important}}
.wg-tbl tbody tr:nth-child(even) td {{background:#FAFBFC}}
.wg-tbl tbody tr:hover td {{background:var(--bg)}}
.wg-tbl td.n {{text-align:right;font-family:'IBM Plex Mono',Consolas,monospace;font-size:13px;font-weight:500}}
.wg-tbl td.strong {{font-weight:600}}
.wg-tbl td.date {{font-family:'IBM Plex Mono',Consolas,monospace;font-size:12.5px;color:{MUTED};white-space:nowrap}}
.wg-tbl td.mono {{font-family:'IBM Plex Mono',Consolas,monospace;font-size:13px}}
.wg-tbl td.muted {{color:{MUTED}}}
.wg-tbl th.n {{text-align:right}}
.wg-pill {{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;
          border:1px solid currentColor}}
@keyframes wgSpin {{to {{transform:rotate(360deg)}}}}
@keyframes wgBreathe {{0%,100% {{opacity:1}} 50% {{opacity:.5}}}}
@keyframes wgSoft {{0%,100% {{opacity:.65}} 50% {{opacity:1}}}}
.wg-beam {{transform-origin:12px 12px;animation:wgSpin 1.8s linear infinite}}
.wg-breathe {{animation:wgBreathe 2.4s ease-in-out infinite}}
.wg-soft {{animation:wgSoft 3s ease-in-out infinite}}
@media (prefers-reduced-motion: reduce) {{.wg-beam,.wg-breathe,.wg-soft,.wg-wait .d {{animation:none}}}}
</style>
""", unsafe_allow_html=True)

STATUS_ICON = {
    'Attack': '<svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true"><g class="wg-beam">'
              '<path d="M12 12 L12 1 A11 11 0 0 1 20 4.5 Z" fill="#F04438" opacity=".3"/>'
              '<path d="M12 12 L12 23 A11 11 0 0 1 4 19.5 Z" fill="#F04438" opacity=".3"/></g>'
              '<circle cx="12" cy="12" r="5.5" fill="#D92D20"/><circle cx="12" cy="12" r="2" fill="#FEE4E2"/></svg>',
    'Suspicious': '<svg class="wg-breathe" width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">'
                  '<path d="M12 3 L22 20 L2 20 Z" fill="#FEDF89" stroke="#B54708" stroke-width="1.4" stroke-linejoin="round"/>'
                  '<path d="M12 9 V14" stroke="#93370D" stroke-width="2" stroke-linecap="round"/>'
                  '<circle cx="12" cy="17" r="1.1" fill="#93370D"/></svg>',
    'Normal': '<svg class="wg-soft" width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">'
              '<path d="M4 12.5 L9.5 18 L20 6.5" fill="none" stroke="#5EEAD4" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" opacity=".45"/>'
              '<path d="M4 12.5 L9.5 18 L20 6.5" fill="none" stroke="#0F766E" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
}
COLOUR = {'Attack': RED, 'Suspicious': AMBER, 'Normal': TEAL}
SOFT = {'Attack': '#FEF3F2', 'Suspicious': '#FFFAEB', 'Normal': '#F0FDF9'}


def status_html(status):
    return (f'<span class="wg-status" style="color:{COLOUR[status]}">{STATUS_ICON[status]}'
            f'{html.escape(status)}</span>')


def status_line(status, text_html):
    """A status sign and the sentence after it, centred on one line."""
    return (f"<div style='display:flex;align-items:center;gap:10px;flex-wrap:wrap'>{status_html(status)}"
            f"<span>{text_html}</span></div>")


def card(label, number, sub='', colour=INK):
    return (f'<div class="wg-card"><div class="lbl">{html.escape(label)}</div>'
            f'<div class="num" style="color:{colour}">{html.escape(str(number))}</div>'
            f'<div class="sub">{html.escape(sub)}</div></div>')


def size_mb(path):
    mb = os.path.getsize(path) / 1e6
    return '< 0.01' if mb < 0.01 else (f"{mb:,.0f}" if mb >= 100 else f"{mb:,.2f}")


def safe(name):
    return re.sub(r'[^A-Za-z0-9]+', '_', str(name)).strip('_').lower()


def cap(text):
    text = (text or '').strip()
    return text[:1].upper() + text[1:]


def label_of(feature):
    try:
        from wiguard.plain import _label
        return _label(feature)
    except Exception:
        return feature


# ------------------------------------------------------------------ highlighting the words that matter
_HL = re.compile(
    r'(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b)'
    r'|(?P<num>\b\d+(?:\.\d+)?\s?%'
    r'|\b\d+(?:\.\d+)?\s(?:packets per second|pkts/s|packets|bytes|seconds|ports|connections|different (?:doors|ports))\b)'
    r'|(?P<warn>\bfalse alarms?\b)'
    r'|(?P<bad>\bport scans?\b|\bnetwork sweeps?\b)', re.I)


def highlight(text):
    def sub(m):
        cls = {'ip': 'wg-ip', 'num': 'wg-num', 'warn': 'wg-warn', 'bad': 'wg-bad'}[m.lastgroup]
        return f'<span class="{cls}">{m.group(0)}</span>'
    return _HL.sub(sub, html.escape(text or ''))


# ------------------------------------------------------------------ running WiGuard from the dashboard
def run_wiguard(title, fn, *args, **kwargs):
    """Run one WiGuard task; its own messages show in a box as it works."""
    from wiguard import tasks                                    # noqa: F401  (loads WiGuard)
    buf = io.StringIO()
    with st.status(title, expanded=False) as box:
        try:
            with contextlib.redirect_stdout(buf):
                out = fn(*args, **kwargs)
            box.update(label=title.replace('…', '') + " - done", state="complete")
        except Exception as e:                                   # show WiGuard's own error, keep the page alive
            box.update(label=f"{title.replace('…', '')} - stopped: {e}", state="error")
            out = None
        st.code(buf.getvalue()[-6000:] or "(no messages)", language=None)
    return out


@st.cache_resource
def _background():
    """Explanations being written right now (shared by every page and every browser tab)."""
    return {'lock': threading.Lock(), 'running': set()}


def is_wifi(name):
    return db.wifi_check(name) is not None if name else False


def _set_expl_status(name, status):
    if is_wifi(name):
        db.put(f'wifi_expl:{name}', status)
    else:
        db.set_explanations_status(name, status)


def start_explanations(name):
    """Let the local AI write the explanations in the background (wired or Wi-Fi); the pages update
    by themselves. If the AI fails, WiGuard's own text is used."""
    from wiguard import tasks
    jobs = _background()
    with jobs['lock']:
        if name in jobs['running']:
            return
        jobs['running'].add(name)
    wifi = is_wifi(name)
    _set_expl_status(name, 'writing')

    def work():
        try:
            if wifi:
                tasks.write_wifi_explanations(name)
            else:
                tasks.write_explanations(name)
        except Exception as e:                                   # never leave it stuck on "writing"
            print(f"Explanations for {name} stopped: {e}")
            _set_expl_status(name, 'done')
        finally:
            jobs['running'].discard(name)
    threading.Thread(target=work, daemon=True).start()
    st.session_state[f'watch_{name}'] = True


def save_upload(up):
    """Save a dropped recording into recordings/ (same name = replaced). Returns its path."""
    os.makedirs(REC_DIR, exist_ok=True)
    dest = os.path.join(REC_DIR, os.path.basename(up.name))
    with open(dest, 'wb') as fh:
        fh.write(up.getbuffer())
    return dest


def all_recordings():
    files = []
    for f in settings.main().get('recordings_folders', ['.']):
        for ext in ('*.pcap', '*.pcapng', '*.cap'):
            files += glob.glob(os.path.join(settings.path(f), ext))
    return sorted(set(files), key=os.path.getmtime, reverse=True)


def wifi_path(name):
    """Where a Wi-Fi recording's file is now (it may have been moved, e.g. into recordings/)."""
    w = db.wifi_check(name) or {}
    p = w.get('recording_file')
    if p and os.path.exists(p):
        return p
    return next((q for q in all_recordings() if safe(os.path.splitext(os.path.basename(q))[0]) == name), None)


def recording_path(name):
    c = db.check(name) or {}
    if c.get('recording_file') and os.path.exists(c['recording_file']):
        return c['recording_file']
    return next((p for p in all_recordings() if safe(os.path.splitext(os.path.basename(p))[0]) == name), None)


def check_and_explain(path, title):
    """Check a recording. A Wi-Fi (802.11) capture goes to the wireless model; everything else is
    treated as a wired capture. Returns the recording's short name."""
    from wiguard import wireless_recording as wr
    if wr.is_wireless(path):
        name = safe(os.path.splitext(os.path.basename(path))[0])
        out = run_wiguard(title, wr.check, path, with_frames=True)
        if out:
            res, frames = out
            db.save_wifi_check(name, os.path.abspath(path), places.active(), res)
            db.save_wifi_frames(name, frames)
            db.put(f'wifi_expl:{name}', 'waiting')
            st.session_state['fresh'] = name
            if res.get('alerts'):
                start_explanations(name)
        return name
    from wiguard import tasks
    name = run_wiguard(title, tasks.test_recording, path, explain=False)
    if name:
        st.session_state['fresh'] = name
        status = (db.check(name) or {}).get('explanations')
        if status in ('waiting', 'none'):
            start_explanations(name)
    return name


def rec_place(name):
    """The place a wired recording belongs to, as its fixes are stored ('default' = no place)."""
    from wiguard import tasks, fixes as FX
    return FX.norm_place(tasks.place_of(name))


def recheck(name):
    """Score every wired recording of the same place again, from the database (seconds; the
    recording files are not read again). Explanations already written are kept."""
    from wiguard import tasks
    p = rec_place(name)
    same = [c['name'] for c in db.checks() if rec_place(c['name']) == p] or [name]

    def _all():
        for n in same:
            tasks.rescore_check(n)
        return name
    run_wiguard(f"Applying your fixes to {len(same)} recording{'s' if len(same) != 1 else ''} of "
                f"{'this place' if p == 'default' else p}…", _all)
    for n in same:
        if (db.check(n) or {}).get('explanations') in ('waiting', 'none'):
            start_explanations(n)
    st.session_state['fresh'] = name


# ------------------------------------------------------------------ reading WiGuard's results (database)
def parse_facts(facts):
    """WiGuard's own facts for one alert -> the reasons and the recommended actions, ready to show."""
    out = {'why': [], 'normal': '', 'actions': [], 'meaning': '', 'found': ''}
    if not facts:
        return out
    section = None
    for line in facts.splitlines():
        s = line.strip()
        if s.startswith('Reasons pointing towards ATTACK'):
            section = 'why'
        elif s.startswith('Recommended actions from'):
            section = 'actions'
        elif s.startswith('Reason pointing towards NORMAL:'):
            section = None
            out['normal'] = s.split(':', 1)[1].split(' - ', 1)[0].strip()
        elif s.startswith('Recommended actions:'):
            out['actions'].append(('', cap(s.split(':', 1)[1])))
        elif s.startswith('Meaning:'):
            out['meaning'] = cap(s.split(':', 1)[1])
        elif s.startswith('How it was found:'):
            out['found'] = cap(s.split(':', 1)[1])
        elif s.startswith('- ') and section == 'why':
            r, note = s[2:], ''
            m = re.search(r'\[Note: (.*?)\]\s*$', r)
            if m:
                note, r = cap(m.group(1)), r[:m.start()].strip()
            name, _, rest = r.partition(' = ')
            value, _, rest = rest.partition(': the detector learned')
            push = re.search(r'\((pushed [^)]*)\)', rest)
            descs = re.findall(r'\(([^()]*(?:\([^()]*\)[^()]*)*)\)', rest)
            desc = descs[-1] if descs and (not push or descs[-1] != push.group(1)) else ''
            out['why'].append({'name': name.strip(), 'value': value.strip(),
                               'push': push.group(1) if push else '', 'desc': desc, 'note': note})
        elif s.startswith('- ') and section == 'actions':
            msg, _, act = s[2:].partition(' Action: ')
            msg = re.sub(r"'([a-z_]+)'", lambda m: f"'{label_of(m.group(1))}'", msg)
            out['actions'].append((msg.strip(), act.strip() or msg.strip()))
    return out


def fix_lookup(name):
    from wiguard import fixes as FX
    return {f"#{x['id']}": x for x in FX.all_fixes(rec_place(name))}


def build_alerts(name):
    """Scanning devices first, then flagged connections (most sure first), then fixed ones."""
    flows, scans, written = db.connections(name), db.scans(name), db.explanations(name)
    fixes = fix_lookup(name)
    alerts = []
    for _, s in scans.iterrows():
        block = written.get(f"Device {s['device']} ({str(s['kind']).lower()})")
        f = parse_facts(block['facts'] if block else '')
        if not f['actions']:
            f['actions'] = [('', f"Enable port-scan detection and temporarily block {s['device']}. "
                                 "If you know this device and someone was testing on purpose, it is safe.")]
        alerts.append({'status': 'Attack', 'sure': 'device check', 'title': str(s['kind']).title(),
                       'flow': f"{s['device']} · {s['what']}", 'row': None, 'plain': block, 'facts': f,
                       'figure': None, 'fix': None, 'scan': True})
    if flows.empty:
        return flows, scans, alerts
    flagged = flows[flows['flagged'].astype(bool)].sort_values('attack_prob', ascending=False)
    for k, (i, r) in enumerate(flagged.iterrows(), 1):
        p = float(r['attack_prob'])
        fig = os.path.join(FIGURES, f'alert_recording_{name}_{k}.png')
        block = written.get(f"Alert: {r['src']} → {r['dst']} ({p:.0%} sure)")
        alerts.append({'status': 'Attack' if p >= ATTACK_AT else 'Suspicious', 'sure': f"{p:.0%} sure",
                       'title': f"{r.get('proto', '')} connection, {int(r.get('packets', 0) or 0)} packets",
                       'flow': f"{r['src']} → {r['dst']}", 'row': i, 'plain': block,
                       'facts': parse_facts(block['facts'] if block else ''),
                       'figure': fig if (k <= 3 and os.path.exists(fig)) else None, 'fix': None, 'scan': False})
    for i, r in flows[flows['fixed_by'].fillna('').astype(str) != ''].iterrows():
        fx = fixes.get(str(r['fixed_by']).split(',')[0])
        was = float(r.get('attack_prob_before_fix', r['attack_prob']) or r['attack_prob'])
        alerts.append({'status': 'Normal', 'sure': f"was {was:.0%}", 'row': i,
                       'title': f"{r.get('proto', '')} connection, {int(r.get('packets', 0) or 0)} packets",
                       'flow': f"{r['src']} → {r['dst']}", 'plain': None, 'facts': parse_facts(''),
                       'figure': None, 'fix': fx, 'scan': False})
    return flows, scans, alerts


@st.cache_data(show_spinner=False, max_entries=20)
def network_map(name, stamp):
    """The 'who talked to whom' picture of one check (redrawn whenever the check changes)."""
    from wiguard import netmap
    flows, scans = db.connections(name), db.scans(name)
    if flows.empty:
        return None
    os.makedirs(FIGURES, exist_ok=True)
    return netmap.draw(flows, scans, os.path.join(FIGURES, f'map_{name}.png'), f'Who talked to whom · {name}')


def map_for(name):
    c = db.check(name) or {}
    return network_map(name, (c.get('checked_at'), c.get('flagged'), c.get('fixed'), c.get('connections')))


# ------------------------------------------------------------------ sidebar (menu with small counters)
_all_checks = sorted(list(db.checks()) + list(db.wifi_checks()),
                     key=lambda c: c.get('checked_at') or '', reverse=True)
names = [c['name'] for c in _all_checks]


def wifi_res(name):
    w = db.wifi_check(name) if name else None
    return w['result'] if w else None


if 'goto' in st.session_state:                    # a button asked to open another page / recording
    st.session_state['page'], go_rec = st.session_state.pop('goto')
    if go_rec:
        st.session_state['rec'] = go_rec
if st.session_state.get('page') not in PAGES:
    st.session_state['page'] = PAGES[0]
if names and st.session_state.get('rec') not in names:
    st.session_state['rec'] = names[0]
rec = st.session_state.get('rec') if names else None
place = places.active()


def _counts():
    out = {}
    fresh = st.session_state.get('fresh')          # only a recording checked right now gets a counter
    c = db.check(fresh) if fresh else None
    if c:
        n = int(c['flagged'] or 0) + int(c['scans'] or 0)
        if n:
            out['Alerts'] = n
    elif fresh:
        wr_ = wifi_res(fresh)
        if wr_ and wr_.get('alerts'):
            out['Alerts'] = len(wr_['alerts'])
    try:
        from wiguard import fixes as FX
        n = len(FX.active()) + sum(x['status'] == 'active' for x in db.wifi_fixes())
        if n:
            out['Talk-to-fix'] = n
    except Exception:
        pass
    if names:
        out['History'] = len(names)
    return out


COUNTS = _counts()
with st.sidebar:
    st.markdown(f"<div style='display:flex;align-items:center;gap:10px;margin-bottom:10px'>"
                f"<svg width='32' height='32' viewBox='0 0 24 24' fill='none' stroke='{TEAL}' stroke-width='1.8'>"
                f"<path d='M12 3l7 3v6c0 4.5-3 7.7-7 9-4-1.3-7-4.5-7-9V6l7-3z'/><path d='M8.5 12.5l2.3 2.3 4.7-5'/></svg>"
                f"<div><div style='font-weight:700;font-size:20px;letter-spacing:-0.01em'>WiGuard</div>"
                f"<div style='font-size:12px;color:{MUTED}'>Explainable intrusion detection</div></div></div>",
                unsafe_allow_html=True)
    page = st.radio("Menu", PAGES, key='page', label_visibility="collapsed")
    # small counters next to the menu items (drawn beside them, so the menu itself never changes)
    badges = ''.join(
        f'[data-testid="stSidebar"] [role="radiogroup"] > label:nth-of-type({PAGES.index(p_) + 1}) '
        f'[data-testid="stMarkdownContainer"] p::after {{content:"{n_}";margin-left:8px;padding:0 7px;border-radius:999px;'
        f'font-size:11.5px;font-weight:600;color:{ACCENT[p_][0]};background:{ACCENT[p_][1]};'
        f'border:1px solid {ACCENT[p_][0]}55}}\n' for p_, n_ in COUNTS.items())
    st.markdown(f"<style>{badges}</style>", unsafe_allow_html=True)
    st.divider()
    st.caption(f"Place in use: **{place or 'default model'}**")
    ANIMATE = st.toggle("Animations", value=True, key='animate',
                        help="Moving signs and the moving dots on the network map. Switch off for a calm screen.")
    if not ANIMATE:
        st.markdown("<style>.wg-beam,.wg-breathe,.wg-soft,.wg-wait .d{animation:none!important}</style>",
                    unsafe_allow_html=True)

ACC, BG = ACCENT[page]
st.markdown(f"""<style>
:root {{--acc:{ACC}; --bg:{BG}; --line:{ACC}22}}
button[kind="primary"]:not(:disabled), [data-testid="stBaseButton-primary"]:not(:disabled) {{background:{ACC} !important;border-color:{ACC} !important;color:#fff !important}}
button[kind="primary"]:not(:disabled):hover, [data-testid="stBaseButton-primary"]:not(:disabled):hover {{filter:brightness(1.08)}}
button[kind="primary"]:disabled, [data-testid="stBaseButton-primary"]:disabled {{background:{BG} !important;border:1px solid {ACC}55 !important;color:{ACC}99 !important}}
</style>""", unsafe_allow_html=True)


def go(page_name, recording=None):
    st.session_state['goto'] = (page_name, recording)
    st.rerun()


def header(sub_html='', picker=False):
    """The coloured title band of each page; Alerts and Summary get the recording picker beside it."""
    band = (f"<div class='wg-head'><div class='ic'>{icon(page)}</div><div><div class='t'>{html.escape(page)}</div>"
            f"<div class='s'>{sub_html}</div></div></div>")
    if picker and names:
        left, right = st.columns([2.3, 1.2], vertical_alignment="center")
        left.markdown(band, unsafe_allow_html=True)
        chosen = right.selectbox("Recording", names, index=names.index(rec) if rec in names else 0,
                                 help="Which checked recording to show")
        if chosen != rec:
            st.session_state['rec'] = chosen
            st.rerun()
    else:
        st.markdown(band, unsafe_allow_html=True)


DATE_COLS = {'Checked', 'When', 'Date', 'Learned on'}
NAME_COLS = {'Recording', 'Name', 'Place', 'Test', 'Device'}


def html_table(df, max_height=None, pills=None, styles=None):
    """A table with the page's colour as its outline (used instead of Streamlit's plain grid).
    Names are bold, dates and numbers use the mono font so they line up."""
    if df is None or len(df) == 0:
        st.caption("Nothing here yet.")
        return
    pills = pills or {}
    auto = {c: 'date' for c in df.columns if c in DATE_COLS}
    auto.update({c: 'strong' for c in df.columns if c in NAME_COLS})
    auto.update(styles or {})
    styles = auto
    num = [c for c in df.columns if pd.api.types.is_numeric_dtype(df[c])]
    head = ''.join(f"<th class='{'n' if c in num else ''}'>{html.escape(str(c))}</th>" for c in df.columns)
    body = ''
    for _, r in df.iterrows():
        cells = ''
        for c in df.columns:
            v = r[c]
            text = '' if (v is None or (isinstance(v, float) and pd.isna(v))) else (
                f"{v:,}" if isinstance(v, (int,)) and not isinstance(v, bool) else str(v))
            if c in pills and text in pills[c]:
                text = f"<span class='wg-pill' style='color:{pills[c][text]}'>{html.escape(text)}</span>"
            else:
                text = html.escape(text)
            cls = 'n' if c in num else styles.get(c, '')
            if text in ('', '—'):
                cls += ' muted'
            cells += f"<td class='{cls}'>{text}</td>"
        body += f"<tr>{cells}</tr>"
    style = f" style='max-height:{max_height}px'" if max_height else ''
    st.markdown(f"<div class='wg-tbl-wrap'{style}><table class='wg-tbl'><thead><tr>{head}</tr></thead>"
                f"<tbody>{body}</tbody></table></div>", unsafe_allow_html=True)


def totals(flows, alerts):
    n_att = sum(a['status'] == 'Attack' for a in alerts)
    n_sus = sum(a['status'] == 'Suspicious' for a in alerts)
    n_fix = sum(a['fix'] is not None for a in alerts)
    cols = st.columns(4)
    cols[0].markdown(card("Connections", len(flows), "checked"), unsafe_allow_html=True)
    cols[1].markdown(card("Attacks", n_att, "very sure", RED), unsafe_allow_html=True)
    cols[2].markdown(card("Suspicious", n_sus, "less sure", AMBER), unsafe_allow_html=True)
    cols[3].markdown(card("Marked normal", n_fix, "by you", TEAL), unsafe_allow_html=True)


def n_alerts_of(name):
    w = wifi_res(name)
    if w is not None:
        return len(w.get('alerts', []))
    c = db.check(name) or {}
    return int(c.get('flagged') or 0) + int(c.get('scans') or 0)


def explanations_state(name):
    if is_wifi(name):
        from wiguard import tasks
        status = tasks.wifi_explanations_state(name)
    else:
        status = (db.check(name) or {}).get('explanations')
    if status == 'writing' and name not in _background()['running']:
        status = 'waiting'                                       # the dashboard was restarted half way
    return status


@st.fragment(run_every="4s")
def explanations_watch(name):
    """Shows 'writing...' while the local AI works, and refreshes the page once it is done."""
    status = explanations_state(name)
    n_al = n_alerts_of(name)
    if status == 'writing':
        done = sum(1 for b in db.explanations(name).values() if b['text'])
        total = len(db.explanations(name))
        st.markdown(f"<div class='wg-wait'><span class='d'></span>The local AI is writing the explanations "
                    f"({done} of {total} done). Everything else is ready - this part fills in by itself.</div>",
                    unsafe_allow_html=True)
    elif st.session_state.get(f'watch_{name}'):
        st.session_state.pop(f'watch_{name}')
        st.rerun()
    elif status in ('waiting', 'none') and n_al > 0 and not st.session_state.get(f'auto_{name}'):
        st.session_state[f'auto_{name}'] = True          # start once by itself; the button stays as a backup
        start_explanations(name)
        st.rerun()
    elif status in ('waiting', 'none') and n_al > 0:
        c1, c2 = st.columns([4, 1.3], vertical_alignment="center")
        c1.caption("The written explanations for this recording are not finished yet.")
        if c2.button("Write them now", key=f"write_{name}", width='stretch'):
            start_explanations(name)
            st.rerun()


def ai_note(block):
    note = (block or {}).get('note', '')
    if note.startswith('simple built-in text'):
        why = note.split(' - ', 1)[1] if ' - ' in note else ''
        return (f"<div class='wg-ai'>Written by WiGuard itself" + (f": {html.escape(why)}" if why else '')
                + ".</div>")
    m = re.search(r'written by (\S+)', note)
    return (f"<div class='wg-ai'>Written by the local AI{' (' + html.escape(m.group(1)) + ')' if m else ''}, "
            f"checked against WiGuard's facts.</div>") if note else ''


def sec(label, body):
    return f"<div class='wg-sec'><div class='wg-sec-lbl'>{label}</div>{body}</div>"


def what_happened_html(a, writing=False):
    if a['plain'] and a['plain'].get('text'):
        return sec("What happened", f"<div class='wg-text'>{highlight(a['plain']['text'])}</div>{ai_note(a['plain'])}")
    if a['plain'] and writing:
        return sec("What happened", "<div class='wg-wait'><span class='d'></span>Being written by the local AI…</div>")
    if a['plain']:
        return sec("What happened", "<div class='wg-text' style='color:#667085'>Not written yet.</div>")
    return sec("What happened", "<div class='wg-text' style='color:#667085'>Only the top alerts get a written "
                                "explanation. Its exact reasons are on the alert card figure.</div>")


def why_html(a):
    f, c = a['facts'], COLOUR[a['status']]
    rows = ''
    for line in (f['meaning'], f['found']):
        if line:
            rows += f"<div class='wg-reason' style='--c:{c}'><span class='wg-dot'></span><div>{highlight(line)}</div></div>"
    for r in f['why']:
        strong = ' · ' + html.escape(r['push'].replace('pushed ', '')) if r['push'] else ''
        rows += (f"<div class='wg-reason' style='--c:{c}'><span class='wg-dot'></span><div>"
                 f"<span class='wg-hl'>{html.escape(cap(r['name']))}</span> = "
                 f"{highlight(r['value'])}<span class='desc'>{strong}</span>"
                 + (f"<div class='desc'>{html.escape(r['desc'])}</div>" if r['desc'] else '')
                 + (f"<div class='note'>{highlight(r['note'])}</div>" if r['note'] else '')
                 + "</div></div>")
    if f['normal']:
        rows += (f"<div class='wg-reason' style='--c:{TEAL}'><span class='wg-dot'></span><div>"
                 f"<span class='wg-hl'>{html.escape(cap(f['normal']))}</span>"
                 f"<div class='desc'>points the other way: more common in normal traffic</div></div></div>")
    return sec("Why WiGuard flagged it", rows) if rows else ''


def action_html(a):
    rows = ''
    for msg, act in a['facts']['actions']:
        rows += (f"<div class='wg-action'><span style='color:{TEAL};font-weight:700'>→</span><div>"
                 f"<span class='wg-hl'>{html.escape(act)}</span>"
                 + (f"<div class='why'>{highlight(msg)}</div>" if msg else '') + "</div></div>")
    return sec("What to do", rows) if rows else ''


def fixed_note(fx):
    if not fx:
        return 'Marked as a false alarm by you with Talk-to-fix.'
    return (f"Marked as a false alarm by you on {fx['created']} (fix #{fx['id']}): "
            f"\"{fx['words']}\"" + ('' if fx['status'] == 'active' else ' - undone'))


def alert_card_html(a, number=None, wide=True, writing=False):
    """One alert, in the order: the alert, what happened, why, what to do."""
    c, bg = COLOUR[a['status']], SOFT[a['status']]
    head = (f"<div class='wg-alert-head'>{status_html(a['status'])}"
            f"<span class='wg-sure' style='--c:{c};--bg:{bg}'>{html.escape(a['sure'])}</span>"
            + (f"<span class='wg-alert-no' style='margin-left:auto'>Alert {number}</span>" if number else '')
            + "</div>"
            f"<div class='wg-alert-title'>{html.escape(a['title'])}</div>"
            f"<div class='wg-mono'>{html.escape(a['flow'])}</div>")
    if a['fix']:
        body = sec("What happened", f"<div class='wg-text'>{highlight(fixed_note(a['fix']))}</div>")
        return f"<div class='wg-alert' style='--c:{c}'>{head}{body}</div>"
    if wide:
        body = (f"<div style='display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:28px'>"
                f"<div>{what_happened_html(a, writing)}</div><div>{why_html(a)}{action_html(a)}</div></div>")
    else:
        body = what_happened_html(a, writing) + why_html(a) + action_html(a)
    return f"<div class='wg-alert' style='--c:{c}'>{head}{body}</div>"


def glass_box_sections(branch='wired'):
    blocks = db.explanations(f'glassbox_{branch}')
    order = [('FIGS', f'glassbox_{branch}_figs_rules.png', "What the FIGS rules say"),
             ('decides', f'glassbox_{branch}_ebm_curves.png', "How the EBM decides"),
             ('agree', f'glassbox_{branch}_ebm_vs_shap.png', "Do the EBM and SHAP agree?")]
    shown = []
    for key, fig, nice in order:
        title = next((t for t in blocks if key.lower() in t.lower()), None)
        fig = os.path.join(FIGURES, fig)
        if title is None and not os.path.exists(fig):
            continue
        shown.append((nice, blocks.get(title), fig if os.path.exists(fig) else None))
    return shown


def no_recording_yet():
    st.info("Check a recording first.")
    if st.button("Check a recording", type="primary"):
        go("Check a recording")
    st.stop()


WIFI_KIND_TEXT = {
    'control frame': "ACK / RTS / CTS: the short 'got it' and 'your turn' signals",
    'data frame': "the real internet traffic, encrypted with your Wi-Fi password",
    'Beacon': "the router announcing the network",
    'Probe request': "a device asking which networks are around",
    'Probe response': "a router answering that question",
    'Authentication': "a device starting to join the network",
    'Association request': "a device asking to join the network",
    'Association response': "the router answering a join request",
    'Reassociation request': "a device asking to re-join",
    'Reassociation response': "the router answering a re-join",
    'Deauthentication': "'you are disconnected' messages",
    'Disassociation': "'leave the access point' messages",
    'Action': "housekeeping messages (channel, power, timing)",
}


def wifi_alert_card(a, wide=True, block=None, writing=False):
    """One Wi-Fi attack as a card: the alert, what happened, why, what to do.
    block = the written explanation (local AI, checked), if there is one."""
    c, bg = RED, SOFT['Attack']
    head = (f"<div class='wg-alert-head'>{status_html('Attack')}"
            f"<span class='wg-sure' style='--c:{c};--bg:{bg}'>{html.escape(a.get('sure', ''))}</span></div>"
            f"<div class='wg-alert-title'>{html.escape(a['kind'])} flood</div>"
            f"<div class='wg-mono'>from {html.escape(str(a['sender']))} &nbsp;·&nbsp; "
            f"{int(a['count']):,} frames</div>")
    when = ''
    if 'first' in a:
        when = (f" They came between second {a['first']} and second {a['last']} of the recording, "
                f"up to {highlight(format(int(a['peak']), ',') + ' a second')}.")
    codes = a.get('reason_codes') or {}
    code_txt = ''
    if codes:
        from wiguard import plain
        code_txt = " " + " ".join(f"Reason code {k}: {plain.WIFI_REASON_CODES.get(int(k), 'a rarely used code')} "
                                  f"({int(v):,} frames)." for k, v in codes.items())
    happened = (f"<div class='wg-text'>This address sent {highlight(format(int(a['count']), ',') + ' frames')} "
                f"that are {html.escape(a['what'])}.{when}{html.escape(code_txt)}</div>"
                f"<div class='wg-text' style='margin-top:8px;color:{MUTED};font-size:13.5px'>A sender address can "
                f"be faked: this kind of attack usually pretends to be your router.</div>")
    if block and block.get('text'):
        happened = (f"<div class='wg-text'>{highlight(block['text'])}</div>{ai_note(block)}"
                    + (f"<div class='wg-text' style='margin-top:8px;color:{MUTED};font-size:13.5px'>"
                       f"{html.escape(code_txt.strip())}</div>" if code_txt else ''))

    reasons = ''
    for r in a.get('reasons', []):
        reasons += (f"<div class='wg-reason' style='--c:{c}'><span class='wg-dot'></span>"
                    f"<div>{html.escape(r['name'][:1].upper() + r['name'][1:])}</div></div>")
    action = (f"<div class='wg-action'><span style='color:{TEAL};font-weight:700'>→</span>"
              f"<div>{highlight(a['action'])}</div></div>")
    if wide:
        body = (f"<div style='display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:28px'>"
                f"<div>{sec('What happened', happened)}</div>"
                f"<div>{sec('Why WiGuard flagged it', reasons)}{sec('What to do', action)}</div></div>")
    else:
        body = sec('What happened', happened) + sec('Why WiGuard flagged it', reasons) + sec('What to do', action)
    return f"<div class='wg-alert' style='--c:{c}'>{head}{body}</div>"


def wifi_cards(res, fixed_n=0):
    cols = st.columns(4)
    cols[0].markdown(card("Frames", f"{int(res.get('frames', 0)):,}", "in the recording"), unsafe_allow_html=True)
    n = len(res.get('alerts', []))
    cols[1].markdown(card("Attacks", n, "Wi-Fi floods", RED if n else INK), unsafe_allow_html=True)
    cols[2].markdown(card("Inspected", f"{int(res.get('inspected', 0)):,}", "management + control"),
                     unsafe_allow_html=True)
    cols[3].markdown(card("Encrypted data", f"{int(res.get('data_encrypted', 0)):,}", "not inspected", MUTED),
                     unsafe_allow_html=True)


def wifi_needs_recheck(rec):
    """Results saved by the first Wi-Fi version have no timeline and no frames for fixes."""
    w = db.wifi_check(rec) or {}
    if w.get('result', {}).get('stats') and db.wifi_frames(rec) is not None:
        return False
    st.info("This recording was checked with an older WiGuard, so the timeline, the tables and "
            "Talk-to-fix are not available for it yet. Check it again to get them.")
    path = wifi_path(rec)
    if path:
        if st.button("Check it again", type="primary", key=f"wifi_again_{rec}"):
            name = check_and_explain(path, f"Checking {os.path.basename(path)} again…")
            if name:
                st.rerun()
    else:
        st.caption("The recording file was not found. Drop it on Check a recording to check it again.")
    return True


def wifi_apply_fixes(title):
    from wiguard import wireless_recording as wr
    run_wiguard(title, wr.rescore_all)
    for w in db.wifi_checks():
        if w['result'].get('alerts'):
            db.put(f"wifi_expl:{w['name']}", 'waiting')
            start_explanations(w['name'])


def render_wifi_alerts(rec):
    """Wi-Fi Alerts: the list on the left, the chosen alert (or fixed one) with Talk-to-fix on the right."""
    from wiguard import wireless_recording as wr
    res = wifi_res(rec) or {}
    wifi_cards(res)
    st.write("")
    if wifi_needs_recheck(rec):
        st.stop()
    fixes = {f"#{x['id']}": x for x in db.wifi_fixes()}
    items = [('alert', a) for a in res.get('alerts', [])] + [('fixed', f) for f in res.get('fixed', [])]
    if not items:
        st.markdown("<div class='wg-lead'>" + status_line('Normal', "No Wi-Fi attack in this recording. "
                    f"WiGuard inspected {highlight(format(int(res.get('inspected', 0)), ',') + ' frames')} and "
                    "none of them formed a flood.") + "</div>", unsafe_allow_html=True)
        st.write("")
        if st.button("Open the summary report", type="primary"):
            go("Summary report", rec)
        st.stop()
    key = f"wsel_{rec}"
    if not 0 <= st.session_state.get(key, 0) < len(items):
        st.session_state[key] = 0
    st.session_state.setdefault(key, 0)
    left, right = st.columns([5, 6], gap="large")
    with left:
        st.subheader(f"Alert list ({len(items)})")
        for i, (kind_, a) in enumerate(items):
            with st.container(border=True):
                if kind_ == 'alert':
                    top = f"{status_html('Attack')}<span class='sure'>{html.escape(a['sure'])}</span>"
                    title = f"{a['kind']} flood"
                    extra = ''
                else:
                    top = f"{status_html('Normal')}<span class='sure'>{html.escape(a['was'])}</span>"
                    title = f"{a['kind']} frames"
                    extra = "<div class='wg-fixed'>Marked as normal by your fix</div>"
                st.markdown(f"<div class='wg-row'>{top}</div><b>{html.escape(title)}</b><br>"
                            f"<span class='wg-mono'>{html.escape(str(a['sender']))} · {int(a['count']):,} frames"
                            f"</span>{extra}", unsafe_allow_html=True)
                now = i == st.session_state[key]
                if st.button("Showing →" if now else "Why?", key=f"wwhy_{rec}_{i}", width='stretch',
                             type="primary" if now else "secondary"):
                    st.session_state[key] = i
                    st.rerun()
    with right:
        kind_, a = items[st.session_state[key]]
        if kind_ == 'fixed':
            fx = [fixes[i] for i in a['fix_ids'] if i in fixes]
            said = ''.join(f"<div class='wg-text'>Fix {html.escape('#' + str(x['id']))}: you said "
                           f"<i>“{html.escape(x['words'])}”</i><br><span style='color:{MUTED};font-size:13.5px'>"
                           f"Covers {html.escape(wr.describe_scope(x['scope']))}</span></div>" for x in fx)
            st.markdown(f"<div class='wg-alert' style='--c:{TEAL}'><div class='wg-alert-head'>{status_html('Normal')}"
                        f"<span class='wg-sure' style='--c:{TEAL};--bg:{SOFT['Normal']}'>{html.escape(a['was'])}</span>"
                        f"</div><div class='wg-alert-title'>{html.escape(a['kind'])} frames</div>"
                        f"<div class='wg-mono'>from {html.escape(str(a['sender']))} · {int(a['count']):,} frames</div>"
                        f"{sec('Why it is not an alert any more', said or '<div class=wg-text>A fix covers it.</div>')}"
                        f"</div>", unsafe_allow_html=True)
            for x in fx:
                if st.button(f"Undo fix #{x['id']}", key=f"wundo_{rec}_{x['id']}"):
                    wr.undo_fix(x['id'])
                    wifi_apply_fixes("Applying your Wi-Fi fixes again…")
                    st.rerun()
            st.stop()
        from wiguard import tasks
        explanations_watch(rec)
        st.markdown(wifi_alert_card(a, wide=False, block=db.explanations(rec).get(tasks.wifi_title(a)),
                                    writing=explanations_state(rec) == 'writing'), unsafe_allow_html=True)

        # ---------------------------------------------------------- Talk-to-fix for Wi-Fi
        st.markdown("<div class='wg-sec-lbl' style='margin-top:18px'>Is this a false alarm?</div>",
                    unsafe_allow_html=True)
        words = st.text_area("Tell WiGuard why it is normal, in your own words", key=f"wwords_{rec}_{a['kind']}_{a['sender']}",
                             height=80, placeholder="My router sends these with reason 3 when it restarts, that is normal")
        fkey = f"wfix_{rec}_{a['kind']}_{a['sender']}"
        if st.button("Show me the fix", disabled=not words.strip(), key=f"wshow_{fkey}"):
            fx = wr.propose(a, words.strip())
            with st.spinner("Safety check on the AWID3 test frames (Wi-Fi attacks WiGuard never trained on) …"):
                chk = wr.safety_check(fx)
            st.session_state[fkey] = {'fix': fx, 'chk': chk, 'pv': wr.preview(rec, fx)}
        if fkey in st.session_state:
            s_ = st.session_state[fkey]
            fx, chk, pv = s_['fix'], s_['chk'], s_['pv']
            st.markdown(f"**The fix** (simple rules)  \nFrames it covers: **{wr.describe_scope(fx['scope'])}**  \n"
                        f"Reasons turned down for those frames only: {', '.join(wr._nice(r) for r in fx['reasons'])}")
            st.markdown(f"**Preview on this recording:** attack-looking frames {pv['flagged_before']:,} → "
                        f"{pv['flagged_after']:,} ({pv['cleared']:,} would no longer be flagged)")
            kb, ka = chk.get('kind_before'), chk.get('kind_after')
            st.markdown(f"**Safety check:** {a['kind'].lower()} attacks caught "
                        + (f"{kb:.1%} → {ka:.1%}" if kb is not None else "(none in the test frames)")
                        + f" · all Wi-Fi attacks caught {chk['caught_before']:.1%} → {chk['caught_after']:.1%}")
            if not chk['passed']:
                st.error("Refused: this fix would hide real attacks. A sender address is easy to fake (a real "
                         "deauthentication attack pretends to be your router), so WiGuard tests the fix as if an "
                         "attacker used exactly this address. Name something narrower, like the reason code your "
                         "router really sends.")
            elif pv['cleared'] == 0:
                st.warning("Safe, but this fix would not clear any alert here, so there is nothing to save.")
            elif st.button("Save this fix", type="primary", key=f"wsave_{fkey}"):
                n = wr.save_fix(fx, chk, rec)
                del st.session_state[fkey]
                wifi_apply_fixes(f"Saved as Wi-Fi fix #{n}. Applying it to your Wi-Fi recordings…")
                st.rerun()


def wifi_timeline(res):
    """Frames per second over the recording: everything inspected, and the attack-looking ones."""
    import altair as alt
    stt = res.get('stats', {})
    dur = int(max(1, round(stt.get('duration', 1))))
    step = max(1, -(-dur // 150))                          # at most ~150 points
    allp = {int(k): int(v) for k, v in stt.get('per_second', {}).items()}
    attp = {int(k): int(v) for k, v in res.get('attack_per_second', {}).items()}
    rows = []
    for b in range(0, dur + 1, step):
        a_ = sum(allp.get(t, 0) for t in range(b, b + step)) / step
        t_ = sum(attp.get(t, 0) for t in range(b, b + step)) / step
        rows += [{'Second': b, 'Frames a second': round(a_, 1), 'What': 'All inspected frames'},
                 {'Second': b, 'Frames a second': round(t_, 1), 'What': 'Attack-looking frames'}]
    df = pd.DataFrame(rows)
    ch = (alt.Chart(df).mark_area(opacity=0.55, interpolate='monotone', line=True)
          .encode(x=alt.X('Second:Q', title='Seconds into the recording'),
                  y=alt.Y('Frames a second:Q', stack=None, title='Frames a second'),
                  color=alt.Color('What:N', scale=alt.Scale(domain=['All inspected frames', 'Attack-looking frames'],
                                                            range=['#98A2B3', RED]),
                                  legend=alt.Legend(orient='top', title=None)),
                  tooltip=['What', 'Second', 'Frames a second'])
          .properties(height=230))
    st.altair_chart(ch, width='stretch')


def model_sections(models):
    """The glass-box panels (FIGS rules, EBM curves, EBM vs SHAP), each with its written explanation."""
    for nice, block, fig in models:
        with st.container(border=True):
            left, right = st.columns([2, 3], gap="large")
            with left:
                st.markdown(f"<div class='wg-model-h'>{html.escape(nice)}</div>"
                            + (f"<div class='wg-text'>{highlight(block['text'])}</div>{ai_note(block)}"
                               if block and block.get('text') else
                               f"<div class='wg-text' style='color:{MUTED}'>The explanation is being written…</div>"),
                            unsafe_allow_html=True)
            with right:
                if fig:
                    st.image(fig, width='stretch')


def start_wifi_glass_box():
    """Train FIGS + XGBoost on the live Wi-Fi data and draw the glass-box figures, in the background."""
    from wiguard import tasks
    jobs = _background()
    with jobs['lock']:
        if 'glassbox_wireless' in jobs['running']:
            return
        jobs['running'].add('glassbox_wireless')
    db.put('glassbox_wireless', 'making')

    def work():
        try:
            tasks.wifi_glass_box()
        except Exception as e:
            print(f"Wi-Fi glass-box stopped: {e}")
        finally:
            jobs['running'].discard('glassbox_wireless')
    threading.Thread(target=work, daemon=True).start()


@st.fragment(run_every="4s")
def wifi_glass_box_watch():
    status = db.get('glassbox_wireless') or ''
    running = 'glassbox_wireless' in _background()['running']
    if running and status == 'making':
        st.markdown("<div class='wg-wait'><span class='d'></span>WiGuard is training FIGS and XGBoost on the same "
                    "Wi-Fi data as the EBM and drawing the figures (about a minute, only once).</div>",
                    unsafe_allow_html=True)
        st.session_state['gb_watch'] = True
    elif running and status == 'figures':
        st.markdown("<div class='wg-wait'><span class='d'></span>The figures are ready. The local AI is writing "
                    "their explanations.</div>", unsafe_allow_html=True)
        if not st.session_state.get('gb_fig_shown'):
            st.session_state['gb_fig_shown'] = True
            st.rerun()
        st.session_state['gb_watch'] = True
    elif st.session_state.pop('gb_watch', False):
        st.rerun()


def render_wifi_models():
    """'How the models decide' for the live Wi-Fi model: the same three panels as the wired part."""
    st.header("How the models decide", divider="gray")
    status = db.get('glassbox_wireless') or ''
    running = 'glassbox_wireless' in _background()['running']
    have = os.path.exists(os.path.join(FIGURES, 'glassbox_wireless_ebm_curves.png'))
    if not running and (not have or status in ('', 'making')) and not st.session_state.get('gb_auto'):
        st.session_state['gb_auto'] = True
        start_wifi_glass_box()
        running = True
    if not running and status.startswith('failed'):
        st.warning(f"Making the glass-box figures stopped: {status[7:].strip()}")
        if st.button("Try again", key='gb_retry'):
            st.session_state.pop('gb_auto', None)
            start_wifi_glass_box()
            st.rerun()
    wifi_glass_box_watch()
    scores = json.loads(db.get('glassbox_wireless_scores') or '[]')
    if scores:
        pct = lambda v: '—' if v is None else f"{float(v):.1%}"      # noqa: E731
        html_table(pd.DataFrame([{'Model': r['Model'], 'Type': r['Type'],
                                  'Deauth attacks caught': pct(r.get('Deauth attacks caught')),
                                  'All Wi-Fi attacks caught': pct(r['Attacks caught']),
                                  'False alarms': pct(r['False alarms'])} for r in scores]),
                   pills={'Type': {'glass-box': TEAL, 'black-box': '#475467'}})
        st.caption("Scored on AWID3 Wi-Fi frames none of the three models trained on. All three were trained on "
                   "the same frames and the same features a live capture can read. 'All Wi-Fi attacks' is lower "
                   "because most of AWID3's other attacks hide inside encrypted data frames, which a live capture "
                   "cannot read. Deauthentication, the attack in your recording, lives in the readable frames.")
    where = db.get('glassbox_wireless_frame')
    models = glass_box_sections('wireless')
    if models:
        if where and where != 'AWID3 test data':
            st.caption(f"The EBM-vs-SHAP check below explains one real attack frame from your recording "
                       f"'{where}'.")
        model_sections(models)


def render_wifi_map(rec):
    """Who sent Wi-Fi frames to whom: the router in the middle, red = attack frames."""
    from wiguard import netmap
    w = db.wifi_check(rec) or {}
    res = w.get('result', {})
    if 'links' not in res.get('stats', {}):                     # checked before the map existed: once
        path = wifi_path(rec)
        if path:
            st.info("This recording was checked before the Wi-Fi map existed, so WiGuard reads it once more "
                    "(about half a minute).")
            check_and_explain(path, f"Reading {os.path.basename(path)} again for the map…")
            st.rerun()
        st.warning("The recording file was not found. Drop it on Check a recording to draw its map.")
        return
    L = netmap.wifi_prepare(res)
    home = L['me']
    alerts = res.get('alerts', [])
    lead = (f"Every device WiGuard heard on this Wi-Fi and who sent frames to whom. Your router "
            f"<span class='wg-ip'>{html.escape(home)}</span> is in the middle. The inside of data frames is "
            f"encrypted, but the two device addresses on every frame are not.")
    for a in alerts:
        lead += (f" The red line: {highlight(format(int(a['count']), ',') + ' ' + a['kind'].lower() + ' frames')} "
                 f"sent from <span class='wg-ip'>{html.escape(str(a['sender']))}</span>"
                 + (" (your router's address, faked by the attacker)" if str(a['sender']).lower() == home else '')
                 + ".")
    st.markdown(f"<div class='wg-lead'>{lead}</div>", unsafe_allow_html=True)
    st.write("")
    with st.container(border=True):
        st.iframe(netmap.wifi_html(res, animate=ANIMATE), height='content')
        st.markdown("<div style='display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:#667085;padding:0 6px 4px'>"
                    "<span><b style='color:#C3CAD5'>━━</b> frames</span><span><b style='color:#D92D20'>━━</b> attack frames</span>"
                    "<span><b style='color:#0F766E'>━━</b> marked normal by you</span>"
                    "<span>moving dots = frames, from the device that sent them</span></div>",
                    unsafe_allow_html=True)
    c1, c2 = st.columns([4, 1.4], vertical_alignment="center")
    c1.caption("Thicker line = more frames. A device's address can be faked, so an attack can look as if it "
               "comes from your router. Point at a device to see its full address.")
    c2.download_button("Download as picture", netmap.wifi_draw(res, title=f"Who sent Wi-Fi frames to whom · {rec}"),
                       file_name=f"wifi_map_{rec}.png", mime="image/png", width='stretch')
    sent, got = {}, {}
    for a_, b_, n in res['stats']['links']:
        sent[a_] = sent.get(a_, 0) + int(n)
        got[b_] = got.get(b_, 0) + int(n)
    att = {}
    for k, n in (res.get('attack_links') or {}).items():
        a_, b_ = k.split('|')
        att[a_] = att.get(a_, 0) + int(n)
        att[b_] = att.get(b_, 0) + int(n)
    aps = {str(k).lower() for k in res['stats'].get('aps', {})}
    rows = [{'Device': n_['id'] if n_['id'] != netmap.BROADCAST else 'ff:ff:ff:ff:ff:ff (everyone)',
             'What it is': n_['role'], 'Frames sent': sent.get(n_['id'], 0), 'Frames received': got.get(n_['id'], 0),
             'Attack frames': att.get(n_['id'], 0)} for n_ in L['nodes'] if n_['id'] != netmap.OTHER]
    st.subheader("Devices on the map")
    html_table(pd.DataFrame(rows), styles={'Device': 'mono'})
    st.caption("Attack frames = attack-looking frames this address sent or received. ACK and CTS control frames "
               "name no sender, so they are not counted here.")
    if st.button("Open the summary report", type="primary"):
        go("Summary report", rec)


def render_wifi_summary(rec):
    """Wi-Fi Summary report: plain summary, when it happened, what was in the air, who sent it."""
    res = wifi_res(rec) or {}
    alerts, fixed = res.get('alerts', []), res.get('fixed', [])
    stt = res.get('stats', {})
    dur = stt.get('duration')
    lines = [f"WiGuard listened to {round(dur)} seconds of Wi-Fi ({int(res.get('frames', 0)):,} frames)."
             if dur else f"WiGuard read {int(res.get('frames', 0)):,} frames."]
    lines.append(f"It inspected {int(res.get('inspected', 0)):,} management and control frames; "
                 f"{int(res.get('data_encrypted', 0)):,} data frames were encrypted and not read.")
    for a in alerts:
        t = (f" between second {a['first']} and {a['last']}, up to {int(a['peak']):,} a second" if 'first' in a else '')
        lines.append(f"Address {a['sender']} sent {int(a['count']):,} {a['kind'].lower()} frames{t}: {a['what']}.")
    if fixed:
        n = sum(int(f['count']) for f in fixed)
        lines.append(f"{n:,} more frames were marked normal by your Talk-to-fix fixes.")
    if not alerts:
        lines.append("Nothing looked like an attack.")
    st.markdown(f"<div class='wg-lead'>{highlight(' '.join(lines))}</div>", unsafe_allow_html=True)
    st.write("")
    wifi_cards(res)
    st.write("")
    if wifi_needs_recheck(rec):
        st.stop()

    st.header("When it happened", divider="gray")
    wifi_timeline(res)
    st.caption("Grey = every management and control frame WiGuard inspected. Red = the frames that looked like an "
               "attack. A flood shows up as a red spike.")

    st.header("What was in the air", divider="gray")
    fk = res.get('flagged_by_kind', {})
    rows = [{'Frame kind': k, 'Frames': int(v), 'Attack-looking': int(fk.get(k, 0)),
             'What it is': WIFI_KIND_TEXT.get(k, '')} for k, v in stt.get('frame_types', {}).items()]
    html_table(pd.DataFrame(rows), styles={'Frame kind': 'strong'})

    st.header("Who sent the most", divider="gray")
    fs = res.get('flagged_by_sender', {})
    bad = {a['sender'] for a in alerts}
    kinds = stt.get('sender_kind', {})
    rows = [{'Sender': k, 'Frames': int(v), 'Attack-looking': int(fs.get(k, 0)),
             'Mostly sends': kinds.get(k, ''),
             'Note': 'attack frames used this address' if k in bad else ''}
            for k, v in stt.get('senders', {}).items() if k != '(no sender)'][:10]
    html_table(pd.DataFrame(rows), styles={'Sender': 'mono'},
               pills={'Note': {'attack frames used this address': RED}})
    st.caption("ACK and CTS control frames carry no sender address, so they are left out here. "
               "A sender address can be faked: deauthentication attacks usually pretend to be your router.")

    st.header("Attacks", divider="gray")
    if alerts:
        from wiguard import tasks
        explanations_watch(rec)
        written = db.explanations(rec)
        for a in alerts:
            st.markdown(f"<div class='wg-row' style='margin:4px 0'>{status_html('Attack')}<b>{html.escape(a['kind'])} "
                        f"flood</b>&nbsp;from <span class='wg-ip'>{html.escape(str(a['sender']))}</span>&nbsp;· "
                        f"{int(a['count']):,} frames · {html.escape(a['sure'])}</div>", unsafe_allow_html=True)
            b_ = written.get(tasks.wifi_title(a))
            if b_ and b_.get('text'):
                st.markdown(f"<div class='wg-text' style='margin:6px 0 4px'>{highlight(b_['text'])}</div>"
                            f"{ai_note(b_)}", unsafe_allow_html=True)
        if st.button("Open the alerts (why, what to do, Talk-to-fix)", type="primary"):
            go("Alerts", rec)
    else:
        st.markdown(status_line('Normal', "No Wi-Fi attack in this recording."), unsafe_allow_html=True)
    render_wifi_models()
    st.write("")
    st.info("Your Wi-Fi is encrypted, so the data frames can't be read without the Wi-Fi password. "
            "WiGuard inspects the management and control frames, where deauthentication, disassociation "
            "and association-flood attacks appear, and leaves encrypted data frames uninspected.")


# ================================================================== pages
if page == "Home":
    header(f"Place in use: <b>{html.escape(place or 'default model')}</b>")
    last = db.check(names[0]) if names else None
    if last:
        n_alerts = int(last['flagged'] or 0) + int(last['scans'] or 0)
        n_scan = int(last['scans'] or 0)
        bits = ([f"<span class='wg-bad'>{n_scan} {'scan' if n_scan == 1 else 'scans'} found</span>"] if n_scan else []) + \
               [f"{int(last['flagged'] or 0)} flagged", f"{int(last['fixed'] or 0)} marked normal by you"]
        st.markdown(f"<div class='wg-lead' style='--acc:{ACCENT['Summary report'][0]}'>Latest check: "
                    f"<b>{html.escape(last['name'])}</b> ({html.escape(last['checked_at'] or '')}). "
                    f"WiGuard checked {highlight(str(last['connections']) + ' connections')}: "
                    + ', '.join(bits) + ".</div>", unsafe_allow_html=True)
        if n_alerts and st.button("Open its alerts", type="primary"):
            go("Alerts", last['name'])
    elif names and db.wifi_check(names[0]):
        w = db.wifi_check(names[0]); res = w['result']; na = len(res.get('alerts', []))
        tail = (f"a <span class='wg-bad'>{html.escape(res['alerts'][0]['kind'].lower())} flood</span> was found"
                if na else "no Wi-Fi attack was found")
        st.markdown(f"<div class='wg-lead' style='--acc:{ACCENT['Summary report'][0]}'>Latest check: "
                    f"<b>{html.escape(w['name'])}</b> (Wi-Fi, {html.escape(w['checked_at'] or '')}). "
                    f"WiGuard read {highlight(f'{int(w['frames']):,} frames')} and {tail}.</div>",
                    unsafe_allow_html=True)
        if na and st.button("Open its alerts", type="primary"):
            go("Alerts", w['name'])
    st.write("")
    tiles = ["Check a recording", "Alerts", "Network map", "Summary report", "History", "My places", "Talk-to-fix",
             "My files"]
    for i in range(0, len(tiles), 3):
        cols = st.columns(3)
        for col, t in zip(cols, tiles[i:i + 3]):
            acc, bg = ACCENT[t]
            with col.container(border=True):
                st.markdown(f"<div class='wg-tile'><div class='ic' style='background:{bg}'>{icon(t)}</div>"
                            f"<div><div class='t'>{html.escape(t)}</div><div class='s'>{html.escape(BLURB[t])}"
                            f"</div></div></div>", unsafe_allow_html=True)
                if st.button("Open", key=f"tile_{safe(t)}", width='stretch'):
                    go(t)

elif page == "Check a recording":
    header("Drop a Wireshark recording. A wired capture (.pcap / .pcapng) is checked connection by "
           "connection; a Wi-Fi capture (.cap) is checked frame by frame for Wi-Fi attacks.")
    up = st.file_uploader("Recording", type=['pcap', 'pcapng', 'cap'], label_visibility="collapsed")
    existing = all_recordings()
    pick = st.selectbox("…or pick one already in WiGuard", ["—"] + [os.path.relpath(p, ROOT) for p in existing])
    if st.button("Check it", type="primary", disabled=not (up or pick != "—")):
        path = save_upload(up) if up else os.path.join(ROOT, pick)
        name = check_and_explain(path, f"Checking {os.path.basename(path)}…")
        if name:
            st.success("Done. Opening the alerts …")
            go("Alerts", name)

elif page == "Alerts":
    if rec is None:
        header()
        no_recording_yet()
    if wifi_res(rec) is not None:
        header(f"Wi-Fi recording <b>{html.escape(rec)}</b>", picker=True)
        render_wifi_alerts(rec)
        st.stop()
    header(f"Recording <b>{html.escape(rec)}</b>", picker=True)
    flows, scans, alerts = build_alerts(rec)
    writing = explanations_state(rec) == 'writing'
    explanations_watch(rec)
    totals(flows, alerts)
    st.write("")
    if not alerts:
        st.markdown(status_line('Normal', "Nothing flagged in this recording."), unsafe_allow_html=True)
        st.stop()
    key = f"pick_{rec}"
    st.session_state.setdefault(key, 0)
    left, right = st.columns([5, 6], gap="large")
    with left:
        st.subheader(f"Alert list ({len(alerts)})")
        box = st.container(height=980 if len(alerts) > 6 else 'content', border=False)
    with box:
        for i, a in enumerate(alerts):
            with st.container(border=True):
                extra = "<div class='wg-fixed'>Marked as a false alarm by you</div>" if a['fix'] else ''
                st.markdown(f"<div class='wg-row'>{status_html(a['status'])}<span class='sure'>"
                            f"{html.escape(a['sure'])}</span></div><b>{html.escape(a['title'])}</b><br>"
                            f"<span class='wg-mono'>{html.escape(a['flow'])}</span>{extra}", unsafe_allow_html=True)
                chosen_now = i == st.session_state[key]
                if st.button("Showing →" if chosen_now else "Why?",
                             key=f"why_{rec}_{i}", width='stretch', type="primary" if chosen_now else "secondary"):
                    st.session_state[key] = i
                    st.rerun()
    with right:
        a = alerts[min(st.session_state[key], len(alerts) - 1)]
        st.markdown(alert_card_html(a, wide=False, writing=writing), unsafe_allow_html=True)
        if a['scan'] and st.button("See this scan on the network map", type="primary"):
            go("Network map", rec)
        if a['fix']:
            if a['fix']['status'] == 'active' and st.button("Undo this fix"):
                from wiguard import fixes as FX
                FX.undo(a['fix']['id'], rec_place(rec))
                recheck(rec)
                st.rerun()
            st.stop()
        if a['figure']:
            with st.expander("See the alert card (the model's exact reasons, as a figure)"):
                st.image(a['figure'], width='stretch')

        # ---------------------------------------------------------- Talk-to-fix, right on the alert
        if a['row'] is not None:
            st.markdown("<div class='wg-sec-lbl' style='margin-top:18px'>Is this a false alarm?</div>",
                        unsafe_allow_html=True)
            words = st.text_area("Tell WiGuard why it is normal, in your own words", key=f"words_{rec}_{a['row']}",
                                 height=80,
                                 placeholder="224.0.0.251 port 5353 is just devices announcing themselves, it is normal here")
            fkey = f"fix_{rec}_{a['row']}"
            if st.button("Show me the fix", disabled=not words.strip()):
                from wiguard import tasks, fixes as FX
                b, model, feats, fl = tasks.ttf_load(rec)
                fl['attack_prob'] = FX.current(model, fl, feats, rec_place(rec))
                row = fl.loc[a['row']]
                with st.spinner("Understanding your words …"):
                    fix, how = FX.propose(row, model, fl[feats].loc[[a['row']]], words.strip())
                thr = settings.main().get('alert_threshold', 0.5)
                pv = FX.preview(model, fl, feats, fix, thr, rec_place(rec))
                with st.spinner("Safety check on the UNSW test days (attacks WiGuard never trained on) …"):
                    chk = tasks.ttf_safety(model, fix)
                st.session_state[fkey] = {'fix': fix, 'how': how, 'pv': {k: v for k, v in pv.items() if k != 'cleared_rows'},
                                          'chk': chk}
            if fkey in st.session_state:
                from wiguard import fixes as FX
                s = st.session_state[fkey]
                fix, pv, chk = s['fix'], s['pv'], s['chk']
                st.markdown(f"**The fix** ({s['how']})  \n"
                            f"Traffic it covers: **{FX.describe_scope(fix['scope'])}**  \n"
                            f"Reasons turned down for that traffic only: {', '.join(label_of(r) for r in fix['reasons'])}")
                st.markdown(f"**Preview on this recording:** flagged {pv['flagged_before']} → {pv['flagged_after']} "
                            f"({pv['cleared']} would no longer be flagged)")
                st.markdown(f"**Safety check:** attacks caught {chk['caught_before']:.1%} → {chk['caught_after']:.1%}"
                            + (f" · worst case, if an attacker hid inside exactly this traffic: {chk['worst_caught']:.1%}"
                               if chk['scoped'] else ''))
                if pv['cleared'] == 0:
                    st.warning("This fix would not clear any alert here. Try other words, e.g. name the port or the device.")
                elif not chk['passed']:
                    st.error(f"Refused: attack detection would drop by {chk['drop']:.1%}. Try a narrower fix "
                             "(name the exact address or port).")
                elif st.button("Save this fix", type="primary"):
                    fix['check'] = {k: chk[k] for k in ('caught_before', 'caught_after', 'false_alarms_before',
                                                        'false_alarms_after', 'worst_caught', 'scoped')}
                    fix['recording'] = rec
                    n = FX.add(fix, rec_place(rec))
                    del st.session_state[fkey]
                    st.success(f"Saved as fix #{n}.")
                    recheck(rec)
                    st.rerun()

elif page == "Network map":
    if rec is None:
        header()
        no_recording_yet()
    if wifi_res(rec) is not None:
        header(f"Wi-Fi recording <b>{html.escape(rec)}</b>", picker=True)
        render_wifi_map(rec)
        st.stop()
    c = db.check(rec) or {}
    header(f"Recording <b>{html.escape(rec)}</b>"
           + (f" &nbsp;·&nbsp; Place <b>{html.escape(c['place'])}</b>" if c.get('place') else ''), picker=True)
    flows, scans = db.connections(rec), db.scans(rec)
    if flows.empty:
        st.info("No connections in this recording.")
        st.stop()
    parts = []
    for _, s_ in scans.iterrows():
        parts.append(f"<span class='wg-bad'>{html.escape(str(s_['kind']).lower())}</span> from "
                     f"<span class='wg-ip'>{html.escape(str(s_['device']))}</span> (the red fan)")
    n_flag = int(flows['flagged'].astype(bool).sum())
    lead = (f"Every device in this recording and who it talked to. {highlight(str(len(flows)) + ' connections')}, "
            f"{n_flag} flagged" + (": " + ", ".join(parts) if parts else '') + ".")
    st.markdown(f"<div class='wg-lead'>{lead}</div>", unsafe_allow_html=True)
    st.write("")
    from wiguard import netmap
    with st.container(border=True):
        st.iframe(netmap.html(flows, scans, animate=ANIMATE), height='content')
        st.markdown("<div style='display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:#667085;padding:0 6px 4px'>"
                    "<span><b style='color:#C3CAD5'>━━</b> normal</span><span><b style='color:#DC6803'>━━</b> flagged</span>"
                    "<span><b style='color:#0F766E'>━━</b> marked normal by you</span>"
                    "<span><b style='color:#D92D20'>━━</b> scan</span>"
                    "<span>moving dots = traffic, from the device that started it</span></div>",
                    unsafe_allow_html=True)
    c1, c2 = st.columns([4, 1.4], vertical_alignment="center")
    c1.caption("Thicker line = more connections. The busiest device on your own network sits in the middle. "
               "Point at a device to see its full address.")
    pic = map_for(rec)
    if pic:
        c2.download_button("Download as picture", pic, file_name=f"network_map_{rec}.png", mime="image/png",
                           width='stretch')
    # who stood out: devices with flagged connections or scans
    f = flows.copy()
    f['device'] = f['src'].astype(str).str.rsplit(':', n=1).str[0]
    g = f.groupby('device').agg(Connections=('flagged', 'size'), Flagged=('flagged', 'sum')).reset_index()
    g['Flagged'] = g['Flagged'].astype(int)
    g['What'] = ''
    for _, s_ in scans.iterrows():
        g.loc[g['device'] == s_['device'], 'What'] = str(s_['kind']).title()
    g.loc[(g['What'] == '') & (g['Flagged'] > 0), 'What'] = 'Has flagged connections'
    g['_order'] = (g['What'] == 'Has flagged connections').astype(int)          # scanners first
    g = g[g['What'] != ''].sort_values(['_order', 'Flagged'], ascending=[True, False]).drop(columns='_order')
    if not g.empty:
        st.subheader("Devices that stood out")
        html_table(g.rename(columns={'device': 'Device'})[['Device', 'What', 'Connections', 'Flagged']],
                   pills={'What': {'Port Scan': RED, 'Network Sweep': RED, 'Has flagged connections': AMBER}},
                   styles={'Device': 'mono'})
    if st.button("Open the summary report", type="primary"):
        go("Summary report", rec)

elif page == "Summary report":
    if rec is None:
        header()
        no_recording_yet()
    if wifi_res(rec) is not None:
        w = db.wifi_check(rec) or {}
        header(f"Wi-Fi recording <b>{html.escape(rec)}</b>"
               + (f" &nbsp;·&nbsp; Place <b>{html.escape(w['place'])}</b>" if w.get('place') else '')
               + f" &nbsp;·&nbsp; Checked {html.escape(w.get('checked_at') or '')}", picker=True)
        render_wifi_summary(rec)
        st.stop()
    c = db.check(rec) or {}
    header(f"Recording <b>{html.escape(rec)}</b>"
           + (f" &nbsp;·&nbsp; Place <b>{html.escape(c['place'])}</b>" if c.get('place') else '')
           + f" &nbsp;·&nbsp; Checked {html.escape(c.get('checked_at') or '')}", picker=True)
    flows, scans, alerts = build_alerts(rec)
    writing = explanations_state(rec) == 'writing'
    explanations_watch(rec)
    n_flag = int(flows['flagged'].astype(bool).sum()) if not flows.empty else 0
    n_fix = sum(a['fix'] is not None for a in alerts)
    lines = [f"WiGuard checked {len(flows)} connections from this recording and flagged {n_flag}."]
    for _, s in scans.iterrows():
        lines.append(f"Device {s['device']} did a {str(s['kind']).lower()}: {s['what']}.")
    if n_fix:
        lines.append(f"{n_fix} more {'was' if n_fix == 1 else 'were'} marked as false "
                     f"{'alarm' if n_fix == 1 else 'alarms'} by you with Talk-to-fix.")
    if not n_flag and scans.empty:
        lines.append("Nothing looked like an attack.")
    st.markdown(f"<div class='wg-lead'>{highlight(' '.join(lines))}</div>", unsafe_allow_html=True)
    st.write("")
    totals(flows, alerts)

    live = [a for a in alerts if not a['fix']]
    explained = [a for a in live if a['plain']]
    rest = [a for a in live if not a['plain']]
    fixed = [a for a in alerts if a['fix']]

    st.header("Alerts", divider="gray")
    if not live:
        st.markdown(status_line('Normal', "Nothing flagged in this recording."), unsafe_allow_html=True)
    for n, a in enumerate(explained, 1):
        st.markdown(alert_card_html(a, number=n, wide=True, writing=writing), unsafe_allow_html=True)
        if a['figure']:
            with st.expander(f"Alert {n}: see the alert card figure"):
                st.image(a['figure'], width='stretch')
    if rest:
        st.subheader(f"Other flagged connections ({len(rest)})")
        rows = ''.join(f"<tr><td>{status_html(a['status'])}</td><td><b>{html.escape(a['title'])}</b><br>"
                       f"<span class='wg-mono'>{html.escape(a['flow'])}</span></td><td>{html.escape(a['sure'])}</td></tr>"
                       for a in rest[:40])
        st.markdown("<div class='wg-tbl-wrap'><table class='wg-tbl'><thead><tr><th style='width:20%'>Status</th>"
                    "<th>Connection</th><th style='width:16%'>How sure</th></tr></thead><tbody>" + rows +
                    "</tbody></table></div>", unsafe_allow_html=True)
        st.caption("Open these on the Alerts page to see their details." +
                   (f" Showing the first 40 of {len(rest)}." if len(rest) > 40 else ''))
    if fixed:
        st.subheader(f"Marked normal by you ({len(fixed)})")
        used = {a['fix']['id']: a['fix'] for a in fixed if a['fix']}
        for fx in used.values():
            st.markdown(f"<div class='wg-action'><span style='color:{TEAL};font-weight:700'>✓</span><div>"
                        f"<span class='wg-hl'>Fix #{fx['id']}</span> &nbsp;<span class='why'>made {html.escape(fx['created'])}"
                        f"{'' if fx['status'] == 'active' else ' · undone'}</span><div>You said: "
                        f"<i>“{html.escape(fx['words'])}”</i></div></div></div>", unsafe_allow_html=True)
        rows = ''.join(f"<tr><td>{status_html('Normal')}</td><td><b>{html.escape(a['title'])}</b><br>"
                       f"<span class='wg-mono'>{html.escape(a['flow'])}</span></td>"
                       f"<td>{html.escape(a['sure'])}</td>"
                       f"<td>{'Fix #' + str(a['fix']['id']) if a['fix'] else 'Talk-to-fix'}</td></tr>" for a in fixed)
        st.markdown("<div class='wg-tbl-wrap'><table class='wg-tbl'><thead><tr><th style='width:20%'>Status</th>"
                    "<th>Connection</th><th style='width:16%'>Before the fix</th><th style='width:14%'>Cleared by</th>"
                    "</tr></thead><tbody>" + rows + "</tbody></table></div>", unsafe_allow_html=True)

    overview = os.path.join(FIGURES, f'recording_{rec}.png')
    if os.path.exists(overview):
        st.header("The whole recording at a glance", divider="gray")
        st.image(overview, width='stretch')

    models = glass_box_sections()
    if models:
        st.header("How the models decide", divider="gray")
        model_sections(models)
    st.write("")
    st.download_button("Download the full results table (CSV)", flows.to_csv(index=False).encode('utf-8'),
                       file_name=f'recording_{rec}.csv')

elif page == "History":
    header("Every recording WiGuard has checked, kept in its database (wiguard.db)")
    wired, wifi = db.checks(), db.wifi_checks()
    if not wired and not wifi:
        no_recording_yet()
    for nm in [r['name'] for r in wired] + [w['name'] for w in wifi]:   # missing explanations: write them
        if explanations_state(nm) in ('waiting', 'none') and n_alerts_of(nm) > 0 \
                and not st.session_state.get(f"auto_{nm}"):
            st.session_state[f"auto_{nm}"] = True
            start_explanations(nm)
    AI = {'done': 'written', 'writing': 'being written', 'waiting': 'not written yet',
          'none': 'not written yet', 'off': 'switched off'}
    rows = []
    for r in wired:
        n_al = int(r['flagged'] or 0) + int(r['scans'] or 0)
        fx = int(r['fixed'] or 0)
        rows.append({'Checked': r['checked_at'], 'Recording': r['name'], 'Type': 'Wired',
                     'Place': r['place'] or '—', 'What was checked': f"{int(r['connections']):,} connections",
                     'Alerts': n_al, 'Cleared by your fixes': f"{fx:,} connections" if fx else '—',
                     'AI explanation': AI.get(explanations_state(r['name']), '') if n_al else 'not needed'})
    for w in wifi:
        res = w['result']
        fx = sum(int(f['count']) for f in res.get('fixed', []))
        rows.append({'Checked': w['checked_at'], 'Recording': w['name'], 'Type': 'Wi-Fi',
                     'Place': w['place'] or '—', 'What was checked': f"{int(w['frames']):,} frames",
                     'Alerts': len(res.get('alerts', [])), 'Cleared by your fixes': f"{fx:,} frames" if fx else '—',
                     'AI explanation': AI.get(explanations_state(w['name']), 'not written yet')
                     if res.get('alerts') else 'not needed'})
    rows.sort(key=lambda r: r['Checked'] or '', reverse=True)
    n_alerts = sum(r['Alerts'] for r in rows)
    cols = st.columns(4)
    cols[0].markdown(card("Recordings", len(rows), "checked"), unsafe_allow_html=True)
    cols[1].markdown(card("Wired", len(wired), "connection by connection"), unsafe_allow_html=True)
    cols[2].markdown(card("Wi-Fi", len(wifi), "frame by frame"), unsafe_allow_html=True)
    cols[3].markdown(card("Alerts", n_alerts, "still open, all recordings", RED if n_alerts else INK),
                     unsafe_allow_html=True)
    st.subheader("Recordings checked")
    html_table(pd.DataFrame(rows),
               pills={'Type': {'Wired': '#475467', 'Wi-Fi': '#0E7490'},
                      'AI explanation': {'written': TEAL, 'being written': '#6D28D9', 'not written yet': AMBER,
                                         'switched off': MUTED, 'not needed': MUTED}})
    st.caption("Alerts = what is still flagged. Cleared by your fixes = what your Talk-to-fix fixes marked normal. "
               "AI explanation = the plain-English write-up of the alerts (if the local AI fails, WiGuard writes it "
               "itself).")
    c1, c2 = st.columns([3, 1], vertical_alignment="bottom")
    choice = c1.selectbox("Open the report of", [r['Recording'] for r in rows])
    if c2.button("Open report", type="primary", width='stretch'):
        go("Summary report", choice)

    tests = db.tests()
    if tests:
        st.subheader("Learning and before/after tests")
        out = []
        for t in tests:
            res = t['result'] or []
            if t['kind'] == 'learn_my_network' and len(res) >= 2:
                what = (f"Attacks caught {float(res[0].get('attacks_caught', 0)):.1%} → "
                        f"{float(res[1].get('attacks_caught', 0)):.1%}")
            elif t['kind'] == 'before_after' and res:
                allr = res[0]
                what = (f"False alarms {allr.get('false_alarms_before')} → {allr.get('false_alarms_after')} "
                        f"of {allr.get('connections')}")
            else:
                what = ''
            out.append({'When': t['made_at'], 'Test': 'Learn my network' if t['kind'] == 'learn_my_network'
                        else 'Before/after', 'Place': t['place'], 'Recording': t['recording'], 'Result': what})
        html_table(pd.DataFrame(out))

elif page == "My places":
    from wiguard import tasks
    header(f"Place in use: <b>{html.escape(place or 'default model')}</b>")
    saved = [p['name'] for p in places.all_places()]
    if saved:
        rows = [{'Place': p['name'] + ('  (in use)' if p['name'] == place else ''),
                 'Learned on': p.get('learned_on', ''), 'Recordings': ', '.join(p.get('recordings', [])),
                 'Connections': p.get('connections', '')} for p in places.all_places()]
        html_table(pd.DataFrame(rows))
        c1, c2 = st.columns([3, 1])
        choice = c1.selectbox("Switch to", saved + ["Default model (no place)"], label_visibility="collapsed")
        if c2.button("Switch", width='stretch'):
            places.set_active(None if choice.startswith("Default") else choice)
            st.rerun()
    st.subheader("Learn a new place")
    st.write("Record 3-5 minutes of **normal** use at the place (no scans), then drop the recording here. "
             "WiGuard keeps everything it knows about attacks and learns what is normal there.")
    pname = st.text_input("Name of the place", placeholder="Cafeteria")
    ups = st.file_uploader("Normal recording(s)", type=['pcap', 'pcapng'], accept_multiple_files=True)
    if st.button("Learn this place", type="primary", disabled=not (pname.strip() and ups)):
        paths = [save_upload(u) for u in ups]
        clean = places.clean_name(pname)
        run_wiguard(f"Learning '{clean}'… (this retrains the model and takes several minutes)",
                    tasks.learn_my_network, paths, place=clean)
        st.rerun()
    st.subheader("Fair test of a place")
    st.write("Drop a **new** normal recording from the place in use: WiGuard compares false alarms before and after learning.")
    up = st.file_uploader("New recording", type=['pcap', 'pcapng'], key='ba')
    if st.button("Run the before/after test", disabled=not up):
        run_wiguard("Before/after test…", tasks.before_after_test, save_upload(up))
        img = os.path.join(FIGURES, 'live_test_before_after.png')
        if os.path.exists(img):
            st.image(img, width='stretch')

elif page == "Talk-to-fix":
    from wiguard import fixes as FX
    header(f"Fixes belong to the place in use: <b>{html.escape(place or 'default model')}</b>. "
           "To make a new fix, open an alert and tell WiGuard why it is normal.")
    items = FX.all_fixes()
    if not items:
        st.info("No fixes yet.")
    for x in reversed(items):
        with st.container(border=True):
            ok = x['status'] == 'active'
            st.markdown(f"<div class='wg-row'>{status_html('Normal') if ok else '<b>↩️ Undone</b>'}"
                        f"<b>Fix #{x['id']}</b><span class='sure'>made {html.escape(x['created'])}</span></div>",
                        unsafe_allow_html=True)
            st.markdown(f"You said: *\"{x['words']}\"*  \nTraffic: **{FX.describe_scope(x['scope'])}**")
            c = x.get('check') or {}
            if c:
                st.caption(f"Safety check: attacks caught {c['caught_before']:.1%} → {c['caught_after']:.1%}")
            if ok and st.button("Undo", key=f"undo_{x['id']}"):
                FX.undo(x['id'])
                if x.get('recording') and db.check(x['recording']):
                    recheck(x['recording'])
                st.rerun()
    wfx = db.wifi_fixes()
    if wfx:
        from wiguard import wireless_recording as wr
        st.subheader("Wi-Fi fixes")
        st.caption("Wi-Fi fixes work in every place, because the Wi-Fi model is the same everywhere.")
        for x in reversed(wfx):
            with st.container(border=True):
                ok = x['status'] == 'active'
                st.markdown(f"<div class='wg-row'>{status_html('Normal') if ok else '<b>↩️ Undone</b>'}"
                            f"<b>Wi-Fi fix #{x['id']}</b><span class='sure'>made {html.escape(x['created'])}</span></div>",
                            unsafe_allow_html=True)
                st.markdown(f"You said: *\"{x['words']}\"*  \nFrames: **{wr.describe_scope(x['scope'])}**")
                c = x.get('check') or {}
                if c.get('kind_before') is not None:
                    st.caption(f"Safety check: {x['scope']['kind'].lower()} attacks caught {c['kind_before']:.1%} → "
                               f"{c['kind_after']:.1%}")
                if ok and st.button("Undo", key=f"wundo_page_{x['id']}"):
                    wr.undo_fix(x['id'])
                    wifi_apply_fixes("Applying your Wi-Fi fixes again…")
                    st.rerun()

elif page == "My files":
    header("Recordings, results, figures and WiGuard's database")
    rows = []
    for p in all_recordings():
        rows.append({'Name': os.path.basename(p), 'Kind': 'Recording', 'Size (MB)': size_mb(p),
                     'Date': datetime.fromtimestamp(os.path.getmtime(p)).strftime('%Y-%m-%d %H:%M'),
                     'Folder': os.path.relpath(os.path.dirname(p), ROOT)})
    if os.path.exists(db.path()):
        rows.append({'Name': os.path.basename(db.path()), 'Kind': 'Database',
                     'Size (MB)': size_mb(db.path()),
                     'Date': datetime.fromtimestamp(os.path.getmtime(db.path())).strftime('%Y-%m-%d %H:%M'),
                     'Folder': '.'})
    for folder, kind in ((RESULTS, 'Result'), (FIGURES, 'Figure')):
        for p in glob.glob(os.path.join(folder, '*.*')):
            rows.append({'Name': os.path.basename(p), 'Kind': kind, 'Size (MB)': size_mb(p),
                         'Date': datetime.fromtimestamp(os.path.getmtime(p)).strftime('%Y-%m-%d %H:%M'),
                         'Folder': os.path.relpath(folder, ROOT)})
    df = pd.DataFrame(rows).sort_values('Date', ascending=False) if rows else pd.DataFrame()
    q = st.text_input("Search by name", placeholder="nmap")
    if q and not df.empty:
        df = df[df['Name'].str.contains(q, case=False, na=False)]
    html_table(df, max_height=560, pills={'Kind': {'Recording': '#1D4ED8', 'Result': TEAL, 'Figure': '#A21CAF',
                                                    'Database': '#B54708'}})
