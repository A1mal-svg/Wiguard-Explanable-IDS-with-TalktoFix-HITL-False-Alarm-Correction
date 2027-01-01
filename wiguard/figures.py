"""Slide-ready figures. Rule: one figure = one message, and the title says the message."""
import os
import textwrap

import numpy as np
import pandas as pd

from . import settings

settings.import_or_install('matplotlib')
import matplotlib
matplotlib.use('Agg')                       # draw to files, no window needed
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

OUT = settings.path('figures')
RED, BLUE, GREEN, GREY = '#c8413a', '#2a78d6', '#2e8b57', '#8a8984'
INK, INK2, GRID, SURFACE, LIGHT = '#0b0b0b', '#52514e', '#e4e3df', '#fcfcfb', '#f1efe9'
plt.rcParams.update({
    'font.family': 'DejaVu Sans', 'font.size': 12,
    'axes.titlesize': 15, 'axes.titleweight': 'bold', 'axes.titlelocation': 'left',
    'axes.labelcolor': INK2, 'xtick.color': INK2, 'ytick.color': INK,
    'axes.edgecolor': GRID, 'axes.spines.top': False, 'axes.spines.right': False,
    'figure.facecolor': SURFACE, 'axes.facecolor': SURFACE, 'savefig.facecolor': SURFACE,
})


_LABELS = settings.feature_labels() or {}
_NAMES = _LABELS.get('features') or {}
_VALUES = _LABELS.get('value_names') or {}
EMPTY_BELOW = -998          # -999 = "this field is empty in the frame"


def label(feature, two_lines=False):
    """Technical name + plain English in brackets, e.g. 'psh_flag_ratio (share of packets with PSH flag)'."""
    if ' & ' in feature:
        parts = feature.split(' & ')
        plain = ' + '.join(_NAMES.get(p, p) for p in parts)
        return f"{feature}{chr(10) if two_lines else ' '}({plain}, together)"
    plain = _NAMES.get(feature)
    if not plain:
        return feature
    return f"{feature}{chr(10) if two_lines else ' '}({plain})"


def value_name(feature, v):
    if v <= EMPTY_BELOW:
        return 'empty'
    names = _VALUES.get(feature) or {}
    key = int(v) if float(v).is_integer() else v
    return str(names.get(key, f"{v:g}"))


def plain_rules(text):
    """Model rules with the plain meaning in brackets:
    'wlan.fc.protected <= 0.5 ?' -> 'wlan.fc.protected (is the frame encrypted?) <= 0.5 ?'
    and the empty-field filler: 'x <= -499 ?' -> 'x (...) <= -499 (= field is empty) ?'"""
    import re
    text = re.sub(r'(≤ -\d{3,}(?:\.\d+)?) \?', lambda m: f"{m.group(1)} (= field is empty) ?", text)
    if _NAMES:      # one pass, longest names first, so a replaced name is never replaced again
        pat = '|'.join(re.escape(n) for n in sorted(_NAMES, key=len, reverse=True))
        text = re.sub(rf'(?<![\w.])({pat})(?![\w.])', lambda m: f"{m.group(1)} ({_NAMES[m.group(1)]})", text)
    return text


def _save(fig, name):
    p = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    fig.savefig(p, dpi=200, bbox_inches='tight')
    plt.close(fig)
    print(f"   🖼️  figures/{name}")
    return p


def _headline(fig, title, subtitle=None):
    """Big title (the message) + a grey line under it, placed above the plot area."""
    h = fig.get_figheight()
    fig.text(0.01, 1 + (0.75 if subtitle else 0.4) / h, title, ha='left', va='bottom',
             fontsize=18, fontweight='bold', color=INK)
    if subtitle:
        fig.text(0.01, 1 + 0.3 / h, subtitle, ha='left', va='bottom', fontsize=11.5, color=INK2)


def _pct(rate):
    """98.6% -> '99%', but never shows 100% or 0% unless it really is."""
    if 0 < rate < 0.995 and round(rate * 100) in (0, 100) or (0.995 <= rate < 1) or (0 < rate < 0.005):
        return f"{rate:.1%}"
    return f"{rate:.0%}"


def _legend(ax, items):
    ax.legend(handles=[Patch(color=c, label=l) for l, c in items], loc='lower right',
              bbox_to_anchor=(1.0, 1.0), ncol=len(items), frameon=False)


def _strip_axes(ax, keep_bottom=True):
    for s in ('top', 'right', 'left'):
        ax.spines[s].set_visible(False)
    if not keep_bottom:
        ax.spines['bottom'].set_visible(False)


# ------------------------------------------------------------------ 1. report card
def report_card(per_type, branch, false_alarm_rate, name):
    """per_type: DataFrame with columns attack, total, caught (one row per attack type)."""
    d = per_type.sort_values('rate', ascending=True).reset_index(drop=True)
    good = int((d['rate'] >= 0.9).sum())
    fig, ax = plt.subplots(figsize=(11, 0.55 * len(d) + 1.8))
    y = np.arange(len(d))
    ax.barh(y, d['rate'] * 100, color=GREEN, height=0.62)
    ax.barh(y, (1 - d['rate']) * 100, left=d['rate'] * 100, color=RED, height=0.62, alpha=0.85)
    for yi, r in d.iterrows():
        ax.text(101.5, yi, f"{_pct(r['rate'])} caught  ({int(r['caught']):,} of {int(r['total']):,})",
                va='center', fontsize=11, color=INK)
    ax.set_yticks(y, d['attack'])
    ax.tick_params(axis='y', length=0)
    ax.set_xlim(0, 100)
    ax.set_xticks([0, 25, 50, 75, 100], ['0%', '25%', '50%', '75%', '100%'])
    _strip_axes(ax)
    _legend(ax, [('caught', GREEN), ('missed', RED)])
    _headline(fig, f"{branch.capitalize()}: {good} of {len(d)} attack types caught well (90%+)",
              f"Green = caught, red = missed, on test data the model never saw.  "
              f"False alarms on normal traffic: {false_alarm_rate:.1%}")
    return _save(fig, name)


# ------------------------------------------------------------------ 2. alert explanation card
def alert_card(terms, how, actions, info, name, max_terms=6):
    """terms: [(reason, contribution)], actions: SOAR strings, info: dict with title text."""
    top = sorted(terms, key=lambda kv: -abs(kv[1]))[:max_terms][::-1]
    fig = plt.figure(figsize=(14, 5.6))
    ax = fig.add_axes([0.20, 0.12, 0.36, 0.76])
    if top:
        vals = [v for _, v in top]
        ax.barh(range(len(top)), vals, color=[RED if v > 0 else BLUE for v in vals], height=0.6)
        ax.set_yticks(range(len(top)), [label(t, two_lines=True) for t, _ in top], fontsize=10)
        ax.axvline(0, color=INK2, linewidth=1)
        lim = max(abs(v) for v in vals) * 1.25
        ax.set_xlim(-lim, lim)
        ax.text(1.0, -0.13, "towards ATTACK →", ha='right', color=RED, fontsize=10.5, transform=ax.transAxes)
        ax.text(0.0, -0.13, "← towards NORMAL", ha='left', color=BLUE, fontsize=10.5, transform=ax.transAxes)
    ax.tick_params(axis='y', length=0)
    _strip_axes(ax)
    ax.set_xlabel(f"How much each reason pushed the decision  ({how})", fontsize=10, labelpad=24)
    ax.set_title("WHY: the model's reasons", fontsize=13, pad=10)

    bx = fig.add_axes([0.60, 0.12, 0.39, 0.76])
    bx.axis('off')
    bx.add_patch(plt.Rectangle((0, 0), 1, 1, transform=bx.transAxes, facecolor=LIGHT, edgecolor=GRID))
    bx.text(0.04, 0.93, "WHAT TO DO: SOAR response", fontsize=13, fontweight='bold', color=INK,
            transform=bx.transAxes, va='top')
    yy = 0.80
    for a in actions:
        sev, _, rest = a.partition('] ')
        msg, _, act = rest.partition('Action:')
        col = RED if 'CRITICAL' in sev else '#c77d1a'
        bx.text(0.04, yy, sev.strip('['), fontsize=10, fontweight='bold', color=col, transform=bx.transAxes,
                va='top')
        body = textwrap.fill(msg.strip(), 58) + "\n→ " + textwrap.fill(act.strip(), 56, subsequent_indent='   ')
        bx.text(0.04, yy - 0.06, body, fontsize=9.8, color=INK, transform=bx.transAxes, va='top')
        yy -= 0.08 + 0.055 * (body.count('\n') + 1)
    _headline(fig, info['title'], info.get('subtitle'))
    return _save(fig, name)


# ------------------------------------------------------------------ 3. model comparison
def model_comparison(results, branch, name):
    d = results.sort_values('balanced_acc').reset_index(drop=True)
    best_glass = d[d['type'] == 'glass-box'].sort_values('balanced_acc').tail(1)
    best_black = d[d['type'] == 'black-box'].sort_values('balanced_acc').tail(1)
    fig, ax = plt.subplots(figsize=(11, 0.6 * len(d) + 1.8))
    y = np.arange(len(d))
    colors = [GREEN if t == 'glass-box' else GREY for t in d['type']]
    ax.barh(y, d['balanced_acc'], color=colors, height=0.6)
    for yi, v in zip(y, d['balanced_acc']):
        ax.text(v + 0.005, yi, f"{v:.3f}", va='center', fontsize=12, color=INK, fontweight='bold')
    ax.set_yticks(y, d['model'])
    ax.tick_params(axis='y', length=0)
    lo = max(0.0, d['balanced_acc'].min() - 0.15)
    ax.set_xlim(lo, 1.0)
    ax.set_xlabel("Balanced accuracy on unseen test data (higher is better)")
    _strip_axes(ax)
    _legend(ax, [('glass-box (readable)', GREEN), ('black-box', GREY)])
    if len(best_glass) and len(best_black):
        g, b = best_glass.iloc[0], best_black.iloc[0]
        gap = g['balanced_acc'] - b['balanced_acc']
        msg = (f"Glass-box {g['model']} beats the best black-box" if gap >= 0
               else f"Glass-box {g['model']} is within {abs(gap):.3f} of the best black-box")
    else:
        msg = "Model comparison"
    _headline(fig, f"{branch.capitalize()}: {msg}", "Axis starts above zero to make the differences visible")
    return _save(fig, name)


# ------------------------------------------------------------------ 4. glass-box evidence
def ebm_curves(ebm, X_ref, name, branch, categorical=(), n=4):
    """EBM's learned rule for its most important single features (exact, from the model).
    Numbers -> a curve. Categories (e.g. frame type) -> one bar per category."""
    imp = pd.Series(ebm.term_importances(), index=ebm.term_names_)
    chosen = []
    for t in imp.sort_values(ascending=False).index:
        if ' & ' in t or t not in X_ref.columns:
            continue
        vals = X_ref[t][X_ref[t] > EMPTY_BELOW]
        if t in categorical and X_ref[t].nunique() > 1:
            chosen.append((t, 'cat'))
        elif t not in categorical and vals.nunique() > 2:
            chosen.append((t, 'num'))
        if len(chosen) == n:
            break
    if not chosen:
        return None
    base = X_ref.median()
    fig, axes = plt.subplots(1, len(chosen), figsize=(4.6 * len(chosen), 4.4), squeeze=False)
    for ax, (feat, kind) in zip(axes[0], chosen):
        j = ebm.term_names_.index(feat)
        if kind == 'cat':
            counts = X_ref[feat].value_counts().head(8)
            values = sorted(counts.index)
            X = pd.DataFrame([base.values] * len(values), columns=X_ref.columns)
            X[feat] = values
            c = ebm.eval_terms(X)[:, j]
            ax.bar([value_name(feat, v) for v in values], c, color=[RED if v > 0 else BLUE for v in c], width=0.6)
            ax.axhline(0, color=INK2, linewidth=1)
            ax.tick_params(axis='x', rotation=30 if len(values) > 3 else 0, labelsize=10)
            ax.set_xlabel("category", fontsize=10)
        else:
            col = X_ref[feat]
            col = col[col > EMPTY_BELOW]
            lo, hi = col.quantile(0.01), col.quantile(0.99)
            log_x = lo > 0 and hi / max(lo, 1e-9) > 1000
            grid = np.geomspace(lo, hi, 250) if log_x else np.linspace(lo, hi, 250)
            X = pd.DataFrame([base.values] * len(grid), columns=X_ref.columns)
            X[feat] = grid
            c = ebm.eval_terms(X)[:, j]
            ax.axhline(0, color=INK2, linewidth=1)
            ax.plot(grid, c, color=INK, linewidth=2.2)
            ax.fill_between(grid, 0, c, where=c > 0, color=RED, alpha=0.25, linewidth=0, step='mid')
            ax.fill_between(grid, 0, c, where=c < 0, color=BLUE, alpha=0.25, linewidth=0, step='mid')
            if log_x:
                ax.set_xscale('log')
            ax.set_xlabel("value", fontsize=10)
        ax.set_title(feat + '\n(' + textwrap.shorten(_NAMES.get(feat, ''), 38) + ')' if _NAMES.get(feat) else feat, fontsize=11.5)
        ax.grid(axis='y', color=GRID, linewidth=0.7)
        ax.set_axisbelow(True)
    axes[0][0].set_ylabel("red = towards ATTACK\nblue = towards NORMAL", fontsize=10)
    _headline(fig, f"{branch.capitalize()} EBM: you can read exactly what it learned",
              "Each panel is the model's own rule for one feature - nothing is hidden (a black-box cannot show this)")
    return _save(fig, name)


def figs_rules(figs, name, branch):
    """The WHOLE FIGS model, written out."""
    import re
    lines = []
    for ln in plain_rules(str(figs).strip()).splitlines():      # keep the sample counts lined up
        m = re.match(r'^(.*?\S)\s{2,}([\d,]+(?: samples)?)$', ln)
        lines.append((m.group(1), m.group(2)) if m else (ln, ''))
    width = max(len(a) for a, b in lines if b) if any(b for _, b in lines) else 0
    lines = [f"{a:<{width}}   {b}" if b else a for a, b in lines]
    text = "\n".join(lines)
    if len(lines) > 45:
        lines = lines[:45] + [f"... ({len(text.splitlines()) - 45} more lines)"]
    fig = plt.figure(figsize=(max(13, 0.085 * max(len(l) for l in lines)), 0.22 * len(lines) + 1.6))
    fig.text(0.01, 0.98, "\n".join(lines), family='DejaVu Sans Mono', fontsize=9.5, va='top', color=INK)
    _headline(fig, f"{branch.capitalize()} FIGS: this is the WHOLE model",
              "Every rule it uses is printed here - a person can check each decision by hand. "
              "Each answer adds + (towards ATTACK) or - (towards NORMAL)")
    return _save(fig, name)


def ebm_vs_shap(ebm_terms, shap_terms, name, branch, n=6):
    e = dict(ebm_terms)
    s = dict(shap_terms)
    feats = [t for t, _ in sorted(ebm_terms, key=lambda kv: -abs(kv[1])) if ' & ' not in t and t in s][:n][::-1]
    if not feats:
        return None
    fig, axes = plt.subplots(1, 2, figsize=(13, 0.55 * len(feats) + 2.2), sharey=True)
    for ax, src, title in ((axes[0], e, "EBM - glass-box, exact"),
                           (axes[1], s, "SHAP on XGBoost - black-box, estimated")):
        vals = [src[f] for f in feats]
        ax.barh(range(len(feats)), vals, color=[RED if v > 0 else BLUE for v in vals], height=0.6)
        ax.axvline(0, color=INK2, linewidth=1)
        ax.set_title(title, fontsize=13)
        _strip_axes(ax)
        ax.tick_params(axis='y', length=0)
    axes[0].set_yticks(range(len(feats)), [label(f, two_lines=True) for f in feats], fontsize=10)
    same = sum(np.sign(e[f]) == np.sign(s[f]) for f in feats)
    _headline(fig, f"{branch.capitalize()}: both explanations agree on {same} of {len(feats)} reasons",
              "Same alert explained two ways. Red = towards ATTACK, blue = towards NORMAL")
    return _save(fig, name)


# ------------------------------------------------------------------ 5. recordings
def recording_summary(flows, name, recording):
    g = flows.groupby('kind').agg(total=('flagged', 'size'), flagged=('flagged', 'sum')).sort_values('total')
    fig, ax = plt.subplots(figsize=(11, 0.6 * len(g) + 2))
    y = np.arange(len(g))
    ok = g['total'] - g['flagged']
    ax.barh(y, ok, color=GREEN, height=0.6)
    ax.barh(y, g['flagged'], left=ok, color=RED, height=0.6)
    for yi, (k, r) in enumerate(g.iterrows()):
        ax.text(r['total'] * 1.01 + 0.5, yi, f"{int(r['flagged'])} of {int(r['total'])} flagged",
                va='center', fontsize=11, color=INK)
    ax.set_yticks(y, g.index)
    ax.tick_params(axis='y', length=0)
    ax.set_xlim(0, g['total'].max() * 1.35)
    ax.set_xlabel("Number of connections")
    _strip_axes(ax)
    _legend(ax, [('judged normal', GREEN), ('flagged as ATTACK', RED)])
    n, f = int(g['total'].sum()), int(g['flagged'].sum())
    _headline(fig, f"Recording '{recording}': {f} of {n} connections flagged ({f / max(n, 1):.0%})",
              "If this recording is only normal browsing, every red bar is a false alarm")
    return _save(fig, name)


def before_after(before, after, n_flows, unsw, name):
    fig, axes = plt.subplots(1, 2 if unsw is not None else 1, figsize=(12 if unsw is not None else 6.5, 5.2))
    axes = np.atleast_1d(axes)

    def panel(ax, values, title, subtitle, colors):
        bars = ax.bar(["Before\n(trained on 2015 lab only)", "After\n(learned my network)"],
                      values, color=colors, width=0.55)
        for b, v in zip(bars, values):
            ax.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.0f}%", ha='center',
                    fontsize=26, fontweight='bold', color=INK)
        ax.set_ylim(0, 112)
        ax.set_title(title, fontsize=15, pad=26)
        ax.text(0, 1.03, subtitle, transform=ax.transAxes, fontsize=10.5, color=INK2)
        ax.set_yticks([])
        _strip_axes(ax)

    panel(axes[0], [before * 100, after * 100], "False alarms on real browsing ↓",
          f"{n_flows} normal connections recorded on our own Wi-Fi - lower is better", [RED, GREEN])
    if unsw is not None:
        panel(axes[1], [unsw[0] * 100, unsw[1] * 100], "Attacks still caught ↑",
              "UNSW-NB15 attacks from unseen days - higher is better", [GREY, GREEN])
    fig.suptitle(f"Tested on live data: false alarms fell from {before:.0%} to {after:.0%}",
                 fontsize=19, fontweight='bold', color=INK, x=0.02, ha='left', y=1.04)
    return _save(fig, name)
