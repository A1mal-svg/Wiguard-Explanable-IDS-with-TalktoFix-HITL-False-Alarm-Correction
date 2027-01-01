"""Explanation figures for the report and the viva:
   figures/datasets/  - tables of attacks and features, attack counts, how the data was split
   figures/models/    - how each model works (drawn), glass-box or black-box, scores side by side
Everything written here comes from the settings files, so a new dataset or model gets its own
figures automatically once its settings file has descriptions."""
import os
import re
import textwrap

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Patch

from . import settings
from . import figures as F
from .figures import RED, BLUE, GREEN, GREY, INK, INK2, GRID, SURFACE, LIGHT

HEADER = '#2f3e46'


# ================================================================== table drawing
def table_figure(columns, rows, widths, title, subtitle, name, col_colors=None, font=10.5):
    """Draws a table as a picture. widths = characters per column (text is wrapped to fit)."""
    wrapped = [[textwrap.wrap(str(c), w) or [''] for c, w in zip(r, widths)] for r in rows]
    head = [textwrap.wrap(c, w) or [''] for c, w in zip(columns, widths)]
    line_h = 0.19 * font / 10.5
    row_h = [max(len(c) for c in r) * line_h + 0.16 for r in wrapped]
    head_h = max(len(c) for c in head) * line_h + 0.2
    char_w = 0.083 * font / 10.5
    col_w = [w * char_w + 0.25 for w in widths]
    W, H = sum(col_w), head_h + sum(row_h)
    fig = plt.figure(figsize=(W + 0.2, H + 0.2))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(-0.1, W + 0.1)
    ax.set_ylim(H + 0.1, -0.1)
    ax.axis('off')
    x0 = np.concatenate([[0], np.cumsum(col_w)])
    ax.add_patch(plt.Rectangle((0, 0), W, head_h, facecolor=HEADER, edgecolor='none'))
    for j, c in enumerate(head):
        ax.text(x0[j] + 0.12, 0.1, "\n".join(c), va='top', ha='left', fontsize=font, color='white',
                fontweight='bold', linespacing=1.25)
    y = head_h
    for i, (r, h) in enumerate(zip(wrapped, row_h)):
        ax.add_patch(plt.Rectangle((0, y), W, h, facecolor=LIGHT if i % 2 else SURFACE, edgecolor='none'))
        for j, c in enumerate(r):
            color = (col_colors or {}).get((i, j), INK)
            weight = 'bold' if j == 0 else 'normal'
            ax.text(x0[j] + 0.12, y + 0.08, "\n".join(c), va='top', ha='left', fontsize=font, color=color,
                    fontweight=weight, linespacing=1.25, family='DejaVu Sans')
        y += h
    ax.plot([0, W], [H, H], color=GRID, linewidth=1)
    F._headline(fig, title, subtitle)
    return F._save(fig, name)


def _num(x):
    return f"{int(x):,}"


# ================================================================== datasets
def dataset_figures(cfg, data):
    d = cfg['_id']
    folder = 'datasets'
    branch = cfg['branch']
    print(f"\n📊 Dataset: {cfg['name']}")

    # ---- 1. attacks table
    desc = cfg.get('attacks') or {}
    test_counts = pd.Series(data.type_test).value_counts()
    caught = {}
    p = os.path.join(settings.path('results'), f'check_{branch}_per_attack.csv')
    if os.path.exists(p):
        caught = pd.read_csv(p).set_index('attack')['rate'].to_dict()
    names = sorted([a for a in test_counts.index if a != 'Normal'], key=lambda a: -test_counts[a])
    rows, colors = [], {}
    for i, a in enumerate(names):
        info = desc.get(a, {})
        rate = caught.get(a)
        rows.append([a, info.get('stands_for', '-'), info.get('plain', '(no description yet - add it in the dataset settings file)'),
                     info.get('type', '-'), _num(test_counts[a]), F._pct(rate) if rate is not None else '-'])
        if rate is not None:
            colors[(i, 5)] = GREEN if rate >= 0.9 else ('#c77d1a' if rate >= 0.5 else RED)
    table_figure(['Attack name', 'Stands for', 'What it is, in plain English', 'Type',
                  'Rows in test data', 'Caught by final model'],
                 rows, [16, 22, 52, 20, 10, 10],
                 f"{cfg['name']}: the {len(names)} attack types",
                 "What each attack is, how many test examples there are, and how many WiGuard caught"
                 + ("" if caught else "  (run menu option 1 to fill in the last column)"),
                 f"{folder}/{d}_attacks_table.png", colors)

    # ---- 2. features used
    labels = settings.feature_labels() or {}
    plain, meaning = labels.get('features') or {}, labels.get('meaning') or {}
    used = list(data.features)
    rows = [[f, plain.get(f, '-'), meaning.get(f, '-')] for f in used]
    table_figure(['Feature (technical name)', 'Plain English', 'What it measures'], rows, [30, 30, 62],
                 f"{cfg['name']}: the {len(used)} features WiGuard learns from",
                 "Technical name as in the data, its plain-English name, and what it measures",
                 f"{folder}/{d}_features_used.png")

    # ---- 3. features NOT used, and why
    rows = []
    for g in cfg.get('not_used') or []:
        for c in g['columns']:
            rows.append([c, plain.get(c, '-'), g['reason']])
    nu = cfg.get('never_use') or []
    if isinstance(nu, dict):
        nu = [{'reason': k, 'columns': v} for k, v in nu.items()]
    listed = set()
    for g in nu:
        for c in g['columns']:
            rows.append([c, plain.get(c, '-'), g['reason']])
            listed.add(c)
    for c in cfg.get('columns', []):
        if c not in used and c not in listed:
            rows.append([c, plain.get(c, '-'),
                         "No information: the same value in every frame, or missing in some recordings"])
    if rows and all(r[1] == '-' for r in rows):          # names are already plain -> drop that column
        rows = [[r[0], r[2]] for r in rows]
        cols, widths = ['Left out', 'Why it is NOT used'], [36, 70]
    else:
        cols, widths = ['Left out (technical name)', 'Plain English', 'Why it is NOT used'], [30, 30, 62]
    if rows:
        table_figure(cols, rows, widths,
                     f"{cfg['name']}: what we deliberately left out, and why",
                     "Leaving these out makes the results honest: the model must learn the attack, not the lab",
                     f"{folder}/{d}_features_not_used.png")

    # ---- 4. how many of each (train vs test)
    tr = pd.Series(data.type_train).value_counts() if data.type_train is not None else None
    order = ['Normal'] + names
    fig, ax = plt.subplots(figsize=(11, 0.5 * len(order) + 1.8))
    y = np.arange(len(order))[::-1]
    te_vals = [test_counts.get(a, 0) for a in order]
    if tr is not None:
        tr_vals = [tr.get(a, 0) for a in order]
        ax.barh(y + 0.2, tr_vals, height=0.38, color=BLUE)
        ax.barh(y - 0.2, te_vals, height=0.38, color=GREY)
        for yi, v in zip(y, tr_vals):
            ax.text(v * 1.08 + 1, yi + 0.2, _num(v), va='center', fontsize=9.5, color=INK)
        F._legend(ax, [('training data', BLUE), ('test data', GREY)])
    else:
        ax.barh(y, te_vals, height=0.6, color=GREY)
    for yi, v in zip(y, te_vals):
        ax.text(v * 1.08 + 1, yi - (0.2 if tr is not None else 0), _num(v), va='center', fontsize=9.5, color=INK)
    ax.set_xscale('log')
    ax.set_yticks(y, order)
    ax.tick_params(axis='y', length=0)
    for s in ('top', 'right', 'left'):
        ax.spines[s].set_visible(False)
    ax.set_xlabel("Number of rows (log scale: each step = 10x more)")
    totals = {a: test_counts.get(a, 0) + (tr.get(a, 0) if tr is not None else 0) for a in names}
    rare = min(totals, key=totals.get) if totals else ''
    common = max(totals, key=totals.get) if totals else ''
    F._headline(fig, f"{cfg['name']}: some attacks are common, some are rare",
                f"Most common attack: {common}  ·  rarest: {rare} (train + test together). Rare attacks are harder to learn.")
    F._save(fig, f"{folder}/{d}_attack_counts.png")

    # ---- 5. how the data was split (honest test)
    split = cfg.get('split', 'random')
    texts = {
        'first_day_vs_later_days': ("TRAIN: first day of recording", "TEST: all later days",
                                    "The model is tested on days it never saw - like a real network tomorrow."),
        'by_capture_file': ("TRAIN: first 70% of each attack's recordings", "TEST: last 30% of the recordings",
                            "Whole recordings are kept apart, so the test frames come from captures it never saw."),
        'time': ("TRAIN: earliest 70%", "TEST: latest 30%", "Tested on later traffic it never saw."),
        'by_group': ("TRAIN: 70% of the groups", "TEST: the other 30%", "Whole groups are kept apart."),
        'random': ("TRAIN: random 70%", "TEST: random 30%", "Least honest: similar rows can end up on both sides."),
    }
    a, b, why = texts.get(split, texts['random'])
    fig = plt.figure(figsize=(12, 3.2))
    ax = fig.add_axes([0.01, 0.02, 0.98, 0.96])
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 3.2)
    ax.axis('off')
    for x, w, title, n, col in ((0.2, 5.2, a, len(data.X_train), BLUE), (6.6, 5.2, b, len(data.X_test), GREY)):
        ax.add_patch(FancyBboxPatch((x, 0.9), w, 1.7, boxstyle="round,pad=0.02,rounding_size=0.15",
                                    facecolor=col + '22', edgecolor=col, linewidth=2))
        ax.text(x + w / 2, 2.05, title, ha='center', va='center', fontsize=12.5, fontweight='bold', color=INK)
        ax.text(x + w / 2, 1.4, f"{_num(n)} rows", ha='center', va='center', fontsize=12, color=INK2)
    ax.annotate('', xy=(6.5, 1.75), xytext=(5.5, 1.75), arrowprops=dict(arrowstyle='->', color=INK, lw=2))
    ax.text(6.0, 2.0, "never\nmixed", ha='center', fontsize=9.5, color=RED, fontweight='bold')
    ax.text(0.2, 0.4, why, fontsize=11.5, color=INK2)
    F._headline(fig, f"{cfg['name']}: how we kept the test honest", None)
    F._save(fig, f"{folder}/{d}_honest_split.png")


# ================================================================== models
def _box(ax, x, y, w, h, text, color=GREY, fs=9):
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                                facecolor=color + '22', edgecolor=color, linewidth=1.6))
    ax.text(x, y, text, ha='center', va='center', fontsize=fs, color=INK)


def _arrow(ax, x1, y1, x2, y2, color=INK2):
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle='->', color=color, lw=1.4))


def _mini_tree(ax, cx, cy, s=1.0, color=GREEN, q="?"):
    _box(ax, cx, cy, 1.1 * s, 0.55 * s, q, color, 8 * s)
    for dx, lab in ((-0.7, 'yes'), (0.7, 'no')):
        _arrow(ax, cx, cy - 0.28 * s, cx + dx * s, cy - 0.95 * s)
        ax.add_patch(plt.Circle((cx + dx * s, cy - 1.15 * s), 0.2 * s, color=color, alpha=0.6))
        ax.text(cx + dx * 0.55 * s - 0.05 * np.sign(dx), cy - 0.55 * s, lab, fontsize=7 * s, color=INK2,
                ha='center')


def draw_model(ax, kind, color):
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis('off')
    if kind == 'tree':
        _box(ax, 5, 5.2, 3.6, 0.7, "Packets per second > 500 ?", color, 9.5)
        for x, q in ((2.6, "PSH share < 0.4 ?"), (7.4, "Packet size = 0 ?")):
            _arrow(ax, 5, 4.85, x, 4.0)
            _box(ax, x, 3.6, 3.2, 0.7, q, color, 9.5)
            for dx, verdict, c in ((-1.1, "ATTACK", RED), (1.1, "NORMAL", BLUE)):
                _arrow(ax, x, 3.25, x + dx, 2.3)
                _box(ax, x + dx, 1.9, 1.8, 0.65, verdict, c, 9)
        ax.text(5, 0.6, "Follow the yes/no answers from the top to a verdict", ha='center', fontsize=10, color=INK2)
    elif kind == 'figs':
        for i, x in enumerate((1.6, 5.0, 8.4)):
            _mini_tree(ax, x, 4.6, 1.2, color, f"Q{i + 1}?")
            if i < 2:
                ax.text(x + 1.7, 3.7, "+", fontsize=26, ha='center', va='center', color=INK)
        _arrow(ax, 5, 2.6, 5, 1.8)
        _box(ax, 5, 1.3, 5.2, 0.8, "score = tree 1 + tree 2 + tree 3", color, 10)
        ax.text(5, 0.3, "A few tiny trees, added together - small enough to read", ha='center', fontsize=10, color=INK2)
    elif kind == 'ebm':
        xs = np.linspace(0, 1, 50)
        curves = [np.where(xs < 0.4, 1, -1) * 0.8, np.tanh((xs - 0.5) * 6) * 0.8, np.sin(xs * 6) * 0.6]
        names = ["PSH share", "packet rate", "packet size"]
        for i, (x0, c, n) in enumerate(zip((0.5, 3.8, 7.1), curves, names)):
            sub = ax.inset_axes([x0 / 10, 0.45, 0.24, 0.42])
            sub.plot(xs, c, color=INK, lw=2)
            sub.fill_between(xs, 0, c, where=c > 0, color=RED, alpha=0.3)
            sub.fill_between(xs, 0, c, where=c < 0, color=BLUE, alpha=0.3)
            sub.axhline(0, color=INK2, lw=0.8)
            sub.set_xticks([])
            sub.set_yticks([])
            sub.set_title(n, fontsize=9)
            if i < 2:
                ax.text(x0 + 2.95, 3.9, "+", fontsize=26, ha='center', va='center', color=INK)
        _box(ax, 5, 1.6, 6.2, 0.8, "score = curve 1 + curve 2 + curve 3 + ...", color, 10)
        ax.text(5, 0.5, "One readable curve per feature; red = towards ATTACK, blue = towards NORMAL",
                ha='center', fontsize=9.5, color=INK2)
    elif kind == 'forest':
        for i, x in enumerate(np.linspace(1.0, 9.0, 6)):
            _mini_tree(ax, x, 4.8, 0.8, color, "?")
            _arrow(ax, x, 3.7, 5, 2.4)
        _box(ax, 5, 1.9, 3.6, 0.8, "majority vote", color, 10.5)
        ax.text(5, 0.7, "Many different trees vote (we used 100) - too many to read as one set of rules",
                ha='center', fontsize=9.5, color=INK2)
    elif kind == 'boosting':
        for i, x in enumerate((1.2, 3.7, 6.2)):
            _mini_tree(ax, x, 4.6, 0.9, color, f"T{i + 1}")
            _arrow(ax, x + 0.8, 4.6, x + 1.7, 4.6, RED)
            ax.text(x + 1.25, 4.8, "fix\nmistakes", fontsize=7, color=RED, ha='center')
        ax.text(8.7, 4.5, "... 100s more", fontsize=13, ha='center', color=INK)
        _box(ax, 5, 2.2, 5.6, 0.8, "score = sum of hundreds of trees", color, 10)
        ax.text(5, 0.9, "Each new tree corrects the previous ones - accurate, but impossible to read",
                ha='center', fontsize=9.5, color=INK2)
    else:
        ax.text(5, 3, "(no drawing for this model)", ha='center', fontsize=11, color=INK2)


def _scores():
    """balanced accuracy per model name, for wired and wireless (menu results, or Step 10 as fallback)."""
    out = {}

    def key(n):
        k = re.sub(r'\(.*?\)', '', str(n)).lower()
        k = re.sub(r'[^a-z0-9]', '', k)
        return 'decisiontree' if k.startswith('decisiontree') else k

    for branch in ('wired', 'wireless'):
        p = os.path.join(settings.path('results'), f'train_{branch}.csv')
        if not os.path.exists(p) and branch == 'wired':
            p = settings.path('results_glassbox_vs_blackbox.csv')
        if os.path.exists(p):
            for _, r in pd.read_csv(p).iterrows():
                out.setdefault(key(r['model']), {})[branch] = float(r['balanced_acc'])
    return out, key


def model_figures():
    print("\n🧠 Models")
    scores, key = _scores()
    specs = [m for m in settings.models() if m.get('use')]
    for m in specs:
        glass = m.get('type') == 'glass-box'
        color = GREEN if glass else GREY
        fig = plt.figure(figsize=(14, 5.2))
        ax = fig.add_axes([0.0, 0.05, 0.52, 0.85])
        draw_model(ax, m.get('drawing'), color)
        tx = fig.add_axes([0.55, 0.05, 0.44, 0.85])
        tx.axis('off')
        tx.add_patch(plt.Rectangle((0, 0), 1, 1, transform=tx.transAxes, facecolor=LIGHT, edgecolor=GRID))
        badge = "GLASS-BOX  (readable)" if glass else "BLACK-BOX  (not readable)"
        tx.text(0.05, 0.92, badge, fontsize=13, fontweight='bold', color=color if glass else INK2,
                transform=tx.transAxes, va='top')
        tx.text(0.05, 0.80, "How it works", fontsize=11.5, fontweight='bold', color=INK, transform=tx.transAxes, va='top')
        tx.text(0.05, 0.73, textwrap.fill(m.get('how_it_works', '-'), 55), fontsize=10.5, color=INK,
                transform=tx.transAxes, va='top')
        tx.text(0.05, 0.50, "Glass-box or black-box?", fontsize=11.5, fontweight='bold', color=INK,
                transform=tx.transAxes, va='top')
        tx.text(0.05, 0.43, textwrap.fill(m.get('why', '-'), 55), fontsize=10.5, color=INK,
                transform=tx.transAxes, va='top')
        sc = scores.get(key(m['name']), {})
        line = "   ".join(f"{b}: {v:.3f}" for b, v in sc.items()) or "run menu options 5 / 6 to add scores"
        tx.text(0.05, 0.18, "Balanced accuracy (unseen test data)", fontsize=11.5, fontweight='bold', color=INK,
                transform=tx.transAxes, va='top')
        tx.text(0.05, 0.10, line, fontsize=11, color=INK, transform=tx.transAxes, va='top')
        F._headline(fig, f"{m['name']}: how it works", f"{m.get('library', '')}.{m.get('class', '')}")
        F._save(fig, f"models/model_{re.sub(r'[^a-z0-9]+', '_', m['name'].lower()).strip('_')}.png")

    # scores side by side
    rows = [(m['name'], m.get('type'), scores.get(key(m['name']), {})) for m in specs]
    rows = [r for r in rows if r[2]]
    if not rows:
        print("   ⚠️ No scores yet - run menu options 5 and 6, then this option again.")
        return
    fig, ax = plt.subplots(figsize=(12, 0.75 * len(rows) + 2))
    y = np.arange(len(rows))[::-1]
    for yi, (n, t, sc) in zip(y, rows):
        for off, b, alpha in ((0.18, 'wired', 1.0), (-0.18, 'wireless', 0.55)):
            if b in sc:
                c = GREEN if t == 'glass-box' else GREY
                ax.barh(yi + off, sc[b], height=0.34, color=c, alpha=alpha)
                ax.text(sc[b] + 0.004, yi + off, f"{b} {sc[b]:.3f}", va='center', fontsize=10, color=INK)
    ax.set_yticks(y, [f"{n}\n({t})" for n, t, _ in rows])
    ax.tick_params(axis='y', length=0)
    lo = min(v for _, _, sc in rows for v in sc.values())
    ax.set_xlim(max(0, lo - 0.1), 1.02)
    for s in ('top', 'right', 'left'):
        ax.spines[s].set_visible(False)
    ax.set_xlabel("Balanced accuracy on unseen test data (higher is better; axis does not start at 0)")
    F._legend(ax, [('glass-box', GREEN), ('black-box', GREY)])
    F._headline(fig, "All models side by side: the readable EBM keeps up with the black-boxes",
                "Dark bar = wired, light bar = wireless")
    F._save(fig, "models/models_scores_side_by_side.png")
