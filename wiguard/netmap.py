"""'Who talked to whom' map of one checked recording.

Devices are dots, connections are lines (thicker = more connections). Grey = normal, orange = flagged,
teal = marked normal by you (Talk-to-fix), red fan = a port scan / sweep found by the device check.
The busiest device on your own network sits in the middle ('this computer').

    prepare(flows, scans)   the layout (devices, lines, scans) - used by both pictures below
    draw(...)               a still picture (PNG, for reports and the thesis)
    html(...)               the animated map for the dashboard: small dots travel along each line
                            from the device that started the connection to the one it talked to
"""
import io
import json
import math
import ipaddress

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

GREY, AMBER, RED, TEAL, INK, MUTED = '#C3CAD5', '#DC6803', '#D92D20', '#0F766E', '#1F2937', '#667085'
KNOWN = {'239.255.255.250': 'SSDP · devices announcing', '224.0.0.251': 'mDNS · devices announcing',
         'ff02::fb': 'mDNS (IPv6)', '255.255.255.255': 'broadcast', '8.8.8.8': 'Google DNS', '1.1.1.1': 'Cloudflare DNS'}
OTHER = 'other devices'


def host(addr):
    a = str(addr)
    return a.rsplit(':', 1)[0] if ':' in a else a


def short(h):
    if ':' in h and len(h) > 18:
        parts = h.split(':')
        return parts[0] + ':…:' + parts[-1]
    return h


def _unicast_private(h):
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private and not (ip.is_multicast or str(h).endswith('.255') or ip.is_link_local)
    except ValueError:
        return False


def role(h, me, router):
    if h == me:
        return 'this computer'
    if h == router:
        return 'router'
    if h in KNOWN:
        return KNOWN[h]
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_multicast:
            return 'group message'
        if str(h).endswith('.255'):
            return 'broadcast'
        if ip.is_private or ip.is_link_local:
            return 'local device'
        return 'internet'
    except ValueError:
        return ''


def prepare(flows, scans, max_nodes=14):
    """Positions of the devices (x from -1.75 to 1.75, y from -1.35 to 1.35) and the lines between them."""
    f = flows.copy()
    f['a'], f['b'] = f['src'].map(host), f['dst'].map(host)
    fixed = f['fixed_by'].fillna('').astype(str) != '' if 'fixed_by' in f else pd.Series(False, index=f.index)
    f['state'] = np.where(fixed, 'fixed', np.where(f['flagged'].astype(bool), 'flagged', 'normal'))
    scanners = {} if scans is None or scans.empty else {str(s['device']): s for _, s in scans.iterrows()}

    counts = pd.concat([f['a'], f['b']]).value_counts()
    me = next((h for h in counts.index if _unicast_private(h)), counts.index[0])
    gw = [h for h in counts.index if h != me and str(h).endswith('.1')]
    router = gw[0] if gw else None
    keep = list(counts.index[:max_nodes])
    for s in scanners:
        if s not in keep:
            keep.append(s)
    f['a2'] = f['a'].where(f['a'].isin(keep), OTHER)
    f['b2'] = f['b'].where(f['b'].isin(keep), OTHER)
    n_other = len(set(f['a']).union(f['b']) - set(keep))

    rank = {'normal': 0, 'fixed': 1, 'flagged': 2}
    pairs = {}
    for _, r in f.iterrows():
        u, v = r['a2'], r['b2']
        if u == v:
            continue
        k = tuple(sorted((u, v)))
        p = pairs.setdefault(k, {'n': 0, 'state': 'normal', 'fl': 0, 'fwd': 0, 'back': 0})
        p['n'] += 1
        p['fl'] += r['state'] == 'flagged'
        p['fwd' if (u, v) == k else 'back'] += 1         # fwd = k[0] started it, back = k[1] started it
        if rank[r['state']] > rank[p['state']]:
            p['state'] = r['state']

    def group(h):
        if h in scanners:
            return 0
        return {'router': 1, 'local device': 2, 'internet': 4}.get(role(h, me, router), 3)
    ring = sorted([h for h in keep if h != me], key=lambda h: (group(h), -counts.get(h, 0)))
    nodes = [me] + ring + ([OTHER] if n_other else [])
    pos = {me: (0.0, 0.0)}
    ring = nodes[1:]
    for i, h in enumerate(ring):
        ang = math.pi / 2 - 2 * math.pi * i / max(len(ring), 1)
        pos[h] = (math.cos(ang), math.sin(ang))

    scan_list = []
    for s, row in scanners.items():
        target = str(row.get('what', '')).split(' on ')[-1].strip() or me
        target = target if target in pos else me
        scan_list.append({'device': s, 'target': target, 'ports': int(row.get('targets', 0) or 0) or 50,
                          'kind': str(row.get('kind', 'PORT SCAN'))})

    out_nodes = []
    for h in nodes:
        out_nodes.append({'id': h, 'x': pos[h][0], 'y': pos[h][1],
                          'label': short(h) if h != OTHER else f'{n_other} other devices',
                          'role': 'SCANNER' if h in scanners else (role(h, me, router) if h != OTHER else ''),
                          'kind': 'scan' if h in scanners else ('me' if h == me else 'other')})
    order = sorted(pairs.items(), key=lambda kv: rank[kv[1]['state']])
    lines = [{'u': u, 'v': v, **p} for (u, v), p in order]
    return {'nodes': out_nodes, 'lines': lines, 'scans': scan_list, 'me': me, 'pos': pos}


def _label_t(pos, u, v, me):
    """Where along a line its number goes, kept away from the middle dot."""
    (x1, y1), (x2, y2) = pos[u], pos[v]
    t = 0.5 if me not in (u, v) else (0.62 if u == me else 0.38)
    for t_try in (t, 0.3, 0.7, 0.2, 0.8):
        if math.hypot(x1 + (x2 - x1) * t_try, y1 + (y2 - y1) * t_try) > 0.22:
            return t_try
    return t


def _line_label(p):
    return f"{p['fl']} of {p['n']} flagged" if p['state'] == 'flagged' and p['n'] > 1 else str(p['n'])


# ================================================================== still picture (PNG)
def draw(flows, scans, out_png=None, title=''):
    return draw_layout(prepare(flows, scans), out_png, title)


def draw_layout(L, out_png=None, title='', legend=None, unit='connections'):
    pos, me = L['pos'], L['me']
    legend = legend or [(GREY, 'normal'), (AMBER, 'flagged'), (TEAL, 'marked normal by you'), (RED, 'scan')]
    fig, ax = plt.subplots(figsize=(11, 8.2), dpi=130)
    fig.patch.set_facecolor('white')
    ax.set_xlim(-1.75, 1.75)
    ax.set_ylim(-1.35, 1.35)
    ax.set_aspect('equal')
    ax.axis('off')
    for p in L['lines']:
        u, v = p['u'], p['v']
        col = {'normal': GREY, 'fixed': TEAL, 'flagged': L.get('flag_colour', AMBER)}[p['state']]
        (x1, y1), (x2, y2) = pos[u], pos[v]
        ax.plot([x1, x2], [y1, y2], color=col, lw=0.8 + 2.2 * math.log10(1 + p['n']),
                alpha=.9 if p['state'] != 'normal' else .7, solid_capstyle='round', zorder=2)
        if p['n'] > 1:
            t = _label_t(pos, u, v, me)
            ax.text(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, p.get('label') or _line_label(p), fontsize=8,
                    color=RED if p['state'] == 'flagged' and p.get('label') else MUTED, ha='center',
                    va='center', bbox=dict(boxstyle='round,pad=0.2', fc='white', ec='none'), zorder=6)
    for s in L['scans']:
        (sx, sy), (tx, ty) = pos[s['device']], pos[s['target']]
        spokes = min(s['ports'], 70)
        base = math.atan2(sy - ty, sx - tx)
        for j in range(spokes):
            ang = base + (j / max(spokes - 1, 1) - .5) * math.radians(150)
            px, py = tx + .24 * math.cos(ang), ty + .24 * math.sin(ang)
            ax.plot([sx, px], [sy, py], color=RED, lw=.6, alpha=.45, zorder=4)
            ax.plot(px, py, 'o', ms=2.2, color=RED, zorder=5)
        ax.text((sx + tx) / 2, (sy + ty) / 2, f"{s['kind']}\n{s['ports']} ports in 60 s", fontsize=10,
                fontweight='bold', color=RED, ha='center', va='center', zorder=8,
                bbox=dict(boxstyle='round,pad=0.35', fc='#FEF3F2', ec=RED, lw=1))
    for n in L['nodes']:
        x, y = n['x'], n['y']
        is_scan, is_me = n['kind'] == 'scan', n['kind'] == 'me'
        ax.scatter([x], [y], s=900 if is_me else 420, c='#FEE4E2' if is_scan else ('#E6F6F3' if is_me else '#F2F4F7'),
                   edgecolors=RED if is_scan else (TEAL if is_me else '#98A2B3'),
                   linewidths=2 if (is_scan or is_me) else 1.2, zorder=7)
        dx = 0 if is_me else (0.13 if x >= 0 else -0.13)
        ha = 'center' if is_me else ('left' if x >= 0 else 'right')
        dy = -0.13 if is_me else 0
        ax.text(x + dx, y + dy + 0.03, n['label'], fontsize=9.5, fontweight='bold', color=RED if is_scan else INK,
                ha=ha, va='center', zorder=9)
        if n['role']:
            ax.text(x + dx, y + dy - 0.045, n['role'], fontsize=8.5, color=RED if is_scan else MUTED, ha=ha,
                    va='center', zorder=9)
    lx, ly = -1.72, -1.28
    for x0, (c, t) in zip([0, 0.5, 1.05, 2.0], legend):
        ax.plot([lx + x0, lx + x0 + 0.12], [ly, ly], color=c, lw=3, solid_capstyle='round')
        ax.text(lx + x0 + 0.15, ly, t, fontsize=9, color=MUTED, va='center')
    ax.text(1.72, ly, f'number on a line = {unit}', fontsize=8.5, color=MUTED, ha='right', va='center')
    if title:
        ax.set_title(title, fontsize=14, fontweight='bold', color=INK, loc='left', pad=10)
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format='png', facecolor='white')
    plt.close(fig)
    data = buf.getvalue()
    if out_png:
        with open(out_png, 'wb') as fh:
            fh.write(data)
    return data


# ================================================================== animated map (dashboard)
W, H = 1100, 760


def _xy(x, y):
    """Layout units -> picture pixels (y up -> y down)."""
    return round(W / 2 + x * 300, 1), round(H / 2 - y * 300, 1)


def html(flows, scans, animate=True, font="'IBM Plex Sans', 'Segoe UI', sans-serif"):
    """A self-contained page (SVG + a little JavaScript, no internet needed) with moving dots."""
    return html_layout(prepare(flows, scans), animate, font)


def html_layout(L, animate=True, font="'IBM Plex Sans', 'Segoe UI', sans-serif", unit='connection(s)'):
    pos, me = L['pos'], L['me']
    nodes = []
    for n in L['nodes']:
        x, y = _xy(n['x'], n['y'])
        nodes.append({**n, 'x': x, 'y': y})
    scan_pairs = {frozenset((s['device'], s['target'])) for s in L['scans']}
    lines = []
    for p in L['lines']:
        (x1, y1), (x2, y2) = _xy(*pos[p['u']]), _xy(*pos[p['v']])
        t0 = _label_t(pos, p['u'], p['v'], me)
        cands = [[round(x1 + (x2 - x1) * t, 1), round(y1 + (y2 - y1) * t, 1)]
                 for t in (t0, 0.5, 0.35, 0.65, 0.25, 0.75, 0.42, 0.58)]
        is_scan_line = frozenset((p['u'], p['v'])) in scan_pairs
        lines.append({'x1': x1, 'y1': y1, 'x2': x2, 'y2': y2, 'state': p['state'], 'n': p['n'],
                      'w': round(0.8 + 2.2 * math.log10(1 + p['n']), 2), 'fwd': p['fwd'], 'back': p['back'],
                      'label': (p.get('label') or (_line_label(p) if p['n'] > 1 else '')) if not is_scan_line else '',
                      'cands': cands,
                      'tip': p.get('tip') or f"{p['u']} - {p['v']}: {_line_label(p) if p['n'] > 1 else '1'} {unit}"})
    scans_out = []
    for s in L['scans']:
        (sx, sy), (tx, ty) = _xy(*pos[s['device']]), _xy(*pos[s['target']])
        base = math.atan2(sy - ty, sx - tx)
        spokes = min(s['ports'], 60)
        ports = []
        for j in range(spokes):
            ang = base + (j / max(spokes - 1, 1) - .5) * math.radians(150)
            ports.append([round(tx + 72 * math.cos(ang), 1), round(ty + 72 * math.sin(ang), 1)])
        scans_out.append({'sx': sx, 'sy': sy, 'ports': ports, 'n': s['ports'], 'kind': s['kind'],
                          'mx': round((sx + tx) / 2, 1), 'my': round((sy + ty) / 2, 1)})
    data = json.dumps({'nodes': nodes, 'lines': lines, 'scans': scans_out, 'animate': bool(animate),
                       'flag': L.get('flag_colour', AMBER)})
    return _PAGE.replace('__DATA__', data).replace('__FONT__', font).replace('__W__', str(W)).replace('__H__', str(H))


_PAGE = r"""<!DOCTYPE html><html><head><meta charset="utf-8">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;600&display=swap">
<style>
html,body{margin:0;background:#fff;font-family:__FONT__;overflow:hidden}
svg{width:100%;height:auto;display:block}
.lbl{font-size:18px;font-weight:600;fill:#1F2937}
.role{font-size:15px;fill:#667085}
.num{font-size:15px;fill:#475467}
.scan .lbl,.scan .role{fill:#D92D20}
.legend{display:flex;flex-wrap:wrap;gap:18px;font-size:13.5px;color:#667085;padding:6px 14px 12px}
.legend i{display:inline-block;width:22px;height:4px;border-radius:2px;vertical-align:middle;margin-right:6px}
</style></head><body>
<svg id="m" viewBox="0 0 __W__ __H__" role="img" aria-label="Who talked to whom"></svg>
<script>
const D=__DATA__, NS='http://www.w3.org/2000/svg', svg=document.getElementById('m');
const COL={normal:'#C3CAD5',fixed:'#0F766E',flagged:D.flag}, DOT={normal:'#98A2B3',fixed:'#0F766E',flagged:D.flag};
function el(t,a,p){const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);(p||svg).appendChild(e);return e}
const gLines=el('g',{}), gScan=el('g',{}), gDots=el('g',{}), gNum=el('g',{}), gNodes=el('g',{});
const boxes=[];
function hits(b){return boxes.some(o=>b.x<o.x+o.width+3&&b.x+b.width+3>o.x&&b.y<o.y+o.height+2&&b.y+b.height+2>o.y)}
D.lines.forEach(l=>{const ln=el('line',{x1:l.x1,y1:l.y1,x2:l.x2,y2:l.y2,stroke:COL[l.state],'stroke-width':l.w,
  'stroke-linecap':'round','stroke-opacity':l.state=='normal'?.75:.95},gLines); el('title',{},ln).textContent=l.tip;});
D.scans.forEach(s=>{s.ports.forEach(p=>{el('line',{x1:s.sx,y1:s.sy,x2:p[0],y2:p[1],stroke:'#D92D20','stroke-width':.7,'stroke-opacity':.35},gScan);
  el('circle',{cx:p[0],cy:p[1],r:2.2,fill:'#D92D20'},gScan)});
  const g=el('g',{},gNum), t1=el('text',{x:s.mx,y:s.my-3,'text-anchor':'middle','font-size':17,'font-weight':700,fill:'#D92D20'},g);
  t1.textContent=s.kind; const t2=el('text',{x:s.mx,y:s.my+18,'text-anchor':'middle','font-size':15,'font-weight':600,fill:'#D92D20'},g);
  t2.textContent=s.n+' ports in 60 s'; const b=g.getBBox();
  el('rect',{x:b.x-8,y:b.y-5,width:b.width+16,height:b.height+10,rx:6,fill:'#FEF3F2',stroke:'#D92D20'},g).after(t1,t2);
  boxes.push(g.getBBox());});
D.nodes.forEach(n=>{const g=el('g',{class:n.kind},gNodes); const me=n.kind=='me';
  el('circle',{cx:n.x,cy:n.y,r:me?20:13,fill:n.kind=='scan'?'#FEE4E2':(me?'#E6F6F3':'#F2F4F7'),
    stroke:n.kind=='scan'?'#D92D20':(me?'#0F766E':'#98A2B3'),'stroke-width':(me||n.kind=='scan')?2.2:1.3},g);
  const right=n.x>=__W__/2, dx=me?0:(right?24:-24), anchor=me?'middle':(right?'start':'end'), dy=me?42:0;
  const a=el('text',{x:n.x+dx,y:n.y+dy-1,'text-anchor':anchor,class:'lbl'},g); a.textContent=n.label;
  if(n.role){const r=el('text',{x:n.x+dx,y:n.y+dy+19,'text-anchor':anchor,class:'role'},g); r.textContent=n.role;}
  const tt=el('title',{},g); tt.textContent=n.id+(n.role?' - '+n.role:''); boxes.push(g.getBBox());});
// line numbers: strongest lines first, each in the first spot that is free
[...D.lines].sort((a,b)=>(b.state=='flagged')-(a.state=='flagged')||b.n-a.n).forEach(l=>{ if(!l.label) return;
  for(const [x,y] of l.cands){ const g=el('g',{},gNum), t=el('text',{x:x,y:y+4,'text-anchor':'middle',class:'num'},g);
    t.textContent=l.label; if(l.state=='flagged'){t.style.fill=D.flag;t.style.fontWeight=700;}
    const b=t.getBBox(), box={x:b.x-5,y:b.y-2,width:b.width+10,height:b.height+4};
    if(!hits(box)){ el('rect',{x:box.x,y:box.y,width:box.width,height:box.height,rx:4,fill:'#fff'},g).after(t); boxes.push(box); return; }
    g.remove(); }});
// moving dots: each line carries dots from the device that started its connections; more connections = more dots
const movers=[];
D.lines.forEach(l=>{[['fwd',l.x1,l.y1,l.x2,l.y2],['back',l.x2,l.y2,l.x1,l.y1]].forEach(([k,ax,ay,bx,by])=>{
  const c=l[k]; if(!c) return; const n=Math.min(l.state=='flagged'?8:4,Math.max(1,Math.round(Math.log2(1+c))));
  const len=Math.hypot(bx-ax,by-ay), dur=Math.max(1.6,len/170);
  for(let i=0;i<n;i++) movers.push({ax,ay,bx,by,dur,off:i/n,dot:el('circle',{r:l.state=='flagged'?4:3,
    fill:l.state=='flagged'?'#FFFFFF':DOT[l.state],stroke:l.state=='flagged'?D.flag:'none','stroke-width':2,opacity:0},gDots)});});});
// scans: the scanner knocks on the ports one after another, sweeping across the fan (not random)
D.scans.forEach(s=>{const k=Math.min(10,s.ports.length);
  for(let i=0;i<k;i++) movers.push({scan:s,off:i/k,dur:0.9,dot:el('circle',{r:3.6,fill:'#D92D20',opacity:0},gDots)});});
let t0=null;
function frame(ts){ if(t0===null)t0=ts; const t=(ts-t0)/1000;
  movers.forEach(m=>{ if(m.scan){ const s=m.scan;
      const step=Math.floor(t/m.dur)+Math.round(m.off*s.ports.length), p=s.ports[step%s.ports.length], f=(t/m.dur)%1;
      m.dot.setAttribute('cx',s.sx+(p[0]-s.sx)*f); m.dot.setAttribute('cy',s.sy+(p[1]-s.sy)*f);
      m.dot.setAttribute('opacity',f<.9?.9:0); return; }
    const f=((t/m.dur)+m.off)%1;
    m.dot.setAttribute('cx',m.ax+(m.bx-m.ax)*f); m.dot.setAttribute('cy',m.ay+(m.by-m.ay)*f);
    m.dot.setAttribute('opacity',f<.06?f/.06:(f>.94?(1-f)/.06:1)); });
  requestAnimationFrame(frame);}
const still=!D.animate || (window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches);
if(!still) requestAnimationFrame(frame);
</script></body></html>"""


# ================================================================== Wi-Fi map (802.11 frames)
BROADCAST = 'ff:ff:ff:ff:ff:ff'


def wifi_role(mac, home_ap, aps):
    m = str(mac).lower()
    if m == home_ap:
        return 'your router'
    if m == BROADCAST:
        return 'broadcast'
    if m in aps:
        return 'another Wi-Fi network'
    if m.startswith(('01:00:5e', '33:33', '01:80:c2')):
        return 'group message'
    try:
        if int(m.split(':')[0], 16) & 2:
            return 'phone / laptop'
    except ValueError:
        return ''
    return 'device'


def wifi_prepare(res, max_nodes=12):
    """Layout for one Wi-Fi recording: the router in the middle, the devices that sent or received
    frames around it. Lines = frames between two devices (thicker = more); red = attack frames,
    teal = frames your Talk-to-fix fixes marked normal."""
    st_ = res.get('stats', {})
    links = [(str(a).lower(), str(b).lower(), int(n)) for a, b, n in st_.get('links', [])]
    aps = {str(k).lower(): v for k, v in (st_.get('aps') or {}).items()}
    att = {k.lower(): v for k, v in (res.get('attack_links') or {}).items()}
    fix = {k.lower(): v for k, v in (res.get('fixed_links') or {}).items()}
    counts = {}
    for a, b, n in links:
        counts[a] = counts.get(a, 0) + n
        counts[b] = counts.get(b, 0) + n
    home = max(aps, key=aps.get) if aps else (max(counts, key=counts.get) if counts else '')
    attackers = {k.split('|')[0] for k in att} | {k.split('|')[1] for k in att}
    ranked = sorted(counts, key=lambda h: -counts[h])
    keep = [home] + [h for h in ranked if h != home][:max_nodes]
    for h in attackers:
        if h not in keep:
            keep.append(h)
    n_other = len(set(counts) - set(keep))

    pairs = {}
    for a, b, n in links:
        a2, b2 = (a if a in keep else OTHER), (b if b in keep else OTHER)
        if a2 == b2:
            continue
        k = tuple(sorted((a2, b2)))
        p = pairs.setdefault(k, {'n': 0, 'fl': 0, 'fx': 0, 'fwd': 0, 'back': 0})
        p['n'] += n
        p['fl'] += att.get(f"{a}|{b}", 0)
        p['fx'] += fix.get(f"{a}|{b}", 0)
        p['fwd' if (a2, b2) == k else 'back'] += n
    lines = []
    for (u, v), p in pairs.items():
        state = 'flagged' if p['fl'] else ('fixed' if p['fx'] else 'normal')
        label = (f"{p['fl']:,} attack frames" if p['fl'] else
                 (f"{p['fx']:,} marked normal" if p['fx'] else (f"{p['n']:,}" if p['n'] > 1 else '')))
        lines.append({'u': u, 'v': v, 'n': p['n'], 'state': state, 'fl': p['fl'], 'fwd': p['fwd'], 'back': p['back'],
                      'label': label, 'tip': f"{u} - {v}: {p['n']:,} frames" + (f", {p['fl']:,} attack frames" if p['fl'] else '')})
    rank = {'normal': 0, 'fixed': 1, 'flagged': 2}
    lines.sort(key=lambda l: rank[l['state']])

    group = {'broadcast': 0, 'group message': 1, 'phone / laptop': 2, 'device': 2,
             'another Wi-Fi network': 3}
    ring = sorted([h for h in keep if h != home], key=lambda h: (group.get(wifi_role(h, home, aps), 2), -counts.get(h, 0)))
    nodes = [home] + ring + ([OTHER] if n_other else [])
    pos = {home: (0.0, 0.0)}
    for i, h in enumerate(nodes[1:]):
        ang = math.pi / 2 - 2 * math.pi * i / max(len(nodes) - 1, 1)
        pos[h] = (math.cos(ang), math.sin(ang))
    out = []
    for h in nodes:
        out.append({'id': h, 'x': pos[h][0], 'y': pos[h][1],
                    'label': ('everyone' if h == BROADCAST else h) if h != OTHER else f'{n_other} other devices',
                    'role': wifi_role(h, home, aps) if h != OTHER else '',
                    'kind': 'me' if h == home else ('scan' if h in attackers and h != BROADCAST else 'other')})
    return {'nodes': out, 'lines': lines, 'scans': [], 'me': home, 'pos': pos, 'flag_colour': RED}


WIFI_LEGEND = [(GREY, 'frames'), (RED, 'attack frames'), (TEAL, 'marked normal by you'), (GREY, '')]


def wifi_html(res, animate=True):
    return html_layout(wifi_prepare(res), animate, unit='frames')


def wifi_draw(res, out_png=None, title=''):
    return draw_layout(wifi_prepare(res), out_png, title, legend=WIFI_LEGEND[:3] + [('#FFFFFF', '')], unit='frames')
