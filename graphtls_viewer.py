"""Interactive HTML viewer for GraphTLS results (used by GraphTLS.py --html).

The page is one self-contained file: the data of each run is embedded as JSON,
and the graph is drawn as SVG by a small script. It works offline; with a
network connection it also loads the Outfit and Inter fonts.
"""

import html
import json

PAGE_START = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>"""

PAGE_MIDDLE = r"""</title>
<meta name="claude:search" content="Interactive viewer for one GraphTLS run on encrypted traffic. It shows the provenance graph of DNS, TLS and HTTP records with the highest-scoring communities shaded, a ranked list of communities, and why each one scored as it did. Switch between ranking modes, click a community to highlight it, and hover a vertex for details.">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Outfit:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#0f1722);--ink:light-dark(#18212c,#e8edf3);--mute:light-dark(#5d6874,#9aa6b2);--line:light-dark(#e3e6ea,#26313d);--panel:light-dark(#f6f7f8,#151f2b);--navy:#1f3a5f;--band:light-dark(#1f3a5f,#13253d);--brick:#b5473a;--gold:#c9b458;--goldd:#a8923a;--olive:#7f8f2f;--lblue:#5b7aa6;--grey:#7a7a7a;--edge:light-dark(#cfd3d8,#3a4653);--tls:light-dark(#7a7a7a,#8b96a1);--h1:light-dark(#dce9d5,#2b3a26);--h2:light-dark(#f3ece0,#3a3324);--h3:light-dark(#e4e7ec,#2a3442)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 Inter,system-ui,sans-serif;overflow-x:clip}
h1,h2,h3{font-family:Outfit,Inter,system-ui,sans-serif;margin:0;line-height:1.1}
button{font:inherit;color:inherit;cursor:pointer}
button:focus-visible{outline:2px solid var(--gold);outline-offset:2px}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<style>
header{background:var(--band);color:#fff;padding:22px max(16px,calc((100vw - 1240px)/2)) 18px}
header p{margin:4px 0 0;color:#c9d4e2;font-size:14px}
#finding{font-size:clamp(24px,3.4vw,38px);font-weight:600;margin-top:6px}
.figs{display:flex;flex-wrap:wrap;gap:10px 28px;margin-top:14px}
.figs div{font-size:13px;color:#c9d4e2}.figs b{display:block;font:600 24px Outfit,Inter,sans-serif;color:#fff}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}
.tabs button{background:transparent;border:1px solid #6e86a6;color:#fff;border-radius:999px;padding:8px 16px;min-height:40px}
.tabs button[aria-pressed=true]{background:#fff;color:var(--navy);border-color:#fff}
</style>
<header>
<p id="source"></p>
<h1 id="finding">GraphTLS run</h1>
<div class="figs" id="figs"></div>
<div class="tabs" id="tabs" role="group" aria-label="Ranking mode"></div>
</header>

<style>
main{display:grid;grid-template-columns:minmax(0,1.9fr) minmax(0,1fr);gap:20px;max-width:1240px;margin:0 auto;padding:18px 16px 40px}
@media(max-width:900px){main{grid-template-columns:minmax(0,1fr)}}
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:8px}
.bar .sp{flex:1}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.seg button,.zoom button{background:var(--bg);border:0;padding:8px 12px;min-height:40px}
.seg button[aria-pressed=true]{background:var(--navy);color:#fff}
.zoom{display:inline-flex;gap:4px}.zoom button{border:1px solid var(--line);border-radius:8px;min-width:40px}
#wrap{position:relative;border:1px solid var(--line);border-radius:10px;background:var(--bg);height:480px;overflow:hidden;touch-action:none}
#g{width:100%;height:100%;display:block;cursor:grab}
#g text{font:500 .34px Inter,system-ui,sans-serif;paint-order:stroke;stroke:var(--bg);stroke-width:.09px;stroke-linejoin:round;fill:var(--ink);pointer-events:none}
#g text.ctx{fill:var(--mute)}
#g text.badge{font:700 .42px Outfit,Inter,sans-serif}
#tip{position:absolute;pointer-events:none;background:var(--ink);color:var(--bg);font-size:13px;padding:6px 9px;border-radius:6px;max-width:280px;display:none;z-index:2}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:10px;font-size:13px;color:var(--mute)}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend svg{width:16px;height:16px;flex:none}
</style>
<main>
<section aria-label="Graph">
<div class="bar">
<div class="seg" role="group" aria-label="What to draw"><button id="vTop" aria-pressed="true">Top communities</button><button id="vAll" aria-pressed="false">All vertices</button></div>
<span class="sp"></span>
<div class="zoom"><button id="zIn" aria-label="Zoom in">+</button><button id="zOut" aria-label="Zoom out">&minus;</button><button id="zFit">Fit</button></div>
</div>
<div id="wrap"><svg id="g" role="img" aria-label="Provenance graph"></svg><div id="tip"></div></div>
<div class="legend" id="legend"></div>
</section>

<style>
aside h2{font-size:20px;margin-bottom:8px}
#list{display:flex;flex-direction:column;gap:4px;max-height:360px;overflow:auto;padding-right:2px}
#list button{display:grid;grid-template-columns:2.2em minmax(0,1fr) auto;align-items:center;gap:8px;text-align:left;background:var(--panel);border:1px solid transparent;border-radius:8px;padding:8px 10px;min-height:44px}
#list button[aria-pressed=true]{border-color:var(--navy);background:var(--bg)}
#list .r{font:600 14px Outfit,Inter,sans-serif;color:var(--mute)}
#list .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#list .s{font-variant-numeric:tabular-nums;font-weight:600}
#list .track{grid-column:2/4;height:5px;background:var(--line);border-radius:3px;overflow:hidden}
#list .track i{display:block;height:100%;background:#9fb0c6}
#list .esc .track i{background:var(--navy)}
#list .esc .s{color:var(--brick)}
.card{margin-top:16px;border-top:1px solid var(--line);padding-top:14px}
.card h3{font-size:18px;overflow-wrap:anywhere}
.eq{margin:8px 0 12px;font-size:14px;color:var(--mute)}.eq b{color:var(--ink);font-size:16px}
.row{display:grid;grid-template-columns:7.5em minmax(0,1fr) 3.4em;align-items:center;gap:8px;font-size:13px;margin:5px 0}
.row .t{height:8px;background:var(--line);border-radius:4px;overflow:hidden}.row .t i{display:block;height:100%}
.row span:last-child{text-align:right;font-variant-numeric:tabular-nums}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0}
.chips span{border:1px solid var(--navy);border-radius:999px;padding:3px 10px;font-size:13px}
.chips .on{background:var(--navy);color:#fff}
.chips .off{color:var(--mute);border-color:var(--line)}
.meta{font-size:13px;color:var(--mute)}
.mem{font-size:13px;margin:8px 0 0;padding-left:1.1em;max-height:180px;overflow:auto}
.mem li{overflow-wrap:anywhere}
</style>
<aside aria-label="Ranked communities">
<h2>Ranked communities</h2>
<div id="list"></div>
<div class="card" id="card"></div>
</aside>
</main>

<script type="application/json" id="data">"""

PAGE_END = r"""</script>
<script>
{
const RUNS = JSON.parse(document.getElementById('data').textContent);
const META = RUNS.meta; const runs = RUNS.runs;
const KIND = {dns:['DNS name','circle','var(--navy)'],cname:['CNAME','tri','var(--lblue)'],sni:['SNI','diamond','var(--gold)'],
  nosni:['TLS, no SNI','diamondo','var(--goldd)'],ip:['Address','square','var(--olive)'],http_req:['HTTP request','penta','var(--grey)'],
  uri:['URI','tridown','var(--grey)'],http_resp:['HTTP response','hexa','var(--grey)']};
const HULL = ['var(--h1)','var(--h2)','var(--h3)']; const BADGE = ['var(--olive)','var(--goldd)','var(--lblue)'];
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = (x, d = 2) => x == null ? '–' : (+x).toFixed(d);
const short = (s, n = 26) => s.length <= n ? s : s.slice(0, n/2 - 1) + '…' + s.slice(-(n/2 - 1));
let ri = 0, sel = 1, view = 'top', vb = null, full = null;

function label(n) {
  if (!n.value || n.kind === 'nosni') return '';
  if (n.kind === 'http_req') { const m = n.value.split(' ')[0]; return 'HTTP ' + (/^[A-Z]+$/.test(m) ? m : 'request'); }
  return short(n.value);
}
function shape(kind, x, y, r) {
  const [, s, c] = KIND[kind] || KIND.ip; const p = (k, a0) => Array.from({length: k}, (_, i) => {
    const a = a0 + i * 2 * Math.PI / k; return (x + r * 1.15 * Math.cos(a)).toFixed(3) + ',' + (y + r * 1.15 * Math.sin(a)).toFixed(3); }).join(' ');
  if (s === 'circle') return `<circle cx="${x}" cy="${y}" r="${r}" fill="${c}"/>`;
  if (s === 'square') return `<rect x="${x - r * .9}" y="${y - r * .9}" width="${r * 1.8}" height="${r * 1.8}" fill="${c}"/>`;
  if (s === 'diamond' || s === 'diamondo') return `<polygon points="${p(4, 0)}" fill="${s === 'diamondo' ? 'var(--bg)' : c}" stroke="${c}" stroke-width="${s === 'diamondo' ? .06 : 0}"/>`;
  if (s === 'tri') return `<polygon points="${p(3, -Math.PI / 2)}" fill="${c}"/>`;
  if (s === 'tridown') return `<polygon points="${p(3, Math.PI / 2)}" fill="${c}"/>`;
  if (s === 'penta') return `<polygon points="${p(5, -Math.PI / 2)}" fill="${c}"/>`;
  return `<polygon points="${p(6, 0)}" fill="${c}"/>`;
}
function hull(pts) {
  const P = [...new Map(pts.map(p => [p.join(), p])).values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  if (P.length < 3) return P;
  const cr = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
  const lo = [], up = [];
  for (const p of P) { while (lo.length > 1 && cr(lo.at(-2), lo.at(-1), p) <= 0) lo.pop(); lo.push(p); }
  for (const p of [...P].reverse()) { while (up.length > 1 && cr(up.at(-2), up.at(-1), p) <= 0) up.pop(); up.push(p); }
  return lo.slice(0, -1).concat(up.slice(0, -1));
}

function P(n) { return view === 'top' && n.tx != null ? [n.tx, n.ty, n.tlx, n.tly] : [n.x, n.y, n.lx, n.ly]; }
function visible(run) {
  const adj = new Map(run.nodes.map(n => [n.id, []]));
  run.edges.forEach(e => { adj.get(e.u).push(e.v); adj.get(e.v).push(e.u); });
  if (view === 'all') return new Set(run.nodes.map(n => n.id));
  return new Set(run.nodes.filter(n => n.tx != null).map(n => n.id));
}

function draw(refit) {
  const run = runs[ri], svg = $('g');
  const show = visible(run);
  const N = run.nodes.filter(n => show.has(n.id)).map(n => { const [x, y, lx, ly] = P(n); return {...n, x, y, lx, ly}; });
  const byPos = new Map(N.map(n => [n.id, n]));
  const E = run.edges.filter(e => show.has(e.u) && show.has(e.v));
  if (!N.length) { svg.innerHTML = ''; return; }
  // bounds include the labels (about .17 units a character at this font size)
  let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
  for (const n of N) {
    const w = label(n).length * .19, lx = n.x + n.lx * .42;
    const a = n.lx > .35 ? lx : n.lx < -.35 ? lx - w : lx - w / 2;
    x0 = Math.min(x0, n.x - .5, a); x1 = Math.max(x1, n.x + .5, a + w);
    y0 = Math.min(y0, n.y - 1.3); y1 = Math.max(y1, n.y + .9);
  }
  full = [x0 - .4, y0 - .3, x1 - x0 + .8, y1 - y0 + .6];
  if (refit || !vb) {
    vb = full.slice();
    const wrap = $('wrap'), h = wrap.clientWidth * full[3] / full[2];
    wrap.style.height = Math.round(Math.max(340, Math.min(innerHeight * .72, h))) + 'px';
  }
  svg.setAttribute('viewBox', vb.join(' '));
  const order = [...new Set([3, 2, 1, sel])].filter(r => r <= 3 || r === sel);
  let out = '';
  for (const r of order) {
    const pts = N.filter(n => n.rank === r).map(n => [n.x, n.y]); if (!pts.length) continue;
    const h = hull(pts), col = r <= 3 ? HULL[r - 1] : 'var(--h3)', w = r === sel ? 1.0 : .85;
    out += `<path d="M${h.map(p => p.join(',')).join('L')}Z" fill="${col}" stroke="${col}" stroke-width="${w}" stroke-linejoin="round" stroke-linecap="round" opacity="${r === sel ? 1 : .9}"/>`;
  }
  for (const e of E) {
    const a = byPos.get(e.u), b = byPos.get(e.v), inSel = a.rank === sel && b.rank === sel;
    const col = inSel ? 'var(--navy)' : (e.label.startsWith('TLS') ? 'var(--tls)' : 'var(--edge)');
    out += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${inSel ? .09 : (e.label.startsWith('TLS') ? .05 : .035)}" stroke-linecap="round"/>`;
  }
  for (const n of N) {
    const r = .17 + .03 * Math.sqrt(n.deg);
    if (n.ioc) out += `<circle cx="${n.x}" cy="${n.y}" r="${r * 1.75}" fill="none" stroke="var(--brick)" stroke-width=".07"/>`;
    out += `<g data-id="${esc(n.id)}" style="cursor:pointer">${shape(n.kind, n.x, n.y, r)}<circle cx="${n.x}" cy="${n.y}" r="${r * 1.8}" fill="transparent"/></g>`;
  }
  const named = N.length <= 30 ? N : N.filter(n => n.ioc || (n.rank && (n.rank <= 3 || n.rank === sel)));
  const sni = new Set(N.filter(n => n.kind === 'sni').map(n => n.value));
  for (const n of named) {
    if (n.kind === 'dns' && sni.has(n.value)) continue;
    const t = label(n); if (!t) continue;
    const inside = n.ioc || (n.rank && (n.rank <= 3 || n.rank === sel));
    const anc = n.lx > .35 ? 'start' : n.lx < -.35 ? 'end' : 'middle';
    const dy = n.ly > .35 ? .32 : n.ly < -.35 ? -.08 : .1;
    out += `<text x="${(n.x + n.lx * .42).toFixed(3)}" y="${(n.y + n.ly * .42 + dy).toFixed(3)}" text-anchor="${anc}" class="${inside ? '' : 'ctx'}">${esc(t)}</text>`;
  }
  for (const r of order) {
    const m = N.filter(n => n.rank === r); if (!m.length) continue;
    const x = m.reduce((s, n) => s + n.x, 0) / m.length, y = Math.min(...m.map(n => n.y)) - 1.0;
    out += `<text x="${x}" y="${y}" text-anchor="middle" class="badge" style="fill:${r <= 3 ? BADGE[r - 1] : 'var(--navy)'}">#${r}</text>`;
  }
  svg.innerHTML = out;
}

function header() {
  const run = runs[ri], c = run.communities, top = c[0];
  $('source').textContent = `${META.source} · epoch ${run.epoch} · ${run.mode} mode (weights ${run.weights.join(', ')})`;
  $('finding').textContent = top ? `#1 ${top.name} scores ${fmt(top.score, 1)}${top.escalated ? ', above the alert line' : ', below the alert line'}` : 'No communities';
  const esc_n = c.filter(x => x.escalated).length;
  const f = [['Vertices', run.nodes.length + run.isolated], ['Edges', run.edges.length], ['Communities', c.length], [`Above ${run.threshold}`, esc_n]];
  if (run.metrics) f.push(['Top-1 DR', fmt(run.metrics.DR)], ['Top-1 FPR', fmt(run.metrics.FPR)]);
  $('figs').innerHTML = f.map(([k, v]) => `<div><b>${esc(v)}</b>${esc(k)}</div>`).join('');
  $('tabs').innerHTML = runs.length > 1 ? runs.map((r, i) => `<button data-i="${i}" aria-pressed="${i === ri}">${esc(r.mode[0].toUpperCase() + r.mode.slice(1))}</button>`).join('') : '';
}

function list() {
  const c = runs[ri].communities.slice(0, 40), mx = Math.log10(Math.max(...c.map(x => x.score), 1) + 1);
  $('list').innerHTML = c.map(x => `<button data-r="${x.rank}" aria-pressed="${x.rank === sel}" class="${x.escalated ? 'esc' : ''}">
    <span class="r">#${x.rank}</span><span class="n">${esc(x.name)}</span><span class="s">${fmt(x.score, 1)}</span>
    <span class="track"><i style="width:${(100 * Math.log10(x.score + 1) / mx).toFixed(1)}%"></i></span></button>`).join('');
}

function card() {
  const run = runs[ri], x = run.communities.find(c => c.rank === sel); if (!x) { $('card').innerHTML = ''; return; }
  const [a, b, cw, d] = run.weights;
  const bars = [['IoC match', x.ioc, 100, 'var(--brick)', 1], ['Reputation risk', x.risk, 100, 'var(--brick)', 1],
    ['Rareness', x.rareness, 1, 'var(--gold)', 2], ['Novelty', x.novelty, 1, 'var(--olive)', 2]];
  const cov = [['fingerprint', 'Fingerprint'], ['novelty', 'Novelty'], ['intelligence', 'Intelligence']];
  $('card').innerHTML = `<h3>#${x.rank} ${esc(x.name)}</h3>
    <p class="eq"><b>${fmt(x.score, 1)}</b> = intelligence ${fmt(x.intelligence, 1)} × behavior ${fmt(x.behavior, 2)}<br>
    intelligence = max(1, ${a}·IoC + ${b}·risk), behavior = ${cw}·rareness + ${d}·novelty</p>
    ${bars.map(([k, v, m, col, dd]) => `<div class="row"><span>${k}</span><span class="t"><i style="width:${Math.min(100, 100 * v / m)}%;background:${col}"></i></span><span>${fmt(v, dd === 1 ? 0 : 2)}</span></div>`).join('')}
    <div class="chips">${cov.map(([k, t]) => `<span class="${x.covers[k] ? 'on' : 'off'}">${t} ${x.covers[k] ? 'covers' : 'fails'}</span>`).join('')}</div>
    <p class="meta">${x.vertices} ${x.vertices === 1 ? 'vertex' : 'vertices'} · ${x.edges} edges · ${x.tls} TLS connections · lowest FSS ClientHello ${fmt(x.fss_ch)}, ServerHello ${fmt(x.fss_sh)} · IoC matches ${x.matched} of ${x.queried} queried</p>
    <ul class="mem">${x.members.slice(0, 60).map(m => `<li>${esc(m)}</li>`).join('')}${x.members.length > 60 ? `<li>… ${x.members.length - 60} more</li>` : ''}</ul>`;
}

function legend() {
  const kinds = new Set(runs[ri].nodes.map(n => n.kind));
  const items = Object.entries(KIND).filter(([k]) => kinds.has(k)).map(([k, [t]]) => `<span><svg viewBox="-.5 -.5 1 1">${shape(k, 0, 0, .3)}</svg>${t}</span>`);
  items.push(`<span><svg viewBox="-.5 -.5 1 1"><circle r=".38" fill="none" stroke="var(--brick)" stroke-width=".1"/></svg>IoC listed</span>`);
  HULL.forEach((c, i) => items.push(`<span><svg viewBox="0 0 1 1"><rect width="1" height="1" rx=".25" fill="${c}"/></svg>Rank ${i + 1}</span>`));
  items.push(`<span><svg viewBox="0 0 1 1"><line x1="0" y1=".5" x2="1" y2=".5" stroke="var(--navy)" stroke-width=".16"/></svg>Edge in selected community</span>`);
  $('legend').innerHTML = items.join('');
}

function all(refit) { header(); list(); card(); legend(); draw(refit); }

$('tabs').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; ri = +b.dataset.i; sel = 1; all(true); });
function setView(v) { view = v; $('vTop').setAttribute('aria-pressed', String(v === 'top')); $('vAll').setAttribute('aria-pressed', String(v === 'all')); }
$('list').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; sel = +b.dataset.r;
  const inTop = runs[ri].nodes.some(n => n.rank === sel && n.tx != null); if (view === 'top' && !inTop) setView('all');
  list(); card(); draw(true); });
$('vTop').onclick = () => { setView('top'); draw(true); };
$('vAll').onclick = () => { setView('all'); draw(true); };
const zoom = (f, cx, cy) => { cx ??= vb[0] + vb[2] / 2; cy ??= vb[1] + vb[3] / 2; vb = [cx - (cx - vb[0]) * f, cy - (cy - vb[1]) * f, vb[2] * f, vb[3] * f]; $('g').setAttribute('viewBox', vb.join(' ')); };
$('zIn').onclick = () => zoom(.75); $('zOut').onclick = () => zoom(1.33); $('zFit').onclick = () => draw(true);
const svg = $('g'), tip = $('tip');
const toUser = e => { const r = svg.getBoundingClientRect(), s = Math.max(vb[2] / r.width, vb[3] / r.height);
  const ox = (r.width * s - vb[2]) / 2, oy = (r.height * s - vb[3]) / 2; return [vb[0] - ox + (e.clientX - r.left) * s, vb[1] - oy + (e.clientY - r.top) * s, s]; };
svg.addEventListener('wheel', e => { e.preventDefault(); const [x, y] = toUser(e); zoom(e.deltaY > 0 ? 1.12 : .89, x, y); }, {passive: false});
let drag = null;
svg.addEventListener('pointerdown', e => { if (e.target.closest('g[data-id]')) return; drag = [e.clientX, e.clientY, vb.slice()]; svg.setPointerCapture(e.pointerId); svg.style.cursor = 'grabbing'; });
svg.addEventListener('pointermove', e => {
  if (drag) { const [, , s] = toUser(e); vb = [drag[2][0] - (e.clientX - drag[0]) * s, drag[2][1] - (e.clientY - drag[1]) * s, vb[2], vb[3]]; svg.setAttribute('viewBox', vb.join(' ')); return; }
  const g = e.target.closest('g[data-id]'); if (!g) { tip.style.display = 'none'; return; }
  const n = runs[ri].nodes.find(x => x.id === g.dataset.id); const w = $('wrap').getBoundingClientRect();
  tip.innerHTML = `<b>${esc((KIND[n.kind] || ['Vertex'])[0])}</b><br>${esc(n.value || '(unreadable)')}<br>${n.rank ? 'community #' + n.rank : 'no community'} · degree ${n.deg}${n.ioc ? '<br>IoC listed' + (n.threat ? ' (' + esc(n.threat) + ')' : '') : ''}${n.risk ? '<br>reputation risk ' + fmt(n.risk, 0) : ''}`;
  tip.style.display = 'block'; tip.style.left = Math.min(e.clientX - w.left + 12, w.width - 290) + 'px'; tip.style.top = (e.clientY - w.top + 12) + 'px';
});
const end = () => { drag = null; svg.style.cursor = 'grab'; };
svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', end);
svg.addEventListener('pointerleave', () => { tip.style.display = 'none'; });
svg.addEventListener('click', e => { const g = e.target.closest('g[data-id]'); if (!g) return; const n = runs[ri].nodes.find(x => x.id === g.dataset.id); if (n && n.rank) { sel = n.rank; list(); card(); draw(false); } });
window.claude?.hot?.snapshot?.(() => ({ri, sel, view}));
const start = d => { if (d && runs[d.ri]) { ri = d.ri; sel = d.sel || 1; view = d.view || 'top'; } $('vAll').setAttribute('aria-pressed', String(view === 'all')); $('vTop').setAttribute('aria-pressed', String(view === 'top')); all(true); };
window.claude?.hot?.ready ? window.claude.hot.ready(start) : start(window.claude?.hot?.data ?? {});
}
</script>
</body>
</html>
"""


def write_viewer(runs, path, source="GraphTLS run", title="GraphTLS results"):
    """Write the interactive viewer. `runs` is a list of viewer_payload() dicts."""
    data = json.dumps({"meta": {"source": source}, "runs": runs}, default=str)
    data = data.replace("</", "<\\/")          # keep the JSON inside its <script> element
    page = PAGE_START + html.escape(title) + PAGE_MIDDLE + data + PAGE_END
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)
