"""The dashboard's leaf-spine view and network-coding panel, executed for real.

The page has no build step, so a syntax error blanks every panel. These run the
page's own script under quickjs (tests/dashboard_js.py uses node, which not
every machine has) against a minimal DOM stub, feed it the controller's real
topology_graph() for a leaf-spine config, and check what the panels render.
"""

import json
import re

import pytest
import yaml

quickjs = pytest.importorskip('quickjs')

from tests.dashboard_js import script_source  # noqa: E402

_STUB = r'''
function __mk(id){ return {id:id, style:{}, innerHTML:'', textContent:'', children:[], attrs:{},
  classList:{add:function(){},remove:function(){},toggle:function(){}},
  setAttribute:function(k,v){this.attrs[k]=v;}, getAttribute:function(k){return this.attrs[k];},
  append:function(){for(var i=0;i<arguments.length;i++)this.children.push(arguments[i]);},
  appendChild:function(c){this.children.push(c);return c;}, prepend:function(){}, remove:function(){},
  querySelector:function(sel){ var m=/^(\w+)((?:\[[^\]]+\])*)/.exec(sel.split(',')[0].trim()); if(!m) return null;
    var conds=[]; m[2].replace(/\[([\w-]+)="([^"]*)"\]/g,function(_,k,v){conds.push([k,v]);});
    var st=this.children.slice(); while(st.length){ var c=st.shift(); if(!c||typeof c!=='object') continue;
      if(c.id===m[1] && conds.every(function(kv){return String(c.attrs[kv[0]])===kv[1];})) return c;
      st=st.concat(c.children);} return null; },
  querySelectorAll:function(){return [];}, addEventListener:function(){},
  getContext:function(){return null;},
  getBoundingClientRect:function(){return {left:0,top:0,width:100,height:100};} }; }
var __els = {};
var document = { getElementById:function(id){ return __els[id] || (__els[id]=__mk(id)); },
  createElementNS:function(ns,t){return __mk(t);}, createElement:function(t){return __mk(t);},
  querySelector:function(){return null;}, querySelectorAll:function(){return [];},
  addEventListener:function(){}, body:__mk('body') };
var window = this; window.addEventListener = function(){};
function URLSearchParams(){ this.get=function(){return null;}; this.has=function(){return false;}; }
var location = {search:'', href:'', pathname:'/'};
var localStorage = {getItem:function(){return null;}, setItem:function(){}};
function setTimeout(){ return 1; } function clearTimeout(){} function setInterval(){ return 1; }
function requestAnimationFrame(){ return 1; }
function fetch(){ return new Promise(function(){}); }
function EventSource(){ this.addEventListener=function(){}; }
var performance = {now:function(){return 0;}};
'''


def _graph(cfg):
    from controller.trust_balancer import TrustBalancerApp

    class _W:
        w1_trust, w2_cpu, w3_latency = 0.5, 0.3, 0.2

    class _S:
        edge_weights = _W()
        isolation_threshold, anomaly_gate = 0.3, 0.5
        anomaly_rail_enforced = True
        selection_strategy, d_choices, epsilon = 'p2c', 2, 0.05

    class _Bare:
        topology_graph = TrustBalancerApp.topology_graph

    b = _Bare()
    b.cfg, b._link_params, b.state = cfg, {}, _S()
    b.vip_ip, b.vip_port = '10.0.99.1', 9000
    return b.topology_graph()


def _page(graph):
    ctx = quickjs.Context()
    ctx.eval(_STUB)
    ctx.eval(script_source())
    ctx.eval('resetForTopology(' + json.dumps(graph) + ', 0);')
    return ctx


def _smoke(spines=3):
    cfg = yaml.safe_load(open('config/params_leafspine_smoke.yaml'))
    cfg['topology']['num_spines'] = spines
    return cfg


def test_tree_graph_has_no_fabric_or_coding_and_panels_stay_hidden():
    cfg = yaml.safe_load(open('config/params_trust_demo.yaml'))
    g = _graph(cfg)
    assert 'te' not in g and 'coding' not in g
    assert all('port_a' not in lk for lk in g['links'])
    ctx = _page(g)
    assert ctx.eval("document.getElementById('tePanel').style.display") == 'none'
    assert ctx.eval("document.getElementById('ncPanel').style.display") == 'none'
    assert json.loads(ctx.eval('JSON.stringify(S.pos.s0)')) == {'x': 560, 'y': 290}


def test_leafspine_layout_puts_spines_above_leaves_above_devices():
    ctx = _page(_graph(_smoke()))
    pos = json.loads(ctx.eval('JSON.stringify(S.pos)'))
    spines, leaves = ['s0', 's5', 's6'], ['s1', 's2', 's3', 's4']
    assert {pos[s]['y'] for s in spines} == {70}
    assert {pos[s]['y'] for s in leaves} == {250}
    assert all(pos[f'iot{j}']['y'] > pos['srv1']['y'] > pos['s1']['y'] for j in range(1, 13))
    xs = [pos[s]['x'] for s in leaves]
    assert xs == sorted(xs) and len(set(xs)) == 4


def test_fabric_link_load_comes_from_the_spine_port_counters():
    g = _graph(_smoke())
    link = next(lk for lk in g['links'] if lk['a'] == 's0' and lk['b'] == 's2')
    ctx = _page(g)
    ctx.eval("handle({type:'port_stats', ts:1, dpid:1, ports:[{port:%d, total_bps:3e6}]});"
             % link['port_a'])
    ctx.eval('renderFabricLoad();')
    label = ctx.eval("gLinks.querySelector('text[data-load=\"s0|s2\"]').textContent")
    assert label == '3.00 Mb/s'
    te = ctx.eval("document.getElementById('te').innerHTML")
    assert te.count('<tr>') == 4                 # header + 3 spines
    assert 'carries every inter-leaf connection' in te


@pytest.mark.parametrize('spines,expect', [
    (3, {'all': '✓', 's0': '✓', 's5': '✓', 's6': '✓'}),
    (2, {'all': '✓', 's0': '✗', 's5': '✓'}),
])
def test_coding_panel_shows_each_scenario_from_a_real_decode(spines, expect):
    g = _graph(_smoke(spines))
    ctx = _page(g)
    got = {}
    for i, sc in enumerate(g['coding']['scenarios']):
        ctx.eval(f'ncSet({i})')
        html = ctx.eval("document.getElementById('nc').innerHTML")
        m = re.search(r'class="(?:ok|fail)">([✓✗])', html)
        got[sc['lost_path'] or 'all'] = m.group(1)
        assert f"{g['coding']['task_bytes']}" in html.replace(',', '')
    assert got == expect
    assert ctx.eval("document.getElementById('ncPanel').style.display") == ''


# --------------------------------------------- traffic engineering (live) -- #
def _snap(ts, bps=(6e6, 2e6, 1e6), trust=(1.0, 1.0, 0.5), mlu=0.3):
    sp = [{'spine': s, 'dpid': d, 'connected': True, 'trust': t,
           'band': 'full' if t > 0.6 else 'suspect', 'conns': 2, 'bps': b, 'max_util': mlu,
           'links_up': 4, 'links': 4, 'share': 0.33, 'tasks': 10, 'task_success': 1.0,
           'verdict': None, 'latency_ms': None, 'probe_loss': None}
          for s, d, b, t in zip(('s0', 's5', 's6'), (1, 6, 7), bps, trust)]
    links = [{'spine': s, 'leaf': l, 'up': True, 'tx_bps': 0, 'rx_bps': 0, 'util': 0.0,
              'capacity_mbps': 1000.0} for s in ('s0', 's5', 's6') for l in ('s1', 's2', 's3', 's4')]
    return {'type': 'te_snapshot', 'ts': ts, 'mode': 'full', 'spines': sp, 'links': links,
            'conns': 6, 'conns_local': 1, 'mlu': mlu, 'jain': 0.6, 'jain_conns': 0.98,
            'paths_in_use': 3, 'reroutes_per_min': 1, 'decision_ms_mean': 0.1,
            'decision_ms_p95': 0.2, 'local_share': 0.2}


def _run(ctx, events):
    for ev in events:
        ctx.eval('handle(' + json.dumps(ev) + ');')


def test_te_panel_reads_the_live_snapshot():
    g = _graph(_smoke())
    assert g['te']['enabled'] is True and g['te']['mode'] == 'full'
    ctx = _page(g)
    _run(ctx, [_snap(1)])
    ctx.eval('renderFabricLoad();')
    te = ctx.eval("document.getElementById('te').innerHTML")
    for k in ('MLU', 'Jain · connections', '0.980', 'paths in use', 'reroutes / min', 'suspect'):
        assert k in te, k
    assert '30.0%' in te


def test_animation_follows_the_connections_real_spine():
    ctx = _page(_graph(_smoke()))
    _run(ctx, [{'type': 'path', 'ts': 1, 'client_ip': '10.0.0.1', 'client_port': 40000,
                'node': 'srv3', 'spine': 's6', 'kind': 'fabric', 'decision_ms': 0.1}])
    hops = json.loads(ctx.eval(
        "JSON.stringify(hopIds({client:'iot1', node:'srv3', spine:S.connSpine.get('10.0.0.1:40000')}))"))
    assert hops == ['iot1', 's1', 's6', 's3', 'srv3']
    pts6 = json.loads(ctx.eval("JSON.stringify(pathFor('iot1','srv3','s6'))"))
    pts0 = json.loads(ctx.eval("JSON.stringify(pathFor('iot1','srv3'))"))
    s6, s0 = json.loads(ctx.eval('JSON.stringify([S.pos.s6, S.pos.s0])'))
    assert s6 in pts6 and s0 not in pts6 and s0 in pts0


def test_link_down_is_dashed_and_marked_on_the_fabric_charts():
    ctx = _page(_graph(_smoke()))
    events = [_snap(t) for t in (1, 11, 21)]
    events += [{'type': 'path', 'ts': 2 + k, 'client_ip': '10.0.0.1', 'client_port': 40000 + k,
                'node': 'srv3', 'spine': sp, 'kind': 'fabric', 'decision_ms': 0.2}
               for k, sp in enumerate(['s0', 's5', 's5', 's6'])]
    events += [{'type': 'link_state', 'ts': 12, 'kind': 'link', 'spine': 's5', 'leaf': 's3',
                'up': False, 'moved': 2, 'stranded': 0, 'rules_changed': 0, 'react_ms': 1.6,
                'cx_reachable': True},
               {'type': 'path_reroute', 'ts': 12, 'client_ip': '10.0.0.1', 'client_port': 40001,
                'node': 'srv3', 'from_spine': 's5', 'to_spine': 's6', 'reason': 'x', 'install_ms': 0.9}]
    _run(ctx, events)
    assert ctx.eval("S.connSpine.get('10.0.0.1:40001')") == 's6'
    ctx.eval('renderFabricLoad(); renderFabricCharts();')
    line = "gLinks.querySelector('line[data-a=\"s5\"][data-b=\"s3\"]')"
    assert ctx.eval(line + '.style.strokeDasharray') == '6 4'
    assert ctx.eval("gLinks.querySelector('text[data-load=\"s5|s3\"]').textContent") == 'DOWN'
    assert ctx.eval("document.getElementById('fabricChartsWrap').style.display") == ''
    html = ctx.eval("document.getElementById('fabricCharts').innerHTML")
    for key in ('sp_thr', 'sp_share', 'mlu', 'sp_trust', 'sp_rtt', 'sp_loss', 'moved', 'pathms'):
        assert f'data-key="{key}"' in html
    assert 's5–s3 down' in html and 'class="fabricMark"' in html
    for color in ('#3987e5', '#d95926', '#00b894'):
        assert color in html
    # Path share in bucket 0: s0 1, s5 2, s6 1 of 4.
    share = json.loads(ctx.eval(
        "JSON.stringify(fabricChartDefs().find(d=>d.key==='sp_share').series.map(s=>s.f(CH.buckets[0])))"))
    assert share == [25, 50, 25]


def test_tree_has_no_fabric_charts():
    ctx = _page(_graph(yaml.safe_load(open('config/params_trust_demo.yaml'))))
    ctx.eval('renderFabricCharts();')
    assert ctx.eval("document.getElementById('fabricChartsWrap').style.display") == 'none'


def test_quarantined_spine_is_crossed_on_the_map():
    ctx = _page(_graph(_smoke()))
    snap = _snap(1)
    snap['spines'][1]['band'] = 'quarantined'
    _run(ctx, [snap])
    ctx.eval('renderFabricLoad();')
    x = "gNodes.querySelector('g[data-id=\"%s\"]').querySelector('text[data-x=\"%s\"]').textContent"
    assert ctx.eval(x % ('s5', 's5')) == '✕'
    assert ctx.eval(x % ('s0', 's0')) == ''
    snap = _snap(2)
    _run(ctx, [snap])
    ctx.eval('renderFabricLoad();')
    assert ctx.eval(x % ('s5', 's5')) == ''            # recovered: the cross goes


def test_clicking_a_spine_highlights_its_connections():
    ctx = _page(_graph(_smoke()))
    _run(ctx, [_snap(1)])
    # Two live connections on s6, one on s0 (as the flow-stats poll leaves them).
    ctx.eval("""S.paths = new Map([
      ['a', {pts: [], pps: 30, node: 'srv3', client: 'iot1', dir: 'fwd', spine: 's6'}],
      ['b', {pts: [], pps: 5,  node: 'srv3', client: 'iot1', dir: 'rev', spine: 's6'}],
      ['c', {pts: [], pps: 12, node: 'srv4', client: 'iot2', dir: 'fwd', spine: 's6'}],
      ['d', {pts: [], pps: 50, node: 'srv2', client: 'iot1', dir: 'fwd', spine: 's0'}]]);""")
    conns = json.loads(ctx.eval("JSON.stringify(connsOnSpine('s6'))"))
    assert [(c['client'], c['node']) for c in conns] == [('iot1', 'srv3'), ('iot2', 'srv4')]
    ctx.eval("selectSpine('s6')")
    assert ctx.eval('S.selSpine') == 's6'
    te = ctx.eval("document.getElementById('te').innerHTML")
    assert 'Selected spine <b>s6</b>' in te and '2 live connections' in te
    assert 'iot1 → srv3' in te and 'iot2 → srv4' in te and 'srv2' not in te.split('Selected')[1].split('<table>')[0]
    line = "gLinks.querySelector('line[data-a=\"%s\"][data-b=\"s1\"]').style.opacity"
    assert ctx.eval(line % 's6') == '1' and ctx.eval(line % 's0') == '0.2'
    ctx.eval("selectSpine('s6')")                      # second click clears
    assert ctx.eval('S.selSpine') is None
    assert 'Selected spine' not in ctx.eval("document.getElementById('te').innerHTML")


def test_pathscore_breakdown_shows_every_parameter_for_the_latest_decision():
    g = _graph(_smoke())
    assert set(g['te']['weights']) == {'load', 'balance', 'trust', 'drop', 'delivery', 'latency'}
    ctx = _page(g)
    sc = lambda score, drop, deliv: {'util': 0.01, 'conns': 2, 'balance': 0.5, 'trust': 1.0,
                                     'drop': drop, 'delivery': deliv, 'delivered_n': 12,
                                     'lat_ms': 11.2, 'score': score}
    _run(ctx, [_snap(1), {'type': 'path', 'ts': 2, 'client_ip': '10.0.0.1', 'client_port': 4,
                          'node': 'srv3', 'client_leaf': 's1', 'server_leaf': 's3', 'spine': 's6',
                          'kind': 'fabric', 'mode': 'full', 'reason': 'best of 2', 'decision_ms': 0.08,
                          'scores': {'s0': sc(0.81, None, 1.0), 's5': sc(0.42, 0.5, 0.3),
                                     's6': sc(0.93, 0.0, 1.0)}}])
    ctx.eval('renderFabricLoad();')
    te = ctx.eval("document.getElementById('te').innerHTML")
    for k in ('PathScore', 'link load', 'load balancing', 'switch trust', 'packet drop',
              'packets delivered', 'latency', '50.0% lost', 'no probes yet', '30.0% of 12',
              '0.930 ✓', '<b>s6</b> chosen'):
        assert k in te, k
    for k in ('distance', 'hop'):
        assert k not in te.split('PathScore')[1].lower(), k


# ------------------------------------------- coded transport (live) -- #
def _coding_page():
    cfg = yaml.safe_load(open('config/params_leafspine_coding_smoke.yaml'))
    g = _graph(cfg)
    return g, _page(g)


def _telemetry(**spine_recv):
    """A snapshot built by the real CodingTelemetry from a few joined reports."""
    from controller.coding_state import CodingTelemetry
    g = _coding_page()[0]
    gt = g['coding']['transport']['flows']
    t = CodingTelemetry(['s0', 's5', 's6'], gt)
    return t, g


def _feed(t, ids, k=2, n=3, paths=('s0', 's5', 's6'), recv=None, status='decoded'):
    sent = {p: {'fragments': 11, 'wire_bytes': 14080} for p in paths}
    for i in ids:
        t.on_report({'flow': 'f0', 'role': 'tx', 'tasks': [
            {'task': i, 'k': k, 'n': n, 'paths': list(paths), 'sent': sent,
             'stripes': 11, 'task_bytes': 24576, 'coded': n > k}]})
        t.on_report({'flow': 'f0', 'role': 'rx', 'tasks': [
            {'task': i, 'k': k, 'n': n, 'status': status, 'intact': status == 'decoded',
             'assembly_ms': 4.2 if status == 'decoded' else None, 'task_bytes': 24576,
             'received': recv or {p: 11 for p in paths}, 'bad': {}, 'dup': {}}]})


def test_live_section_waits_for_the_first_report_then_draws_the_flow():
    t, g = _telemetry()
    ctx = _page(g)
    assert 'waiting for the first report' in ctx.eval("document.getElementById('ncLive').innerHTML")
    assert 'live coded UDP transport' in ctx.eval("document.getElementById('ncNote').textContent")
    _feed(t, range(1, 6))
    ctx.eval('handle(' + json.dumps({'type': 'coding_snapshot', 'ts': 5, **t.snapshot()}) + ')')
    ctx.eval('renderCodingLive()')
    html = ctx.eval("document.getElementById('ncLive').innerHTML")
    assert 'f0 · iot1 → srv3' in html and 'k=2, n=3 — survives losing 1 spine' in html
    for sp in ('s0', 's5', 's6'):
        assert f'<b>{sp}</b>' in html
    assert html.count('class="cell d"') == 5 and 'class="cell l"' not in html
    assert 'in the code' in html and 'out of the code' not in html


def test_a_spine_that_drops_everything_shows_its_loss_and_the_parity_rescue():
    t, g = _telemetry()
    _feed(t, range(1, 9), recv={'s0': 11, 's5': 0, 's6': 11})
    ctx = _page(g)
    ctx.eval('handle(' + json.dumps({'type': 'coding_snapshot', 'ts': 5, **t.snapshot()}) + ')')
    ctx.eval('renderCodingLive()')
    html = ctx.eval("document.getElementById('ncLive').innerHTML")
    assert '100.0%' in html and 'rescued by parity <b>8</b>' in html
    assert 'lost <b class="">0</b>' in html


def test_quarantine_drops_the_spine_from_the_code_and_the_panel_says_so():
    t, g = _telemetry()
    _feed(t, range(1, 4))
    _feed(t, range(4, 8), k=1, n=2, paths=('s0', 's6'))
    snap = t.snapshot({'f0': [{'spine': 's0', 'usable': True, 'reason': None},
                              {'spine': 's5', 'usable': False, 'reason': 'quarantined'},
                              {'spine': 's6', 'usable': True, 'reason': None}]})
    ctx = _page(g)
    ctx.eval('handle(' + json.dumps({'type': 'coding_snapshot', 'ts': 9, **snap}) + ')')
    ctx.eval('renderCodingLive()')
    html = ctx.eval("document.getElementById('ncLive').innerHTML")
    assert 'k=1, n=2' in html and 'out of the code</span> — quarantined' in html
    assert 'class="cell d chg"' in html                       # the strip marks where the code changed
    assert 'k/n = 1/2' in html and 'k/n = 2/3' in html
    assert 'k=2 n=3 → <b>k=1 n=2</b>: s5 no longer usable' in html


def test_one_spine_left_is_called_uncoded_and_lost_tasks_are_red():
    t, g = _telemetry()
    _feed(t, range(1, 4), k=1, n=1, paths=('s0',), status='lost', recv={'s0': 2})
    ctx = _page(g)
    ctx.eval('handle(' + json.dumps({'type': 'coding_snapshot', 'ts': 9, **t.snapshot()}) + ')')
    ctx.eval('renderCodingLive()')
    html = ctx.eval("document.getElementById('ncLive').innerHTML")
    assert 'UNCODED' in html and html.count('class="cell l"') == 3


def test_a_code_change_event_is_logged_and_a_new_topology_clears_the_live_state():
    t, g = _telemetry()
    _feed(t, [1])
    _feed(t, [2], k=1, n=2, paths=('s0', 's6'))
    (ch,) = t.pop_events()
    ctx = _page(g)
    ctx.eval('handle(' + json.dumps({'type': 'coding_snapshot', 'ts': 5, **t.snapshot()}) + ')')
    ctx.eval("var __logged = []; document.getElementById('alerts').prepend = "
             "function(d){ __logged.push(d.innerHTML); };")
    ctx.eval('handle(' + json.dumps({'type': 'coding_code', 'ts': 6, **ch}) + ')')
    logged = json.loads(ctx.eval('JSON.stringify(__logged)'))
    assert len(logged) == 1 and 're-coded' in logged[0] and 'k=1 n=2' in logged[0]
    assert 's5 no longer usable' in logged[0]                 # an alert, not routine noise
    assert ctx.eval('S.coding !== null') is True
    ctx.eval('resetForTopology(' + json.dumps(g) + ', 10);')
    assert ctx.eval('S.coding === null') is True
    assert 'waiting for the first report' in ctx.eval("document.getElementById('ncLive').innerHTML")


def test_no_transport_means_no_live_section_only_the_preview():
    ctx = _page(_graph(_smoke()))
    assert ctx.eval("document.getElementById('ncLive').innerHTML") == ''
    assert 'codec preview only' in ctx.eval("document.getElementById('ncNote').textContent")
    assert ctx.eval("document.getElementById('ncPanel').style.display") == ''
