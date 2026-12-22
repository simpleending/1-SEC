const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
class Element {
  constructor() { this.value = ''; this.children = []; this.listeners = {}; this.textContent = ''; }
  click() { return this.listeners.click(); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute() {}
  removeAttribute() {}
  addEventListener(name, fn) { this.listeners[name] = fn; }
}
function fixture(fetch, browser = {}) {
  const elements = new Map();
  const get = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8'), {
    document: { getElementById: get, createElement: () => new Element() },
    fetch, AbortSignal, URLSearchParams, URL, setInterval: () => 1, clearInterval: () => {}, window: { confirm: () => true, ...browser },
  });
  return { get, connect: () => get('connect').listeners.submit({ preventDefault() {} }), disconnect: () => get('disconnect').listeners.click() };
}
const response = value => ({ ok: true, json: async () => value });

test('module input counts show missing and stale observations separately from configuration', async () => {
  const summary = {samples: 2, reported: 1, missing: 0, truncated: 0, unavailable: 0, stale: 1, inconsistent: 0, last: 'stale', last_receipt: '2026-12-20T00:00:00Z',
    inventory: {expected: 3, reported_matches: 1, different: 0, unknown: 2, stale: 1}};
  const modules = [{name: 'edge', enabled: true, input_summary: summary}, {name: 'legacy', enabled: true},
    {name: 'partial', enabled: true, input_summary: {...summary, samples: 0}},
    {name: 'sum', enabled: true, input_summary: {...summary, samples: 3}},
    {name: 'missing', enabled: true, input_summary: {...summary, missing: undefined}},
    {name: 'bad-last', enabled: true, input_summary: {...summary, last: 'missing'}},
    {name: 'zero-with-receipt', enabled: true, input_summary: {...summary, samples: 0, stale: 0, reported: 0}},
    {name: 'partial-inventory', enabled: true, input_summary: {...summary, inventory: {...summary.inventory, expected: 4}}},
    {name: 'quiet', enabled: true, input_summary: {...summary, inventory: undefined, samples: 0, stale: 0, reported: 0, last: undefined, last_receipt: undefined}}];
  const app = fixture(async (url, opts) => {
    assert.equal(opts.method, 'GET');
    return response(url === '/api/v1/ui-access' ? {scope: 'read'} : {modules});
  });
  await app.connect();
  app.get('navigation').children.find(x => x.textContent === 'Modules').listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  const cells = [];
  function collect(node) { cells.push(node.textContent); for (const child of node.children) collect(child); }
  collect(app.get('content'));
  assert.ok(cells.some(x => x.includes('1/2 reported. Latest stale') && x.includes('1/3 match, 0 different, 2 unknown (1 stale)')));
  assert.ok(cells.includes('No samples'));
  assert.equal(cells.filter(x => x === 'Unknown').length, 6);
  assert.ok(cells.some(x => x.includes('1/2 reported') && x.includes('Inventory unknown')));
});

test('history keeps the action outcome and the separate rollback receipt visible', async () => {
  const requests = [];
  const records = [{ id: 'legacy', status: 'SUCCESS' }];
  for (const attempt of ['returned', 'failed', 'in_progress']) {
    records.push({ id: attempt, status: 'SUCCESS', rollback: { id: 'receipt', record_id: attempt, attempt, effect: 'unknown' } });
  }
  records.push({ id: 'other', status: 'SUCCESS', rollback: { id: 'receipt', record_id: 'mismatch', attempt: 'returned', effect: 'verified' } });
  const app = fixture(async (url, opts) => {
    requests.push([url,opts?.method || 'GET']);
    return response(url === '/api/v1/ui-access' ? { scope: 'read' } : url.includes('enforce/history') ? { records } : {});
  });
  await app.connect();
  app.get('navigation').children.find(x => x.textContent === 'Action history').listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  const cells = [];
  function collect(node) { cells.push(node.textContent); for (const child of node.children) collect(child); }
  collect(app.get('content'));
  assert.equal(cells.filter(x => x === 'SUCCESS').length, 5);
  for (const state of ['returned', 'failed', 'in_progress', 'unknown']) assert.ok(cells.includes(state + ', effect unknown'));
  assert.ok(!cells.includes('returned, effect verified'));
  assert.ok(requests.every(([, method]) => method === 'GET'));
});

test('disconnect cancels an in-flight connection without restoring engine data', async () => {
  let release;
  const access = new Promise(resolve => { release = resolve; });
  let dataRequests = 0;
  const app = fixture(async url => {
    if (url === '/api/v1/ui-access') return access;
    dataRequests++; return response({ status: 'private engine snapshot' });
  });
  const connecting = app.connect();
  app.disconnect();
  release(response({ scope: 'read' }));
  await connecting;
  assert.equal(app.get('scope').textContent, 'Disconnected');
  assert.equal(app.get('raw').textContent, 'null');
  assert.equal(dataRequests, 0);
});

test('a failed older connection cannot clear a newer credential or session', async () => {
  let reject;
  const older = new Promise((_resolve, rejectOld) => { reject = rejectOld; });
  const headers = [];
  let attempts = 0;
  const app = fixture(async (url, options) => {
    headers.push(options.headers.Authorization);
    if (url === '/api/v1/ui-access' && ++attempts === 1) return older;
    return response(url === '/api/v1/ui-access' ? { scope: 'read' } : { status: 'new snapshot' });
  });
  app.get('key').value = 'first-fixture';
  const first = app.connect();
  app.get('key').value = 'second-fixture';
  await app.connect();
  reject(new Error('Old connection failed'));
  await first;
  await app.get('reload').listeners.click();
  assert.equal(app.get('scope').textContent, 'read access');
  assert.ok(headers.includes('Bearer second-fixture'));
  assert.equal(headers.at(-1), 'Bearer second-fixture');
  assert.match(app.get('raw').textContent, /new snapshot/);
});

test('read-only connections inspect data and cannot use local enforcement controls', async () => {
  const app = fixture(async url => response(url === '/api/v1/ui-access' ? { scope: 'read' } : { enabled: true }));
  await app.connect();
  assert.equal(app.get('key').value, '');
  assert.equal(app.get('scope').textContent, 'read access');
  const enforcement = app.get('navigation').children.find(button => button.textContent === 'Enforcement');
  await enforcement.listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.get('controls').children.length, 2);
  assert.ok(app.get('controls').children.every(button => button.disabled));
  app.disconnect();
  assert.equal(app.get('raw').textContent, 'null');
});

test('named responder can approve while policy and live-mode controls stay disabled', async () => {
  const app = fixture(async url => response(url === '/api/v1/ui-access'
    ? { scope: 'operator', operator: { id: 'alice', role: 'responder' }, permissions: ['read', 'approvals.decide'] }
    : url.includes('approvals/pending') ? { pending: [{ id: 'approval-1' }] } : { enabled: true }));
  await app.connect();
  assert.equal(app.get('scope').textContent, 'alice · responder');
  const enforcement = app.get('navigation').children.find(button => button.textContent === 'Enforcement');
  enforcement.listeners.click(); await new Promise(resolve => setImmediate(resolve));
  assert.ok(app.get('controls').children.every(button => button.disabled));
  const approvals = app.get('navigation').children.find(button => button.textContent === 'Approvals');
  approvals.listeners.click(); await new Promise(resolve => setImmediate(resolve));
  const buttons = [];
  function visit(node) { if (node.textContent === 'Approve' || node.textContent === 'Reject') buttons.push(node); for (const child of node.children) visit(child); }
  visit(app.get('content'));
  assert.equal(buttons.length, 2);
  assert.ok(buttons.every(button => !button.disabled));
  app.disconnect();
  assert.equal(app.get('raw').textContent, 'null');
});

test('refresh applies a role downgrade before rendering action controls', async () => {
  let role = 'responder';
  const app = fixture(async url => response(url === '/api/v1/ui-access'
    ? { scope: 'operator', operator: { id: 'alice', role }, permissions: role === 'responder' ? ['read', 'approvals.decide'] : ['read'] }
    : url.includes('approvals/pending') ? { pending: [{ id: 'approval-1' }] } : { enabled: true }));
  await app.connect();
  app.get('navigation').children.find(button => button.textContent === 'Approvals').listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  role = 'viewer'; await app.get('reload').listeners.click();
  assert.equal(app.get('scope').textContent, 'alice · viewer');
  const buttons = [];
  function visit(node) { if (node.textContent === 'Approve' || node.textContent === 'Reject') buttons.push(node); for (const child of node.children) visit(child); }
  visit(app.get('content'));
  assert.equal(buttons.length, 2);
  assert.ok(buttons.every(button => button.disabled));
});

test('authorization failure clears the named credential and private snapshot', async () => {
  let revoked = false, requests = 0;
  const app = fixture(async url => {
    requests++;
    if (revoked) return { ok: false, status: 403, json: async () => ({ error: 'inactive operator' }) };
    return response(url === '/api/v1/ui-access' ? { scope: 'operator', operator: { id: 'alice', role: 'viewer' }, permissions: ['read'] } : { status: 'private snapshot' });
  });
  app.get('key').value = 'named-fixture'; await app.connect();
  assert.match(app.get('raw').textContent, /private snapshot/);
  revoked = true; await app.get('reload').listeners.click();
  assert.equal(app.get('scope').textContent, 'Disconnected');
  assert.equal(app.get('raw').textContent, 'null');
  const before = requests; await app.get('reload').listeners.click();
  assert.equal(requests, before);
});

test('file reader overview distinguishes missing evidence from confirmed counts', async () => {
  const readers = {active: 1, starts: 1, waiting_for_line: 0, impaired: 1, interruptions: 2, reopens: 1, lines: 3, unconfirmed_lines: 1, unfinished_at_boundary: 0, last_line_receipt: '2026-12-21T00:00:00Z'};
  const app = fixture(async url => response(url.endsWith('ui-access') ? {scope:'read'} : {file_readers:readers, modules:[]}));
  await app.connect();
  assert.match(app.get('content').children[0].textContent, /1 impaired.*1\/3 lines unconfirmed.*delivery remain unknown/);
  delete readers.lines;
  await app.get('reload').click();
  assert.equal(app.get('content').children[0].textContent, 'File reader state unknown.');
});

test('session notices baseline once, coalesce new alerts, and reveal no alert details', async () => {
  let requests = 0, permissions = 0, closed = 0;
  const displayed = [];
  class Notification {
    static permission = 'granted';
    static async requestPermission() { permissions++; return this.permission; }
    constructor(title, options) { displayed.push([title, options.body]); }
    close() { closed++; }
  }
  const alerts = [{id:'old',severity:'HIGH'}];
  const app = fixture(async (url, opts) => {
    assert.equal(opts.method, 'GET');
    if (url.endsWith('ui-access')) return response({scope:'read'});
    if (url.includes('min_severity=HIGH')) {
      requests++;
      return response({total:alerts.length,alerts});
    }
    return response({});
  }, {isSecureContext:true, Notification});
  await app.connect();
  assert.equal(requests,0);
  assert.equal(permissions,0);
  app.get('refresh').value='15';
  await app.get('notices').click();
  assert.equal(permissions,1);
  assert.equal(requests,1);
  assert.equal(displayed.length,0);
  alerts.unshift({id:'second',severity:'HIGH',title:'private'}, {id:'third',severity:'CRITICAL'});
  for (let i=0;i<2;i++) {
    await app.get('reload').click();
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.deepEqual(displayed, [['1-SEC','Review the local dashboard.']]);
  app.disconnect();
  assert.equal(closed,1);
  await app.connect();
  assert.equal(requests,3);
});

test('denied and late permissions never trigger alert polling', async () => {
  let resolve, polls = 0;
  const Notification = {requestPermission: () => new Promise(done => {resolve = done;})};
  const app = fixture(async url => {
    if (url.includes('min_severity')) polls++;
    return response({scope:'read'});
  }, {isSecureContext:true, Notification});
  await app.connect();
  app.get('refresh').value='15';
  let attempt=app.get('notices').click();
  resolve('denied');
  await attempt;
  assert.match(app.get('notice-state').textContent,/not enabled/);
  attempt=app.get('notices').click();
  app.disconnect();
  resolve('granted');
  await attempt;
  assert.equal(polls,0);
});

function contentNodes(app) {
  const visit = node => [node, ...node.children.flatMap(visit)];
  return visit(app.get('content'));
}
async function openPage(app, title) {
  app.get('navigation').children.find(n => n.textContent === title).click();
  await new Promise(resolve => setImmediate(resolve));
}
const hold = {name:'calendar',revision:'r1',state:'ready',seconds:60,rate_denials:2,denied_during_hold:0,total_holds:0};
test('hold controls require write permission and refresh after a single revision-bound POST', async () => {
  for (const [scope, permissions, allowed] of [['read',['policies.manage'],false],['write',[],false],['operator',['policies.manage'],true],['operator',['approvals.decide'],false]]) {
    const sent = [];
    const app = fixture(async (url, opts) => {
      if (url.endsWith('ui-access')) return response({scope,permissions});
      if (opts.method === 'POST') {
        sent.push([url,JSON.parse(opts.body)]);
        return response({message:'updated'});
      }
      if (url.endsWith('status')) return response({gateway_holds:[hold], modules:[]});
      return response({workloads:[sent.length ? {...hold,state:'paused',revision:'r2',started:'now',until:'soon'} : hold, {...hold,name:undefined}]});
    });
    await app.connect();
    assert.ok(contentNodes(app).some(n => n.textContent.includes('0 paused of 1')));
    await openPage(app,'Workload holds');
    const button = contentNodes(app).find(n => n.textContent === 'Pause calendar');
    assert.equal(button.disabled,!allowed);
    assert.ok(contentNodes(app).some(n => n.textContent.includes('state incomplete')));
    await Promise.all([button.click(),button.click()]);
    assert.deepEqual(sent,allowed ? [['/api/v1/access/holds',{name:'calendar',revision:'r1',operation:'pause'}]] : []);
    if (allowed) {
      const release = contentNodes(app).find(n => n.textContent === 'Release calendar');
      app.disconnect();
      await release.click();
      assert.equal(sent.length,1);
    }
  }
});
test('stale or uncertain hold results clear controls without retry', async () => {
  for (const status of [409,500]) {
    let posts = 0;
    const app = fixture(async (url,opts) => {
      if (url.endsWith('ui-access')) return response({scope:'write'});
      if (opts.method === 'POST') { posts++; return {...response({}),ok:false,status}; }
      return response({workloads:[hold]});
    });
    await app.connect();
    await openPage(app,'Workload holds');
    const button = contentNodes(app).find(n => n.textContent === 'Pause calendar');
    await button.click();
    await button.click();
    assert.equal(posts,1);
    assert.equal(app.get('content').children.length,0);
    assert.match(app.get('message').textContent,status===409 ? /State changed/ : /outcome unknown/);
  }
});
test('relationship groups show links, loss and unknown file evidence', async () => {
  const files = {observations:2,paths:1,with_process:0,without_path:0,reappearances:1,uncertain_paths:0,
    recent:[{sequence:3,source:'polling',latest_change:'created',reappearances:1,last_comparison:'unknown',writer_changes:0,last_receipt:'today'}]};
  const activity = {retained:2,missing_scope:3,evicted:0,unlinked_alerts:1,duplicate_ids:0,total_groups:1,files,
    groups:[{relationship:'file',samples:2,kinds:['file'],recent_sequences:[3,2],alert_ids:['example-1']}]};
  const app = fixture(async url => response(url.endsWith('ui-access') ? {scope:'read'} : {activity,source_queue_drops:4,source_expired_on_arrival:7}));
  await app.connect();
  await openPage(app,'Correlations');
  for (const label of ['3 missing scope','7 IP alerts arrived outside the window','example-1','1 returns across 1','Last comparison']) {
    assert.ok(contentNodes(app).some(n => n.textContent.includes(label)),label);
  }
  files.uncertain_paths = 2;
  await openPage(app,'Correlations');
  assert.ok(contentNodes(app).some(n => n.textContent.includes('File evidence unavailable')));
});

test('hunter separates review groups from stale and partial index responses', async () => {
  const file_hunt={state:'observed',indexed:3,skipped:1,total:1,through:5,as_of:'2026-12-22T00:00:00Z',
    matches:[{relation:'same_writer',paths:3,samples:[5,4,2],alert_ids:['office-alert']}]};
  const app=fixture(async url=>response(url.endsWith('ui-access') ? {scope:'read'} : {file_hunt}));
  await app.connect();
  for (const [state,text] of [['observed','Shared reported writer across 3 paths'],['stale','No current results.'],['observed','Index evidence incomplete.']]) {
    file_hunt.state=state;
    if (text.includes('incomplete')) delete file_hunt.total;
    await openPage(app,'Correlations');
    const cells=contentNodes(app);
    assert.ok(cells.some(n=>n.textContent.includes(text)));
    assert.equal(cells.some(n=>n.textContent.includes('office-alert')),text.startsWith('Shared'));
  }
});

test('an inactive correlator cannot be read as an empty activity window', async () => {
  const app = fixture(async url => response(url.endsWith('ui-access') ? {scope:'read'} : {status:'not_started'}));
  await app.connect();
  await openPage(app,'Correlations');
  assert.ok(contentNodes(app).some(n => n.textContent.includes('Correlator not started. Correlation evidence unavailable.')));
});

test('exposure dashboard uses bounded component search and real fix evidence', async () => {
 const seen=[];const demo=fixture(async path=>{
  seen.push(path); if(path.endsWith('ui-access'))return response({scope:'read'});
  if(path.endsWith('/exposure'))return response({state:'ready',coverage:{enrolled:2,fresh:1,components:1,components_covered:1},affected:{assets:1,components:1},status:{affected:1},open_severity:{high:1},feeds:[{name:'vendor',state:'current',last_success:'2026-12-22T12:00:00Z'}]});
  if(path.includes('/exposure/findings'))return response({total:1,items:[{asset:'test-host',component:{name:'fixture',version:'1.0',scope:'npm'},advisory:'SYNTHETIC',status:'affected',fixed_version:'2.0',sources:[{record:'fixture advisory'}]}]});return response({});
 });
 await demo.connect();function walk(n){return [n,...n.children.flatMap(walk)]};const nodes=id=>walk(demo.get(id));
 const section=nodes('navigation').find(n=>n.textContent==='Vulnerabilities & exposure');section.click();await new Promise(r=>setTimeout(r,5));
 assert.ok(seen.some(p=>p.includes('limit=25') && p.includes('sort=priority')));const content=nodes('content');assert.ok(content.some(n=>n.textContent==='Severity and status totals'));assert.ok(content.some(n=>n.textContent==='Open severities: high: 1'));assert.ok(content.some(n=>n.textContent.includes('last accepted 2026-12-22')));assert.ok(content.some(n=>n.textContent==='Fixed version: 2.0'));assert.ok(content.some(n=>n.textContent==='Ecosystem: npm'));assert.ok(!content.some(n=>n.textContent==='Save review'));
});

test('exposure drafts survive polling, not new evidence or changed access', async () => {
 let rev='one',role='write';
 const app=fixture(async path=>response(path.includes('ui-access')?{scope:role}:path.includes('/exposure/findings')?
 {total:1,items:[{id:'one',revision:rev,asset:'local',component:{name:'inert',version:'1.0.0'},advisory:'TEST',status:'affected',severity:'low'}]}:
 path.endsWith('/exposure')?{state:'ready',coverage:{},affected:{}}:{}));
 const tick=()=>new Promise(r=>setImmediate(r)),flatten=n=>[n,...n.children.flatMap(flatten)];
 const find=(root,label)=>flatten(app.get(root)).find(n=>n.textContent===label);
 await app.connect();app.get('navigation').children.find(x=>x.textContent==='Vulnerabilities & exposure').click();await tick();
 assert.equal(app.get('row-filter').hidden,true);
 let input=()=>find('content','Review reason ').children[0], qry=()=>find('controls','Component or advisory ').children[0];
 let detail=()=>flatten(app.get('content')).find(x=>x.children.some(n=>n.textContent?.includes('inert 1.0.0')));
 input().value='draft review';qry().value='still typing';detail().open=true;
 await app.get('reload').listeners.click();assert.equal(input().value,'draft review');assert.equal(qry().value,'still typing');assert.equal(detail().open,true);
 rev='two';await app.get('reload').listeners.click();assert.equal(input().value,'');assert.notEqual(detail().open,true);
 role='read';await app.get('reload').listeners.click();assert.equal(find('content','Review reason '),undefined);assert.equal(qry().value,'');
 app.get('navigation').children[0].click();await tick();assert.equal(app.get('row-filter').hidden,false);
});

test('optional provider is opt-in; one request survives polling and result is revoked on scope changes',async()=>{
 let provider='gemini',epoch='first',rev='r1',role='analyst',resolvePost;const dispatched=[];
 const app=fixture(async(path,opt)=>{
  if(path.endsWith('ui-access'))return response({scope:'operator',operator:{id:'fixture',role},permissions:role==='viewer'?['read']:['read','alerts.triage']});
  if(path.endsWith('/exposure'))return response({state:'ready',coverage:{}});
  if(path.includes('/exposure/findings'))return response({total:1,items:[{id:'row',revision:rev,component:{name:'fixture',version:'1.0'},asset:'fixture asset',advisory:'record',status:'affected',fixed_version:'2.0',sources:[{feed:'vendor',record:'TEST-VENDOR',authority:'vendor'}]}]});
  if(path.endsWith('/exposure/explain')&&opt.method==='GET')return response({available:true,provider,model:'pinned',epoch});
  if(path.endsWith('/exposure/explain')&&opt.method==='POST'){dispatched.push(opt);return new Promise(resolve=>{resolvePost=resolve})}
  return response({});
 });
 const tick=()=>new Promise(r=>setImmediate(r)),flat=n=>[n,...n.children.flatMap(flat)],find=text=>flat(app.get('content')).find(n=>n.textContent===text),selector=()=>find('Explanation ').children[0],btn=()=>find('Explain vendor guidance'),form=()=>flat(app.get('content')).find(n=>n.children.includes(btn())),submit=()=>form().listeners.submit({preventDefault(){}});
 await app.connect();app.get('navigation').children.find(x=>x.textContent==='Vulnerabilities & exposure').click();await tick();
 assert.equal(selector().value,'local');assert.equal(btn().disabled,true);await submit();assert.equal(dispatched.length,0);
 selector().value='external';selector().listeners.change();const pending=submit();await tick();
 assert.deepEqual(JSON.parse(dispatched[0].body),{id:'row',revision:'r1'});assert.equal(dispatched[0].headers['If-Match'],'"first"');
 await app.get('reload').listeners.click();assert.equal(selector().value,'external');assert.equal(btn().disabled,true);await submit();assert.equal(dispatched.length,1);
 resolvePost(response({assisted:true,focus:'check_vendor_fix',guidance:'<img src=x> [click](https://example.invalid)',citations:[{feed:'vendor',record:'TEST-VENDOR'},{feed:'invented',record:'not-present'}]}));await pending;assert.ok(find('Review the published fix'));assert.ok(find('TEST-VENDOR · vendor'));assert.ok(!find('not-present · invented'));assert.ok(!flat(app.get('content')).some(n=>n.textContent.includes('<img')));
 await app.get('reload').listeners.click();assert.ok(find('Review the published fix'));assert.ok(find('Fixed version: 2.0'));
 rev='r2';await app.get('reload').listeners.click();assert.equal(selector().value,'local');assert.equal(find('Review the published fix'),undefined);
 selector().value='external';selector().listeners.change();const stale=submit();await tick();epoch='new';provider='openai';await app.get('reload').listeners.click();resolvePost(response({guidance:'OLD ANSWER'}));await stale;assert.equal(find('OLD ANSWER'),undefined);assert.equal(selector().value,'local');
 role='viewer';await app.get('reload').listeners.click();assert.equal(find('Explanation '),undefined);assert.ok(find('Fixed version: 2.0'));
});

test('structured explanations ignore raw markup, handle long certified references and preserve evidence when unavailable',async()=>{
 const long='VENDOR-'+ 'A'.repeat(230),record=(id,authority='vendor')=>({feed:'vendor',record:id,authority});
 let reply={assisted:true,focus:'review_sources',guidance:'<svg onload=fixture> **invented**',citations:[record(long),record(long),record('UNVERIFIED'),record('https://untrusted.invalid'),record('<em>raw</em>'),record('AGG')]},reject=false;
 const app=fixture(async(path,opt)=>{
  if(path.endsWith('ui-access'))return response({scope:'operator',operator:{id:'fixture',role:'analyst'},permissions:['read','alerts.triage']});
  if(path.endsWith('/exposure'))return response({state:'ready',coverage:{}});
  if(path.includes('/exposure/findings'))return response({total:1,items:[{id:'f',revision:'r',asset:'abc',component:{name:'fixture'},status:'unknown',sources:[record(long),record('AGG','aggregator'),...Array.from({length:8},(_,i)=>record('DOC-'+i))]}]});
  if(path.endsWith('/exposure/explain')){if(opt.method==='GET')return response({available:true,provider:'openai',model:'fixture',epoch:'test'});if(reject)throw new Error('private');return response(reply)}
  return response({});
 });const flatten=n=>[n,...n.children.flatMap(flatten)],nodes=()=>flatten(app.get('content')),find=txt=>nodes().find(n=>n.textContent===txt);
 await app.connect();app.get('navigation').children.find(n=>n.textContent==='Vulnerabilities & exposure').click();await new Promise(r=>setImmediate(r));
 const selector=find('Explanation ').children[0];selector.value='external';selector.listeners.change();const submit=()=>nodes().find(n=>n.children.includes(find('Explain vendor guidance'))).listeners.submit({preventDefault(){}});
 await submit();const panel=()=>nodes().find(n=>n.className==='vendor-explanation'),items=()=>flatten(panel()).map(n=>n.textContent);
 assert.ok(items().includes('Vendor source'));assert.equal(items().filter(x=>x===long+' · vendor').length,1);assert.ok(items().every(t=>!t.includes('raw')&&!t.includes('AGG')&&!t.includes('UNVERIFIED')&&!t.includes('untrusted')&&!t.includes('invented')));
 for(const data of [null,{assisted:true,focus:'unknown'}, {},{assisted:false}]){reply=data;await submit();assert.ok(items().includes('Explanation unavailable'))}
 reply={assisted:true,focus:'review_sources',citations:[]};await submit();assert.ok(items().includes('No verified source label to display here. Refer to the local finding above.'));
 reply={assisted:true,focus:'review_sources',citations:Array.from({length:8},(_,i)=>record('DOC-'+i))};await submit();assert.ok(items().includes('6 more vendor sources (8 total)'));assert.equal(panel().children.find(n=>n.children.some(c=>c.textContent==='6 more vendor sources (8 total)')).open,false);
 reject=true;await submit();assert.ok(items().includes('Explanation unavailable'));assert.ok(find('fixture (unknown version) · unknown · abc'));
});
