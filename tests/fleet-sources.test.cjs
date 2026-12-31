'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const D=require('../docs/fleet-desk/fleet.js');
const A=require('../docs/fleet-desk/alerts.js');
const O=require('../docs/fleet-desk/observations.js');
const example=require('../docs/fleet-desk/example.js');
function fixtures() {
  const raw={};
  const take=(m,k)=>(x,s)=>{raw[k]=x;return m[k](x,s)};
  const result=example({...D,timeline:take(D,'timeline')},{...O,responses:take(O,'responses')});
  return {...result,raw,scope:result.plan.scope};
}
function links(r,rows,t=r.timeline) {
  const file=structuredClone(r.raw.responses);
  file.meta.recordCount=file.stats.total=rows.length;
  const reports=O.responses({...file,records:rows},r.scope);
  const paired=O.byAlert(reports,null,r.scope);
  const {sources,counts}=O.alertSources(paired.rows,t,r.scope);
  assert.equal(Object.values(counts).reduce((a,n)=>a+n,0),rows.length);
  for(const row of paired.rows) {
    const source=sources.get(row);
    const forward=t?.individualAlerts.find(x=>paired.linked(...x.member.slice(0,3)).includes(row));
    assert.equal(source.item,forward);
  }
  return [...sources.values()];
}
test('all supplied and expected pages are accounted for before search or alert filters',()=>{
  const {plan,timeline}=fixtures();
  const blank=D.pageCoverage(plan);
  assert.equal(blank.matched,null);
  assert.equal(blank.supplied,null);
  assert.equal(blank.expected,4);
  assert.ok(blank.rows.every(r=>r.expected&&!r.page));
  const snapshot=D.exportPlan(plan);
  const view=D.pageCoverage(plan,timeline);
  assert.deepEqual([view.matched,view.expected,view.supplied,view.extra],[3,4,3,0]);
  assert.deepEqual(view.rows.map(r=>[r.engine,r.page?.rows,r.page?.omitted]),[
    ['studio',3,0],['gallery',2,0],['annex',1,0],['workshop',undefined,undefined]]);
  assert.equal(A.project(plan,timeline,{engine:'annex',kind:'unreviewed'}).rows.length,1);
  assert.deepEqual(D.pageCoverage(plan,timeline),view);
  assert.equal(D.exportPlan(plan),snapshot);
  assert.throws(()=>D.pageCoverage(D.workspace('other'),timeline));
});
test('missing, empty, withheld and outside-list pages remain distinct with exact labels',()=>{
  const {raw,scope,plan}=fixtures();
  const file=raw.timeline;
  const page={engine:'workshop',scope,rows:0,not_shown:2,notes:'discard this'};
  file.sources.push(page);
  const take=()=>D.pageCoverage(plan,D.timeline(file,scope));
  const first=take();
  assert.equal(first.matched,4);
  assert.deepEqual(first.rows[3].page,{engine:'workshop',rows:0,omitted:2});
  page.not_shown=0;
  assert.deepEqual(take().rows[3].page,{engine:'workshop',rows:0,omitted:0});
  assert.equal(first.rows[3].page.omitted,2);
  page.engine='Workshop';
  const changed=take();
  assert.equal(changed.matched,3);
  assert.equal(changed.extra,1);
  assert.equal(changed.rows[3].page,undefined);
  assert.equal(changed.rows[4].similar,'workshop');
  assert.equal(changed.rows[4].owner,undefined);
  assert.equal(D.pageCoverage(D.workspace(scope),D.timeline(file,scope)).extra,4);
  page.rows=1;assert.throws(take);
  page.rows=0;page.not_shown=-1;assert.throws(take);
  page.not_shown=0;file.sources.push({...page,engine:'workshop'});assert.throws(take);
});
test('reverse lookup never changes a response, attribution, observer or recovery class',()=>{
  const r=fixtures();
  for(const rollback of [false,true]) {
    const {responses,observations}=r.responseExample(rollback);
    const paired=O.byAlert(responses,observations,r.scope);
    const before=structuredClone(paired.rows);
    const {sources,counts}=O.alertSources(paired.rows,r.timeline,r.scope);
    assert.equal(counts['Alert candidate'],3);
    assert.equal(counts['Alert absent'],2);
    assert.deepEqual(paired.rows,before);
    assert.equal(sources.size,5);
    for(const [i,row] of paired.rows.entries()) {
      const {item}=sources.get(row);
      if (i>=3) {assert.equal(item,undefined);continue;}
      const selected=A.project(r.plan,r.timeline,{key:item.key});
      assert.equal(selected.total,6);
      assert.equal(selected.rows.length,1);
      assert.equal(selected.rows[0].item,r.timeline.individualAlerts[i]);
    }
    assert.equal(O.alertSources(paired.rows,null,r.scope).counts['No timeline'],5);
    assert.throws(()=>O.alertSources(paired.rows,r.timeline,'other'));
  }
});
test('no cross-engine, substring, repeated, unusable, or earlier response join',()=>{
  const r=fixtures(),first=r.raw.responses.records[0];
  const record=(i,changes)=>({...first,id:'response-'+i,...changes});
  const variants=[{}, {instanceId:'gallery'},{instanceId:'Studio'},{instanceId:'stu'},
    {alertId:first.alertId.toUpperCase()},{id:'unknown'},{alertId:undefined},{instanceId:null},
    {id:'twice'},{id:'twice',alertId:'other'},{timestamp:'2026-12-30T08:04:59.999999999Z'},
    {timestamp:'2026-12-30T09:05:00+01:00'},{timestamp:'2026-12-30T08:05:00.000000001Z'}];
  const linked=links(r,variants.map((v,i)=>record(i,v)));
  assert.deepEqual(linked.map(l=>l.state),['Alert candidate','Alert absent','No engine page','No engine page',
    'Alert absent','Unusable ID','Unusable ID','Unusable ID','Repeated response','Repeated response',
    'Earlier response','Alert candidate','Alert candidate']);
});
test('a reused alert ID matches exactly one row on each engine',()=>{
  const r=fixtures();
  r.raw.timeline.alerts[1].id=r.raw.timeline.alerts[0].id;
  const timeline=D.timeline(r.raw.timeline,r.scope);
  const a=r.raw.responses.records[0],b={...a,instanceId:'gallery'};
  const [left,right]=links(r,[a,b],timeline);
  assert.equal(left.item.member[0],'studio');
  assert.equal(right.item.member[0],'gallery');
  assert.notEqual(left.item.key,right.item.key);
  r.raw.timeline.alerts[3].id=r.raw.timeline.alerts[0].id;
  assert.throws(()=>D.timeline(r.raw.timeline,r.scope));
});
test('display preserves file/row/no scope and drops unrelated body fields',()=>{
  const {raw,scope}=fixtures(),file=raw.responses;
  file.records[1].scope=scope;
  file.records[1].privateNote='unrelated content';
  const read=()=>O.responses(file,scope);
  const r=read();
  assert.equal(r.fileScope,false);
  assert.deepEqual(r.rows.slice(0,2).map(v=>v.scopeSource),['absent','row']);
  assert.ok(!('privateNote' in r.rows[1]));
  file.scope=scope;
  assert.equal(read().fileScope,true);
  assert.ok(read().rows.every(v=>v.scopeSource==='file'));
  file.records[1].scope='elsewhere';
  assert.throws(read);
  delete file.records[1].scope;file.scope='foreign';assert.throws(read);
});
test('full timeline stays countable with two responses per alert across 32 engines',()=>{
  const scope='sample',at='2026-12-28T11:00:00Z';
  const plan=D.workspace(scope);
  const sources=Array.from({length:32},(_,i)=>{
    const engine='room-'+i;D.addEngine(plan,engine);
    return {scope,engine,rows:128,not_shown:i};
  });
  const alerts=Array.from({length:4096},(_,i)=>({
    engine:sources[i%32].engine,scope,at,module:D.ids[Math.floor(i/32)%16],severity:'INFO',status:'OPEN',
    row:i+1,id:'a0000000-0000-4000-8000-'+String(i).padStart(12,'0')
  }));
  const records=alerts.flatMap((a,i)=>[1,2].map(j=>({instanceId:a.engine,alertId:a.id,id:'r-'+i+'-'+j,
    timestamp:at,action:'notification',status:'success',dryRun:false})));
  const t=D.timeline({sources,alerts,groups:[],cross_engine_groups:0,unresolved_references:0},scope);
  assert.equal(D.pageCoverage(plan,t).matched,32);
  assert.equal(t.omitted,496);
  const file=O.responses({meta:{generator:'1SEC Dashboard',recordCount:8192},stats:{total:8192},records},scope);
  const {counts,sources:found}=O.alertSources(O.compare(file).rows,t,scope);
  assert.equal(counts['Alert candidate'],8192);
  assert.equal(new Set([...found.values()].map(v=>v.item.key)).size,4096);
});
