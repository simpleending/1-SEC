'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const D = require('../docs/fleet-desk/fleet.js');
const O = require('../docs/fleet-desk/observations.js');
const example = require('../docs/fleet-desk/example.js');

function fixtures() {
  const inputs={};
  const grab = (mod,key) => v => { inputs[key]=v; return mod[key](v,'art-studio'); };
  example({...D,coverage:grab(D,'coverage'),timeline:grab(D,'timeline')},
    {...O,responses:grab(O,'responses'),observations:grab(O,'observations')});
  return inputs;
}
const scope='art-studio';
const roundTrip = value => D.parse(JSON.stringify(value));
const open=(x)=>D.timeline(x,scope);
function pair(update=()=>{}) {
  const {responses:r,observations:o}=fixtures();
  update(r,o);
  return O.compare(O.responses(roundTrip(r),scope),O.observations(roundTrip(o),scope));
}
test('empty scope and duplicate expected engines fail before editing',()=>{
  for (const scope of ['','unknown',' .','a'.repeat(49),'two words','<img>']) assert.throws(()=>D.workspace(scope));
  const plan=D.workspace(scope);
  D.addEngine(plan,'Studio');
  assert.throws(()=>D.addEngine(plan,'studio'));
  assert.throws(()=>D.addEngine(plan,'other','two owners'));
  for(let n=1;n<32;n++) D.addEngine(plan,'s'+n);
  assert.throws(()=>D.addEngine(plan,'more'));
  assert.equal(plan.roster.size,32);
});
test('JSON rejects nested duplicate keys including escaped spellings and excessive depth',()=>{
  for (const t of ['{"x":{"a":0,"a":1}}','{"x":[{"a":0,"\\u0061":1}]}','[]','{"x": null,}',
    '{"items":'+'['.repeat(50)+'0'+']'.repeat(50)+'}']) assert.throws(()=>D.parse(t));
  assert.deepEqual(D.parse('{"x":"{\\\"a\\\"}","left":{"k":1},"right":{"k":2}}'),{x:'{"a"}',left:{k:1},right:{k:2}});
});
test('UTC calendar and fractions are preserved without accepting rollover dates',()=>{
  for (const date of ['2026-02-29T10:00:00Z','2026-01-01T24:00:00Z','0001-01-01T00:00:00Z',
    'now','2026-01-01T15:00:00','2026-04-31T10:00:00Z','2026-01-01T10:00:00.1234567890Z']) assert.throws(()=>D.instant(date));
  assert.equal(D.instant('2026-02-28T19:00:00.000000001-05:00').utc,'2026-03-01T00:00:00.000000001Z');
});
test('all built-ins, missing engines, outside list, and unassigned owners remain distinct',()=>{
  const model=example(D,O);
  const {plan,coverage}=model;
  assert.equal(D.ids.length,16);
  assert.equal(new Set(D.ids).size,16);
  for (const engine of coverage.engines.values()) assert.deepEqual(Array.from(engine.modules.keys()),D.ids);
  assert.deepEqual(D.roster(plan,coverage).map(r=>r.status),['Within limit','Within limit','Overdue','Missing']);
  plan.roster.delete('studio'); D.addEngine(plan,'studio2');
  assert.deepEqual(D.roster(plan,coverage).map(r=>r.status),['Within limit','Overdue','Missing','Missing','Outside list']);
  assert.equal(D.roster(plan,null)[0].status,'Awaiting report');
});
test('reject any missing or duplicated module, inconsistent totals and imprecise sample counts',()=>{
  for(let i=0;i<16;i++){
    const {coverage:c}=fixtures();
    const rows=c.engines[0].modules;
    rows[i]=rows[(i+1)%16];
    assert.throws(()=>D.coverage(c));
    rows.splice(i,1);
    assert.throws(()=>D.coverage(c));
  }
  for(const change of [d=>d.expected_engines++,d=>d.missing++,d=>d.engines[0].with_gaps++,
    d=>d.engines[0].modules[0].gaps=123,d=>d.engines[0].modules[0].samples=2**53,
    d=>d.engines[1].label='STUDIO',d=>d.engines[1].modules[0].state='unusual',
    d=>d.engines[1].modules[0].timing='unknown',d=>d.engines[2].snapshot='unknown',
    d=>d.engines[3].snapshot_timing='overdue']){
    const {coverage:c}=fixtures();change(c);assert.throws(()=>D.coverage(c));
  }
});
test('missing, ambiguous and incomplete states retain their own counts',()=>{
  const {coverage:c}=fixtures(), engine=c.engines[0];
  const states=['truncated','stale','missing','unavailable','inconsistent'];
  for (const [i,key] of states.entries()) {
    engine.modules[i].state=key; engine.modules[i].gaps=2; engine.with_gaps++;
  }
  for(const [i,key] of ['absent','ambiguous','unknown'].entries()) {
    Object.assign(engine.modules[5+i],{samples:null,gaps:null,state:key});engine.sampled--;engine.unmeasured++;
  }
  Object.assign(engine.modules[8],{samples:0,gaps:null,state:'empty'});engine.empty++;engine.sampled--;
  const rows=D.coverage(c).engines.get('studio');
  assert.equal(rows.checks,10);
});
test('group references cannot jump scopes, engines, clocks, columns, or alert membership',()=>{
  for(const change of [d=>d.sources[1].scope='other',d=>d.sources[0].rows++,d=>d.sources[1].engine='Studio',
    d=>d.groups[0].scope='other',d=>d.groups[0].members[0].engine='gallery',d=>d.groups[0].members[0].role='unknown',
    d=>d.groups[0].members[1].row=1,d=>d.groups[0].members[1].row=3,d=>d.groups[0].number=2,
    d=>d.alerts[1].scope='other',d=>d.groups[0].engine_count=1,d=>d.alerts[3].id=d.alerts[0].id,
    d=>d.alerts[0].at='2026-12-30T07:30:00Z',d=>d.alerts[0].groups=[],d=>d.alerts[1].groups=[1,999],
    d=>d.alerts[0].row=3,d=>d.cross_engine_groups=4,d=>d.groups[1].event_id=d.groups[0].event_id]){
    const {timeline:t}=fixtures();change(t);assert.throws(()=>open(t));
  }
});
test('same engine groups are not added to the incident list',()=>{
  const {timeline:t}=fixtures();
  t.alerts[1].engine='studio';t.groups[0].members[1].engine='studio';
  t.sources[0].rows++;t.sources[1].rows--;t.groups[0].engine_count=1;t.cross_engine_groups=1;
  assert.equal(open(t).cases.length,1);
});
test('one nanosecond beyond the event window cannot resolve a case',()=>{
  const {timeline:t}=fixtures();
  t.alerts[0].at='2026-12-30T07:51:00Z';
  assert.equal(open(t).cases.length,2);
  t.alerts[1].at='2026-12-30T08:06:00.000000001Z';
  assert.throws(()=>open(t));
});
test('reviews reopen on changed membership, review state, gap, or priority',()=>{
  const model=example(D,O), item=model.timeline.cases[0];
  D.setReview(model.plan,item,'platform','reviewed');
  const copy=D.importPlan(D.parse(D.exportPlan(model.plan)));
  assert.equal(copy.notes.size,2);
  assert.equal(copy.notes.get(item.key).stage,'reviewed');
  for(const change of [a=>a.id=a.id.replace(/.$/,'9'),a=>a.status='RESOLVED',a=>a.severity='LOW',a=>a.review_gap='journal_disabled',
    a=>{delete a.review_gap;a.review_decision={state:'conflicting_records',records:2}}]){
    const {timeline:t}=fixtures();change(t.alerts[0]);
    assert.equal(copy.notes.has(open(t).cases[0].key),false);
  }
  assert.throws(()=>D.setReview(model.plan,item,'','reviewed'));
  assert.throws(()=>D.setReview(model.plan,item,'x','inactive'));
  assert.throws(()=>D.setReview(model.plan,{...item,scope:'different'},'x','reviewing'));
  D.setReview(copy,item,'','open');assert.equal(copy.notes.has(item.key),false);
});
test('saved review keys exclude imported text and cannot cross a scope boundary',()=>{
  const model=example(D,O), {timeline:t}=fixtures();
  t.alerts[0].title='fictional title omitted';
  const entry=open(t).cases[0];
  D.setReview(model.plan,entry,'alice','reviewing');
  const exported=D.exportPlan(model.plan);
  assert.ok(!exported.includes('fictional title omitted'));
  for(const change of [d=>d.scope='adjacent',d=>d.reviews.push(d.reviews[0]),d=>d.reviews[0].stage='x',
    d=>d.reviews[0].owner='two people',d=>d.reviews[0].key='[]']){
    const data=D.parse(exported);change(data);assert.throws(()=>D.importPlan(data));
  }
});
test('same response can count only once, missing observations and dry runs stay separate',()=>{
  const result=pair();
  assert.deepEqual(result.rows.map(x=>x.state),['Reported stop','Continued','Inconclusive','Not comparable','Missing observation']);
  assert.equal(Object.values(result.counts).reduce((a,b)=>a+b),5);
  const duplicate=pair((r,o)=>{o.observations.push({...o.observations[0],reference:'other'});});
  assert.equal(duplicate.counts['Reported stop'],1);
  assert.equal(duplicate.rows[0].items.length,2);
  const dispute=pair((r,o)=>{o.observations.push({...o.observations[0],observed:'continued',reference:'other'});});
  assert.equal(dispute.rows[0].state,'Conflicting');
});
test('observation pairing checks the original ID, engine, alert, action, exact instant, control and declared interval',()=>{
  for (const [field,value,state] of [['engine','east','Missing observation'],['response_id','other','Missing observation'],
    ['alert_id','other','Conflicting'],['reported_at','2026-12-30T08:06:00.000000001Z','Conflicting'],
    ['action','other','Conflicting'],['control','failed','Inconclusive'],['control','unknown','Inconclusive'],
    ['observed','partial','Partial'],['observed','unknown','Inconclusive'],
    ['observed_at','2026-12-30T08:05:59Z','Inconclusive'],['observed_at','2026-12-30T08:08:00Z','Reported stop'],
    ['observed_at','2026-12-30T08:08:00.000000001Z','Inconclusive']]) {
    const result=pair((r,o)=>o.observations[0][field]=value);
    assert.equal(result.rows[0].state,state,field);
    assert.equal(result.unmatched.length,state==='Missing observation'?1:0);
  }
});
test('simulated, rolled back, failed, pending, notification and repeated records cannot earn a reported stop',()=>{
  for(const change of [{status:'failed'},{dryRun:true},{dryRun:undefined},{rolledBack:true},
    {approvalRequired:true},{approvalStatus:'pending'},{approvalStatus:'rejected'},{approved:false,status:'allowed'},
    {action:'webhook'},{action:'log_only'},{action:'notify'},{instanceId:null}]){
    const data=pair((r,o)=>{Object.assign(r.records[0],change);if(change.action)o.observations[0].action=change.action;});
    assert.equal(data.counts['Reported stop'],0);
  }
  const repeated=pair(r=>{r.records.push(r.records[0]);r.meta.recordCount++;r.stats.total++;});
  assert.equal(repeated.counts['Reported stop'],0);
  assert.equal(repeated.unmatched.length,1);
});
test('no self-issued confirmation or mislabeled observation groups',()=>{
  for(const update of [(r,o)=>o.scope='other',(r,o)=>o.observer='Studio',(r,o)=>o.max_delay_seconds=0,
    (r,o)=>o.observations[1].reference=o.observations[0].reference,(r,o)=>o.observations[1].control='',
    r=>r.scope='different',r=>r.stats.total--,r=>r.meta.recordCount--]) assert.throws(()=>pair(update));
  const {responses:r,observations:o}=fixtures();
  assert.throws(()=>O.compare(O.responses(r,'other'),O.observations(o,scope)));
  assert.equal(O.compare(null,O.observations(o,scope)).unmatched.length,4);
});
test('controller fields never enter the desk result',()=>{
  const values=pair(r=>Object.assign(r.records[1],{hostname:'private-note',target:'private-note',details:'private-note',approvedBy:'private-note'}));
  assert.equal(JSON.stringify(values,(_,v)=>typeof v==='bigint'?String(v):v).includes('private-note'),false);
});

test('incident responses require an exact engine and alert and cannot predate the alert',()=>{
  const {responses:r,observations:o,timeline:t}=fixtures();
  const first=t.alerts[0], another=t.alerts[1];
  const matching={...r.records[0],id:'since',timestamp:first.at};
  const additional=[
    matching,
    {...matching,id:'early',timestamp:'2026-12-30T08:04:59.999999999Z'},
    {...matching,id:'elsewhere',instanceId:'gallery'},
    {...matching,id:'collision',instanceId:'STUDIO'},
    {...matching,id:'different',alertId:another.id},
    {...matching,id:'repeated'},{...matching,id:'repeated'},
  ];
  r.records.push(...additional);
  r.meta.recordCount=r.stats.total=r.records.length;
  const reports=O.responses(r,scope), observations=O.observations(o,scope);
  const result=O.byAlert(reports,observations,scope);
  assert.deepEqual(result.linked(first.engine,first.id,first.at).map(x=>x.id),['demo-0','since']);
  assert.equal(result.linked(another.engine,another.id,another.at)[0].state,'Continued');
  assert.deepEqual(result.linked('missing',first.id,first.at),[]);
  assert.equal(result.rows.length,12);
  assert.throws(()=>O.byAlert(reports,observations,'adjacent'));
  assert.throws(()=>O.byAlert(null,observations,'adjacent'));
  assert.equal(O.byAlert(null,null,scope).linked('studio',first.id,first.at).length,0);
});
test('rollback evidence and ambiguous or notification actions cannot add a stop',()=>{
  for (const change of [{rollbackAt:'2026-12-30T08:12:09Z'}, {action:'Webhook'}, {action:'send_notification'}]) {
    const result=pair((r,o)=>{
      Object.assign(r.records[0],change);
      o.observations[0].action=r.records[0].action;
    });
    assert.equal(result.counts['Reported stop'],0);
  }
});

test('advisories and outcome notices survive without a group and show only the original local links',()=>{
  const {timeline:t}=fixtures();
  const result=open(t);
  assert.equal(result.cases.length,2);
  assert.equal(result.signals.length,2);
  const [local,app]=result.signals;
  assert.equal(local.distributed,true);
  assert.equal(local.member[11][1],5);
  assert.equal(local.related[0].member[0],'studio');
  assert.equal(local.related[0].member[1],t.alerts[3].id);
  assert.equal(local.related[1].member,undefined);
  assert.equal(app.member[8],'reported_allowed');
  delete t.alerts[4].reported_addresses;
  assert.equal(open(t).signals[0].member[11][1],null);
  for(const a of t.alerts) delete a.groups;
  t.groups=[];t.cross_engine_groups=0;
  assert.equal(open(t).signals.length,2);
  assert.equal(open(t).cases.length,0);
});
test('inconsistent advisory links and incompatible outcomes are rejected',()=>{
  for(const mutate of [
    a=>a[4].observation_only=false,a=>a[4].module='other',a=>a[4].reported_addresses=2,
    a=>a[4].reported_addresses=2**53,a=>a[4].related[0].row=2,a=>a[4].related[0].alert_id=a[1].id,
    a=>a[4].related[0]={alert_id:a[1].id,row:2},a=>delete a[4].related[0].row,
    a=>a[4].related.push(a[4].related[0]),a=>a[4].related[0].alert_id=a[4].id,
    a=>a[4].unresolved=0,a=>delete a[3].referenced_by,a=>a[3].referenced_by=[6],
    a=>a[5].observation_only=false,a=>a[5].module='other',a=>a[5].reported_addresses=4]){
    const {timeline:t}=fixtures();mutate(t.alerts);
    if(!t.alerts[4].unresolved)t.unresolved_references=0;
    assert.throws(()=>open(t));
  }
});
test('observation markers and reported address changes reopen a review without keeping raw data',()=>{
  const {timeline:t}=fixtures();
  const plan=D.workspace(scope);
  D.setReview(plan,open(t).cases[0],'team','reviewed');
  const first=t.alerts[0];
  first.observation_only=true;
  assert.equal(plan.notes.has(open(t).cases[0].key),false);
  Object.assign(first,{distributed_advisory:true,module:'threat_correlator',reported_addresses:3,summary:'do-not-copy'});
  const key=open(t).cases[0].key;
  D.setReview(plan,open(t).cases[0],'team','reviewed');
  const text=D.exportPlan(plan);
  assert.ok(!text.includes(first.summary));
  const next=D.importPlan(D.parse(text));
  assert.equal(next.notes.get(key).stage,'reviewed');
  first.reported_addresses++;
  assert.ok(!next.notes.has(open(t).cases[0].key));
});

test('two periods separate receipt changes, module changes and repeated clocks',()=>{
  const {coverage:data}=fixtures(), result=D.coverage(data), list=result.engines;
  assert.equal(result.comparison.compared,1);
  assert.equal(result.comparison.updated,1);
  assert.equal(result.comparison.newlyMissing,1);
  assert.equal(result.comparison.recovered,1);
  assert.equal(result.comparison.late,1);
  assert.equal(result.comparison.unverified,1);
  assert.equal(list.get('studio').period.changed,1);
  assert.deepEqual(list.get('studio').modules.get('runtime_watcher').was,{state:'reported',timing:'within'});
  assert.equal(list.get('annex').period.changed,null);
  assert.equal(list.get('annex').period.late,true);
  assert.equal(list.get('annex').period.different,true);
  data.engines[2].snapshot='2026-12-30T08:01:00.000000001Z';
  Object.assign(data.engines[2].comparison,{status:'compared',changed_modules:0});
  Object.assign(data.comparison,{compared_engines:2,unverified_order:0});
  assert.equal(D.coverage(data).engines.get('annex').period.changed,0);
  delete data.comparison;
  for(const entry of data.engines){
    delete entry.comparison;
    for(const m of entry.modules)delete m.previous;
  }
  assert.equal(D.coverage(data).comparison,null);
});
test('invalid order, invented comparisons and mismatched module changes do not survive import',()=>{
  for(const change of [r=>r.comparison.previous_as_of=r.as_of,r=>r.comparison.newly_missing--,
    r=>r.comparison.changed_module_rows++,r=>r.comparison.unverified_order--,r=>r.comparison.previous_unlisted=31,
    r=>r.engines[3].comparison.status='compared',r=>r.engines[3].comparison.changed_modules=0,
    r=>r.engines[0].comparison.changed_modules=2,r=>delete r.engines[0].modules[13].previous,
    r=>r.engines[0].modules[13].previous={state:'missing',timing:'overdue'},
    r=>r.engines[2].modules[0].previous={state:'missing',timing:'overdue'},
    r=>r.engines[0].comparison.previous_snapshot=r.engines[0].snapshot,
    r=>delete r.engines[0].comparison,r=>delete r.comparison]){
    const {coverage:r}=fixtures();change(r);assert.throws(()=>D.coverage(r));
  }
});

test('unrecognized labels, generic commands and invalid reversal fields never add a reported stop',()=>{
  for(const action of ['unrecognized','command','hold_order','notification','log_only','webhook','QUARANTINE_FILE']){
    const result=pair((r,o)=>{r.records[0].action=o.observations[0].action=action;});
    assert.equal(result.counts['Reported stop'],0,action);
  }
  for(const rollbackAt of [true,0,{},null,' ']){
    const result=pair(r=>{r.records[0].rollbackAt=rollbackAt;});
    assert.equal(result.counts['Reported stop'],0);
  }
});
test('the printed example is valid for the exported fictional report and never reads a target',()=>{
  const fs=require('node:fs'),path=require('node:path');
  const text=fs.readFileSync(path.join(__dirname,'../docs/fleet-desk/README.md'),'utf8');
  const observer=D.parse(text.split('```json')[1].split('```')[0]);
  const {responses}=fixtures();
  const result=O.compare(O.responses(responses,scope),O.observations(observer,scope));
  assert.equal(result.counts['Reported stop'],1);
  assert.equal(result.rows[0].items[0].reference,'check-0');
  assert.deepEqual(result.unmatched,[]);
});

test('module identities remain strings across coverage files, timeline alerts and imported plan keys',()=>{
  for(const bad of [['api_fortress'],{name:'api_fortress'},null,true,42]){
    const f=fixtures();
    f.coverage.engines[0].modules[1].module=bad;
    f.timeline.alerts[0].module=bad;
    assert.throws(()=>D.coverage(f.coverage));
    assert.throws(()=>open(f.timeline));
    const plan=D.parse(D.exportPlan(example(D,O).plan));
    const raw=JSON.parse(plan.reviews[0].key);
    raw[2][0][3]=bad;
    plan.reviews[0].key=JSON.stringify(raw);
    assert.throws(()=>D.importPlan(plan));
  }
});
