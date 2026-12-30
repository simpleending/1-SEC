'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const D=require('../docs/fleet-desk/fleet.js');
const O=require('../docs/fleet-desk/observations.js');
const A=require('../docs/fleet-desk/alerts.js');
const example=require('../docs/fleet-desk/example.js');
function fixture() {
  let raw;
  const {plan,timeline}=example({...D,timeline:(t,s)=>{raw=t;return D.timeline(t,s)}},O);
  return {raw,plan,timeline};
}
function individual(n=1) {
  const scope='print';
  const raw={sources:[{scope,engine:'a',rows:n,not_shown:12}],unresolved_references:0,cross_engine_groups:0,groups:[],
    alerts:Array.from({length:n},(_,i)=>({scope,engine:'a',id:'b0000000-0000-4000-8000-'+String(i+1).padStart(12,'0'),
      row:i+1,module:D.ids[i%16],severity:i===1?'CRITICAL':'LOW',status:'OPEN',at:'2026-12-11T10:11:00Z',summary:'never-save'}))};
  return {raw,plan:D.workspace(scope),timeline:D.timeline(raw,scope)};
}
test('a standalone timeline has no groups but every supplied alert remains reviewable exactly once',()=>{
  const {plan,timeline}=individual(4096);
  const all=A.project(plan,timeline);
  assert.equal(all.total,4096);
  assert.equal(all.outside,4096);
  assert.equal(all.totals.unreviewed,4096);
  assert.equal(new Set(all.rows.map(r=>r.item.key)).size,4096);
  assert.equal(timeline.cases.length,0);
  assert.equal(timeline.omitted,12);
  assert.equal(A.project(plan,timeline,{urgent:true}).rows[0].item.member[4],'CRITICAL');
  for (const id of D.ids) assert.equal(A.project(plan,timeline,{module:id}).rows.length,256);
});
test('a repeated member has one local judgment even if it appears in two cross-engine groups',()=>{
  const {raw,plan}=fixture();
  raw.alerts[0].groups=[1,2];
  raw.groups[1].members.unshift({row:1,engine:'studio',role:'flagged'});
  const timeline=D.timeline(raw,plan.scope);
  const first=timeline.individualAlerts[0];
  assert.equal(first.groups.length,2);
  D.setJudgment(plan,first,'paper','false_alarm');
  const view=A.project(plan,timeline);
  assert.equal(view.total,6);
  assert.equal(view.totals.false_alarm,1);
  assert.equal(view.totals.unreviewed,5);
  assert.equal(view.outside,2);
  assert.equal(A.project(plan,timeline,{kind:'single'}).rows.length,2);
  assert.equal(A.project(plan,timeline,{kind:'false_alarm'}).rows.length,1);
  assert.equal(A.project(plan,timeline,{query:'  PAPER '}).rows.length,1);
  assert.equal(A.project(plan,timeline,{query:raw.groups[1].event_id}).rows.length,3);
  assert.equal(A.project(plan,timeline,{kind:'priority'}).rows.length,1);
  assert.deepEqual(A.project(plan,timeline,{module:'api_fortress'}).totals,{valid:0,false_alarm:1,insufficient:0,unreviewed:1});
  assert.equal(plan.notes.size,1);
});
test('a review belongs to this scope, identity, exact time, status, role and direct references',()=>{
  for (const change of [
    t=>t.alerts[0].id='c0000000-0000-4000-8000-000000000009',
    t=>t.alerts[0].at='2026-12-30T08:05:00.000000001Z',
    t=>t.alerts[0].status='ACKNOWLEDGED',t=>t.alerts[0].severity='LOW',
    t=>t.groups[0].members[0].role='parent',
    t=>t.groups[0].event_id='c0000000-0000-4000-8000-000000000099',
    t=>t.alerts[0].review_gap='journal_unavailable',t=>t.alerts[0].module='ai_containment'
  ]) {
    const {plan,raw,timeline}=fixture(),item=timeline.individualAlerts[0];
    D.setJudgment(plan,item,'viewer','valid');
    assert.throws(()=>D.setJudgment(D.workspace('other'),item,'viewer','valid'));
    change(raw);
    const view=A.project(plan,D.timeline(raw,plan.scope));
    assert.equal(view.totals.valid,0);assert.equal(view.unmatched,1);
    assert.equal(A.project(plan,timeline).totals.valid,1);
    assert.equal(A.project(plan,null).unmatched,1);
  }
});
test('each private judgment survives a plan round trip and can be removed without changing notes',()=>{
  const {plan,timeline}=fixture();
  const prior=structuredClone(plan.notes);
  for (const [i,item] of timeline.individualAlerts.entries()) D.setJudgment(plan,item,'reviewer',D.judgments[i%3]);
  const exported=D.exportPlan(plan);
  assert.equal(D.parse(exported).format,'1sec-desk-v2');
  const read=D.importPlan(D.parse(exported));
  assert.deepEqual(read,plan);
  assert.deepEqual(A.project(read,timeline).totals,{valid:2,false_alarm:2,insufficient:2,unreviewed:0});
  for (const item of timeline.individualAlerts) D.setJudgment(read,item,'','');
  assert.equal(read.judgments.size,0);
  assert.deepEqual(read.notes,prior);
  const one=individual();
  D.setJudgment(one.plan,one.timeline.individualAlerts[0],'writer','insufficient');
  assert.doesNotMatch(D.exportPlan(one.plan),/never-save/);
  D.setJudgment(one.plan,one.timeline.individualAlerts[0],'','');
  assert.equal(D.parse(D.exportPlan(one.plan)).format,'1sec-desk-v1');
});
test('an invalid local choice or altered plan cannot create a judgment',()=>{
  const {plan,timeline}=fixture(),item=timeline.individualAlerts[0];
  for(const [reviewer,result] of [['','valid'],['two words','valid'],['unknown','insufficient'],['alias','approved']])
    assert.throws(()=>D.setJudgment(plan,item,reviewer,result));
  D.setJudgment(plan,item,'artist','valid');
  for(const change of [
    p=>{p.format='1sec-desk-v1';},p=>{p.scope='other';},p=>{p.alertReviews.push(p.alertReviews[0]);},
    p=>{p.alertReviews[0].reviewer='';},p=>{p.alertReviews[0].result='';},p=>{p.alertReviews[0].key='[]';},
    p=>{p.alertReviews[0].key=p.alertReviews[0].key.replace('api_fortress','secret');},
    p=>{p.alertReviews[0].key=p.alertReviews[0].key.replace('"trigger"','"unrecognized"');}
  ]) {
    const parsed=D.parse(D.exportPlan(plan));change(parsed);assert.throws(()=>D.importPlan(parsed));
  }
});
test('source journal gaps and disagreements stay distinct from local judgments',()=>{
  const {raw,plan}=fixture(),r=raw.alerts[0];
  delete r.review_gap;
  r.review_decision={state:'status_mismatch',records:1,verdict:'FALSE_POSITIVE',reviewer_kind:'operator',at:'2026-12-30T08:10:00Z'};
  const t=D.timeline(raw,plan.scope);
  D.setJudgment(plan,t.individualAlerts[0],'paper','insufficient');
  assert.equal(A.project(plan,t,{kind:'disputed'}).rows.length,1);
  assert.equal(A.project(plan,t,{kind:'gap'}).rows.length,5);
  assert.equal(A.project(plan,t,{kind:'insufficient'}).rows.length,1);
  assert.equal(A.project(plan,t,{kind:'false_alarm'}).rows.length,0);
  assert.equal(t.individualAlerts[0].member[5],'OPEN');
});
test('module drill-down compares exact engine labels and keeps the unmatched count independent of filters',()=>{
  const {plan,timeline}=fixture();
  for (const a of timeline.individualAlerts) D.setJudgment(plan,a,'art','valid');
  assert.equal(A.project(plan,timeline,{module:'api_fortress'}).rows.length,2);
  const selected=A.project(plan,timeline,{module:'api_fortress',engine:'studio'});
  assert.equal(selected.rows.length,1);
  assert.equal(selected.unmatched,0);
  assert.equal(A.project(plan,timeline,{engine:'Studio'}).rows.length,0);
  assert.equal(A.project(plan,timeline,{engine:'stud'}).rows.length,0);
});

test('a decision belongs to one open prompt and only its explicit submitter can accept',()=>{
  const fs=require('node:fs'),vm=require('node:vm');
  const code=fs.readFileSync(require.resolve('../docs/fleet-desk/views.js'),'utf8');
  const {confirmAction}=vm.runInNewContext(code+'\nDeskViews;', {FleetDesk:D,FleetObservations:O});
  const dialog={open:false,showModal(){this.open=true},close(value){this.open=false;this.returnValue=value}};
  const yes={value:'accept'};
  const applied=[];
  const ask=id=>confirmAction(dialog,yes,()=>{assert.equal(dialog.open,false);applied.push(id)});
  function submit(button,submit=dialog.onsubmit) {
    let stopped=false;
    submit({submitter:button,preventDefault(){stopped=true}});
    assert.equal(stopped,true);
  }
  assert.ok(ask('first'));
  const old=dialog.onsubmit;
  assert.equal(ask('overlap'),false);
  dialog.oncancel();
  dialog.close('cancel');
  assert.deepEqual(applied,[]);
  for (const wrong of [{value:'cancel'},null,undefined,{value:'accept'}]) {
    assert.ok(ask('unconfirmed'));
    submit(wrong);
    assert.equal(dialog.returnValue,'cancel');
    assert.deepEqual(applied,[]);
  }
  assert.ok(ask('second'));
  submit(yes,old);
  assert.equal(dialog.open,true);
  const active=dialog.onsubmit;
  submit(yes);
  assert.equal(dialog.returnValue,'accept');
  assert.deepEqual(applied,['second']);
  submit(yes,active);
  assert.deepEqual(applied,['second']);
  assert.equal(dialog.onsubmit,null);
  assert.equal(dialog.oncancel,null);
});
