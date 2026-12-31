'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const D=require('../docs/fleet-desk/fleet.js');
const P=require('../docs/fleet-desk/reviews.js');
const O=require('../docs/fleet-desk/observations.js');
const example=require('../docs/fleet-desk/example.js');
const saved=plan=>D.parse(D.exportPlan(plan));

function fixture(count=7,engine='paper') {
  const scope='print-room';
  const raw={sources:[{scope,engine,rows:count,not_shown:2}],unresolved_references:0,
    cross_engine_groups:0,groups:[],alerts:Array.from({length:count},(_,i)=>({
      row:i+1,scope,engine,id:'c0000000-0000-4000-8000-'+String(i+1).padStart(12,'0'),
      at:'2026-12-30T10:00:00Z',severity:'LOW',status:'OPEN',module:'other'
    }))};
  const timeline=D.timeline(raw,scope);
  return {scope,raw,timeline,items:timeline.individualAlerts,local:D.workspace(scope),peer:D.workspace(scope)};
}

test('each alert counts once and same-alias pairs never imply consensus',()=>{
  const {local,peer,timeline,items}=fixture();
  const pairs=[
    ['reed','valid','mica','false_alarm'],['reed','valid','mica','valid'],
    ['reed','valid','Reed','valid'],['reed','false_alarm','REED','insufficient'],
    ['reed','insufficient'],['','','mica','valid'],[]
  ];
  for (const [i,[a,b,c,d]] of pairs.entries()) {
    if (a) D.setJudgment(local,items[i],a,b);
    if (c) D.setJudgment(peer,items[i],c,d);
  }
  const before=D.exportPlan(local);
  const pair=P.start(local,timeline,saved(peer)), view=pair.project();
  assert.equal(view.total,7);
  assert.equal(view.matched,5);
  assert.equal(view.rows.length,7);
  for (const [i,k] of ['difference','consensus','duplicate','self','local','other','empty'].entries()) {
    assert.equal(view.groups[k].length,1);
    assert.equal(view.groups[k][0].item,items[i]);
    if (!['difference','other'].includes(k)) assert.throws(()=>pair.update(view.groups[k][0],'linen','valid'));
  }
  const self=P.start(local,timeline,saved(local)).project();
  assert.equal(self.groups.duplicate.length,5);
  assert.equal(self.groups.consensus.length,0);
  assert.equal(D.exportPlan(local),before);
});

test('comparison requires a timeline and exact scope, rejects malformed plans and accepts version 1',()=>{
  const {local,peer,timeline,items}=fixture(2);
  const v1=saved(peer);
  assert.equal(v1.format,'1sec-desk-v1');
  assert.equal(P.start(local,timeline,v1).project().groups.empty.length,2);
  assert.throws(()=>P.start(local,null,v1),/timeline/);
  assert.throws(()=>P.start(local,timeline,{...v1,scope:'Print-room'}),/same review scope/);
  assert.throws(()=>P.start(D.workspace('other'),timeline,saved(D.workspace('other'))),/different scope/);
  D.setJudgment(peer,items[0],'indigo','valid');
  for (const mutate of [
    value=>value.alertReviews.push(value.alertReviews[0]),
    value=>value.alertReviews[0].result='approved',
    value=>value.alertReviews[0].key=value.alertReviews[0].key.replace('print-room','x'),
    value=>value.format='1sec-desk-v1',
    value=>value.alertReviews[0].reviewer='unknown'
  ]) {
    const value=saved(peer);mutate(value);
    assert.throws(()=>P.start(local,timeline,value));
  }
  assert.deepEqual(saved(local),v1);
});

test('changed and unmatched records stay outside comparable rows on both sides',()=>{
  const {local,peer,timeline,items}=fixture(2), old=fixture(2);
  old.raw.alerts[0].severity='HIGH';
  const earlier=D.timeline(old.raw,old.scope).individualAlerts[0];
  const outside=fixture(1,'Paper').items[0];
  for (const plan of [local,peer]) {
    D.setJudgment(plan,items[0],'fern','valid');
    D.setJudgment(plan,earlier,'ash','false_alarm');
    D.setJudgment(plan,outside,'linen','insufficient');
  }
  const pair=P.start(local,timeline,saved(peer)), {groups,total,rows,matched}=pair.project();
  assert.equal(total,2);
  assert.equal(matched,1);
  assert.equal(rows.length,6);
  assert.equal(groups.empty.length,1);
  assert.equal(groups.duplicate.length,1);
  assert.deepEqual(groups.changed.map(r=>r.fields),[['severity'],['severity']]);
  assert.deepEqual(groups.missing.map(r=>r.engine),['Paper','Paper']);
  for (const row of [...groups.changed,...groups.missing]) {
    assert.equal(row.item,undefined);
    assert.throws(()=>pair.update(row,'reed','valid'));
  }
  assert.equal(P.start(local,fixture(0).timeline,saved(peer)).project().groups.missing.length,6);
});

test('nanoseconds, journal, observations, membership role and engine counts must match',()=>{
  const {plan,timeline}=example(D,O);
  const item=timeline.individualAlerts[0], peer=D.workspace(plan.scope);
  D.setJudgment(peer,item,'reed','insufficient');
  for (const [field,change] of [
    ['time',key=>key[1][2]=key[1][2].replace('000Z','001Z')],
    ['journal gap',key=>key[1][8]='journal_disabled'],
    ['status',key=>key[1][5]='ACKNOWLEDGED'],
    ['module',key=>key[1][3]='other'],
    ['observation details',key=>key[1].push([false,null,[]])],
    ['event references, roles or engine counts',key=>key[2][0][1]='parent'],
    ['event references, roles or engine counts',key=>key[2][0][2]=3]
  ]) {
    const input=saved(peer), record=input.alertReviews[0], key=JSON.parse(record.key);
    change(key);record.key=JSON.stringify(key);
    const view=P.start(plan,timeline,input).project();
    assert.equal(view.matched,0);
    assert.deepEqual(view.groups.changed[0].fields,[field]);
    assert.equal(view.groups.empty.length,timeline.alerts);
  }
});

test('only a local decision is exported, with independent undo and no incoming plan metadata',()=>{
  const {plan,timeline}=example(D,O), items=timeline.individualAlerts;
  D.setJudgment(plan,items[0],'ash','false_alarm');
  const before=D.exportPlan(plan), peer=D.workspace(plan.scope);
  D.addEngine(peer,'unrelated','roster-alias');
  D.setPriorities(peer,'unrelated',[D.ids[2]]);
  D.setReview(peer,timeline.cases[0],'case-alias','reviewed');
  for (const item of items.slice(0,2)) D.setJudgment(peer,item,'other-alias','valid');
  const input=saved(peer);
  input.alertReviews[0].note='outside-plan';
  const pair=P.start(plan,timeline,input);
  const {difference:[conflict],other:[one]}=pair.project().groups;
  for (const [alias,result] of [['other-ALIAS','valid'],['two names','valid'],['ash','false_alarm'],['ash',''],['ash','x']])
    assert.throws(()=>pair.update(conflict,alias,result));
  assert.equal(D.exportPlan(plan),before);
  pair.update(conflict,'ash','valid');
  pair.update(one,'elm','insufficient');
  const changed=pair.project().groups;
  assert.equal(changed.consensus.length,0);
  assert.equal(changed.edited.length,2);
  assert.deepEqual(D.importPlan(saved(plan)),plan);
  assert.doesNotMatch(D.exportPlan(plan),/unrelated|roster-alias|case-alias|other-alias|outside-plan/);
  assert.throws(()=>pair.update(conflict,'elm','insufficient'));
  for (const row of changed.edited) pair.update(row,'','',true);
  assert.equal(D.exportPlan(plan),before);
  assert.throws(()=>pair.update(changed.edited[0],'','',true));
});

test('a later manual review invalidates pending changes and undo',()=>{
  const {local,peer,timeline,items:[item]}=fixture(1);
  D.setJudgment(peer,item,'fern','valid');
  const pair=P.start(local,timeline,saved(peer)), first=pair.project().rows[0];
  pair.update(first,'ash','valid');
  assert.equal(saved(local).format,'1sec-desk-v2');
  pair.update(pair.project().rows[0],'','',true);
  assert.equal(saved(local).format,'1sec-desk-v1');
  pair.update(pair.project().rows[0],'ash','valid');
  const edit=pair.project().rows[0];
  D.setJudgment(local,item,'reed','insufficient');
  assert.throws(()=>pair.update(edit,'','',true));
  assert.throws(()=>pair.update(first,'ash','false_alarm'));
  assert.equal(pair.project().groups.difference.length,1);
  assert.equal(local.judgments.get(item.key).reviewer,'reed');
});

test('4096 judgments can be compared but a 4097th cannot be added',()=>{
  const {local,peer,timeline,items}=fixture(4096);
  for (const item of items) D.setJudgment(peer,item,'mica','valid');
  for (const item of items.slice(1)) D.setJudgment(local,item,'reed','valid');
  D.setJudgment(local,fixture(1,'foil').items[0],'reed','valid');
  const pair=P.start(local,timeline,saved(peer)), view=pair.project();
  assert.equal(view.matched,4096);
  assert.equal(view.groups.consensus.length,4095);
  assert.equal(view.groups.missing.length,1);
  assert.throws(()=>pair.update(view.groups.other[0],'reed','valid'),/4,096/);
  assert.equal(local.judgments.size,4096);
  assert.equal(local.judgments.has(items[0].key),false);
});

// Bind the real disclosure and label helpers to small in-memory elements.
// No browser, engine, file picker or remote data is involved.
function ui(data) {
  const fs=require('node:fs'), vm=require('node:vm');
  const read=file=>fs.readFileSync(require.resolve('../docs/fleet-desk/'+file),'utf8');
  const state={data,changes:0};
  class Node {
    constructor(tag) {this.tag=tag;this.children=[];this.value='';this.textContent='';}
    append(...nodes) {this.children.push(...nodes);}
    replaceChildren(...nodes) {this.children=nodes;}
    get options(){return this.children;}
    get childElementCount(){return this.children.length;}
    addEventListener(type,fn){this['on'+type]=fn;}
    setAttribute(name,value){this[name]=value;}
    setCustomValidity(message){this.error=message;}
    reportValidity(){this.focus();}
    focus(){state.focus=this;}
    querySelector(tag){return this.children.find(n=>n.tag===tag);}
    expand(){this.open=true;this.ontoggle();return this.children[1];}
  }
  const elements=new Map();
  for (const [,tag,id] of read('index.html').matchAll(/<(\w+) [^>]*?\bid="(compare[\w-]*|comparison|comparison-method)"/g)) {
    assert.ok(!elements.has(id));
    elements.set(id,new Node(tag));
  }
  const by=id=>{assert.ok(elements.has(id),id);return elements.get(id);};
  const document={createElement:tag=>new Node(tag),getElementById:by};
  const source=read('views.js')+'\n'+read('reviews.js')+'\nReviewPair;';
  const api=vm.runInNewContext(source,{document,FleetDesk:D,FleetObservations:O,AlertReview:require('../docs/fleet-desk/alerts.js')});
  state.view=api.bind({current:()=>state.data,guarded:fn=>fn(),message:message=>state.message=message,
    prompt:(title,description,button,accept)=>{state.accept=accept;},changed:()=>state.changes++});
  state.view.clear(data);
  return {state,by,list:by('compare-rows')};
}

test('example disclosure, confirmation, filters, focus, undo and discard are local to one comparison',()=>{
  const data={...example(D,O),example:true}, {state,by,list}=ui(data);
  assert.equal(by('compare-open').hidden,true);
  by('compare-example').onclick();
  assert.equal(data.plan.judgments.size,0);
  state.accept();
  assert.equal(data.plan.judgments.size,3);
  assert.equal(list.children.length,6);
  assert.equal(state.focus,by('compare-label'));
  const select=by('compare-kind');
  select.value='difference';select.onchange();
  assert.equal(list.children.length,1);
  const form=list.children[0].expand().querySelector('form');
  const alias=form.children[0].children[0];
  state.accept=null;
  alias.value='MICA';
  form.onsubmit({preventDefault(){}});
  assert.equal(state.accept,null);
  assert.equal(state.focus,alias);
  assert.match(alias.error,/different/);
  alias.value='ash';alias.oninput();
  assert.equal(alias.error,'');
  form.children[1].children[0].value='valid';
  const before=D.exportPlan(data.plan);
  form.onsubmit({preventDefault(){}});
  assert.equal(D.exportPlan(data.plan),before);
  state.accept();
  assert.equal(state.changes,2);
  assert.equal(state.focus,by('compare-count'));
  assert.match(list.children[0].textContent,/No results/);
  by('compare-reset').onclick();
  const query=by('compare-query');
  query.value=' ASH ';query.oninput();
  assert.equal(list.children.length,1);
  list.children[0].expand().querySelector('button').onclick();
  state.accept();
  assert.equal(D.exportPlan(data.plan),before);
  by('compare-reset').onclick();
  form.onsubmit({preventDefault(){}});
  by('compare-clear').onclick();
  assert.throws(()=>state.accept(),/Reopen/);
  assert.equal(data.pair,null);
  assert.equal(list.children.length,0);
  assert.equal(query.value,'');
  assert.equal(state.focus,by('compare-example'));
  assert.equal(D.exportPlan(data.plan),before);
});

test('comparison paginates, rejects a bad second file without changing the display and clears on reset',()=>{
  const {local,peer,timeline}=fixture(22), data={plan:local,timeline};
  const {state,by,list}=ui(data);
  assert.equal(by('compare-example').hidden,true);
  assert.equal(by('compare-open').hidden,false);
  state.view.attach(data,saved(peer));
  assert.equal(list.children.length,20);
  assert.throws(()=>state.view.attach(data,saved(D.workspace('another'))));
  assert.equal(list.children.length,20);
  by('compare-more').onclick();
  assert.equal(list.children.length,22);
  assert.equal(by('compare-more').hidden,true);
  assert.equal(state.focus,list.children[20].querySelector('summary'));
  state.view.clear(data);
  assert.equal(list.children.length,0);
  assert.equal(by('comparison').hidden,true);
  assert.equal(by('compare-open').hidden,false);
  state.view.clear();
  assert.equal(by('compare-open').hidden,true);
});
