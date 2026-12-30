'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const fs=require('node:fs');
const path=require('node:path');
const D=require('../docs/fleet-desk/fleet.js');
const M=require('../docs/fleet-desk/modules.js');
const O=require('../docs/fleet-desk/observations.js');
const example=require('../docs/fleet-desk/example.js');

function files() {
  const raw={};
  const save=(api,key)=>(value,...args)=>{raw[key]=structuredClone(value);return api[key](value,...args);};
  const model=example({...D,coverage:save(D,'coverage')},O,{...M,evidence:save(M,'evidence')});
  return {...raw,model};
}
const metric=(s,key)=>s.metrics.find(m=>m.key===key);
const item=(file,id)=>file.modules.find(row=>row.name===id);
const api=file=>item(file,'api_fortress').application_outcomes;
const input=file=>file.engines[0].modules.find(m=>m.module==='runtime_watcher');

test('the fixed mappings match the current CLI field definitions without executing the CLI',()=>{
  const read=name=>fs.readFileSync(path.join(__dirname,'../cmd/1sec',name),'utf8').replaceAll('\r','');
  const single=read('module_evidence.go'),app=read('module_outcomes.go');
  const byName=new Map([...single.split('var evidenceSections = ')[1].split('\n}')[0]
    .matchAll(/"(\w+)":\s+\{([^}]+)\}/g)].map(([,k,v])=>[k,JSON.parse('['+v+']')]));
  assert.equal(byName.size,14);
  assert.deepEqual(Object.keys(M.sections),D.ids);
  assert.deepEqual(D.ids.filter(id=>!M.sections[id].length),['cloud_posture','ai_analysis_engine']);
  for(const id of D.ids) assert.deepEqual(M.sections[id],byName.get(id)??[]);
  for(const [type,text,variable] of [['process_monitor',single,'savedMonitorFields'],
    ['kernel_events',single,'savedKernelFields'],['application_outcomes',app,'savedOutcomeFields']]) {
    const go=text.split('var '+variable+' = ')[1].split('\n}')[0];
    assert.deepEqual(Object.entries(M.fields[type]),[...go.matchAll(/Key: "(\w+)", Label: "([^"]+)"/g)].map(m=>m.slice(1)));
  }
  const fields=read('dashboard_inputs.go').split('type inputGapCounts struct {')[1].split('\n}')[0];
  assert.deepEqual(D.reasonKeys,Array.from(fields.matchAll(/json:"([^"]+)"/g),m=>m[1]));
});
test('the operator can locate every module, named engine, owner and prior state without inflating missing counts',()=>{
  const {model}=files(),all=M.matrix(model);
  assert.deepEqual(all.rows.map(r=>r.id),D.ids);
  assert.deepEqual([all.shown,all.snapshots,all.missing,all.files,all.compared,all.overdue,all.receiptIssues,all.detailIssues],
    [64,3,1,1,1,1,2,4]);
  const changed=M.matrix(model,{kind:'changed'}).rows;
  assert.equal(changed.length,1);
  const row=changed[0].results[0];
  assert.equal(changed[0].id,'runtime_watcher');
  assert.equal(row.engine,'studio');
  assert.equal(row.owner,'sage');
  assert.deepEqual([row.input.age,row.input.limit,row.input.was.timing,row.input.reasons.missing],['7m0s','5m0s','within',1]);
  assert.equal(M.matrix(model,{kind:'missing-engine'}).shown,16);
  assert.equal(M.matrix(model,{kind:'no-input'}).shown,1);
  assert.equal(M.matrix(model,{kind:'unmapped'}).shown,2);
  assert.equal(M.matrix(model,{kind:'diagnostics'}).shown,2);
  assert.equal(M.matrix(model,{kind:'unassigned'}).shown,32);
  assert.equal(M.matrix(model,{kind:'no-summary'}).shown,48);
  assert.equal(M.matrix(model,{kind:'sections',priority:true}).shown,3);
  assert.equal(M.matrix(model,{kind:'overdue',engine:'annex'}).shown,0);
  assert.equal(M.matrix(model,{kind:'overdue',engine:'studio'}).shown,1);
  for (const id of D.ids) for (const term of [id.toUpperCase(),D.catalog[id]]) {
    assert.deepEqual(M.matrix(model,{term:'  '+term+'  '}).rows.map(x=>x.id),[id]);
  }
});
test('an absent report, a missing engine and an unlisted engine cannot substitute for one another',()=>{
  const {model}=files();
  model.plan.roster.delete('studio');D.addEngine(model.plan,'other','sage');
  let view=M.matrix(model);
  assert.deepEqual([view.outside,view.missing,view.files,view.snapshots],[1,2,0,2]);
  assert.equal(view.rows.some(r=>r.results.some(x=>x.engine==='studio')),false);
  assert.equal(M.matrix(model,{engine:'stUdIo'}).rows.length,0);
  model.coverage=null;
  view=M.matrix(model);
  assert.equal(view.missing,null);
  assert.equal(view.snapshots,0);
  assert.equal(M.matrix(model,{kind:'missing-engine'}).shown,0);
  model.plan.roster.clear();
  assert.equal(M.matrix(model).rows.length,0);
});
test('all 32 expected engines with 16 inputs each remain addressable',()=>{
  const {model,coverage}=files();
  const base=coverage.engines[0];
  delete base.comparison;
  delete input(coverage).previous;
  delete coverage.comparison;
  coverage.engines=[];
  model.plan=D.workspace('atelier');
  for (let i=0;i<32;i++) {
    const label='press-'+i;
    D.addEngine(model.plan,label);
    coverage.engines.push({...base,label});
  }
  Object.assign(coverage,{missing:0,received:32,expected_engines:32,overdue_snapshots:0});
  model.coverage=D.coverage(coverage);
  const view=M.matrix(model);
  assert.equal(view.shown,512);
  assert.equal(view.receiptIssues,32);
  assert.equal(view.files,0);
  assert.equal(M.matrix(model,{kind:'gaps',engine:'press-31'}).shown,1);
  assert.equal(M.matrix(model,{kind:'changed'}).shown,0);
});
test('priority edits round-trip without retaining summary fields, and a v1 plan stays compatible',()=>{
  const {model}=files();
  const plan=model.plan;
  const saved=D.exportPlan(plan);
  assert.doesNotMatch(saved,/failed_polls|kernel_events|process_monitor|gap_counts|reported blocked/i);
  assert.equal(D.parse(saved).format,'1sec-desk-v2');
  assert.deepEqual(D.importPlan(D.parse(saved)),plan);
  assert.equal(M.matrix(model,{priority:true}).shown,4);
  D.setPriorities(plan,'studio',['runtime_watcher','api_fortress']);
  assert.deepEqual(plan.roster.get('studio').priority,['api_fortress','runtime_watcher']);
  for (const invalid of [['bad'],['api_fortress','api_fortress'],[['api_fortress']],null,7,'api_fortress']) {
    const x=D.parse(saved);x.roster[0].priority=invalid;
    assert.throws(()=>D.importPlan(x));
  }
  assert.throws(()=>D.setPriorities(plan,'STUDIO',[]));
  assert.throws(()=>D.setPriorities(plan,'unlisted',[]));
  const downgrade=D.parse(saved);
  downgrade.format='1sec-desk-v1';
  assert.throws(()=>D.importPlan(downgrade));
  D.setPriorities(plan,'studio',[]);D.setPriorities(plan,'workshop',[]);
  assert.equal(D.parse(D.exportPlan(plan)).format,'1sec-desk-v1');
  assert.deepEqual(D.importPlan(D.parse(D.exportPlan(plan))),plan);
});

test('gap counts reconcile all five reasons and keep absence distinct from zero',()=>{
  for (const reason of D.reasonKeys) {
    const {coverage,model}=files(),r=input(coverage);
    r.state=reason;
    r.gap_counts.missing=0;
    r.gap_counts[reason]=1;
    model.coverage=D.coverage(coverage);
    assert.equal(M.matrix(model,{kind:reason}).shown,1);
    r.gap_counts[reason]=0;
    assert.throws(()=>D.coverage(coverage),/gap reasons/);
  }
  const {coverage,model}=files(),r=input(coverage);
  delete r.gap_counts;
  model.coverage=D.coverage(coverage);
  assert.equal(M.matrix(model,{kind:'gaps'}).shown,1);
  assert.equal(M.matrix(model,{kind:'missing-engine'}).shown,16);
  assert.equal(M.matrix(model,{kind:'stale'}).shown,0);
  assert.equal(M.matrix(model,{kind:'missing'}).shown,0);
  assert.equal(model.coverage.engines.get('studio').modules.get(r.module).reasons,null);
  for(const patch of [{missing:2},{missing:0,unavailable:1},{unknown:0},{truncated:null},{missing:-2},
    {missing:Number.MAX_SAFE_INTEGER+1}]) {
    const file=files().coverage;
    Object.assign(input(file).gap_counts,patch);
    assert.throws(()=>D.coverage(file),/gap reasons/);
  }
});
test('receipt limits retain nanosecond precision and malformed clocks stay out of view',()=>{
  for (const [age,limit,timing] of [['0s','1s','within'],['1ns','2ns','within'],['1µs','999ns','overdue'],
    ['1.001ms','1ms','overdue'],['1h0m0.000000001s','1h0m0s','overdue'],['5m0s','5m0s','within']]) {
    const {coverage}=files(),r=input(coverage);
    Object.assign(r,{age,limit,timing});
    coverage.engines[0].overdue=Number(timing==='overdue');
    assert.equal(D.coverage(coverage).engines.get('studio').modules.get(r.module).age,age);
    r.timing=timing==='within'?'overdue':'within';
    assert.throws(()=>D.coverage(coverage),/timing/);
  }
  for (const age of [null,'3m','1h61m1s','5m60s','1.5ns','33','0ms','1m1ms','+20s','-1s','1.0000000001s',
    '2562047h47m16.854775808s','<img>',['5m0s']]) {
    const {coverage}=files();
    input(coverage).age=age;
    assert.throws(()=>D.coverage(coverage));
  }
  const {coverage}=files();
  coverage.engines[0].snapshot_age='3m0s';
  assert.equal(D.coverage(coverage).engines.get('studio').age,'3m0s');
  coverage.engines[0].snapshot_age='3m0.000000001s';
  assert.throws(()=>D.coverage(coverage),/snapshot age/);
  delete coverage.engines[0].snapshot_age;
  coverage.max_age='1h0m0s';
  assert.throws(()=>D.coverage(coverage),/limit/);
});
test('module summaries ignore arbitrary labels, filenames and notes and keep unknown counters explicit',()=>{
  const {evidence:f}=files();
  const raw=metric(f.process_monitor,'unreadable');
  raw.label='private operator note';raw.value=null;
  f.engine='private machine';f.attachment='private path';item(f,'api_fortress').note='private label';
  f.modules.reverse();f.process_monitor.metrics.reverse();f.outside_catalog=2;
  const detail=M.evidence(f),runtime=detail.modules.get('runtime_watcher');
  assert.equal(runtime.sources[0].counts.unreadable,null);
  assert.equal(runtime.sources[1].counts.loss_signals,2);
  assert.doesNotMatch(JSON.stringify([...detail.modules.values()]),/private/);
  assert.deepEqual([detail.outside,detail.withGaps,detail.withDetails],[2,2,13]);
  assert.equal(detail.modules.get('cloud_posture').status,'No mapping');
  assert.equal(detail.modules.get('cloud_posture').review,false);
});
test('summaries reject impossible identities, counters, totals, section splits and source names',()=>{
  for(const change of [
    f=>f.modules.pop(), f=>f.modules[0].name=['network_guardian'],f=>f.modules[0].name='__proto__',
    f=>f.modules[1]=f.modules[0], f=>f.modules[0].sections=['segment_coverage'],
    f=>f.modules[1].sections[0]='unrecognized',f=>f.modules[0].section_gaps[0].reason='invalid_parent',
    f=>f.modules[0].section_gaps[0].reason='other',f=>f.modules[0].status='Disabled',
    f=>item(f,'cloud_posture').status='No details', f=>f.disabled++, f=>f.received_builtins--,
    f=>f.with_details++, f=>f.section_summary.modules_with_gaps++,f=>f.section_summary.readable--,
    f=>f.section_summary.total--, f=>f.outside_catalog=113, f=>f.total=16, f=>f.baseline={},
    f=>f.kernel_events.metrics.pop(), f=>f.kernel_events.state='Not configured',
    f=>f.process_monitor.state='Unavailable', f=>f.process_monitor.metrics[1].key='interval_seconds',
    f=>metric(f.process_monitor,'interval_seconds').value=0,f=>metric(f.process_monitor,'interval_seconds').value=61,
    f=>metric(f.kernel_events,'loss_signals').value=-1,f=>metric(f.kernel_events,'execs').value=2**53,
    f=>metric(f.kernel_events,'forks').key=['forks'], f=>f.kernel_events.state='Not reported',
    f=>delete item(f,'api_fortress').application_outcomes,
    f=>item(f,'iot_shield').application_outcomes=api(f)
  ]) {
    const {evidence:f}=files();change(f);
    assert.throws(()=>M.evidence(f),undefined,String(change));
  }
});
test('missing, disabled and absent detail rows do not create synthetic source values',()=>{
  const {evidence:f}=files();
  Object.assign(item(f,'runtime_watcher'),{status:'Missing',sections:[]});
  Object.assign(item(f,'api_fortress'),{status:'Disabled',sections:[]});
  delete item(f,'api_fortress').application_outcomes;
  f.disabled=1;f.received_builtins--; f.with_details-=2;
  f.section_summary.readable-=5;f.section_summary.total-=5;
  assert.throws(()=>M.evidence(f));
  for (const source of [f.process_monitor,f.kernel_events]) {
    source.state='Not reported';
    for(const m of source.metrics) m.value=null;
  }
  const details=M.evidence(f);
  assert.equal(details.modules.get('runtime_watcher').sources.length,0);
  assert.equal(details.modules.get('api_fortress').sources.length,0);
  assert.equal(details.modules.get('auth_fortress').parts[0].reason,'empty');
});
test('reported outcomes balance before display and distinguish a zero from an incomplete split',()=>{
  const {evidence:f}=files(),s=api(f);
  const source=()=>M.evidence(f).modules.get('api_fortress').sources[0];
  assert.equal(source().counts.blocked,4);
  assert.equal(source().counts.contradictory,0);
  metric(s,'evicted').value=24;
  assert.equal(source().counts.flagged,8);
  metric(s,'blocked').value=5;
  assert.throws(source);
  metric(s,'blocked').value=4;
  metric(s,'evicted').value=null;
  assert.throws(source);
  s.state='Partial';assert.equal(source().counts.flagged,8);
  metric(s,'pending').value=null;
  assert.throws(source);
  for(const m of s.metrics.slice(0,6))m.value=null;
  assert.equal(source().counts.flagged,null);
  s.state='Inconsistent';assert.equal(source().review,true);
  s.state='Off';assert.throws(source);
  for(const m of s.metrics)m.value=null;
  assert.equal(source().state,'Off');
  s.state='Unknown';assert.equal(source().state,'Unknown');
  s.state='Reported';assert.throws(source);
});
