'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const D=require('../docs/fleet-desk/fleet.js');
const O=require('../docs/fleet-desk/observations.js');
const example=require('../docs/fleet-desk/example.js');
const scope='art-studio';
function read(change=()=>{}){
  let r,o;
  const view=example(D,{...O,responses:(v,s)=>{r=v;return O.responses(v,s);},
    observations:(v,s)=>{o=v;return O.observations(v,s);}});
  view.responseExample(true);
  change(r.records[0],o.recoveries[0],r,o);
  return {r,o};
}
function result(change){
  const {r,o}=read(change);
  const json=x=>D.parse(JSON.stringify(x));
  return O.compare(O.responses(json(r),scope),O.observations(json(o),scope));
}

test('a rollback is separate from restoration and a recovered response never adds a stop',()=>{
  const x=result();
  assert.deepEqual(x.rows.map(r=>r.recovery?.state),['Reported restored','Still impaired','Inconclusive',undefined,'Missing follow-up']);
  assert.equal(x.counts['Reported stop'],0);
  assert.equal(x.recoveryCounts['Reported restored'],1);
  assert.equal(x.recoveryCounts['Missing follow-up'],1);
  assert.deepEqual(x.unmatchedRecoveries,[]);
  assert.equal(x.rows[0].reversal.stamp.utc,'2026-12-30T08:11:00.000000000Z');
  const {r}=read();
  const noObserver=O.compare(O.responses(r,scope));
  assert.equal(noObserver.recoveryCounts['Missing follow-up'],4);
  assert.equal(noObserver.recoveryCounts['Reported restored'],0);
});
test('recovery requires order, a matching rollback timestamp, and an independent passing control',()=>{
  const iso='2026-12-30T08:';
  for(const [patch,state] of [
    [{observed:'unknown'},'Inconclusive'],[{control:'unknown'},'Inconclusive'],[{control:'failed'},'Inconclusive'],
    [{observed_at:iso+'11:00Z'},'Inconclusive'],[{observed_at:iso+'10:59.999999999Z'},'Inconclusive'],
    [{observed_at:iso+'11:00.000000001Z'},'Reported restored'],
    [{observed_at:iso+'13:00Z'},'Reported restored'],[{observed_at:iso+'13:00.000000001Z'},'Inconclusive'],
    [{rollback_at:iso+'11:00.000000001Z'},'Conflicting'],[{reported_at:iso+'06:00.000000001Z'},'Conflicting'],
    [{action:'second'},'Conflicting'],[{alert_id:'other'},'Conflicting'],[{engine:'Studio'},'Missing follow-up'],
    [{response_id:'prior'},'Missing follow-up'],[{rollback_at:'2026-12-30T10:11:00+02:00'},'Reported restored']
  ]) {
    const x=result((r,f)=>Object.assign(f,patch));
    assert.equal(x.rows[0].recovery.state,state,JSON.stringify(patch));
    assert.equal(x.unmatchedRecoveries.length,state==='Missing follow-up'?1:0);
  }
});
test('a late rollback, missing clock, incomplete approval or ambiguous execution cannot establish recovery',()=>{
  for (const patch of [{status:'failed'},{rolledBack:false},{rollbackAt:'invalid'},{dryRun:true},{action:'webhook'},
    {reversible:false},{reversible:'true'},{dryRun:'false'},{reversible:undefined},{rolledBack:undefined},
    {approvalStatus:'pending'},{approvalStatus:'rejected'},{approvalRequired:true},{approvalRequired:'false'},
    {rollbackAt:'2026-12-30T08:06:00Z'},{rollbackAt:'2026-12-30T08:13:00.000000001Z'}]) {
    const x=result(r=>Object.assign(r,patch));
    assert.equal(x.rows[0].recovery.state,'Unconfirmed reversal',JSON.stringify(patch));
    assert.equal(x.counts['Reported stop'],0);
  }
  assert.equal(result((r,f,file)=>delete file.meta.exportedAt).rows[0].recovery.state,'Unconfirmed reversal');
  const absent=result(r=>{delete r.rolledBack;delete r.rollbackAt;});
  assert.equal(absent.rows[0].recovery.state,'Conflicting');
  assert.equal(absent.counts['Reported stop'],0);
});
test('repeated or disputed observations are reconciled once per response, independent of file order',()=>{
  for(const reverse of [true,false]) {
    for(const [patch,expected] of [[{},'Reported restored'],[{observed:'impaired'},'Conflicting'],[{control:'failed'},'Inconclusive']]) {
      const x=result((r,f,_,o)=>{
        o.recoveries.push({...f,reference:'again',...patch});
        if(reverse)o.recoveries.reverse();
      });
      assert.equal(x.rows[0].recovery.state,expected);
      assert.equal(x.recoveryCounts['Reported restored'],Number(expected==='Reported restored'));
    }
  }
  const x=result((r,f,file)=>{file.records[1].id=r.id;file.records[1].instanceId=r.instanceId;});
  assert.equal(x.recoveryCounts['Reported restored'],0);
  assert.equal(x.rows[0].recovery.items.length,0);
  assert.ok(x.unmatchedRecoveries.includes('service-0'));
});
test('a follow-up must use a separate reference and cannot leak into the first phase or a different scope',()=>{
  for(const edit of [
    (r,f,_,o)=>{o.format='1sec-observations-v1';}, (r,f,_,o)=>{o.scope='other';},
    (r,f,_,o)=>{o.observer='Studio';}, (r,f)=>{f.reference='check-0';},
    (r,f)=>{f.reference='service-1';},(r,f)=>{f.observed='stopped';},
    (r,f,_,o)=>{o.observations[0].rollback_at=f.rollback_at;},
    (r,f)=>{delete f.rollback_at;},(r,f)=>{f.control='claimed';},
    (r,f,_,o)=>{delete o.recoveries;},(r,f,_,o)=>{o.recoveries=Array(8193).fill(f);}
  ]) assert.throws(()=>result(edit));
});
test('follow-up evidence stays out of exported plans and ignores raw destination data',()=>{
  const x=result((r,f)=>{r.target=f.target=f.notes='private string';});
  const raw=JSON.stringify(x,(_,v)=>typeof v==='bigint'?String(v):v);
  assert.doesNotMatch(raw,/private string/);
  const {r,o}=read();
  const model=example(D,O);
  model.observations=O.observations(o,scope);model.responses=O.responses(r,scope);
  assert.doesNotMatch(D.exportPlan(model.plan),/service-0|rollback_at|observed_at|print-room/);
  const outside=O.compare(null,model.observations);
  assert.equal(outside.unmatchedRecoveries.length,3);
  assert.equal(outside.unmatched.length,4);
});

test('the documented follow-up example matches the fictional rollback and the first version stays readable',()=>{
  const fs=require('node:fs'),path=require('node:path');
  const examples=fs.readFileSync(path.join(__dirname,'../docs/fleet-desk/README.md'),'utf8')
    .split('```json').slice(1).map(s=>D.parse(s.split('```')[0]));
  assert.equal(examples.length,2);
  const {r}=read();
  const x=O.compare(O.responses(r,scope),O.observations(examples[1],scope));
  assert.equal(x.recoveryCounts['Reported restored'],1);
  assert.equal(x.recoveryCounts['Missing follow-up'],3);
  assert.equal(O.observations(examples[0],scope).recoveries.size,0);
});
