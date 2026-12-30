// Fictional, in-memory data. The same validators handle all selected JSON files.
function FleetExample(D=FleetDesk,O=FleetObservations,M=typeof module==='undefined'?FleetModules:require('./modules.js')) {
  const scope='art-studio';
  const plan=D.workspace(scope);
  for (const [name,owner] of [['studio','sage'],['gallery',''],['annex','river'],['workshop','']]) D.addEngine(plan,name,owner);
  const time=m=>'2026-12-30T08:'+String(m).padStart(2,'0')+':00Z';
  const engines=['studio','gallery','annex','workshop'].map((label,i)=>{
    const modules=D.ids.map(module=>{
      const missing=i===3, gap=i===0 && module==='runtime_watcher',off=i===1 && module==='deepfake_shield';
      return {module,state:missing?'unknown':gap?'missing':off?'off':'reported',
        timing:gap?'overdue':'unset',samples:missing||off?null:12,gaps:missing||off?null:gap?1:0};
    });
    return {label,snapshot:i===3?'unknown':time([10,11,1][i]),snapshot_timing:['within','within','overdue','missing'][i],
      roster:'expected',modules,sampled:[16,15,16,0][i],with_gaps:i===0?1:0,empty:0,off:i===1?1:0,
      unmeasured:i===3?16:0,expected:i===0?1:0,overdue:i===0?1:0,timing_unknown:0};
  });
  const input={as_of:time(13),max_age:'5m0s',engines,expected_engines:4,missing:1,received:3,
    unlisted:0,clock_unknown:0,overdue_snapshots:1};
  input.comparison={previous_as_of:time(6),previous_unlisted:0,compared_engines:1,
    newly_missing:1,now_received:1,still_missing:0,unverified_order:1,
    newly_overdue_snapshots:1,snapshots_back_within:0,changed_module_rows:1};
  for(const [i,entry] of engines.entries()) {
    entry.comparison={status:['compared','now_received','same_time','newly_missing'][i],
      previous_snapshot:i===1?'unknown':time([3,0,1,5][i]),
      previous_snapshot_timing:i===1?'missing':'within',changed_modules:i===0?1:null};
  }
  Object.assign(engines[0].modules.find(m=>m.module==='runtime_watcher'),{
    previous:{state:'reported',timing:'within'},age:'7m0s',limit:'5m0s',
    gap_counts:{missing:1,truncated:0,unavailable:0,stale:0,inconsistent:0}
  });
  D.setPriorities(plan,'studio',['network_guardian','api_fortress','runtime_watcher']);
  D.setPriorities(plan,'workshop',['iot_shield']);
  // In the example only, a reviewer has already attributed one undated file.
  const source=(key,state,values)=>({state,metrics:Object.keys(M.fields[key]).map(k=>({
    key:k,label:M.fields[key][k],value:values[k]??0
  }))});
  const modules=D.ids.map(name=>{
    const mapped=M.sections[name];
    const missing=name==='network_guardian'?'segment_coverage':name==='auth_fortress'?'session_state':'';
    const sections=mapped.filter(key=>key!==missing);
    const status=!mapped.length?'No mapping':sections.length?'Present':'No details';
    const row={name,status,sections,section_gaps:missing?[{key:missing,reason:'empty'}]:[]};
    if (sections.includes('enforcement_outcomes')) {
      row.application_outcomes=source('application_outcomes','Reported',
        name==='api_fortress'?{flagged:8,blocked:4,allowed:1,pending:2,unconfirmed:1}:{});
    }
    return row;
  });
  const total=Object.values(M.sections).flat().length;
  const summary={modules,received_builtins:16,with_details:13,disabled:0,outside_catalog:0,
    section_summary:{readable:total-2,total,modules_with_gaps:2},
    process_monitor:source('process_monitor','Degraded',{interval_seconds:15,tracked:9,observed_starts:12,failed_polls:1,baseline:8}),
    kernel_events:source('kernel_events','Degraded',{forks:24,execs:18,exits:11,loss_signals:2,extra_polls:4})};
  const summaries=new Map([['studio',M.evidence(summary)]]);
  const uuid=i=>'a0000000-0000-4000-8000-'+String(i).padStart(12,'0');
  const sources=['studio','gallery','annex'].map((engine,i)=>({engine,scope,rows:[2,1,1][i],not_shown:0}));
  const alerts=['studio','gallery','annex','studio'].map((engine,i)=>({
    engine,scope,row:i+1,at:time(5+i),id:uuid(11+i),severity:i<2?'HIGH':'MEDIUM',status:'OPEN',
    groups:[i<2?1:2],module:['api_fortress','injection_shield','auth_fortress','identity_monitor'][i],
    review_gap:'page_not_supplied'
  }));
  const groups=[0,1].map(i=>({scope,number:i+1,event_id:uuid(100+i),engine_count:2,
    members:alerts.slice(2*i,2*i+2).map((a,j)=>({row:a.row,engine:a.engine,role:j?'parent':'trigger'}))}));
  // These local notices have no cross-engine group. They must stay visible.
  alerts[3].referenced_by=[5];
  alerts.push({row:5,engine:'studio',scope,at:time(9),id:uuid(16),module:'threat_correlator',
    observation_only:true,distributed_advisory:true,reported_addresses:5,severity:'MEDIUM',status:'OPEN',
    related:[{alert_id:alerts[3].id,row:4},{alert_id:uuid(17)}],unresolved:1});
  alerts.push({row:6,engine:'gallery',scope,at:time(10),id:uuid(18),module:'api_fortress',
    observation_only:true,outcome:'reported_allowed',severity:'HIGH',status:'OPEN'});
  sources[0].rows++;sources[1].rows++;
  const chronology={alerts,groups,sources,cross_engine_groups:2,unresolved_references:1};
  const archive=D.timeline(chronology,scope);
  D.setReview(plan,archive.cases[1],'river','reviewing');
  const records=['studio','gallery','annex','gallery','studio'].map((instanceId,i)=>({
    instanceId,id:'demo-'+i,alertId:uuid(11+i),timestamp:time(6+i),action:'quarantine_file',status:'success',dryRun:i===3
  }));
  const executions={meta:{generator:'1SEC Dashboard',recordCount:5,exportedAt:time(13)},stats:{total:5},records};
  const journal={format:'1sec-observations-v1',scope,observer:'print-room',max_delay_seconds:120,
    observations:records.slice(0,4).map((r,i)=>({engine:r.instanceId,response_id:r.id,alert_id:r.alertId,
      action:r.action,reported_at:r.timestamp,observed_at:time(7+i),reference:'check-'+i,
      observed:i===1?'continued':'stopped',control:i===2?'failed':'passed'}))};
  function responseExample(recovery) {
    const source=structuredClone(executions),observed=structuredClone(journal);
    if (recovery) {
      observed.format='1sec-observations-v2';
      observed.recoveries=[];
      for (const [i,row] of source.records.entries()) {
        if (row.dryRun) continue;
        Object.assign(row,{rolledBack:true,reversible:true,rollbackAt:time(11)});
        if (i===4) continue; // A reversal without a service observation.
        observed.recoveries.push({engine:row.instanceId,response_id:row.id,alert_id:row.alertId,
          action:row.action,reported_at:row.timestamp,rollback_at:row.rollbackAt,observed_at:time(12),
          reference:'service-'+i,observed:i===1?'impaired':'restored',control:i===2?'failed':'passed'});
      }
    }
    return {responses:O.responses(source,scope),observations:O.observations(observed,scope)};
  }
  return {plan,summaries,coverage:D.coverage(input),timeline:archive,responseExample,...responseExample(false)};
}
if (typeof module!=='undefined') module.exports=FleetExample;
