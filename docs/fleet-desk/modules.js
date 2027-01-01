// Projection of the two existing CLI JSON formats. There is no engine name or
// clock in a modules evidence report. The user supplies that association.
const FleetModules = (D => {
  'use strict';
  const {need,object,list,number}=D;
  const sections={
    network_guardian:['threat_intelligence','segment_coverage'],
    api_fortress:['response_header_inputs','request_checks','enforcement_outcomes'],
    iot_shield:['device_inventory'],
    injection_shield:['enforcement_outcomes'],
    supply_chain:['build_provenance'],
    ransomware:['canaries'],
    auth_fortress:['session_state','sign_in_history','leaked_passwords'],
    deepfake_shield:['content_credentials'],
    identity_monitor:['account_lifecycle','service_account_memory'],
    llm_firewall:['enforcement_outcomes'],
    ai_containment:['role_policy'],
    data_poisoning:['dataset_lineage','model_files','model_outputs','tracked_names'],
    quantum_crypto:['cbom'],
    runtime_watcher:['process_monitor','file_integrity'],
    cloud_posture:[],ai_analysis_engine:[]
  };
  const fields={
    process_monitor:{
      interval_seconds:'Poll interval (s)',tracked:'Tracked',observed_starts:'Observed starts',
      dropped_starts:'Dropped starts',failed_polls:'Failed polls',unreadable:'Unreadable at last poll',
      command_line_unknown:'Command line unknown',baseline:'Running at startup'
    },
    kernel_events:{
      forks:'Forks',execs:'Execs',exits:'Exits',loss_signals:'Loss signals',extra_polls:'Extra polls'
    },
    application_outcomes:{
      flagged:'Flagged',blocked:'Reported blocked',allowed:'Reported allowed',pending:'Pending',
      contradictory:'Conflicting reports',unconfirmed:'Unconfirmed',untracked:'No usable request ID',
      evicted:'Evicted early',rejected:'Rejected reports'
    }
  };
  const sourceStates=['Not reported','Unknown','Observed','Degraded','Starting','Stopped'];
  const reasons=['absent','null','empty','invalid','invalid_parent'];
  const requestFields=['flagged','blocked','allowed','pending','contradictory','unconfirmed'];
  function outcomes(state,counts) {
    const error='Application totals disagree with their reported status.';
    need(['Reported','Off','Partial','Unknown','Inconsistent'].includes(state),error);
    const split=requestFields.map(key=>counts[key]);
    const complete=split.every(number);
    const diagnostics=[counts.untracked,counts.evicted,counts.rejected];
    need(complete || split.every(v=>v===null),error);
    if (complete) {
      let remaining=counts.flagged;
      for (const count of split.slice(1)) {
        need(count<=remaining,error);
        remaining-=count;
      }
      need(!remaining && state===(diagnostics.every(number)?'Reported':'Partial'),error);
    } else {
      need(state!=='Reported',error);
      if (state==='Off'||state==='Unknown') need(diagnostics.every(v=>v===null),error);
    }
    // The last three numbers are diagnostics, never part of the denominator.
    return state!=='Reported' || split.slice(2).some(v=>v>0) || diagnostics.some(v=>v>0);
  }
  function source(raw,type,reported=true) {
    const keys=Object.keys(fields[type]);
    const error='Check the source state and counter fields in the module summary.';
    need(object(raw) && list(raw.metrics,keys.length) && raw.metrics.length===keys.length,error);
    const counts=Object.create(null);
    for (const m of raw.metrics) {
      need(object(m) && typeof m.key==='string' && keys.includes(m.key) &&
        !Object.hasOwn(counts,m.key) && (m.value===null || number(m.value)),error);
      counts[m.key]=m.value;
    }
    const state=raw.state;
    let review;
    if (type==='application_outcomes') {
      review=outcomes(state,counts);
    } else {
      const host=type==='process_monitor';
      need(sourceStates.includes(state) || state===(host?'Not configured':'Unavailable'),error);
      if (!reported) need(state==='Not reported',error);
      if (state==='Not reported') need(keys.every(k=>counts[k]===null),error);
      if (host && counts.interval_seconds!==null) need(counts.interval_seconds>=1 && counts.interval_seconds<=60,error);
      review=state!=='Observed' || keys.some(k=>counts[k]===null) || (host ?
        [counts.dropped_starts,counts.failed_polls,counts.unreadable,counts.command_line_unknown].some(v=>v>0) :
        counts.loss_signals>0);
    }
    return {type,state,counts,review};
  }
  function evidence(data) {
    const error='Use one full 1sec modules evidence --json summary with all 16 built-ins.';
    need(object(data) && list(data.modules,D.ids.length) && data.modules.length===D.ids.length &&
      !Object.hasOwn(data,'engines') && !Object.hasOwn(data,'total') && !Object.hasOwn(data,'baseline'),error);
    const modules=new Map();
    let received=0,disabled=0,withDetails=0,readable=0,total=0,withGaps=0;
    for (const item of data.modules) {
      need(object(item) && typeof item.name==='string' && Object.hasOwn(sections,item.name) &&
        !modules.has(item.name),error);
      const {name:id,status,section_gaps:gaps,sections:present}=item;
      const expected=sections[id];
      need(list(present,expected.length) && list(gaps,expected.length),error);
      const missing=status==='Missing', off=status==='Disabled';
      const enabled=!missing && !off;
      const n=enabled?expected.length:0;
      need(present.length+gaps.length===n && (!enabled || status===
        (!n?'No mapping':present.length?'Present':'No details')),error);
      const why=new Map();
      for (const gap of gaps) {
        need(object(gap) && expected.includes(gap.key) && reasons.includes(gap.reason) && !why.has(gap.key),error);
        why.set(gap.key,gap.reason);
      }
      if ([...why.values()].includes('invalid_parent')) {
        need(expected.every(k=>why.get(k)==='invalid_parent'),error);
      }
      need(!enabled || (new Set(present).size===present.length &&
        expected.every(k=>present.includes(k)!==why.has(k))),error);
      if (!missing) received++;
      if (off) disabled++;
      if (present.length) withDetails++;
      if (gaps.length) withGaps++;
      readable+=present.length;
      total+=n;
      const sources=[];
      if (present.includes('enforcement_outcomes')) {
        sources.push(source(item.application_outcomes,'application_outcomes'));
      } else need(!Object.hasOwn(item,'application_outcomes'),error);
      if (id==='runtime_watcher') {
        const hasProcess=present.includes('process_monitor');
        const monitor=source(data.process_monitor,'process_monitor',hasProcess);
        const kernel=source(data.kernel_events,'kernel_events',hasProcess && monitor.state!=='Not reported');
        if (hasProcess) sources.push(monitor,kernel);
      }
      modules.set(id,{id,status,parts:enabled?expected.map(key=>({key,reason:why.get(key)??null})):[],
        sources,review:missing || off || gaps.length>0 || sources.some(s=>s.review)});
    }
    const summary=data.section_summary;
    need(data.received_builtins===received && data.disabled===disabled && data.with_details===withDetails &&
      number(data.outside_catalog) && data.outside_catalog<=128-received && object(summary) &&
      summary.readable===readable && summary.total===total && summary.modules_with_gaps===withGaps,
      'The module summary totals disagree with its rows.');
    return {modules,received,disabled,withDetails,readable,total,withGaps,outside:data.outside_catalog};
  }

  function pair(r,id,files) {
    const attachment=files?.get(r.engine.toLowerCase());
    const info=attachment?.modules.get(id);
    const input=r.entry?.timing==='missing'?undefined:r.entry?.modules.get(id);
    const partIssue=!!info?.review;
    return {engine:r.engine,owner:r.owner,entry:r.entry,status:r.status,info,input,
      receiptIssue:!!input?.check,partIssue,changed:!!input?.was,
      priority:r.priority?.includes(id)??false};
  }
  function match(row,kind) {
    const {input,info}=row;
    switch (kind) {
      case 'input':return row.receiptIssue;
      case 'gaps':return input?.gaps>0;
      case 'overdue':return input?.timing==='overdue';
      case 'disabled':return input?.state==='off' || info?.status==='Disabled';
      case 'no-input':return !!input && !input.samples;
      case 'changed':return row.changed;
      case 'sections':return row.partIssue;
      case 'diagnostics':return !!info?.sources.some(s=>s.review);
      case 'unmapped':return info?.status==='No mapping';
      case 'unassigned':return !row.owner;
      case 'missing-engine':return row.status==='Missing';
      case 'no-summary':return !info;
      case '':return true;
      default:return D.reasonKeys.includes(kind) && input?.reasons?.[kind]>0;
    }
  }
  function matrix({plan,coverage,summaries},{engine='',term='',kind='',priority=false}={}) {
    // A file can't add an unexpected engine to the denominator. Likewise a
    // missing snapshot is a single absence, not 16 reported module failures.
    const roster=D.roster(plan,coverage);
    const planned=roster.filter(r=>r.expected);
    const selected=planned.filter(r=>!engine || r.engine===engine);
    const rows=[],search=term.trim().toLowerCase();
    let receiptIssues=0,detailIssues=0,shown=0;
    for (const id of D.ids) {
      const pairs=selected.map(r=>pair(r,id,summaries));
      receiptIssues+=pairs.filter(r=>r.receiptIssue).length;
      detailIssues+=pairs.filter(r=>r.partIssue).length;
      if (search && !id.includes(search) && !D.catalog[id].toLowerCase().includes(search)) continue;
      const results=pairs.filter(r=>(!priority || r.priority) && match(r,kind));
      if (!results.length) continue;
      shown+=results.length;
      rows.push({id,results,sampled:results.filter(r=>r.input?.samples>0).length,
        receiptIssues:results.filter(r=>r.receiptIssue).length,detailIssues:results.filter(r=>r.partIssue).length,
        summaries:results.filter(r=>r.info).length,changed:results.filter(r=>r.changed).length});
    }
    const compared=selected.filter(r=>r.entry?.period?.status==='compared').length;
    const snapshots=selected.filter(r=>r.entry && r.entry.timing!=='missing').length;
    const files=selected.filter(r=>summaries?.has(r.engine.toLowerCase())).length;
    return {rows,shown,receiptIssues,detailIssues,planned,selected,files,compared,snapshots,
      outside:roster.length-planned.length,missing:coverage?selected.length-snapshots:null,
      overdue:selected.filter(r=>r.status==='Overdue').length,
      uncertain:selected.filter(r=>r.status==='Clock unclear'||r.status==='Age not checked').length};
  }
  return {sections,fields,evidence,matrix};
})(typeof module==='undefined'?FleetDesk:require('./fleet.js'));
if (typeof module!=='undefined') module.exports=FleetModules;
