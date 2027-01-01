const ModuleView = ((D,M,V) => {
  'use strict';
  const {by,asText,el,numbers,option,command,disclosure,when,tone,labelTime}=V;
  const captions={
    threat_intelligence:'Threat intelligence',segment_coverage:'Segment coverage',
    response_header_inputs:'Response header inputs',request_checks:'Request checks',
    enforcement_outcomes:'Application outcomes',device_inventory:'Device inventory',
    build_provenance:'Build provenance',canaries:'Canaries',session_state:'Session state',sign_in_history:'Sign-in history',leaked_passwords:'Leaked password check',
    content_credentials:'Content credentials',account_lifecycle:'Account lifecycle',service_account_memory:'Service account memory',
    role_policy:'Role policy',dataset_lineage:'Dataset lineage',model_files:'Model files',
    model_outputs:'Model outputs',tracked_names:'Remembered names',cbom:'Cryptographic inventory',
    process_monitor:'Process monitor',file_integrity:'File integrity',kernel_events:'Kernel notifications'
  };
  const reasons={empty:'Empty',absent:'Absent',null:'Null',invalid:'Invalid',invalid_parent:'Invalid parent'};
  const plural=(n,word)=>n+' '+word+(n===1?'':'s');
  const fraction=(a,b)=>b?a+' / '+b:'—';
  function gapNote(input) {
    if (!input?.gaps) return '';
    return input.reasons ? D.reasonKeys.filter(k=>input.reasons[k]).map(k=>k+' '+input.reasons[k]).join(' · ') :
      'No breakdown supplied';
  }
  function metricList(source) {
    const section=el('div',undefined,'measurements');
    const title=el('p');
    title.append(el('strong',captions[source.type]),' · ',tone(source.state,source.review));
    const list=el('dl');
    for (const [key,text] of Object.entries(M.fields[source.type])) {
      const group=el('div'),value=source.counts[key];
      group.append(el('dt',text),el('dd',value===null?'Unknown':value.toLocaleString()));
      list.append(group);
    }
    section.append(title,list);
    return section;
  }
  function receipt(row,box) {
    const {input:i,entry}=row;
    box.append(el('strong','Input snapshot'));
    if (!i) {
      box.append(el('p',row.status==='Missing'?'Engine missing from the report':'Awaiting input report','muted'));
      return;
    }
    const stamp=el('p');
    stamp.append(when(entry.stamp),' · ',tone(row.status,row.status!=='Within limit'));
    if (entry.age) stamp.append(' · Age '+entry.age);
    const reading=el('p');
    reading.append(tone('Last input · '+i.state,i.check));
    if (i.samples===null) reading.append(' · No count');
    else if (i.samples===0) reading.append(' · 0 samples');
    else reading.append(' · '+plural(i.gaps,'gap')+' in '+plural(i.samples,'sample'));
    const timing=el('small',i.timing==='unset'?'No input limit':'Timing '+i.timing);
    if (i.age) timing.append(' · Age '+i.age);
    if (i.limit) timing.append(' · Limit '+i.limit);
    box.append(stamp,reading,timing);
    if (i.gaps) box.append(el('p','Gaps · '+gapNote(i)));
    if (i.was) box.append(el('p','Previously '+i.was.state+' · Timing '+i.was.timing,'muted'));
    else if (entry.period) box.append(el('p',entry.period.status==='compared'?'State and timing unchanged':'No ordered comparison','muted'));
  }
  function details(info,box) {
    box.append(el('strong','Module summary'));
    if (!info) {
      box.append(el('p','No file attached','muted'));
      return;
    }
    if (!info.parts.length) {
      box.append(el('p',info.status==='No mapping'?'No detail mapping':info.status,info.review?'attention':'muted'));
    } else {
      for (const part of info.parts) {
        const line=el('p');
        line.append(captions[part.key]+' · ',tone(part.reason?reasons[part.reason]:'Present',!!part.reason));
        box.append(line);
      }
    }
    box.append(el('small','Manually attributed · Time unknown'));
  }
  function moduleLine(row,id,actions,alerts) {
    const line=el('li'),who=el('div',undefined,'module-who');
    who.append(el('b',row.engine),el('small',row.owner?'Owner · '+row.owner:'Unassigned'));
    const key='priority-'+id+'-'+row.engine;
    const priority=command('Priority',()=>actions.priority(row.engine,id,key));
    priority.id=key;
    priority.setAttribute('aria-label','Priority for '+D.catalog[id]+' on '+row.engine);
    priority.setAttribute('aria-pressed',String(row.priority));
    who.append(priority);
    if (id==='ai_analysis_engine') {
      const button=command('Review AI sharing',()=>actions.sharingFor(row.engine));
      button.className='timeline-jump';
      button.setAttribute('aria-label','Review AI sharing for '+row.engine);
      who.append(button);
    }
    if (alerts) {
      const inspect=command(plural(alerts,'timeline alert'),()=>actions.alertsFor(row.engine,id));
      inspect.className='timeline-jump';
      inspect.setAttribute('aria-label',inspect.textContent+' for '+D.catalog[id]+' on '+row.engine);
      who.append(inspect);
    }
    const input=el('div'),detail=el('div');
    receipt(row,input);details(row.info,detail);
    line.append(who,input,detail);
    if (row.info?.sources.length) {
      const readings=el('div',undefined,'readings');
      for (const s of row.info.sources) readings.append(metricList(s));
      const host=id==='runtime_watcher';
      readings.append(el('small',host ?
        'The monitor state includes kernel issues. Polls can miss short processes. Notification counts do not establish continuous capture.' :
        'The application reports these outcomes. A reported block is unverified. The last three counters are diagnostics.'));
      line.append(readings);
    }
    return line;
  }
  function engineList(plan) {
    const select=by('module-engine'),previous=select.value;
    const roster=[...plan.roster.values()];
    if (select.options.length!==roster.length+1 || roster.some((r,i)=>select.options[i+1].value!==r.engine)) {
      select.replaceChildren(option('','All expected engines'),...roster.map(r=>option(r.engine,r.engine)));
      if (roster.some(r=>r.engine===previous)) select.value=previous;
    }
    select.disabled=!roster.length;
    return select.value;
  }
  function summaryControls(data,engine) {
    const file=data.summaries.get(engine.toLowerCase());
    by('open-summary').disabled=!engine;
    by('open-summary').textContent=file?'Replace summary':'Add module summary';
    by('forget-summary').hidden=data.example || !file;
    asText('module-guide',data.example?'The example includes a summary for studio. Private files stay separate.' :
      !engine?'Choose one engine to attach its module summary. Verify the source and scope first.' :
      'Use 1sec modules evidence --json for '+engine+'. The file has no engine label or time.');
    by('module-file').hidden=!file;
    asText('module-file',file?engine+' · '+file.received+' of 16 listed · '+file.disabled+' disabled · '+
      file.readable+' of '+file.total+' eligible sections present · '+file.outside+' outside the catalog.':'');
  }
  function render(data,actions,reopen) {
    const engine=engineList(data.plan);
    const filters={engine,term:by('find-module').value,kind:by('module-kind').value,priority:by('module-priority').checked};
    const report=data.coverage,m=M.matrix(data,filters);
    const n=m.selected.length,scope=[];
    if (n && report) {
      scope.push(m.missing+' missing',m.overdue+' overdue',m.uncertain+' without a time check');
      if (report.asOf) scope.push('As of '+labelTime(report.asOf));
      if (report.limit) scope.push('Snapshot limit '+report.limit);
    } else if (n) scope.push('Open input coverage in Engines to see snapshot timing');
    else scope.push('Add expected engines to your roster to start comparing modules');
    if (m.outside) scope.push(plural(m.outside,'engine')+' outside the roster excluded');
    asText('module-scope',scope.join(' · ')+'.');
    numbers('module-summary',[['Snapshots received',report?fraction(m.snapshots,n):'—'],
      ['Input rows to review',m.snapshots?m.receiptIssues:'—'],
      ['Summaries attached',fraction(m.files,n)],['Detail rows to review',m.files?m.detailIssues:'—']]);
    summaryControls(data,engine);
    const any=filters.term.trim() || filters.kind || filters.priority;
    by('reset-modules').disabled=!any && !engine;
    const root=by('module-rows');
    root.replaceChildren();
    asText('module-count',m.rows.length+' of 16 modules · '+m.shown+' of '+n*D.ids.length+' engine and module pairs');
    let hint='Expand a module to see its owners and prioritize it on individual engines.';
    if (filters.kind==='changed') hint=m.compared?plural(m.compared,'engine')+' with ordered snapshots. Only input state and timing changes appear.':
      'No engine in this selection has two comparable snapshots.';
    else if (D.reasonKeys.includes(filters.kind)) hint='Only explicit reason counts appear. Older reports can omit the breakdown.';
    else if (filters.kind==='missing-engine') hint='Each missing engine appears under all 16 modules. No readings are inferred.';
    else if (filters.priority) hint='Priorities are reminders kept in this plan. They cannot change an engine.';
    else if (filters.kind==='diagnostics') hint='Warnings include missing or degraded sources, incomplete counts, reported loss and uncertain application outcomes.';
    asText('module-note',n?hint+(data.timeline?' Timeline links match the exact roster label and module. Clocks can differ.':''):'');
    if (!m.rows.length && n) {
      const note=filters.priority?'No priorities match. Clear the filters and select Priority on an engine row.':
        'No module rows match these filters.';
      root.append(el('p',note));
    }
    by('return-alert').hidden=!data.moduleOrigin;
    const alerts=new Map();
    for (const {member} of data.timeline?.individualAlerts||[]) {
      const k=member[0]+'/'+member[3];
      alerts.set(k,(alerts.get(k)||0)+1);
    }
    for (const summary of m.rows) {
      const {id,results}=summary;
      const name=el('span');
      name.append(el('b',D.catalog[id]),el('small',id));
      const sample=el('span',summary.sampled+' of '+results.length+' sampled');
      sample.append(el('small',summary.summaries+' of '+results.length+' summaries'));
      const changes=el('span');
      const priorities=results.filter(row=>row.priority).length;
      const pairs=results.filter(row=>row.entry?.period?.status==='compared').length;
      changes.append(pairs?summary.changed+' of '+pairs+' changed':'No comparison');
      if (priorities) changes.append(el('small',priorities+(priorities===1?' priority':' priorities')));
      const issues=el('span');
      const input=results.some(r=>r.input);
      issues.append(tone(input?plural(summary.receiptIssues,'input')+' to review':'No snapshot',!!summary.receiptIssues),el('br'),
        tone(summary.summaries?plural(summary.detailIssues,'detail')+' to review':'No summary',!!summary.detailIssues));
      const item=disclosure([name,sample,issues,changes],box=>{
        const list=el('ul',undefined,'module-lines');
        for (const row of results) list.append(moduleLine(row,id,actions,alerts.get(row.engine+'/'+id)));
        box.append(list);
      });
      item.id='module-'+id;
      root.append(item);
      if (reopen?.has(item.id)) item.open=true;
    }
  }
  return {render};
})(FleetDesk,FleetModules,DeskViews);
