const DeskViews = ((D,O) => {
  'use strict';
  const by = id => document.getElementById(id);
  const asText = (id,text) => { by(id).textContent = text; };
  const el = (tag,text,style) => {
    const item = document.createElement(tag);
    if (text!==undefined) item.textContent=text;
    if (style) item.className=style;
    return item;
  };
  const labelTime=utc=>utc.replace(/(\.\d*?[1-9])0+Z$/,'$1Z').replace(/\.0+Z$/,'Z').replace('T',' ').replace('Z',' UTC');
  const when = utc => {
    if (!utc) return el('span','Time unknown');
    const time=el('time',labelTime(utc));
    time.dateTime=utc.slice(0,23)+'Z';
    return time;
  };
  const matches=(id,fields) => {
    const term=by(id).value.trim().toLowerCase();
    return !term || fields.some(x=>x && x.toLowerCase().includes(term));
  };
  const numbers=(id,pairs) => by(id).replaceChildren(...pairs.map(([label,value])=>{
    const cell=el('div');
    cell.append(el('strong',value.toLocaleString()),el('span',label));
    return cell;
  }));
  const amount=(value,word)=>value+' '+word+(value===1?'':'s');
  const count=(what,shown,total) => shown+' of '+total+' '+(total===1?what.slice(0,-1):what);
  const stageNames={open:'Open',reviewing:'In review',reviewed:'Reviewed'};
  const option=(value,text) => {
    const opt=el('option',text); opt.value=value; return opt;
  };
  // Native close events are queued. A second prompt can open before the first
  // close fires, so consume exactly the submitted form while it is still open.
  function confirmAction(dialog,button,accept) {
    if (dialog.open) return false;
    function release() {
      dialog.onsubmit=null;
      dialog.oncancel=null;
    }
    function submit(event) {
      event.preventDefault();
      if (!dialog.open || dialog.onsubmit!==submit) return;
      const yes=event.submitter===button;
      release();
      dialog.close(yes?'accept':'cancel');
      if (yes) accept();
    }
    dialog.returnValue='cancel';
    dialog.oncancel=release;
    dialog.onsubmit=submit;
    dialog.showModal();
    return true;
  }
  const command=(label,handler) => {
    const b=el('button',label); b.type='button'; b.addEventListener('click',handler); return b;
  };
  function disclosure(cells, render) {
    const item=el('details'), head=el('summary'), body=el('div',undefined,'body');
    head.append(...cells);
    item.append(head,body);
    item.addEventListener('toggle',()=>{
      if (item.open && !body.childElementCount) render(body,head);
    });
    return item;
  }
  function writeOwner(save,owner,stage) {
    const form=el('form',undefined,'edit');
    const aliasLabel=el('label','Owner alias');
    const field=el('input'); field.maxLength=48; field.value=owner; field.autocomplete='off';
    aliasLabel.append(field); form.append(aliasLabel);
    const choices=el('select');
    if (stage) {
      const label=el('label','Review stage');
      for (const key of D.stages) choices.append(option(key,stageNames[key]));
      choices.value=stage; label.append(choices); form.append(label);
    }
    form.append(el('button',stage?'Save review':'Save owner','strong'));
    form.addEventListener('submit',e=>{e.preventDefault();save(field.value.trim(),choices.value);});
    return form;
  }
  const tone=(txt,flag) => el('span',txt,flag?'attention':undefined);
  function renderRoster(data,actions) {
    const {plan,coverage}=data;
    const all=D.roster(plan,coverage), expected=all.filter(r=>r.expected);
    const review=r=>!r.expected || !r.owner || r.status!=='Within limit' || !!r.entry?.checks;
    const period=coverage?.comparison;
    by('period').hidden=by('only-changes').hidden=!period;
    if (!period) by('changes').checked=false;
    asText('period',period?'Since '+labelTime(period.asOf)+' · '+period.updated+(period.updated===1?' changed module row across ':' changed module rows across ')+
      period.compared+(period.compared===1?' compared engine · ':' compared engines · ')+period.newlyMissing+' newly missing · '+period.recovered+' now received · '+
      period.late+' newly overdue · '+period.within+' back within limit · '+period.unverified+' without a newer snapshot'+
      (period.priorOutside?' · '+period.priorOutside+' previous unlisted engines excluded':'')+'.':'');
    const visible=all.filter(r=>(!by('issues').checked || review(r)) &&
      (!by('changes').checked || r.entry?.period?.different) && matches('find-engine',[r.engine,r.owner]));
    const additions=all.filter(r=>!r.expected && r.entry.roster==='expected');
    by('adopt').hidden=!additions.length;
    by('adopt').textContent='Add '+additions.length+' expected '+(additions.length===1?'engine':'engines');
    asText('as-of',coverage ? (coverage.asOf ? 'Report clock '+labelTime(coverage.asOf)+'.' :
      'No report clock supplied.')+' Ages are fixed at export.' :
      'Start with a list of expected engines or open a detailed input file.');
    numbers('engine-summary',[['Expected',expected.length],['Missing',expected.filter(r=>r.status==='Missing').length],
      ['Overdue',expected.filter(r=>r.status==='Overdue').length],['Outside list',all.length-expected.length]]);
    asText('engine-count',count('engines',visible.length,all.length));
    const body=by('engine-rows');
    body.replaceChildren();
    if (!visible.length) body.append(el('p',all.length?'No engines match these filters.':'No engines on the roster yet.'));
    for (const row of visible) {
      const {entry,engine,owner}=row;
      const label=el('span');
      label.append(el('b',engine),el('small',owner||'Unassigned'));
      const note=el('span',entry && entry.timing!=='missing'?entry.checks+' of 16 to review':'No readings');
      const prior=entry?.period;
      if (prior) {
        const state=prior.status==='compared'?prior.changed+(prior.changed===1?' module change':' module changes'):
          ({now_received:'Now received',newly_missing:'Newly missing',still_missing:'Still missing',
            same_time:'Same snapshot time',clock_unknown:'Clock unknown',out_of_order:'Snapshot went backwards'})[prior.status];
        note.append(el('small',state+(prior.late?' · Newly overdue':prior.restored?' · Back within limit':'')));
      }
      const strip=el('div',undefined,'strip'); strip.setAttribute('aria-hidden','true');
      if (entry && entry.timing!=='missing') for (const id of D.ids) {
        const m=entry.modules.get(id);
        const mark=el('i',undefined,m.state==='off'?'off':m.check?'review':'');
        mark.title=D.catalog[id]+' · '+m.state;
        strip.append(mark);
      }
      body.append(disclosure([label,tone(row.status,row.status!=='Within limit'),note,strip],box=>{
        if (prior) {
          const before=el('p','Previous snapshot · ');
          if (prior.before==='missing') before.append('Missing');
          else before.append(when(prior.stamp),' · '+prior.before.replaceAll('_',' '));
          box.append(before);
        }
        if (entry && entry.timing!=='missing') {
          const stamp=el('p','Snapshot '); stamp.append(when(entry.stamp)); box.append(stamp);
          const list=el('ul',undefined,'ledger');
          for (const id of D.ids) {
            const m=entry.modules.get(id), line=el('li');
            line.append(el('b',D.catalog[id]),tone(m.state,m.check),
              el('span',m.samples===null?'No count':(m.gaps===null?'0 samples':m.gaps+' gaps / '+m.samples+' samples')),
              el('span',m.timing==='unset'?'No time limit':'Timing '+m.timing));
            if (m.age || m.limit) line.append(el('small',[m.age?'Age '+m.age:'',m.limit?'Limit '+m.limit:''].filter(Boolean).join(' · '),'spanning'));
            if (m.was) line.append(el('span','Previously '+m.was.state+' · Timing '+m.was.timing,'spanning muted'));
            list.append(line);
          }
          box.append(list);
        } else box.append(el('p','No snapshot available for this engine.'));
        if (row.expected) {
          const form=writeOwner(alias=>actions.owner(engine,alias),owner);
          form.append(command('Review modules',()=>actions.inspectModules(engine)));
          form.append(command('Remove from roster',()=>actions.remove(engine)));
          box.append(form);
        } else {
          box.append(command('Add to roster',()=>actions.add(engine)));
        }
      }));
    }
    asText('engine-key',coverage?'Expand an engine for all 16 modules. Solid marks show reported inputs, orange marks flag issues and outlines show modules that are off. Receipt alone cannot establish protection.':
      'Engines without snapshots are not counted as missing until a report is supplied.');
  }
  const signalNames={distributed:'Distributed advisory',reported_allowed:'Reported allowed',
    reported_conflict:'Conflicting reports',unverified:'Unverified outcome'};
  const addressText=facts=>facts?.[1]===null?'Address count unavailable':facts[1]+' reported addresses';
  const rosterIndex=data=>new Map(D.roster(data.plan,data.coverage).map(r=>[r.engine,r]));
  function renderSignals(data,roster=rosterIndex(data)) {
    const signals=data.timeline?.signals || [];
    const distributed=signals.filter(s=>s.distributed).length;
    by('reported-findings').hidden=!data.timeline;
    asText('signal-label','Distributed advisories · '+distributed+' / Application findings · '+(signals.length-distributed));
    const kind=by('signal-kind').value;
    const visible=signals.filter(({member:m,distributed,related})=>
      (!kind || (distributed?'distributed':m[8])===kind) &&
        matches('find-signal',[m[0],m[1],roster.get(m[0])?.owner,...related.map(r=>r.id)]));
    const take=Math.min(data.signalLimit,visible.length);
    const body=by('signal-rows');body.replaceChildren();
    asText('signal-count',count('findings',take,visible.length));
    by('more-signals').hidden=take===visible.length;
    if (!take) body.append(el('p',signals.length?'No findings match these filters.':'No advisory or application outcome alert appears in these pages.'));
    for (const {member,related,distributed} of visible.slice(0,take)) {
      const [name,id,utc,module,priority,state,,unresolved,outcome,gap,decision,facts]=member;
      const owner=roster.get(name)?.owner || 'Unassigned';
      const label=el('span');label.append(el('b',name),el('small',owner));
      const type=distributed?'distributed':outcome;
      body.append(disclosure([label,tone(signalNames[type],true),el('span',distributed?addressText(facts):D.catalog[module]),when(utc)],box=>{
        box.append(el('code',id),el('p',priority+' · '+state+' · '+(facts?'Observation only':'Effect unverified')));
        if (unresolved) box.append(el('p',amount(unresolved,'unresolved reference')));
        if (gap||decision) box.append(el('p','Review · '+(gap||decision[0]).replaceAll('_',' ')));
        if (distributed) {
          box.append(el('p',related.length?'Local references on '+name:'No local alert references supplied.'));
          const list=el('ul',undefined,'ledger');
          for (const r of related) {
            const row=el('li'), linked=r.member;
            row.append(el('code',r.id));
            if (linked) row.append(el('span',D.catalog[linked[3]]||linked[3]),el('span',linked[5]),when(linked[2]));
            else row.append(el('span','Outside the supplied page','spanning'));
            list.append(row);
          }
          box.append(list);
        }
      }));
    }
  }
  function renderPages(data,actions) {
    const {timeline,plan}=data;
    const {rows,expected,matched,extra,supplied}=D.pageCoverage(plan,timeline);
    const label=!timeline?'Open a timeline':!expected?supplied+' supplied · No expected list':
      matched+' of '+expected+' expected · '+(expected-matched)+' missing'+(extra?' · '+extra+' outside list':'');
    asText('page-label','Alert pages · '+label);
    const list=by('page-rows');
    list.replaceChildren();
    asText('page-note',timeline?'All supplied pages, before filters. Engine labels must match exactly. An empty or missing page cannot establish that no alerts occurred.':
      'Open a timeline to compare its pages with your expected engines. No page counts are available yet.');
    for (const {engine,owner,expected:onList,page,similar} of rows) {
      const row=el('li'),name=el('span');
      name.append(el('b',engine),el('small',onList?owner||'No owner':'Outside list'));
      const state=!timeline?'No timeline':!page?'No page':page.omitted?'Alerts omitted':page.rows?'Supplied':'Empty page';
      const counts=page?page.rows+' shown · '+page.omitted+' omitted':'Counts unknown';
      row.append(name,tone(state,!!timeline && (!page || !!page.omitted || !onList)),el('span',counts));
      if (page?.rows) {
        const jump=command('Review alerts',()=>actions.alertsFor(engine,''));
        jump.setAttribute('aria-label','Review alerts for '+engine);
        row.append(jump);
      }
      if (similar) row.append(el('small','Spelling differs from '+similar+' on the expected list. These pages are kept separate.','spanning'));
      list.append(row);
    }
  }
  function renderCases(data,actions,all=true) {
    const {plan,timeline:t}=data, cases=t?.cases || [];
    const related=data.responses?O.byAlert(data.responses,data.observations,plan.scope):null;
    const roster=rosterIndex(data);
    if (all) {renderSignals(data,roster);renderPages(data,actions);}
    const notes=plan.notes, active=cases.map(c=>notes.get(c.key)).filter(Boolean);
    const outstanding=notes.size-active.length;
    numbers('case-summary',[['Event groups',cases.length],['Unassigned',cases.length-active.filter(n=>n.owner).length],
      ['In review',active.filter(n=>n.stage==='reviewing').length],['Reviewed here',active.filter(n=>n.stage==='reviewed').length]]);
    asText('case-scope',(t?amount(t.sources,'source')+' · '+amount(t.alerts,'alert')+' · '+t.omitted+' explicitly omitted · '+
      amount(t.unresolved,'unresolved reference')+'. Other alerts may be outside the supplied pages. ':'')+
      (outstanding?outstanding+' saved assignments have no exact match. They have not been applied.':''));
    const stage=by('stage').value;
    const visible=cases.filter(c=>{
      const n=notes.get(c.key);
      return (!stage || (stage==='unassigned'?!n?.owner:(n?.stage||'open')===stage)) &&
        matches('find-case',[c.ref,n?.owner,...c.engines,...c.engines.map(name=>roster.get(name)?.owner),...c.members.map(m=>m[1])]);
    });
    const results=by('case-rows'); results.replaceChildren();
    const take=Math.min(visible.length,data.caseLimit);
    by('more-cases').hidden=take===visible.length;
    asText('case-count',count('groups',take,visible.length));
    if (!take) results.append(el('p',!t?'Open a timeline to start a review.':cases.length?'No groups match these filters.':'No shared event groups across engines in this timeline.'));
    for (const item of visible.slice(0,take)) {
      const note=notes.get(item.key);
      const stage=note?.stage || 'open';
      const label=el('span'); label.append(el('b',item.engines.slice(0,2).join(' + ')+(item.engines.length>2?' + '+(item.engines.length-2)+' more':'')),el('small',item.members.length+' alerts · '+item.ref.slice(-8)));
      const detail=disclosure([label,el('span',stageNames[stage]),el('span',note?.owner || 'Unassigned'),when(item.at)],box=>{
        const id=el('p','Shared event ');id.append(el('code',item.ref));box.append(id);
        const list=el('ol',undefined,'ledger');
        for (const member of item.members) {
          const [engine,id,utc,module,priority,status,role,missing,outcome,gap,decision,facts]=member;
          const line=el('li');
          line.append(el('b',engine),el('span',D.catalog[module]||module),el('span',priority+' · '+status),when(utc),
            el('code',role+' · '+id));
          const engineRow=roster.get(engine);
          const rosterNote=engineRow?.expected ? 'Roster · '+(engineRow.owner||'Unassigned')+' · '+engineRow.status :
            'No exact match on the expected list';
          line.append(el('span',rosterNote,'spanning muted'));
          const notes=[facts?'Observation only':'',facts?.[0]?'Distributed advisory · '+addressText(facts):'',missing?missing+' unresolved':'',outcome,gap,decision?.[0],decision?.[2]].filter(Boolean);
          if (notes.length) line.append(el('span',notes.join(' · ').replaceAll('_',' '),'spanning'));
          if (related) {
            const rows=related.linked(engine,id,utc);
            if (!rows.length) line.append(el('span','No response linked in this export.','spanning'));
            else {
              const links=el('div',undefined,'spanning tools');
              const text='View '+rows.length+(rows.length===1?' response':' responses');
              const button=command(text,()=>actions.inspect(engine,id,utc,item.key));
              button.setAttribute('aria-label',text+' for '+engine+' alert '+id);
              links.append(button,el('span',[...new Set(rows.map(r=>r.state))].join(' · ')));
              line.append(links);
            }
          }
          list.append(line);
        }
        box.append(list,el('p','This review applies to the timeline only. Response checks can change separately. The engine records remain unchanged.','muted'),
          writeOwner((alias,stage)=>actions.review(item,alias,stage),note?.owner||'',stage));
      });
      results.append(detail);
      if (item.key===data.returnTo) {
        detail.open=true;
        detail.querySelector('summary').focus();
        data.returnTo=null;
      }
    }
  }
  function renderResponses(data,actions) {
    const {responses,observations,selection}=data;
    const result=O.byAlert(responses,observations,data.plan.scope);
    const rows=selection?result.linked(selection.engine,selection.id,selection.utc):result.rows;
    const {sources,counts:contexts}=O.alertSources(rows,data.timeline,data.plan.scope);
    const sourceMenu=by('source-match'),sourceFilter=sourceMenu.value;
    sourceMenu.replaceChildren(option('','All contexts'),...O.sourceStates.map(k=>option(k,k+' ('+contexts[k]+')')));
    sourceMenu.value=sourceFilter;
    const counts=Object.fromEntries(O.classes.map(key=>[key,0]));
    for (const row of rows) counts[row.state]++;
    const {unmatched,unmatchedRecoveries}=result;
    const followUps=rows.filter(row=>row.recovery);
    const recoveryCounts=Object.fromEntries(O.recoveryStates.map(k=>[k,0]));
    for (const row of followUps) recoveryCounts[row.recovery.state]++;
    const show=!!(followUps.length || unmatchedRecoveries.length);
    by('follow-ups').hidden=!show;
    by('recovery-choice').hidden=!followUps.length;
    const recovery=followUps.length?by('recovery-match').value:'';
    by('recovery-match').replaceChildren(option('','All responses'),option('any','Follow-up rows ('+followUps.length+')'),
      ...O.recoveryStates.map(s=>option(s,s+' ('+recoveryCounts[s]+')')));
    by('recovery-match').value=recovery;
    const restored=recoveryCounts['Reported restored'],impaired=recoveryCounts['Still impaired'];
    numbers('recovery-summary',[['Rollback reviews',followUps.length],['Reported restored',restored],
      ['Still impaired',impaired],['Unresolved',followUps.length-restored-impaired]]);
    asText('recovery-note','A rollback record cannot confirm recovery. This counts responses once, even with several follow-ups. '+
      'Whole file · '+(observations?.followUps??0)+' follow-up observations · '+unmatchedRecoveries.length+' unmatched.');
    by('response-context').hidden=!selection;
    asText('linked-alert',selection?'Showing responses for '+selection.engine+' · Alert '+selection.id:'');
    numbers('response-summary',[['Responses',rows.length],['Observer reports stop',counts['Reported stop']],
      ['Continued or partial',counts.Continued+counts.Partial],['Unresolved or excluded',counts['Missing observation']+counts.Inconclusive+counts.Conflicting+counts['Not comparable']]]);
    const message=observations?'Observer '+observations.observer+' · '+observations.total+' observations · '+unmatched.length+' unmatched.':'No observer file open.';
    asText('pair-scope',(selection?'Whole file · ':'')+message+' Each response counts once. No response can establish a stop by itself.');
    const missing=responses?.rows.filter(r=>r.scopeSource==='absent').length||0;
    const origin=responses?.fileScope?'The file declares this scope.':
      'No file scope. Missing row scope on '+missing+' of '+(responses?.rows.length||0)+'. Verify the account.';
    asText('source-scope',responses?origin+' '+(data.timeline?
      'Alert candidates before filters · '+contexts['Alert candidate']+' of '+rows.length+'. A match cannot prove cause.':
      'Open a timeline in Incidents to check the original alert.'):'');
    by('orphans').hidden=!(unmatched.length+unmatchedRecoveries.length);
    by('orphans').querySelector('p').textContent=[
      unmatched.length?'Initial · '+unmatched.join(', '):'',
      unmatchedRecoveries.length?'After rollback · '+unmatchedRecoveries.join(', '):''
    ].filter(Boolean).join(' / ');
    const value=by('match').value;
    by('match').replaceChildren(option('','All results'),...O.classes.map(c=>option(c,c+' ('+counts[c]+')')));
    by('match').value=value;
    const visible=rows.filter(r=>(!value||r.state===value) &&
      (!sourceFilter || sources.get(r).state===sourceFilter) &&
      (!recovery || (recovery==='any'?!!r.recovery:r.recovery?.state===recovery)) &&
      matches('find-response',[r.engine,r.id,r.alert]));
    const take=Math.min(visible.length,data.responseLimit);
    by('more-responses').hidden=take===visible.length;
    asText('response-count',count('responses',take,visible.length));
    const box=by('response-rows');box.replaceChildren();
    if (!take) box.append(el('p',responses?'No responses match these filters.':'Open a Response activity export to begin.'));
    for (const row of visible.slice(0,take)) {
      const label=el('span');label.append(el('b',row.engine || 'Unknown engine'),el('small',row.action || 'Unknown action'));
      const status=tone(row.state,row.state!=='Reported stop');
      if (row.recovery) status.append(el('small','Recovery · '+row.recovery.state));
      const {state,item}=sources.get(row);
      const outcome=el('span',row.decision);
      outcome.append(el('small',state));
      const detail=disclosure([label,outcome,status,when(row.at.utc)],body=>{
        body.append(el('p',row.reason),el('code','Response '+(row.id || 'unknown')+' · Alert '+(row.alert || 'unknown')));
        if (item) {
          const context=el('p','Same engine and alert ID · ');
          context.append(when(item.member[2]),' · '+(row.scopeSource==='absent'?'Scope missing':row.scopeSource==='file'?'Scope in file':'Scope in row'));
          const jump=command('Inspect candidate alert',()=>actions.openSource(row,item));
          jump.setAttribute('aria-label','Inspect candidate alert for '+row.engine+' response '+row.id);
          body.append(context,jump);
        } else {
          const reason={
            'No timeline':'Open a timeline in Incidents to check the alert.',
            'No engine page':'No page for this exact engine label.',
            'Alert absent':'The supplied page for this engine does not include this alert ID.',
            'Earlier response':'The response predates the alert. Check both clocks.',
            'Repeated response':'More than one response uses this ID on this engine.',
            'Unusable ID':'The engine, response or alert ID is missing or unusable.'
          };
          body.append(el('p',reason[state],'muted'));
        }
        const showObservations=items=>{
          if (!items.length) return;
          const list=el('ul',undefined,'ledger');
          for(const m of items) {
            const line=el('li');
            line.append(el('b',m.reference),el('span',m.effect),el('span','Control '+m.control),when(m.at.utc));
            list.append(line);
          }
          body.append(list);
        };
        showObservations(row.items);
        if (row.recovery) {
          const line=el('p');
          line.append(el('strong','After rollback · '+row.recovery.state),' · ',when(row.reversal?.stamp?.utc));
          body.append(line,el('p',row.recovery.reason));
          showObservations(row.recovery.items);
        }
      });
      box.append(detail);
      if (data.returnResponse && row.key===data.returnResponse && !row.repeated) {
        detail.open=true;
        detail.querySelector('summary').focus();
        data.returnResponse=null;
      }
    }
    if (data.returnResponse) {data.returnResponse=null;by('responses-heading').focus();}
  }
  return {by,asText,el,numbers,option,command,confirmAction,disclosure,when,tone,labelTime,renderRoster,renderCases,renderSignals,renderResponses};
})(FleetDesk,FleetObservations);
