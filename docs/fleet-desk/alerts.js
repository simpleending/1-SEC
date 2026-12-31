// Local judgments stay separate from an engine's status and review journal.
const AlertReview = ((D,O,V) => {
  'use strict';
  const labels={valid:'Appears valid',false_alarm:'False alarm',insufficient:'Needs context'};
  const external={matched:'Matching record',status_mismatch:'Status differs',conflicting_records:'Conflicting records',
    invalid_record:'Invalid record',page_not_supplied:'No page supplied',availability_unknown:'Availability unknown',
    journal_disabled:'Journal disabled',journal_unavailable:'Journal unavailable',no_matching_record:'No matching record'};
  const moduleName=id=>id==='threat_correlator'?'Threat correlator':id==='other'?'Other module':D.catalog[id];
  const rank=['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'];
  function project(plan,timeline,options={}) {
    const {kind='',module='',query=''}=options;
    const term=query.trim().toLowerCase();
    const rows=[],items=timeline?.individualAlerts||[];
    let matched=0,outside=0;
    const totals={unreviewed:0,valid:0,false_alarm:0,insufficient:0};
    for (const item of items) {
      const [engine,id,,source]=item.member, decision=item.member[10];
      const planned=plan.roster.get(engine.toLowerCase());
      const owner=planned?.engine===engine?planned.owner:'';
      const priority=planned?.engine===engine && !!planned.priority?.includes(source);
      const judgment=plan.judgments.get(item.key);
      if (judgment) matched++;
      if (!item.cross) outside++;
      const state=judgment?.result||'unreviewed';
      const journal=decision?.[0];
      const match=!kind || kind===state || (kind==='single' && !item.cross) || (kind==='priority' && priority) ||
        (kind==='disputed' && !!journal && journal!=='matched') ||
        (kind==='gap' && !decision);
      if ((options.key && item.key!==options.key) || !match || (module && module!==source) || (options.engine && engine!==options.engine)) continue;
      if (term && ![engine,id,source,moduleName(source),owner,judgment?.reviewer,...item.groups.map(g=>g[0])]
        .some(s=>s && s.toLowerCase().includes(term))) continue;
      totals[state]++;
      rows.push({item,judgment,priority,owner,onRoster:planned?.engine===engine});
    }
    if (options.urgent) rows.sort((a,b)=>rank.indexOf(a.item.member[4])-rank.indexOf(b.item.member[4]));
    return {rows,totals,total:items.length,outside,unmatched:plan.judgments.size-matched};
  }

  function editor(row,actions) {
    const {el,option}=V;
    const form=el('form',undefined,'edit');
    const by=el('label','Reviewer alias'),field=el('input');
    field.maxLength=48;field.autocomplete='off';field.required=true;field.value=row.judgment?.reviewer||'';
    by.append(field);
    const what=el('label','Local judgment'),choice=el('select');
    choice.required=true;choice.append(option('','Select a judgment'));
    for(const key of D.judgments) choice.append(option(key,labels[key]));
    choice.value=row.judgment?.result||'';
    what.append(choice);
    form.append(by,what,el('button','Save judgment','strong'));
    if (row.judgment) form.append(V.command('Clear judgment',()=>actions.clearJudgment(row.item)));
    form.onsubmit=e=>{e.preventDefault();actions.judge(row.item,field.value.trim(),choice.value);};
    return form;
  }
  function reset() {
    for (const name of ['alert-kind','alert-module','alert-engine','alert-query']) V.by(name).value='';
    V.by('alert-priority').checked=false;
  }
  function render(data,actions,focusKey) {
    const {by,el,asText,numbers,option,when,command,disclosure}=V;
    const menu=by('alert-module');
    if (!menu.options.length) {
      menu.append(option('','All modules'));
      for(const id of [...D.ids,'threat_correlator','other']) menu.append(option(id,moduleName(id)));
    }
    const {plan,timeline}=data;
    const selector=by('alert-engine');
    const names=Array.from(new Set(timeline?.individualAlerts.map(a=>a.member[0]))).sort();
    if (selector.options.length!==names.length+1 || names.some((name,i)=>selector.options[i+1].value!==name)) {
      const selected=selector.value;
      selector.replaceChildren(option('','All engines'),...names.map(n=>option(n,n)));
      if (names.includes(selected)) selector.value=selected;
    }
    const origin=data.sourceOrigin;
    by('from-response').hidden=!origin;
    by('alert-filters').hidden=!!origin;
    asText('back-response',origin?.comparison?'Back to comparison':'Back to response');
    asText('response-origin',origin?.comparison?'Exact match in the open timeline. Check the original facts before deciding.':
      origin?'Candidate for '+origin.engine+' · Response '+origin.id:'');
    const view=project(plan,timeline,origin?{key:origin.key}:{kind:by('alert-kind').value,module:menu.value,engine:selector.value,
      query:by('alert-query').value,urgent:by('alert-priority').checked});
    by('individual').hidden=!timeline && !plan.judgments.size;
    asText('alert-label',origin?.comparison?'Individual alert · '+origin.engine+' · Review comparison':
      origin?'Individual alert · '+origin.engine+' · Response '+origin.id:
      'Individual alerts · '+view.total+' total · '+view.outside+' outside cross-engine groups');
    const take=Math.min(view.rows.length,data.alertLimit);
    const {totals}=view;
    numbers('alert-totals',[['Unreviewed',totals.unreviewed],['Appears valid',totals.valid],
      ['False alarm',totals.false_alarm],['Needs context',totals.insufficient]]);
    asText('alert-count','Showing '+take+' of '+view.rows.length+(view.rows.length===1?' match':' matches')+
      ' · '+view.total+(view.total===1?' alert':' alerts')+' in file');
    asText('alert-unmatched',view.unmatched?view.unmatched+(view.unmatched===1?' saved judgment has':' saved judgments have')+
      ' no exact match. Reopen the original timeline to inspect those entries.':'');
    const list=by('alert-rows');
    list.replaceChildren();
    by('more-alerts').hidden=take===view.rows.length;
    if (!take) list.append(el('p',!timeline?'Open a timeline to match saved judgments.':
      view.total?'No alerts match these filters.':'This timeline has no alert rows.'));
    let focused=false;
    // Build the response index only once for the displayed page.
    const comparison=data.responses && take?O.byAlert(data.responses,data.observations,plan.scope):null;
    for (const row of view.rows.slice(0,take)) {
      const {item,judgment,priority,owner}=row;
      const [engine,id,stamp,source,severity,status,,unresolved,outcome,gap,decision,facts]=item.member;
      const title=el('span');
      title.append(el('b',moduleName(source)),el('small',engine+(owner?' · '+owner:'')));
      const stage=el('span',judgment?labels[judgment.result]:'Unreviewed');
      if (judgment) stage.append(el('small','Reviewer · '+judgment.reviewer));
      const level=el('span',severity+(priority?' · Priority':''));
      level.append(el('small',item.cross?'Cross-engine':'No cross-engine group'));
      const detail=disclosure([title,level,stage,when(stamp)],box=>{
        box.append(el('code','Alert '+id),el('p','Engine status · '+status.replaceAll('_',' ')));
        const review=el('p','Review journal · '+(external[gap||decision?.[0]]||'No review supplied'));
        if (decision) {
          const [,count,result,actor,at]=decision;
          review.append(' · '+count+(count===1?' record':' records'));
          if (result) review.append(' · '+result.replaceAll('_',' ')+' · '+actor.replaceAll('_',' '));
          if (at) review.append(' · ',when(at));
        }
        box.append(review);
        if (facts) box.append(el('p',facts[0]?'Distributed advisory · Observation only':'Observation only'));
        if (outcome) box.append(el('p','Application outcome · '+outcome.replaceAll('_',' ')));
        if (unresolved) box.append(el('p','Unresolved references · '+unresolved));
        for (const [ref,role,n] of item.groups) {
          const line=el('p','Event · ');
          line.append(el('code',ref),' · '+role+' · '+n+(n===1?' engine':' engines'));
          box.append(line);
        }
        if (row.onRoster && Object.hasOwn(D.catalog,source)) {
          box.append(command('See module context',()=>actions.inspectModules(engine,source,item.key)));
        }
        if (comparison) {
          const links=comparison.linked(engine,id,stamp);
          if (links.length) {
            const btn=command('View linked responses ('+links.length+')',()=>actions.inspect(engine,id,stamp,null,item.key));
            btn.setAttribute('aria-label','View linked responses for '+engine+' alert '+id);
            box.append(btn);
          } else box.append(el('p','No response linked in this export.'));
        }
        box.append(editor(row,actions));
      });
      list.append(detail);
      if (focusKey===item.key) {
        detail.open=true;detail.querySelector('summary').focus();focused=true;
      }
    }
    if (focusKey && !focused) by('alert-label').focus();
  }
  return {project,reset,render,labels,moduleName};
})(typeof module==='undefined'?FleetDesk:require('./fleet.js'),
  typeof module==='undefined'?FleetObservations:null,typeof module==='undefined'?DeskViews:null);
if (typeof module!=='undefined') module.exports=AlertReview;
