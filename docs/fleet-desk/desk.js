((D,O,V,M,View,A) => {
  'use strict';
  const {by,asText}=V;
  const panels=['engines','modules','incidents','responses'];
  let data,active='engines',dirty=false,choose='';
  const text=id=>by(id).value.trim();
  const refresh=()=>{
    if (!data) return;
    if (active==='engines') V.renderRoster(data,actions);
    if (active==='modules') {
      View.render(data,actions);
      sharing.sync(data);
    }
    if (active==='incidents') {
      V.renderCases(data,actions);
      A.render(data,actions,data.returnAlert);
      data.returnAlert=null;
    }
    if (active==='responses') V.renderResponses(data,actions);
  };
  function message(note='') {
    asText('problem',''); asText('notice',note);
  }
  function fail(err) {
    message();
    asText('problem',err instanceof Error && err.name==='Error' ? err.message :
      'Unable to read this file. Choose the documented UTF-8 JSON format.');
    by('problem').focus();
  }
  function guarded(fn) {
    try { fn(); } catch(err) { fail(err); }
  }
  function switchTo(panel) {
    if (active==='modules' && panel!==active) {
      sharing.leave();
      moduleSelection++;
    }
    active=panel;
    if (panel!=='modules') data.moduleOrigin=null;
    for (const item of document.querySelectorAll('[data-panel]')) {
      item.setAttribute('aria-pressed',String(item.dataset.panel===active));
    }
    for (const name of panels) by(name).hidden=name!==active;
    refresh();
  }
  function change(note,focus) {
    dirty=true;
    message(note);
    refresh();
    by(focus).focus({preventScroll:true});
  }
  function prompt(question,description,button,accept) {
    const modal=by('confirm');
    if (modal.open) return;
    asText('question',question);asText('warning',description);asText('accept',button);
    V.confirmAction(modal,by('accept'),()=>guarded(accept));
  }
  const sharing=SharingPreview.bind({current:()=>data,active:()=>active==='modules',prompt,message,fail});
  const comparison=ReviewPair.bind({
    current:()=>data,prompt,guarded,message,
    inspect(item,from) {
      data.sourceOrigin={comparison:item,key:item.key,engine:item.member[0],from};
      message();
      by('individual').open=true;
      A.render(data,actions,item.key);
    },
    release() {
      if (data.selection) data.selection.origin=null;
      if (data.sourceOrigin?.comparison) {
        data.sourceOrigin=null;
        A.render(data,actions);
      }
    },
    changed(){dirty=true;A.render(data,actions);}
  });

  function resetResponses() {
    data.selection=null;
    by('source-match').value='';
    by('match').value=by('recovery-match').value=by('find-response').value='';
    data.responseLimit=30;
  }
  let moduleSelection=0;
  function resetModuleFilters() {
    if (by('module-engine').value) moduleSelection++;
    by('module-engine').value=by('module-kind').value=by('find-module').value='';
    by('module-priority').checked=false;
  }
  const actions={
    sharingFor:sharing.inspect,
    openSource(row,item) {
      data.sourceOrigin={key:item.key,response:row.key,engine:row.engine,id:row.id};
      data.returnAlert=item.key;
      message();
      by('individual').open=true;
      switchTo('incidents');
    },
    alertsFor(engine,id) {
      data.sourceOrigin=null;
      A.reset();
      data.alertLimit=20;
      switchTo('incidents');
      by('alert-engine').value=engine;by('alert-module').value=id;
      by('individual').open=true;
      A.render(data,actions);
      message(id?'Timeline alerts for '+D.catalog[id]+' on '+engine+'. Check the time of each alert.':
        'Showing supplied alerts for '+engine+'.');
      by('alert-label').focus();
    },
    inspectModules(engine,id,fromAlert) {
      resetModuleFilters();
      message();
      data.moduleOrigin=fromAlert;
      switchTo('modules');
      by('module-engine').value=engine;
      by('find-module').value=id||'';
      refresh();
      const detail=id && by('module-'+id);
      if (detail) {
        detail.open=true;
        detail.querySelector('summary').focus();
      } else by('modules-heading').focus();
    },
    priority(engine,id,key) {
      guarded(()=>{
        const current=data.plan.roster.get(engine.toLowerCase()).priority||[];
        const next=current.includes(id)?current.filter(k=>k!==id):[...current,id];
        D.setPriorities(data.plan,engine,next);
        dirty=true;
        const open=new Set(Array.from(by('module-rows').querySelectorAll('details[open]'),item=>item.id));
        const section='module-'+id;
        const previous=data;
        const top=by(key).getBoundingClientRect().top;
        View.render(data,actions,open);
        message(D.catalog[id]+(next.includes(id)?' prioritized on ':' removed from priorities on ')+engine+'.');
        // Details content is created on toggle. Restore the exact control
        // even after filtering a priority out of the current result set.
        const restore=()=>{
          if (previous!==data || active!=='modules') return;
          const target=by(key) || by(section)?.querySelector('summary') || by('module-priority');
          target.focus({preventScroll:true});
          if (by(key)) window.scrollBy(0,target.getBoundingClientRect().top-top);
          else target.scrollIntoView({block:'nearest'});
        };
        const item=by(section);
        if (item && !item.querySelector('li')) item.addEventListener('toggle',restore,{once:true});
        else restore();
      });
    },
    judge(item,reviewer,result) {
      guarded(()=>{
        D.setJudgment(data.plan,item,reviewer,result);
        dirty=true;
        message(!result?'Local judgment cleared.':data.example?'Example judgment saved in this tab.':
          'Local judgment saved in this tab. Save the plan to keep it.');
        A.render(data,actions,item.key);
        comparison.render(data);
      });
    },
    clearJudgment(item) {
      prompt('Clear this judgment?', 'Only this alert’s local judgment will be removed from the plan.',
        'Clear judgment',()=>actions.judge(item,'',''));
    },
    inspect(engine,id,utc,key,alertKey) {
      resetResponses();
      const origin=alertKey && data.sourceOrigin?.comparison ? data.sourceOrigin : null;
      data.sourceOrigin=null;
      data.selection={engine,id,utc,key,alertKey,origin};
      asText('back-case',alertKey?'Back to alert':'Back to incident');
      message();
      switchTo('responses');
      by('responses-heading').focus();
    },
    owner(engine,owner) {
      guarded(()=>{
        D.need(!owner || D.label(owner),'Use a short owner alias without spaces.');
        data.plan.roster.get(engine.toLowerCase()).owner=owner;
        change('Owner updated for '+engine+'.','roster-heading');
      });
    },
    review(item,alias,stage) {
      guarded(()=>{
        D.setReview(data.plan,item,alias,stage);
        change(data.example?'Example review updated in this tab.':'Review saved in this tab. Save the plan to keep it.','cases-heading');
      });
    },
    add(engine,owner='') {
      guarded(()=>{
        D.addEngine(data.plan,engine,owner);
        by('new-engine').reset();
        change('Added '+engine+' to the expected list.',by('roster-form').open?'engine':'roster-heading');
      });
    },
    remove(engine) {
      prompt('Remove '+engine+'?', 'This removes the engine, its priorities, sharing labels and attached module summary. Input reports and incident assignments stay in this workspace.',
        'Remove from list',()=>{
          data.plan.roster.delete(engine.toLowerCase());
          data.summaries.delete(engine.toLowerCase());
          data.sharing.delete(engine);
          by('sharing-rows').replaceChildren();
          by('module-rows').replaceChildren();
          by('module-file').replaceChildren();
          change('Removed '+engine+' from the expected list.','roster-heading');
        });
    }
  };
  function clearControls() {
    loadNumber++;
    comparison.clear();
    sharing.clear();
    resetModuleFilters();
    A.reset();
    by('individual').open=false;by('individual').hidden=true;
    by('alert-engine').replaceChildren();by('return-alert').hidden=true;
    asText('back-case','Back to incident');
    by('module-key').open=false;
    by('module-file').hidden=by('forget-summary').hidden=true;
    by('response-context').hidden=by('from-response').hidden=true;
    asText('back-response','Back to response');
    by('alert-filters').hidden=false;
    by('alert-pages').open=false;
    by('source-match').replaceChildren(new Option('All contexts',''));
    by('follow-ups').hidden=by('recovery-choice').hidden=by('recovery-example').hidden=true;
    by('recovery-match').replaceChildren(new Option('All responses',''));
    asText('recovery-example','Try rollback example');
    by('reported-findings').open=false;by('reported-findings').hidden=true;
    by('file').value='';
    for (const id of ['name','signal-kind','find-signal','find-engine','find-case','find-response','match','stage']) by(id).value='';
    by('issues').checked=by('changes').checked=false;
    by('new-engine').reset();
    by('orphans').open=false;
    by('help').open=false;by('roster-form').open=false;
    for (const name of ['alert-unmatched','alert-totals','alert-count','alert-label','alert-rows','module-rows','module-file','module-summary','module-guide','module-engine','module-scope','module-note','module-count',
      'recovery-note','recovery-summary','signal-label','signal-rows','signal-count','engine-rows','case-rows','response-rows','engine-summary','case-summary','response-summary',
      'period','pair-scope','source-scope','linked-alert','response-origin','page-rows','page-label','page-note','case-scope','engine-key','engine-count','case-count','response-count','as-of']) by(name).replaceChildren();
    by('orphans').querySelector('p').replaceChildren();
    by('match').replaceChildren(new Option('All results',''));
    choose='';dirty=false;message();
  }
  function open(plan,example) {
    clearControls();
    data={plan,summaries:new Map(),sharing:example?SharingPreview.example():new Map(),alertLimit:20,signalLimit:20,caseLimit:20,responseLimit:30,example:!!example,...example};
    by('home').hidden=true;by('workspace').hidden=false;by('actions').hidden=false;
    by('sample').hidden=!example;
    // Example data cannot be combined with a real file or saved as a real plan.
    by('save').hidden=!!example;
    by('recovery-example').hidden=!example;
    for (const button of document.querySelectorAll('[data-open]')) button.hidden=!!example;
    comparison.clear(data);
    asText('scope',plan.scope);
    switchTo('engines');
    by('roster-heading').focus();
  }
  function close() {
    clearControls();
    data=null;
    by('home').hidden=false;by('workspace').hidden=true;by('actions').hidden=true;by('sample').hidden=true;
    for(const p of panels) by(p).hidden=true;
    asText('scope','Private workspace');
    asText('warning','');asText('question','');asText('accept','');
    by('name').focus();
  }
  function startFile(kind) {
    choose=kind;
    by('file').value='';
    by('file').click();
  }
  by('file').addEventListener('change',async () => {
    const file=by('file').files[0], target=choose, ticket=data;
    by('file').value='';
    if (!file || ticket?.example) return;
    const engine=by('module-engine').value;
    const planned=data?.plan.roster.get(engine.toLowerCase());
    const serial=++loadNumber,selection=moduleSelection;
    try {
      D.need(file.size>0 && file.size<=D.fileLimit,'Choose one nonempty JSON file up to 16 MiB.');
      const bytes=await file.arrayBuffer();
      if (ticket!==data || serial!==loadNumber || (target==='evidence' && selection!==moduleSelection)) return;
      const value=D.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
      if (target==='plan' && !data) {
        open(D.importPlan(value));message('Roster and review assignments restored. Reopen the source files.');return;
      }
      if (!data) return;
      const scope=data.plan.scope;
      let note;
      if (target==='coverage') {
        data.coverage=D.coverage(value);note='Input coverage loaded for this scope. Check the source labels.';
      } else if (target==='evidence') {
        const summary=M.evidence(value);
        const valid=()=>ticket===data && serial===loadNumber && selection===moduleSelection && planned && planned.engine===engine &&
          data.plan.roster.get(engine.toLowerCase())===planned && by('module-engine').value===engine;
        D.need(valid() && active==='modules','Choose one expected engine before attaching a summary.');
        const replacing=data.summaries.has(engine.toLowerCase());
        prompt((replacing?'Replace the summary for ':'Attach the summary to ')+engine+'?',
          'Confirm the file belongs to '+engine+' in '+scope+'. It does not carry an engine label, scope or time.'+
          (replacing?' This replaces the previous summary in this tab.':''),replacing?'Replace summary':'Attach summary',()=>{
            D.need(valid(),'The selection changed. Reopen the summary for the intended engine.');
            data.summaries.set(engine.toLowerCase(),summary);
            message('Summary attached to '+engine+' in this tab. Plans exclude imported files.');
            refresh();
            by('module-engine').focus();
          });
        return;
      } else if (target==='reviews') {
        comparison.attach(data,value);
        message('Comparing individual judgments. Neither plan was changed.');
        return;
      } else if (target==='timeline') {
        data.timeline=D.timeline(value,scope);data.caseLimit=20;data.signalLimit=20;data.alertLimit=20;
        comparison.clear(data);
        data.sourceOrigin=null;data.moduleOrigin=null;data.returnAlert=null;resetResponses();
        by('alert-pages').open=false;
        A.reset();by('individual').open=false;
        by('signal-kind').value=by('find-signal').value='';by('reported-findings').open=false;note='Timeline loaded for '+scope+'.';
      } else if (target==='responses') {
        data.responses=O.responses(value,scope);data.responseLimit=30;data.sourceOrigin=null;by('source-match').value='';note='Response rows loaded. Check the account and engine labels.';
      } else if (target==='observations') {
        data.observations=O.observations(value,scope);data.responseLimit=30;note='Observer records loaded. Verify the source independently.';
      } else return;
      message(note);refresh();
    } catch (err) {
      if (ticket===data && serial===loadNumber && (target!=='evidence' || selection===moduleSelection)) fail(err);
    }
  });
  let loadNumber=0;
  by('resume').onclick=()=>startFile('plan');
  by('try').onclick=()=>guarded(()=>{
    const {plan,...rest}=FleetExample();
    open(plan,rest);
  });
  by('start').onsubmit=e=>{e.preventDefault();guarded(()=>open(D.workspace(text('name'))));};
  by('close').onclick=()=>{
    if (!data.example && dirty)
      prompt('Close without saving?', 'The plan has edits. You can cancel and save a copy first.','Discard edits',close);
    else close();
  };
  by('save').onclick=()=>guarded(()=>{
    if (!data || data.example) return;
    const raw=D.exportPlan(data.plan);
    const url=URL.createObjectURL(new Blob([raw],{type:'application/json'}));
    const link=document.createElement('a');
    link.href=url;link.download='1sec-plan.json';document.body.append(link);link.click();link.remove();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
    // The browser can cancel a download, so keep the close warning.
    message('Plan download requested. Check that the file was saved before closing.');
  });
  by('new-engine').onsubmit=e=>{e.preventDefault();actions.add(text('engine'),text('owner'));};
  by('adopt').onclick=()=>guarded(()=>{
    const additions=D.roster(data.plan,data.coverage).filter(r=>!r.expected && r.entry.roster==='expected');
    D.need(data.plan.roster.size+additions.length<=32,'The combined list would exceed 32 engines. Add engines individually.');
    for (const row of additions) D.addEngine(data.plan,row.engine);
    change('Expected engines added to the roster.','roster-heading');
  });
  by('return-alert').onclick=()=>{
    if (!data?.moduleOrigin) return;
    data.returnAlert=data.moduleOrigin;
    message();
    by('individual').open=true;
    switchTo('incidents');
  };
  by('edit-roster').onclick=()=>{
    message();
    switchTo('engines');
    by('roster-heading').focus();
  };
  by('reset-modules').onclick=()=>{
    resetModuleFilters();refresh();by('find-module').focus();
  };
  by('forget-summary').onclick=()=>{
    if (!data || data.example) return;
    const engine=by('module-engine').value;
    if (!data.summaries.has(engine.toLowerCase())) return;
    prompt('Remove the summary for '+engine+'?', 'This clears the attachment from this tab. The original file stays on your device.',
      'Remove summary',()=>{
        data.summaries.delete(engine.toLowerCase());
        message('Summary removed from '+engine+'.');
        refresh();by('module-engine').focus();
      });
  };
  for (const id of ['module-engine','module-kind','find-module','module-priority']) {
    by(id).addEventListener('input',()=>{
      if (id==='module-engine') moduleSelection++;
      message();refresh();
    });
  }
  for (const button of document.querySelectorAll('[data-panel]')) {
    button.onclick=()=>{
      data.sourceOrigin=null;
      if (data.selection) resetResponses();
      message();switchTo(button.dataset.panel);
    };
  }
  for (const button of document.querySelectorAll('[data-open]')) button.onclick=()=>startFile(button.dataset.open);
  for (const id of ['find-engine','issues','changes','signal-kind','find-signal','find-case','stage','match','recovery-match','source-match','find-response']) {
    by(id).addEventListener('input',()=>{
      if (id==='signal-kind'||id==='find-signal') {data.signalLimit=20;V.renderSignals(data);return;}
      if (id==='find-case'||id==='stage') {data.caseLimit=20;V.renderCases(data,actions,false);return;}
      data.responseLimit=30;refresh();
    });
  }
  by('recovery-example').onclick=()=>guarded(()=>{
    if (!data?.example) return;
    data.recoveryExample=!data.recoveryExample;
    Object.assign(data,data.responseExample(data.recoveryExample));
    by('source-match').value='';
    by('match').value=by('recovery-match').value=by('find-response').value='';
    data.responseLimit=30;
    asText('recovery-example',data.recoveryExample?'Return to original example':'Try rollback example');
    message(data.recoveryExample?'Fictional rollbacks loaded. Compare the service observations separately.':'Original example restored.');
    refresh();
  });
  by('back-response').onclick=()=>{
    if (!data?.sourceOrigin) return;
    const {comparison:item,from}=data.sourceOrigin;
    if (item) {
      data.sourceOrigin=null;
      message();
      A.render(data,actions);
      by('compare-reviews').open=true;
      if (from?.isConnected) {
        from.closest('details').open=true;
        from.focus();
      } else comparison.render(data,item,true);
      return;
    }
    data.returnResponse=data.sourceOrigin.response;
    data.sourceOrigin=null;
    message();
    switchTo('responses');
  };
  by('exit-response').onclick=()=>{
    if (!data?.sourceOrigin) return;
    data.sourceOrigin=null;
    message();
    A.render(data,actions);
    by('alert-label').focus();
  };
  by('back-case').onclick=()=>{
    if (!data?.selection) return;
    data.returnTo=data.selection.key;
    data.returnAlert=data.selection.alertKey;
    data.sourceOrigin=data.selection.origin;
    resetResponses();
    message();
    switchTo('incidents');
    if(data.returnTo) {data.returnTo=null;by('cases-heading').focus();}
  };
  by('all-responses').onclick=()=>{
    resetResponses();
    message();
    refresh();
    by('responses-heading').focus();
  };
  for(const id of ['alert-query','alert-kind','alert-module','alert-engine','alert-priority']) {
    by(id).addEventListener('input',()=>{data.alertLimit=20;A.render(data,actions);});
  }
  by('reset-alerts').onclick=()=>{A.reset();data.alertLimit=20;A.render(data,actions);by('alert-module').focus();};
  by('more-alerts').onclick=()=>{data.alertLimit+=20;A.render(data,actions);};
  by('more-signals').onclick=()=>{data.signalLimit+=20;V.renderSignals(data);};
  by('more-cases').onclick=()=>{data.caseLimit+=20;V.renderCases(data,actions,false);};
  by('more-responses').onclick=()=>{data.responseLimit+=30;refresh();};
  document.addEventListener('pointerdown',()=>document.documentElement.dataset.pointer='yes',true);
  document.addEventListener('keydown',event=>{
    if (event.isComposing) return;
    const edit = event.target instanceof Element && event.target.matches(
      'textarea,input:not([type=range],[type=radio],[type=checkbox],[type=button],[type=submit]),[contenteditable=true]'
    );
    // Typing and caret movement leave the last navigation method unchanged.
    if (['Tab', 'Escape', 'Enter'].includes(event.key) ||
        (!edit && [' ', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown'].includes(event.key))) delete document.documentElement.dataset.pointer;
  },true);
})(FleetDesk,FleetObservations,DeskViews,FleetModules,ModuleView,AlertReview);
