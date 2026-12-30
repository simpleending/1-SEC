((D,O,V) => {
  'use strict';
  const {by,asText}=V;
  const panels=['engines','incidents','responses'];
  let data,active='engines',dirty=false,choose='',pending=null;
  const text=id=>by(id).value.trim();
  const refresh=()=>{
    if (!data) return;
    if (active==='engines') V.renderRoster(data,actions);
    if (active==='incidents') V.renderCases(data,actions);
    if (active==='responses') V.renderResponses(data);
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
    active=panel;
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
    asText('question',question);asText('warning',description);asText('accept',button);
    pending=accept;
    const modal=by('confirm'); modal.returnValue='cancel';modal.showModal();
  }
  by('confirm').addEventListener('close',()=>{
    const fn=pending;pending=null;
    if (fn && by('confirm').returnValue==='accept') guarded(fn);
  });

  function resetResponses() {
    data.selection=null;
    by('match').value=by('find-response').value='';
    data.responseLimit=30;
  }
  const actions={
    inspect(engine,id,utc,key) {
      resetResponses();
      data.selection={engine,id,utc,key};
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
      prompt('Remove '+engine+'?', 'Only the expected list changes. Imported reports and assignments stay in this workspace.',
        'Remove from list',()=>{
          data.plan.roster.delete(engine.toLowerCase());
          change('Removed '+engine+' from the expected list.','roster-heading');
        });
    }
  };
  function clearControls() {
    loadNumber++;
    by('response-context').hidden=true;
    by('reported-findings').open=false;by('reported-findings').hidden=true;
    by('file').value='';
    for (const id of ['name','signal-kind','find-signal','find-engine','find-case','find-response','match','stage']) by(id).value='';
    by('issues').checked=by('changes').checked=false;
    by('new-engine').reset();
    by('orphans').open=false;
    by('help').open=false;by('roster-form').open=false;
    for (const name of ['signal-label','signal-rows','signal-count','engine-rows','case-rows','response-rows','engine-summary','case-summary','response-summary',
      'period','pair-scope','linked-alert','case-scope','engine-key','engine-count','case-count','response-count','as-of']) by(name).replaceChildren();
    by('orphans').querySelector('p').replaceChildren();
    by('match').replaceChildren(new Option('All results',''));
    choose='';dirty=false;message();
  }
  function open(plan,example) {
    clearControls();
    data={plan,signalLimit:20,caseLimit:20,responseLimit:30,example:!!example,...example};
    by('home').hidden=true;by('workspace').hidden=false;by('actions').hidden=false;
    by('sample').hidden=!example;
    // Example data cannot be combined with a real file or saved as a real plan.
    by('save').hidden=!!example;
    for (const button of document.querySelectorAll('[data-open]')) button.hidden=!!example;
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
    const serial=++loadNumber;
    try {
      D.need(file.size>0 && file.size<=D.fileLimit,'Choose one nonempty JSON file up to 16 MiB.');
      const bytes=await file.arrayBuffer();
      if (ticket!==data || serial!==loadNumber) return;
      const value=D.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
      if (target==='plan' && !data) {
        open(D.importPlan(value));message('Roster and review assignments restored. Reopen the source files.');return;
      }
      if (!data) return;
      const scope=data.plan.scope;
      let note;
      if (target==='coverage') {
        data.coverage=D.coverage(value);note='Input coverage loaded for this scope. Check the source labels.';
      } else if (target==='timeline') {
        data.timeline=D.timeline(value,scope);data.caseLimit=20;data.signalLimit=20;
        by('signal-kind').value=by('find-signal').value='';by('reported-findings').open=false;note='Timeline loaded for '+scope+'.';
      } else if (target==='responses') {
        data.responses=O.responses(value,scope);data.responseLimit=30;note='Response rows loaded. Check the account and engine labels.';
      } else if (target==='observations') {
        data.observations=O.observations(value,scope);data.responseLimit=30;note='Observer records loaded. Verify the source independently.';
      } else return;
      message(note);refresh();
    } catch (err) {
      if (ticket===data && serial===loadNumber) fail(err);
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
  for (const button of document.querySelectorAll('[data-panel]')) {
    button.onclick=()=>{
      if (data.selection) resetResponses();
      message();switchTo(button.dataset.panel);
    };
  }
  for (const button of document.querySelectorAll('[data-open]')) button.onclick=()=>startFile(button.dataset.open);
  for (const id of ['find-engine','issues','changes','signal-kind','find-signal','find-case','stage','match','find-response']) {
    by(id).addEventListener('input',()=>{
      if (id==='signal-kind'||id==='find-signal') {data.signalLimit=20;V.renderSignals(data);return;}
      if (id==='find-case'||id==='stage') {data.caseLimit=20;V.renderCases(data,actions,false);return;}
      data.responseLimit=30;refresh();
    });
  }
  by('back-case').onclick=()=>{
    if (!data?.selection) return;
    data.returnTo=data.selection.key;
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
  by('more-signals').onclick=()=>{data.signalLimit+=20;V.renderSignals(data);};
  by('more-cases').onclick=()=>{data.caseLimit+=20;V.renderCases(data,actions,false);};
  by('more-responses').onclick=()=>{data.responseLimit+=30;refresh();};
  document.addEventListener('pointerdown',()=>document.documentElement.dataset.pointer='yes',true);
  document.addEventListener('keydown',()=>delete document.documentElement.dataset.pointer,true);
})(FleetDesk,FleetObservations,DeskViews);
