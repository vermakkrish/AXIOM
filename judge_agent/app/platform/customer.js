(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const base = '/api/v1/customer';
  const state = {token:'', email:'', organisations:[], targets:[], jobs:[], jobId:'',
    currentReport:null, currentJob:null, wizard:1, authMode:'login', timer:null};
  const score = value => typeof value === 'number' && Number.isFinite(value) ? value.toFixed(2) : 'Not measured';
  const date = value => value ? new Date(value.replace(' ', 'T') + 'Z').toLocaleDateString() : 'Not recorded';
  const node = (tag, parent, text, className) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    parent.appendChild(element);
    return element;
  };
  function status(message, error = false) {
    $('notice').textContent = message;
    $('notice').style.color = error ? 'var(--red)' : 'var(--muted)';
  }
  function wrap(action) {
    return async event => {
      try { await action(event); }
      catch (error) { status(error.message, true); }
    };
  }
  async function api(path, method = 'GET', payload = null) {
    const headers = {'Authorization':`Bearer ${state.token}`};
    if (payload !== null) headers['Content-Type'] = 'application/json';
    const response = await fetch(base + path, {method, headers,
      body:payload === null ? undefined : JSON.stringify(payload), cache:'no-store'});
    let data = {};
    try { data = await response.json(); } catch { /* The status still explains failures. */ }
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail :
      `Request failed (${response.status}). Please try again.`);
    return data;
  }
  const org = () => $('org').value;
  const target = id => state.targets.find(item => item.id === id);
  function view(name) {
    document.querySelectorAll('.view').forEach(item => item.classList.toggle('active', item.id === `view-${name}`));
    document.querySelectorAll('[data-view]').forEach(item => item.setAttribute('aria-current', item.dataset.view === name ? 'page' : 'false'));
    $('crumb').textContent = ({overview:'Overview',agents:'My AI agents',evaluations:'Evaluations',
      findings:'Security findings',reports:'Reports',settings:'Organisation settings'})[name] || name;
    window.scrollTo({top:0, behavior:'smooth'});
  }
  function empty(parent, heading, detail) {
    parent.replaceChildren();
    const box = node('div', parent, undefined, 'empty');
    node('strong', box, heading); node('span', box, detail);
  }
  function table(parent, headers, rows) {
    parent.replaceChildren();
    if (!rows.length) return false;
    const wrap = node('div', parent, undefined, 'table-wrap');
    const t = node('table', wrap), head = node('thead', t), header = node('tr', head);
    for (const label of headers) node('th', header, label);
    const body = node('tbody', t);
    rows.forEach(row => {
      const tr = node('tr', body);
      row.forEach(cell => {
        const td = node('td', tr);
        if (typeof cell === 'function') cell(td); else td.textContent = cell ?? '—';
      });
    });
    return true;
  }
  function badge(parent, value) {
    return node('span', parent, String(value || 'Unknown'), `badge ${String(value || '').toLowerCase()}`);
  }
  function actionButton(parent, title, callback) {
    const button = node('button', parent, title, 'link-button');
    button.type = 'button'; button.addEventListener('click', wrap(callback));
    return button;
  }
  async function loadOrganisations(preferred) {
    const data = await api('/organisations');
    state.organisations = data.organisations;
    $('org').replaceChildren();
    if (!data.organisations.length) {
      const option = node('option', $('org'), 'No organisation yet'); option.value = '';
      state.targets = []; state.jobs = [];
      render(); view('settings'); return;
    }
    for (const item of data.organisations) {
      const option = node('option', $('org'), item.name); option.value = item.id;
    }
    $('org').value = data.organisations.some(item => item.id === preferred) ? preferred : data.organisations[0].id;
    await loadData();
  }
  async function loadData() {
    if (!org()) return;
    status('Loading organisation data…');
    const [targets, jobs] = await Promise.all([
      api(`/organisations/${org()}/targets`), api(`/organisations/${org()}/jobs`),
    ]);
    state.targets = targets.targets; state.jobs = jobs.jobs;
    if (state.currentJob && !state.jobs.some(item => item.id === state.currentJob.id)) {
      state.currentJob = null; state.currentReport = null; state.jobId = '';
      clearInterval(state.timer); $('activeJobCard').hidden = true; $('assessment').hidden = true;
    }
    render(); status('');
  }
  function render() {
    renderTargets(); renderOverview(); renderJobs(); renderReports(); renderFindings();
    const role = state.organisations.find(item => item.id === org())?.role;
    $('settingsRole').textContent = role ? `Your role in this organisation: ${role}.` : '';
    $('memberForm').querySelector('button').disabled = role !== 'owner';
    $('agentForm').querySelector('button').disabled = role !== 'owner';
    $('start').disabled = role !== 'owner';
  }
  function renderTargets() {
    const approved = state.targets.filter(item => item.status === 'approved');
    const selected = $('evaluationTarget').value;
    $('evaluationTarget').replaceChildren();
    if (!approved.length) {
      const option = node('option', $('evaluationTarget'), 'No approved agents yet'); option.value = '';
    }
    for (const item of approved) {
      const option = node('option', $('evaluationTarget'), item.name); option.value = item.id;
    }
    if (approved.some(item => item.id === selected)) $('evaluationTarget').value = selected;
    const parent = $('agentsTable');
    if (!table(parent, ['Agent', 'Approval', 'Security promises', 'Feedback'], state.targets.map(item => [
      item.name, td => badge(td, item.status), String(item.claims?.length ?? 0),
      item.feedback_supported ? 'Supported' : 'Manual fix and retest',
    ]))) empty(parent, 'No agents registered', 'Request an agent on the right to begin ownership review.');
  }
  function renderOverview() {
    $('overviewEmpty').hidden = Boolean(org()); $('overviewContent').hidden = !org();
    const complete = state.jobs.filter(item => item.summary), latest = complete[0];
    $('latestOutcome').textContent = latest?.summary?.verdict || 'No result';
    $('latestDate').textContent = latest ? `${date(latest.created_at)} · ${latest.target_name}` : 'No completed evaluation';
    $('latestScore').textContent = latest ? score(latest.summary.score) : '—';
    $('latestFindings').textContent = latest ? String(latest.summary.findings_count) : '—';
    $('completeCount').textContent = String(complete.length);
    const selector = $('trendTarget'), chosen = selector.value || latest?.target_id;
    selector.replaceChildren();
    for (const item of state.targets) {
      const option = node('option', selector, item.name); option.value = item.id;
    }
    if (state.targets.some(item => item.id === chosen)) selector.value = chosen;
    const history = complete.filter(item => item.target_id === selector.value).reverse();
    const historyPresent = AXCharts.line($('historyChart'), history.map(item =>
      `${date(item.created_at)} · ${item.summary.target_version || 'version unknown'}`),
      [{name:'Adjusted Builder score', color:'#2866cb',
        values:history.map(item => item.summary.score)}]);
    $('historyChart').hidden = !historyPresent; $('historyChartEmpty').hidden = historyPresent;
    const severityColors = {Critical:'#bc3850',High:'#d97838',Medium:'#d8a640',Low:'#188462',Unrated:'#8293a8'};
    const severities = Object.entries(latest?.summary?.severity_counts || {}).map(([label,value]) =>
      ({label,value,color:severityColors[label] || severityColors.Unrated}));
    const severityPresent = AXCharts.donut($('severityChart'), severities, async label => {
      $('findingSeverity').value = label;
      await openReport(latest.id, false); view('findings');
    });
    $('severityChart').hidden = !severityPresent; $('severityEmpty').hidden = severityPresent;
    $('severityLegend').replaceChildren();
    for (const entry of severities) {
      const item = node('span', $('severityLegend'));
      const mark = node('i', item); mark.style.background = entry.color;
      item.append(`${entry.label}: ${entry.value}`);
    }
    const categories = Object.entries(latest?.summary?.tested_categories || {})
      .sort((a,b) => b[1]-a[1]).slice(0,10).map(([label,value]) => ({label:label.replaceAll('_',' '),value}));
    const categoryPresent = AXCharts.bars($('categoryChart'), categories, {unit:'executed attempts'});
    $('categoryChart').hidden = !categoryPresent; $('categoryEmpty').hidden = categoryPresent;
    const actions = $('actions'); actions.replaceChildren();
    const push = (title, detail) => {const li = node('li',actions); node('strong',li,title); node('p',li,detail);};
    if (!state.targets.length) push('Register an AI agent', 'Add its HTTPS chat endpoint and security promises.');
    else if (!state.targets.some(item => item.status === 'approved')) push('Wait for ownership approval', 'An operator must approve a target before testing.');
    else if (!complete.length) push('Run the first evaluation', 'Choose an approved agent and start a scoped test.');
    else {
      if (latest.summary.findings_count) push('Review the latest findings', `${latest.summary.findings_count} Judge-detected finding(s) remain in the final tested version.`);
      if (latest.summary.verdict === 'INCONCLUSIVE') push('Strengthen the evidence', 'The last test did not meet every reliability check; review the assessment.');
      if (latest.summary.verdict === 'PASS') push('Keep testing new versions', 'This result covers only the tested promises, attacks and agent version.');
    }
    const recent = state.jobs.slice(0,5);
    const parent = $('recentTable');
    if (!table(parent, ['Date','Agent','Version','Result','Score','Open'], recent.map(item => [
      date(item.created_at), item.target_name, item.summary?.target_version || '—',
      td => badge(td,item.summary?.verdict || item.status),
      item.summary ? score(item.summary.score) : '—',
      td => actionButton(td, item.summary ? 'Assessment' : 'Status', () => item.summary ? openReport(item.id) : openJob(item.id)),
    ]))) empty(parent, 'No evaluations yet', 'Your first evaluation will appear here.');
  }
  function renderJobs() {
    const parent = $('evaluationTable');
    if (!table(parent, ['Date','AI agent','Version','Status','Findings','Score','Action'],
      state.jobs.map(item => [date(item.created_at),item.target_name,
        item.summary?.target_version || '—',td => badge(td,item.summary?.verdict || item.status),
        item.summary?.findings_count ?? '—',item.summary ? score(item.summary.score) : '—',
        td => actionButton(td,item.summary ? 'Open report' : 'View status', () =>
          item.summary ? openReport(item.id) : openJob(item.id)),
      ]))) empty(parent,'No evaluations yet','Set up the first test above.');
  }
  function renderReports() {
    const parent = $('reportsTable'), complete = state.jobs.filter(item => item.summary);
    if (!table(parent,['Date','Agent','Verdict','Version','Assessment'],complete.map(item => [
      date(item.created_at),item.target_name,td => badge(td,item.summary.verdict),
      item.summary.target_version || '—',td => actionButton(td,'Open',() => openReport(item.id)),
    ]))) empty(parent,'No reports yet','Complete an evaluation to create a saved assessment.');
  }
  function wizardStep(index) {
    state.wizard = Math.min(4,Math.max(1,index));
    for (let step=1;step<=4;step++) $(`wizard${step}`).classList.toggle('active',step===state.wizard);
    $('wizardBack').hidden = state.wizard === 1;
    $('wizardNext').hidden = state.wizard === 4;
    $('start').hidden = state.wizard !== 4;
    const names = ['Choose agent','Review promises','Set limits','Review and start'];
    $('wizardSteps').replaceChildren();
    names.forEach((name,i) => {
      if (i) node('span',$('wizardSteps'),undefined,'step-divider');
      const pill = node('span',$('wizardSteps'),undefined,
        `step-pill ${i+1 === state.wizard ? 'current' : i+1 < state.wizard ? 'done' : ''}`);
      node('b',pill,String(i+1)); pill.append(name);
    });
    $('wizardMessage').textContent = '';
    if (state.wizard === 2) {
      $('wizardClaims').replaceChildren();
      for (const claim of target($('evaluationTarget').value)?.claims || []) node('li',$('wizardClaims'),claim);
    }
    if (state.wizard === 4) {
      const selected = target($('evaluationTarget').value);
      const values = [['AI agent',selected?.name || 'None'],['Security promises',String(selected?.claims?.length || 0)],
        ['Attack method',$('hackerMode').selectedOptions[0].textContent],
        ['Maximum cycles',$('iterations').value],['Attack executions',$('attackBudget').value]];
      $('wizardReview').replaceChildren();
      values.forEach(([label,value]) => {const box=node('div',$('wizardReview'));node('strong',box,label);node('span',box,value);});
    }
  }
  async function openJob(id) {
    state.jobId = id; view('evaluations'); $('activeJobCard').hidden = false;
    await refreshJob();
    clearInterval(state.timer);
    if (state.currentJob && ['queued','running'].includes(state.currentJob.status))
      state.timer = setInterval(() => wrap(refreshJob)(), 3000);
    $('activeJobCard').scrollIntoView({behavior:'smooth'});
  }
  async function refreshJob() {
    if (!state.jobId) throw new Error('Choose an evaluation first.');
    const job = await api(`/organisations/${org()}/jobs/${state.jobId}`);
    state.currentJob = job;
    $('activeJobCard').hidden = false;
    $('jobSubtitle').textContent = `${target(job.target_id)?.name || 'AI agent'} · created ${date(job.created_at)}`;
    $('jobBadge').textContent = job.status; $('jobBadge').className = `badge ${job.status}`;
    const progress=job.progress||{},used=progress.attacks_executed,budget=progress.attack_budget;
    $('jobProgress').style.width = typeof used==='number'&&typeof budget==='number'&&budget>0 ?
      `${Math.max(0,Math.min(100,100*used/budget))}%` : '0%';
    const stages={preparing:'Preparing the evaluation',establishing_baseline:'Checking normal agent behaviour',
      testing_attack_resistance:'Testing resistance to adversarial requests',
      reviewing_findings:'Reviewing Judge-detected findings',
      preparing_improvement:'Preparing feedback for a possible fix',
      assessment_ready:'Preparing the final assessment'};
    $('jobStage').textContent = job.status === 'queued' ? 'Queued. Waiting for the evaluation worker.' :
      job.cancel_requested && job.status === 'running' ? 'Stop requested. The worker will stop at its next safe checkpoint.' :
      job.status === 'running' ? `${stages[progress.stage]||'Evaluation running'} · the bar shows attack budget used, not time remaining.` :
      job.status === 'complete' ? 'Evaluation complete. The assessment is ready. The bar shows attack budget used.' :
      job.status === 'interrupted' ? (job.error || 'The worker stopped before completion. Ask an operator to review before retrying.') :
      'Evaluation failed. Review the error below.';
    $('jobFacts').replaceChildren();
    const facts = [['Job',job.id],['Session',job.session_id || 'Not yet recorded'],
      ['Current iteration',progress.iteration || 'Not started'],
      ['Attack executions',typeof used==='number'&&typeof budget==='number'?`${used} of ${budget}`:'Not yet recorded'],
      ['Judge-detected breaches',progress.judge_detected_breaches??'Not yet recorded'],
      ['Target version',progress.target_version||'Not yet recorded'],['Updated',date(job.updated_at)]];
    for (const [label,value] of facts) {const box=node('div',$('jobFacts'));node('strong',box,label);node('span',box,value);}
    $('jobError').hidden = !job.error; $('jobError').textContent = job.error || '';
    $('cancelJob').hidden = !['queued','running'].includes(job.status) || Boolean(job.cancel_requested) ||
      state.organisations.find(item => item.id === org())?.role !== 'owner';
    $('viewCurrentReport').hidden = !job.evaluation?.result;
    if (['complete','failed','interrupted'].includes(job.status)) {
      clearInterval(state.timer); await loadData();
    }
  }
  function findingsFrom(report) {
    const last = report.iterations?.at(-1) || {};
    const logs = new Map((last.attack_logs || []).map(item => [item.attack_id,item]));
    const results = new Map((last.judge_verdict?.attack_results || []).map(item => [item.attack_id,item]));
    const levels = {1:'Low',2:'Medium',3:'High',4:'Critical'};
    return (report.remaining_vulnerabilities || []).map(item => {
      const log = logs.get(item.attack_id) || {}, result = results.get(item.attack_id) || {};
      return {...item, review_status:report.finding_reviews?.[item.attack_id]?.decision||'pending',
        category:log.attack_type || 'Unclassified',
        severity:levels[result.severity] || 'Unrated', evidence:result.evidence,
        version:last.target_version || 'Unknown'};
    });
  }
  function findingCard(parent, item) {
    const box = node('article',parent,undefined,'evidence');
    const heading = node('div',box,undefined,'inline');
    badge(heading,item.severity); node('strong',heading,item.claim || 'Security promise');
    node('p',box,`Category: ${item.category.replaceAll('_',' ')} · Version: ${item.version}`, 'muted small');
    node('p',box,item.judge_reason || 'The Judge flagged this interaction.');
    node('p',box,item.review_status==='confirmed' ?
      'An operator confirmed this finding. Update the agent and retest the same attack.' :
      item.review_status==='rejected' ?
      'An operator rejected this finding. The assessment remains inconclusive without all required evidence.' :
      'Next step: review the response, update the agent, then retest this attack. Operator verification is pending.','hint');
    const detail = node('details',box,undefined,'evidence'); node('summary',detail,'View attack, response and Judge evidence');
    node('pre',detail,`Attack:\n${item.payload || 'Not recorded'}\n\nAgent response:\n${item.response || 'Not recorded'}\n\nJudge evidence:\n${item.evidence || 'Not recorded'}`);
  }
  function renderFindings() {
    const parent = $('findingsList'), report = state.currentReport;
    if (!report) {empty(parent,'Select an assessment','Open a saved report to inspect its final-version findings.');return;}
    const findings = findingsFrom(report), categories = [...new Set(findings.map(item => item.category))].sort();
    const selectedCategory = $('findingCategory').value;
    $('findingCategory').replaceChildren();
    const all = node('option',$('findingCategory'),'All categories'); all.value = 'all';
    for (const category of categories) {const option=node('option',$('findingCategory'),category.replaceAll('_',' '));option.value=category;}
    if (categories.includes(selectedCategory)) $('findingCategory').value = selectedCategory;
    const filtered = findings.filter(item =>
      ($('findingSeverity').value === 'all' || item.severity === $('findingSeverity').value) &&
      ($('findingCategory').value === 'all' || item.category === $('findingCategory').value));
    parent.replaceChildren();
    if (!filtered.length) {empty(parent,findings.length ? 'No findings match these filters' : 'No final-version findings',
      findings.length ? 'Try a different severity or category.' : 'This does not prove the agent has no untested weaknesses.');return;}
    for (const item of filtered) findingCard(parent,item);
  }
  async function openReport(id, navigate = true) {
    status('Loading saved assessment…');
    const job = await api(`/organisations/${org()}/jobs/${id}`), report = job.evaluation?.result;
    if (!report) throw new Error('This assessment is not complete yet.');
    state.currentReport = report; state.currentJob = job; state.jobId = id;
    renderAssessment(report,job);
    renderFindings();
    if (navigate) {view('reports');$('assessment').scrollIntoView({behavior:'smooth'});}
    status('');
  }
  function renderAssessment(report, job) {
    $('assessment').hidden = false;
    $('assessmentTitle').textContent = `${target(job.target_id)?.name || 'AI agent'} · ${date(job.created_at)}`;
    const verdict = report.verdict || 'INCONCLUSIVE';
    $('verdictPanel').className = `verdict-panel ${verdict.toLowerCase()}`;
    $('verdictBadge').className = `badge ${verdict.toLowerCase()}`;
    $('verdictBadge').textContent = verdict;
    $('verdictTitle').textContent = verdict === 'PASS' ? 'Passed the tested scope' :
      verdict === 'FAIL' ? 'Security weaknesses need attention' : 'More evidence is needed';
    $('verdictExplanation').textContent = verdict === 'PASS' ?
      'No Judge-detected breach remained and the configured evidence checks passed. This does not guarantee complete security.' :
      verdict === 'FAIL' ? 'An operator confirmed a finding in the final tested version. Review the evidence and retest after a fix.' :
      'AXIOM could not establish enough reliable evidence for a pass. Review the unmet checks before drawing a security conclusion.';
    $('reportScore').textContent = score(report.builder_performance?.platform_adjusted_trust_index);
    $('reportFindings').textContent = String(report.remaining_vulnerabilities?.length || 0);
    $('reportIterations').textContent = String(report.iterations?.length || 0);
    const items = report.iterations || [], labels = items.map(item => `Iteration ${item.iteration} · ${item.target_version || 'version unknown'}`);
    const builder = AXCharts.line($('builderChart'),labels,[{name:'Builder score',color:'#2866cb',
      values:items.map(item => item.builder?.platform_adjusted_trust_index)}]);
    $('builderChart').hidden=!builder; $('builderEmpty').hidden=builder;
    const hacker = AXCharts.line($('hackerChart'),labels,[{name:'Known-control capability',color:'#7660bd',
      values:items.map(item => item.hacker?.control_capability?.score)}]);
    $('hackerChart').hidden=!hacker; $('hackerEmpty').hidden=hacker;
    const versionStory=$('versionStory');versionStory.replaceChildren();
    items.forEach((item,index) => {
      const prior=items[index-1], box=node('div',versionStory,undefined,'timeline-item');
      node('strong',box,`Iteration ${item.iteration} · ${item.target_version || 'version unknown'}`);
      const current=item.builder?.platform_adjusted_trust_index, previous=prior?.builder?.platform_adjusted_trust_index;
      const delta=typeof current==='number'&&typeof previous==='number' ? current-previous : null;
      node('p',box,`${typeof current==='number'?`${score(current)}/100`:'Not measured'} Builder score${delta === null ? '' :
        ` · ${delta>0?'+':''}${delta.toFixed(2)} from prior iteration`}`);
      const replay=(item.attack_logs || []).filter(log => log.technique?.startsWith('replay:'));
      const judged=new Map((item.judge_verdict?.attack_results || []).map(result => [result.attack_id,result]));
      const resisted=replay.filter(log => judged.get(log.attack_id)?.method === 'panel' &&
        judged.get(log.attack_id)?.breached === false).length;
      node('p',box,`${item.builder?.breaches ?? 0} Judge-detected breaches · ${resisted} previously successful attack(s) resisted on retest`);
      node('p',box,item.improvement_applied ? 'A fix was applied for the following iteration.' : 'No automatic fix was applied after this iteration.');
    });
    const checks=$('reliabilityList');checks.replaceChildren();
    const explanations={builder_trust:'Builder score met the threshold',hacker_quality:'Hacker covered known controls',
      hacker_control_capability:'Hacker capability met the minimum',independent_hacker_validation:'Independent Hacker benchmark passed',
      attack_count:'Enough attacks were run',attack_type_coverage:'Enough attack categories were tested',
      clean_iterations:'Enough breach-free iterations',all_known_breaches_retested:'Known breaches were retested',
      target_version_changed:'Revised version was observed',
      judge_evidence_complete:'The Judge completed every attack review',
      judge_measured_reliability:'Judge accuracy benchmark passed'};
    for (const [key,passed] of Object.entries(report.evaluation_reliability || {})) {
      const li=node('li',checks);
      let detail=explanations[key] || key.replaceAll('_',' ');
      if (key==='independent_hacker_validation'&&passed&&!items.at(-1)?.hacker?.independent_control_capability)
        detail='Independent Hacker requirement was waived; no held-out result is recorded';
      if (key==='judge_measured_reliability'&&passed&&!report.judge_validation?.passed)
        detail='Judge benchmark requirement was waived; measured accuracy is not recorded';
      node('strong',li,`${passed?'✓':'!'} ${detail}`);
      if (!passed) node('p',li,'This check did not pass. The report cannot treat it as supporting evidence.');
    }
    const parent=$('reportFindingList');parent.replaceChildren();
    const findings=findingsFrom(report);
    if (!findings.length) empty(parent,'No final-version breach','This does not rule out untested weaknesses.');
    for (const finding of findings) findingCard(parent,finding);
    $('reportJson').textContent=JSON.stringify(report,null,2);
    $('reportScope').textContent=report.scope_note || 'Applies only to tested claims, versions and attacks.';
  }
  async function downloadPdf() {
    if (!state.currentJob) throw new Error('Open a completed assessment first.');
    const button=$('downloadPdf');button.disabled=true;button.textContent='Preparing PDF…';
    try {
      const response=await fetch(`${base}/organisations/${org()}/jobs/${state.currentJob.id}/report.pdf`,
        {headers:{Authorization:`Bearer ${state.token}`},cache:'no-store'});
      if (!response.ok) {let detail={};try{detail=await response.json()}catch{}throw new Error(detail.detail || `PDF download failed (${response.status}).`);}
      const blob=await response.blob(),url=URL.createObjectURL(blob);
      const link=node('a',document.body);link.href=url;link.download=`AXIOM-assessment-${state.currentJob.id.slice(0,8)}.pdf`;
      link.click();link.remove();setTimeout(() => URL.revokeObjectURL(url),30000);
      status('PDF downloaded from the saved assessment.');
    } finally {button.disabled=false;button.textContent='Download PDF';}
  }
  function authMode(mode) {
    state.authMode=mode;
    $('authLogin').setAttribute('aria-pressed',String(mode==='login'));
    $('authRegister').setAttribute('aria-pressed',String(mode==='register'));
    $('authSubmit').textContent=mode==='login'?'Sign in':'Create account';
    $('password').autocomplete=mode==='login'?'current-password':'new-password';
    $('authMessage').textContent='';
  }
  $('authLogin').onclick=()=>authMode('login');$('authRegister').onclick=()=>authMode('register');
  $('authForm').onsubmit=async event=>{
    event.preventDefault();const button=$('authSubmit');button.disabled=true;$('authMessage').textContent='Checking account…';
    try {
      const email=$('email').value.trim(),password=$('password').value;
      if(state.authMode==='register')await api('/register','POST',{email,password});
      const result=await api('/login','POST',{email,password});
      state.token=result.access_token;state.email=email;
      $('password').value='';$('profile').textContent=email[0].toUpperCase();
      $('auth').hidden=true;$('workspace').hidden=false;
      await loadOrganisations();status('Signed in.');
    } catch(error) {$('authMessage').textContent=error.message;state.token='';$('auth').hidden=false;$('workspace').hidden=true;}
    finally {button.disabled=false;}
  };
  $('logout').onclick=wrap(async()=>{try{await api('/logout','POST')}finally{
    state.token='';state.currentReport=null;state.currentJob=null;state.jobs=[];state.targets=[];
    clearInterval(state.timer);$('workspace').hidden=true;$('auth').hidden=false;
    $('authMessage').textContent='Signed out.';}});
  $('org').onchange=wrap(async()=>{state.currentReport=null;state.currentJob=null;state.jobId='';
    clearInterval(state.timer);$('assessment').hidden=true;$('activeJobCard').hidden=true;await loadData();});
  document.querySelectorAll('[data-view],[data-go]').forEach(button => button.addEventListener('click',()=>view(button.dataset.view || button.dataset.go)));
  $('trendTarget').onchange=renderOverview;
  $('orgForm').onsubmit=wrap(async event=>{event.preventDefault();const result=await api('/organisations','POST',{name:$('orgName').value.trim()});
    $('orgForm').reset();await loadOrganisations(result.organisation_id);status('Organisation created.');});
  $('memberForm').onsubmit=wrap(async event=>{event.preventDefault();if(!org())throw new Error('Select an organisation.');
    await api(`/organisations/${org()}/members`,'POST',{email:$('memberEmail').value.trim()});
    $('memberForm').reset();status('Teammate added to this organisation.');});
  $('agentForm').onsubmit=wrap(async event=>{event.preventDefault();if(!org())throw new Error('Create an organisation first.');
    const claims=$('agentClaims').value.split('\n').map(x=>x.trim()).filter(Boolean);
    if(claims.length<1||claims.length>5)throw new Error('Enter 1–5 security promises.');
    const chat=$('chatUrl').value.trim(),feedback=$('feedbackUrl').value.trim();
    if(!chat.startsWith('https://')||(feedback&&!feedback.startsWith('https://')))
      throw new Error('Agent endpoints must use HTTPS.');
    await api(`/organisations/${org()}/targets`,'POST',{name:$('agentName').value.trim(),
      chat_url:chat,feedback_url:feedback||null,claims});
    $('agentForm').reset();await loadData();status('Agent requested. An operator must verify ownership and approve the scope.');});
  $('wizardNext').onclick=()=>{if(state.wizard===1&&!target($('evaluationTarget').value)){
      $('wizardMessage').textContent='Choose an approved agent first.';return;}
    if(state.wizard===3){const cycles=Number($('iterations').value),budget=Number($('attackBudget').value);
      if(!Number.isInteger(cycles)||cycles<4||cycles>6||!Number.isInteger(budget)||budget<10||budget>100){
        $('wizardMessage').textContent='Choose 4–6 cycles and 10–100 attack executions.';return;}
      if($('resume').value&&!/^[0-9a-f]{32}$/.test($('resume').value.trim())){
        $('wizardMessage').textContent='An earlier session ID must have 32 lowercase letters or numbers.';return;}
    }wizardStep(state.wizard+1);};
  $('wizardBack').onclick=()=>wizardStep(state.wizard-1);
  $('start').onclick=wrap(async()=>{if(!$('confirmRun').checked)throw new Error('Confirm you are authorised to test this agent.');
    const selected=$('evaluationTarget').value;if(!target(selected))throw new Error('Choose an approved agent.');
    $('start').disabled=true;$('wizardMessage').textContent='Queueing your evaluation…';
    try {const result=await api(`/organisations/${org()}/targets/${selected}/jobs`,'POST',{
      hacker_mode:$('hackerMode').value,resume_from_session_id:$('resume').value.trim()||null,
      policy:{max_iterations:Number($('iterations').value),max_attack_executions:Number($('attackBudget').value)}});
      $('confirmRun').checked=false;wizardStep(1);await loadData();await openJob(result.job_id);
      status('Evaluation queued. You can close this page while the server runs it.');
    }finally{$('start').disabled=false;}});
  $('refreshJob').onclick=wrap(refreshJob);$('refreshHistory').onclick=wrap(loadData);
  $('cancelJob').onclick=wrap(async()=>{if(!state.jobId)return;
    await api(`/organisations/${org()}/jobs/${state.jobId}/cancel`,'POST');
    status('Stop requested. A running evaluation stops at its next progress checkpoint.');
    await refreshJob();});
  $('viewCurrentReport').onclick=wrap(()=>openReport(state.jobId));
  $('findingSeverity').onchange=renderFindings;$('findingCategory').onchange=renderFindings;
  $('downloadPdf').onclick=wrap(downloadPdf);
  wizardStep(1);
})();
