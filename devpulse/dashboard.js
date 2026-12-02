const $=id=>document.getElementById(id);let lastReport=null;
function renderAdvisories(a){
 $('advisories-entries').replaceChildren();$('advisories-coverage').replaceChildren();
 $('advisories-source').textContent=a?.source?'Source: '+a.source:'';
 const usable=a?.status==='ok'||a?.status==='partial';
 $('advisories-status').textContent=usable?'Queried '+a.queried_versions+' supported exact versions. '+(a.status==='partial'?'Partial results. ':'')+'Not an installed dependency audit or proof of security.':a?.status==='not_applicable'?'No supported exact versions available to query.':a?.error||'Not analyzed (opt in to enable).';
 if(a?.coverage)for(const [ecosystem,c] of Object.entries(a.coverage)){const li=document.createElement('li');li.textContent=ecosystem+': manifest '+c.manifest_status+' · '+c.observed_declarations+' observed declarations · '+c.ineligible_observed_declarations+' not eligible for lookup · '+c.unsupported_lines+' unsupported lines'+(c.entries_truncated?' · declaration list truncated':'');$('advisories-coverage').append(li)}
 if(a?.pyproject_coverage){const c=a.pyproject_coverage;const li=document.createElement('li');li.textContent='pyproject: '+c.manifest_status+' · '+c.observed_declarations+' observed · '+c.unsupported_declarations+' unsupported · '+c.ineligible_observed_declarations+' ineligible'+(c.entries_truncated?' · list truncated':'');$('advisories-coverage').append(li)}
 if(a?.pipfile_coverage){const c=a.pipfile_coverage;const li=document.createElement('li');li.textContent='Pipfile.lock: '+c.status+' · '+c.observed_unique_pairs+' unique pairs · '+c.excluded_records+' excluded records · '+c.ineligible_pairs+' ineligible pairs'+(c.entries_truncated?' · list truncated':'');$('advisories-coverage').append(li)}
 if(a?.lockfile_coverage){const c=a.lockfile_coverage;const li=document.createElement('li');li.textContent='npm lockfile: '+c.status+' · '+c.observed_unique_pairs+' observed pairs · '+c.excluded_records+' excluded records · '+c.ineligible_pairs+' ineligible pairs'+(c.entries_truncated?' · list truncated':'');$('advisories-coverage').append(li)}
 if(usable)for(const entry of a.entries){const li=document.createElement('li');li.textContent=entry.ecosystem+' · '+entry.name+' '+entry.version+' · '+entry.evidence.join(' + ')+' · '+(entry.advisory_ids.length?entry.advisory_ids.join(', '):'No advisories returned')+(entry.partial?' (partial)':'');$('advisories-entries').append(li)}
}
function renderPython(py){
 $('python-entries').replaceChildren();
 $('python-source').textContent=py?.source?'Source: '+py.source:'';
 const usable=py?.status==='ok'||py?.status==='partial';
 $('python-status').textContent=usable?py.counts.exact_pins+' exact pin lines · '+py.counts.bare_names+' bare name lines · '+(py.counts.version_ranges??0)+' range lines · '+py.counts.unsupported_lines+' unsupported lines. Declarations only; not installed versions.'+(py.status==='partial'?' Partial analysis.':''):py?.status==='not_found'?'No regular root requirements.txt found in the complete tree.':py?.error||'Not analyzed';
 if(usable)for(const entry of py.entries){const li=document.createElement('li');li.textContent=entry.name+' · '+(entry.declared_spec??entry.declared_version??'No declared version')+(entry.environment_marker?' · '+entry.environment_marker:'');$('python-entries').append(li)}
}
function renderPyproject(project){
 $('pyproject-entries').replaceChildren();
 $('pyproject-source').textContent=project?.source?'Source: '+project.source:'';
 const usable=project?.status==='ok'||project?.status==='partial';
 $('pyproject-status').textContent=usable?project.total_declarations+' declared dependencies · '+project.unsupported_declarations+' unsupported. '+(project.status==='partial'?'Partial coverage. ':'')+(project.entries_truncated?'List capped. ':'')+'Declarations only; eligible exact pins may be queried with opt-in OSV.':project?.status==='not_found'?'No regular root pyproject.toml found.':project?.error||'Not analyzed';
 if(usable)for(const entry of project.entries){const li=document.createElement('li');li.textContent=entry.name+' · '+(entry.declared_version??'No declared version');$('pyproject-entries').append(li)}
}
function renderPipfile(pip){
 $('pipfile-entries').replaceChildren();
 $('pipfile-source').textContent=pip?.source?'Source: '+pip.source:'';
 const usable=pip?.status==='ok'||pip?.status==='partial';
 $('pipfile-status').textContent=usable?pip.observed_records+' observed lock records · '+pip.eligible_unique_versions+' distinct supported name/version pairs · '+pip.excluded_records+' excluded. '+(pip.entries_truncated?'List capped at 200. ':'')+(pip.status==='partial'?'Partial coverage. ':'')+'Committed lock assertions are not installed dependencies.':pip?.status==='not_found'?'No regular root Pipfile.lock found.':pip?.error||'Not analyzed';
 if(usable)for(const item of pip.entries){const li=document.createElement('li');li.textContent=item.name+' · '+item.locked_version+' · '+item.sections.join(' + ');$('pipfile-entries').append(li)}
}
function renderLock(lock){
 $('lock-entries').replaceChildren();$('lock-source').textContent=lock?.source?'Source: '+lock.source:'';
 const usable=lock?.status==='ok'||lock?.status==='partial';
 $('lock-status').textContent=usable?'Lockfile v'+lock.lockfile_version+' · '+lock.recognized_records+' recognized records · '+lock.unique_name_versions+' distinct name/version pairs · '+lock.excluded_records+' excluded records. '+(lock.entries_truncated?'List capped at 300 pairs. ':'')+(lock.status==='partial'?'Partial inventory. ':'')+'Locked versions are not installed versions; supported pairs are eligible for opt-in OSV lookup.':lock?.status==='not_found'?'No regular root package-lock.json found in the complete tree.':lock?.error||'Not analyzed';
 if(usable)for(const entry of lock.entries){const li=document.createElement('li');li.textContent=entry.name+' · '+entry.locked_version+' · '+entry.occurrences+' lockfile record(s)';$('lock-entries').append(li)}
}
function renderNpm(npm){
 $('npm-entries').replaceChildren();
 $('npm-source').textContent=npm?.source?'Source: '+npm.source:'';
 $('npm-status').textContent=npm?.status==='ok'?npm.total_declarations+' declared entries across npm dependency sections. Versions are declarations, not installed versions or vulnerability findings.'+(npm.entries_truncated?' Showing first 200.':''):npm?.status==='not_found'?'No regular root package.json found in the complete tree.':npm?.error||'Not analyzed';
 if(npm?.status==='ok')for(const entry of npm.entries){const li=document.createElement('li');li.textContent=entry.name+' · '+entry.section+' · '+(entry.declared_spec??'Non-version spec omitted');$('npm-entries').append(li)}
}
function renderCI(ci){
 const latest=ci?.latest_run;
 $('ci-status').textContent=ci?.status==='ok'?(latest?(latest.name||'Workflow')+' · '+latest.status+(latest.conclusion?' · '+latest.conclusion:''):'No runs reported for this branch'):(ci?.error||'Not analyzed');
 $('ci-detail').textContent=latest?'Event: '+(latest.event||'Unavailable')+' · Commit: '+latest.head_sha+' · Created: '+(latest.created_at||'Unavailable')+' · Runs reported: '+ci.reported_run_count+'. This is not an aggregate CI health or test coverage result.':'';
 $('ci-source').textContent=ci?.source?'Source: '+ci.source:'';
}
function renderStatic(review){
 $('static-findings').replaceChildren();
 $('static-source').textContent=review?.tree_sha?'Tree: '+review.tree_sha+' · Source: '+review.source:'';
 const usable=review?.status==='ok'||review?.status==='partial';
 $('static-status').textContent=usable?review.analyzed_files+' of '+review.observed_python_files+' observed Python files analyzed · '+review.observed_findings+' heuristic matches. '+(review.status==='partial'?'Partial review. ':'')+(review.findings_truncated?'Finding list capped. ':'')+'Not a confirmed vulnerability assessment.':review?.status==='not_applicable'?'No regular Python files observed in complete tree.':review?.error||'Not analyzed (opt in to enable).';
 if(usable)for(const finding of review.findings){const li=document.createElement('li');li.textContent=finding.rule+' · '+finding.path+':'+finding.line+' · '+finding.message;$('static-findings').append(li)}
}
function renderPractices(practices){
 $('practice-checks').replaceChildren();
 $('practice-source').textContent=practices?.tree_sha?'Tree: '+practices.tree_sha:'';
 const usable=practices?.status==='ok'||practices?.status==='partial';
 $('practices-status').textContent=usable?practices.counts.observed+' observed · '+practices.counts.not_observed+' not observed · '+practices.counts.unknown+' unknown. '+practices.scope:'Not analyzed';
 if(usable)for(const check of practices.checks){const li=document.createElement('li');const title=document.createElement('strong');title.textContent=check.label+' — '+check.state.replace('_',' ');li.append(title,document.createTextNode(' · '+check.recommendation));if(check.examples.length){const p=document.createElement('p');p.textContent=check.examples.join(', ');li.append(p)}if(check.run){const p=document.createElement('p');p.textContent='Latest run: '+check.run.status+' · '+(check.run.conclusion||'no conclusion')+' · '+check.run.head_sha;li.append(p)}$('practice-checks').append(li)}
}
function renderRecommendations(result){
 $('recommendations-list').replaceChildren();
 $('recommendations-status').textContent=result?.status==='ok'?result.observed_recommendations+' suggested review tasks. '+(result.entries_truncated?'Showing first 40. ':'')+result.scope:'Not analyzed';
 if(result?.status!=='ok')return;
 if(!result.entries.length){const li=document.createElement('li');li.textContent='No tasks generated by the supported rules. This is not proof that the repository is healthy.';$('recommendations-list').append(li)}
 for(const item of result.entries){const li=document.createElement('li');const heading=document.createElement('strong');heading.textContent=item.title+' · '+item.priority.replaceAll('_',' ');const action=document.createElement('p');action.textContent=item.action;const detail=document.createElement('p');detail.textContent='Evidence: '+Object.entries(item.evidence).filter(([,v])=>v!==null&&v!==undefined).map(([k,v])=>k.replaceAll('_',' ')+': '+(Array.isArray(v)?v.join(', '):v)).join(' · ');li.append(heading,action,detail);$('recommendations-list').append(li)}
}
function renderInventory(inv){
 $('inventory-counts').replaceChildren();$('inventory-evidence').replaceChildren();
 $('inventory-source').textContent=inv?.source?'Source: '+inv.source+(inv.tree_sha?' · Tree '+inv.tree_sha:''):'';
 const usable=inv?.status==='ok'||inv?.status==='partial';
 $('inventory-status').textContent=usable?(inv.truncated?'Partial inventory: counts are lower bounds.':'Complete returned tree inventory.')+' File-name evidence only; no code execution or dependency/version audit.':inv?.error||'Not analyzed';
 if(!usable)return;
 for(const [name,value] of Object.entries(inv.observed)){const tile=document.createElement('div');tile.className='tile';const dt=document.createElement('dt');dt.textContent=name;const dd=document.createElement('dd');dd.textContent=value;tile.append(dt,dd);$('inventory-counts').append(tile)}
 const js=inv.javascript_sources;
 if(js){const p=document.createElement('p');p.textContent='JavaScript-family source inventory: '+js.observed_count+' observed · '+js.eligible_count+' size-eligible · '+js.sample.length+' sampled candidates. File metadata only; JavaScript code has not been analyzed.';$('inventory-evidence').append(p)}
 for(const [label,key] of [['Dependency manifests','dependency_manifests'],['GitHub Actions workflow files','workflow_files'],['Documentation candidates','documentation_files'],['Test file candidates','test_file_candidates']]){const evidence=inv[key];const h=document.createElement('h4');h.textContent=label+' · '+evidence.observed_count+' observed';const ul=document.createElement('ul');for(const path of evidence.examples){const li=document.createElement('li');li.textContent=path;ul.append(li)}if(evidence.examples_truncated){const li=document.createElement('li');li.textContent='Additional paths omitted from display.';ul.append(li)}$('inventory-evidence').append(h,ul)}
}
$('download').addEventListener('click',()=>{if(!lastReport)return;const u=URL.createObjectURL(new Blob([JSON.stringify(lastReport,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=u;a.download='devpulse-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)});
const fields=[['Stars','stargazers_count'],['Forks','forks_count'],['Open issues & PRs','open_issues_count'],['Primary language','language'],['Default branch','default_branch'],['Last push','pushed_at'],['Code quality','code_quality'],['Security findings','security_findings'],['Test coverage','test_coverage'],['Overall CI health','ci_status']];$('form').addEventListener('submit',async e=>{e.preventDefault();$('submit').disabled=true;$('results').hidden=true;lastReport=null;$('status').textContent='Fetching public GitHub metadata…';try{const r=await fetch('/api/scan?repo='+encodeURIComponent($('repo').value)+($('advisories-opt').checked?'&advisories=1':'')+($('static-opt').checked?'&static=1&mode='+encodeURIComponent($('scan-mode').value):'')+($('ai-opt').checked?'&ai=1':''));const data=await r.json();if(!r.ok)throw new Error(data.error||'Scan failed');$('name').textContent=data.full_name;$('description').textContent=data.description||'No description provided.';$('metrics').replaceChildren();for(const [label,key] of fields){const tile=document.createElement('div');tile.className='tile';const dt=document.createElement('dt');dt.textContent=label;const dd=document.createElement('dd');dd.textContent=data[key]??(fields.slice(6).some(x=>x[1]===key)?'Not analyzed':'Unavailable');tile.append(dt,dd);$('metrics').append(tile)}const lang=data.languages;$('languages').replaceChildren();if(lang?.status==='ok'&&lang.entries.length){for(const entry of lang.entries){const li=document.createElement('li');const label=document.createElement('span');label.textContent=entry.name+' · '+entry.percent+'% ('+entry.bytes.toLocaleString()+' bytes)';const meter=document.createElement('meter');meter.min=0;meter.max=100;meter.value=entry.percent;meter.setAttribute('aria-label',entry.name+' share of reported language bytes');li.append(label,meter);$('languages').append(li)}}else{const li=document.createElement('li');li.textContent=lang?.status==='ok'?'No languages reported':lang?.error||'Not analyzed';$('languages').append(li)}$('language-source').textContent=lang?.source?'Source: '+lang.source:'';$('provenance').textContent='Source: '+data.source+' · Scanned at '+data.scanned_at;renderInventory(data.inventory);renderCI(data.ci);renderNpm(data.npm_dependencies);renderPython(data.python_dependencies);renderPyproject(data.pyproject_dependencies);renderPipfile(data.pipfile_lock);renderAdvisories(data.advisories);renderLock(data.npm_lockfile);renderStatic(data.static_python);renderPractices(data.practices);const explanation=data.explanations;$('ai-status').textContent=explanation?.mode==='validated_selection'?'Local AI ordering validated; not a severity score.':explanation?'Deterministic ordering (local AI unavailable, disabled or invalid).':'';renderRecommendations(explanation&&data.recommendations?{...data.recommendations,entries:explanation.entries,scope:explanation.mode==='validated_selection'?'Locally authored recommendations ordered by validated local AI; not a severity score.':data.recommendations.scope}:data.recommendations);lastReport=data;$('results').hidden=false;$('name').focus();$('status').textContent=(r.headers.get('X-DevPulse-Cache')==='HIT'?'Cached report (original scan time shown). ':'Fresh scan. ')+'See each analysis section for availability.'}catch(err){$('status').textContent=err.message||'Request failed.'}finally{$('submit').disabled=false}});

// Authored instructions only. Imported report text is never treated as advice.
const OFFLINE_REVIEW = Object.freeze({
 SEC001:'Inspect privately. If a real private key is exposed, revoke or rotate it and address any exposed history.',
 SEC002:'Verify privately. If this is a real GitHub token, revoke or rotate it and review access history.',
 SEC003:'Verify privately. If this is a real fine-grained GitHub token, revoke or rotate it and review repository access.',
 SEC004:'An AWS access-key ID alone is not a secret. Check whether related credentials were exposed before taking action.',
 SEC005:'Inspect the assignment privately to distinguish a placeholder or ordinary value from a real secret. Do not share the value.',
 PY001:'Determine whether eval or exec uses untrusted input; prefer constrained parsing or explicit dispatch.',
 PY002:'Review shell=True and argument construction; prefer non-shell subprocess argument arrays where possible.',
 PY003:'Ensure pickle data is trusted; use a non-executable format for untrusted data.',
 PY004:'Replace broad bare exceptions with expected exception types and observable failure handling.',
 PY005:'Review why TLS certificate verification is disabled and restore it for production connections.',
 PY006:'Check os.system arguments and trust boundaries; prefer explicit subprocess arguments.',
 PY007:'Prefer secure tempfile functions rather than mktemp to avoid path races.',
 JS001:'Confirm this debugger statement is intentional in the target build.',
 JS002:'Check whether eval can receive untrusted input and whether it can be replaced.',
 JS003:'Restore Node TLS certificate verification for production use.'
});
function renderOfflineSteps(reviews,complexity){
 const container=$('offline-triage-steps');
 container.replaceChildren();
 const unique=new Map();
 for(const f of reviews){
  if(!Object.hasOwn(OFFLINE_REVIEW,f.rule))continue;
  const key=JSON.stringify([f.rule,f.path,f.line]);
  if(!unique.has(key))unique.set(key,f);
 }
 const ranked=[...unique.values()].sort((a,b)=>(a.rule.startsWith('SEC')?0:a.rule.startsWith('PY')?1:2)-(b.rule.startsWith('SEC')?0:b.rule.startsWith('PY')?1:2)||a.path.localeCompare(b.path)||a.line-b.line||a.rule.localeCompare(b.rule));
 const prompts=ranked.slice(0,20);
 const complex=complexity&&['ok','partial'].includes(complexity.status)
  ?complexity.functions.filter(f=>f.complexity_estimate>=20).sort((a,b)=>b.complexity_estimate-a.complexity_estimate||a.path.localeCompare(b.path)||a.line-b.line):[];
 const shownComplex=Math.min(5,20-prompts.length,complex.length);
 for(const f of complex.slice(0,shownComplex))prompts.push({...f,rule:'COMPLEXITY'});
 for(const f of prompts){
  const li=document.createElement('li');
  li.textContent=f.path+':'+f.line+' · '+(f.rule==='COMPLEXITY'?'Complexity estimate '+f.complexity_estimate+' — Consider smaller functions and focused tests; not a quality or security score.':f.rule+' — '+OFFLINE_REVIEW[f.rule]);
  container.append(li);
 }
 const omitted=Math.max(0,ranked.length-Math.min(ranked.length,20));
 const omittedComplex=complex.length-shownComplex;
 $('offline-triage-status').textContent=prompts.length
  ?'Fixed review prompts from local evidence; '+prompts.length+' displayed'+(omitted?' · '+omitted+' additional pattern locations omitted.':'')+(omittedComplex?' · '+omittedComplex+' additional complexity locations omitted.':'')+' Check findings privately; no exploitability or security rating is inferred.'
  :'No prompts generated from the supported findings. This is not evidence of safety.';
}
const comparisonLimit=2*1024*1024;
async function readComparisonFile(file){
 if(!file||file.size>comparisonLimit)throw new Error('Choose a JSON report no larger than 2 MiB.');
 const report=JSON.parse(await file.text());
 if(!report||typeof report!=='object'||Array.isArray(report)||typeof report.full_name!=='string'||!report.full_name.trim())throw new Error('Expected a report with a repository name.');
 return report;
}
const comparisonCount=(r,k)=>Number.isSafeInteger(r[k])&&r[k]>=0?r[k]:null;
const comparisonStatus=(r,k)=>['ok','partial','unavailable','not_analyzed','not_found','not_applicable'].includes(r[k]?.status)?r[k].status:'unknown';
const comparisonText=v=>typeof v==='string'?v:'Unknown';
$('compare-form').addEventListener('submit',async e=>{
 e.preventDefault();$('compare-submit').disabled=true;$('compare-result').hidden=true;$('compare-rows').replaceChildren();$('compare-status').textContent='Reading local files…';
 try{
 const [a,b]=await Promise.all([readComparisonFile($('compare-left').files[0]),readComparisonFile($('compare-right').files[0])]);
 const add=(label,left,right,difference)=>{const tr=document.createElement('tr');for(const [i,value] of [label,left,right,difference].entries()){const cell=document.createElement(i===0?'th':'td');if(i===0)cell.scope='row';cell.textContent=value??'Unknown';tr.append(cell)}$('compare-rows').append(tr)};
 for(const [label,key] of fields.slice(0,3)){const left=comparisonCount(a,key),right=comparisonCount(b,key);add(label,left,right,left===null||right===null?null:right-left)}
 for(const key of ['languages','inventory','ci','npm_dependencies','python_dependencies','pyproject_dependencies','npm_lockfile','pipfile_lock','advisories','static_python','practices'])add(key.replaceAll('_',' '),comparisonStatus(a,key),comparisonStatus(b,key),'Not applicable');
 $('compare-provenance').textContent='Left: '+a.full_name+' · '+comparisonText(a.scanned_at)+' · '+comparisonText(a.source)+' | Right: '+b.full_name+' · '+comparisonText(b.scanned_at)+' · '+comparisonText(b.source);
 $('compare-result').hidden=false;$('compare-status').textContent='Comparison ready. Separate snapshots; no security ranking.';
 }catch(err){$('compare-status').textContent=err instanceof SyntaxError?'Invalid JSON report.':err.message||'Cannot read reports.'}finally{$('compare-submit').disabled=false}
});

// Compare only observed heuristic locations from complete, independently bounded local reports.
const AUDIT_RULES={static_python:/^PY00[1-7]$/,secret_review:/^SEC00[1-5]$/,static_javascript:/^JS00[1-3]$/};
const AUDIT_KEYS=Object.keys(AUDIT_RULES);
function parseOfflineComparison(report){
 const count=v=>Number.isSafeInteger(v)&&v>=0;
 if(!report||report.source!=='local committed Git snapshot'||typeof report.commit_sha!=='string'||!/^[a-f0-9]{40}$/.test(report.commit_sha))throw new Error('Expected a local committed Git audit.');
 const sections={};
 for(const key of AUDIT_KEYS){
  const raw=report[key];
  if(raw===undefined){sections[key]={status:'not_analyzed',complete:false,locations:new Map(),coverage:'Unknown'};continue}
  if(!raw||!['ok','partial','unavailable','not_applicable'].includes(raw.status)||!Array.isArray(raw.findings)||raw.findings.length>100||!count(raw.observed_findings)||raw.findings.length>raw.observed_findings||!count(raw.selected_files)||!count(raw.analyzed_files)||raw.analyzed_files>raw.selected_files||raw.selected_files>(key==='secret_review'?450:200))throw new Error('Invalid offline comparison section: '+key);
  const observed=key==='static_python'?raw.observed_python_files:raw.observed_files;
  if(!count(observed)||raw.selected_files>observed)throw new Error('Invalid offline coverage: '+key);
  const locations=new Map();
  for(const f of raw.findings){
   if(!f||typeof f.rule!=='string'||!AUDIT_RULES[key].test(f.rule)||typeof f.path!=='string'||f.path.length>2048||!count(f.line)||f.line===0)throw new Error('Invalid finding location: '+key);
   locations.set(JSON.stringify([f.rule,f.path,f.line]),{rule:f.rule,path:f.path,line:f.line});
  }
  sections[key]={status:raw.status,coverage:raw.analyzed_files+'/'+observed,locations,
   complete:raw.status==='ok'&&raw.analyzed_files===raw.selected_files&&raw.selected_files===observed&&raw.findings.length===raw.observed_findings&&raw.findings_truncated===false};
 }
 return {commit:report.commit_sha,sections};
}
function renderOfflineComparison(left,right){
 $('audit-compare-rows').replaceChildren();$('audit-compare-changes').replaceChildren();
 const same=left.commit===right.commit;
 const labels={static_python:'Python rules',secret_review:'Credential patterns',static_javascript:'JavaScript-family rules'};
 let comparable=0;
 for(const key of AUDIT_KEYS){
  const a=left.sections[key],b=right.sections[key],ok=!same&&a.complete&&b.complete;
  const added=ok?[...b.locations].filter(([id])=>!a.locations.has(id)).map(([,f])=>f):[];
  const removed=ok?[...a.locations].filter(([id])=>!b.locations.has(id)).map(([,f])=>f):[];
  if(ok)comparable++;
  const tr=document.createElement('tr');
  for(const [i,value] of [labels[key],a.status+' · '+a.coverage,b.status+' · '+b.coverage,ok?added.length:'Not comparable',ok?removed.length:'Not comparable'].entries()){
   const td=document.createElement(i?'td':'th');if(!i)td.scope='row';td.textContent=value;tr.append(td);
  }
  $('audit-compare-rows').append(tr);
  for(const [kind,items] of [['Newly reported',added],['No longer reported',removed]]){
   items.sort((x,y)=>x.path.localeCompare(y.path)||x.line-y.line||x.rule.localeCompare(y.rule));
   for(const f of items.slice(0,30)){const li=document.createElement('li');li.textContent=labels[key]+' · '+kind+' · '+f.path+':'+f.line+' · '+f.rule;$('audit-compare-changes').append(li)}
   if(items.length>30){const li=document.createElement('li');li.textContent=labels[key]+' · '+(items.length-30)+' more '+kind.toLowerCase()+' locations omitted.';$('audit-compare-changes').append(li)}
  }
 }
 $('audit-compare-commits').textContent='Earlier commit '+left.commit+' · Later commit '+right.commit+'. User-provided evidence is not independently verified.';
 $('audit-compare-result').hidden=false;
 $('audit-compare-status').textContent=same?'Both reports refer to the same commit; no change inference is possible.':comparable?'Compared '+comparable+' fully covered sections. Other sections may be unavailable or partial. Locations can move when lines change; disappearance does not prove remediation.':'No fully comparable sections. Re-scan both commits with complete coverage to compare.';
}
$('audit-compare-form').addEventListener('submit',async e=>{
 e.preventDefault();$('audit-compare-submit').disabled=true;$('audit-compare-result').hidden=true;$('audit-compare-rows').replaceChildren();$('audit-compare-changes').replaceChildren();
 try{
  const files=[$('audit-compare-left').files[0],$('audit-compare-right').files[0]];
  if(files.some(file=>!file||file.size>comparisonLimit))throw new Error('Choose two JSON files no larger than 2 MiB each.');
  const [left,right]=await Promise.all(files.map(file=>file.text().then(JSON.parse).then(parseOfflineComparison)));
  renderOfflineComparison(left,right);
 }catch(err){$('audit-compare-status').textContent=err instanceof SyntaxError?'Invalid JSON audit.':err.message||'Cannot compare audits.'}finally{$('audit-compare-submit').disabled=false}
});

$('print-report').addEventListener('click',()=>{if(lastReport)window.print()});

$('offline-form').addEventListener('submit',async e=>{
 e.preventDefault();$('offline-submit').disabled=true;$('offline-result').hidden=true;$('offline-findings').replaceChildren();$('offline-triage-steps').replaceChildren();$('offline-triage-status').textContent='';
 try{
 const file=$('offline-file').files[0];
 if(!file||file.size>comparisonLimit)throw new Error('Choose a JSON report no larger than 2 MiB.');
 const report=JSON.parse(await file.text()), s=report?.static_python;
 const count=v=>Number.isSafeInteger(v)&&v>=0;
 const reviewLocations=[];
 if(report?.source!=='local committed Git snapshot'||typeof report.commit_sha!=='string'||!/^[a-f0-9]{40}$/.test(report.commit_sha)||!s||!['ok','partial','unavailable','not_applicable'].includes(s.status)||![s.observed_python_files,s.eligible_python_files,s.selected_files,s.analyzed_files,s.observed_findings].every(count)||s.analyzed_files>s.selected_files||s.selected_files>s.eligible_python_files||s.eligible_python_files>s.observed_python_files||s.selected_files>200||!Array.isArray(s.findings)||s.findings.length>100||s.findings.length>s.observed_findings||!s.findings.every(f=>f&&typeof f.path==='string'&&typeof f.rule==='string'&&typeof f.message==='string'&&count(f.line)&&f.line>0))throw new Error('Invalid or unsupported offline audit report.');
 $('offline-commit').textContent='Imported commit: '+report.commit_sha;
 $('offline-coverage').textContent=s.status+' · '+s.analyzed_files+'/'+s.observed_python_files+' Python files analyzed · '+s.observed_findings+' heuristic findings. Not a complete security audit.';
 for(const f of s.findings){const li=document.createElement('li');li.textContent=f.path+':'+f.line+' · '+f.rule+' · '+f.message;$('offline-findings').append(li)}
 reviewLocations.push(...s.findings);
 const sec=report.secret_review;
 if(sec!==undefined){
 if(!sec||!['ok','partial','unavailable','not_applicable'].includes(sec.status)||![sec.observed_files,sec.selected_files,sec.analyzed_files,sec.observed_findings].every(count)||sec.analyzed_files>sec.selected_files||sec.selected_files>sec.observed_files||sec.selected_files>450||(sec.eligible_files!==undefined&&(!count(sec.eligible_files)||sec.selected_files>sec.eligible_files||sec.eligible_files>sec.observed_files))||(sec.failed_files!==undefined&&(!count(sec.failed_files)||sec.analyzed_files+sec.failed_files!==sec.selected_files))||!Array.isArray(sec.findings)||sec.findings.length>100||sec.findings.length>sec.observed_findings||!sec.findings.every(f=>f&&typeof f.path==='string'&&['SEC001','SEC002','SEC003','SEC004','SEC005'].includes(f.rule)&&count(f.line)&&f.line>0))throw new Error('Invalid credential review section.');
 const by=sec.observed_by_type;
 if(by!==undefined&&(!by||![by.python,by.javascript_typescript,by.configuration].every(count)||by.python+by.javascript_typescript+by.configuration!==sec.observed_files))throw new Error('Invalid credential category coverage.');
 const labels={SEC001:'Private key marker',SEC002:'GitHub token candidate',SEC003:'GitHub fine-grained token candidate',SEC004:'AWS access key ID candidate',SEC005:'Credential-like assignment candidate'};
 const heading=document.createElement('li');heading.textContent='Credential review: '+sec.status+' · '+sec.analyzed_files+'/'+sec.observed_files+' files · '+sec.observed_findings+' pattern candidates.'+(by?' Observed: '+by.python+' Python, '+by.javascript_typescript+' JavaScript/TypeScript, '+by.configuration+' config.':'')+' Source values omitted.';$('offline-findings').append(heading);
 for(const f of sec.findings){const li=document.createElement('li');li.textContent=f.path+':'+f.line+' · '+labels[f.rule];$('offline-findings').append(li)}
 reviewLocations.push(...sec.findings);
 }
 const m=report.complexity;
 if(m!==undefined){
 if(!m||!['ok','partial','unavailable','not_applicable'].includes(m.status)||![m.observed_files,m.selected_files,m.analyzed_files,m.observed_functions].every(count)||m.analyzed_files>m.selected_files||m.selected_files>m.observed_files||m.selected_files>200||!Array.isArray(m.functions)||m.functions.length>100||m.functions.length>m.observed_functions||!m.functions.every(f=>f&&typeof f.path==='string'&&[f.line,f.lines,f.complexity_estimate,f.control_nesting].every(count)&&f.line>0&&f.lines>0&&f.complexity_estimate>0))throw new Error('Invalid complexity section.');
 const heading=document.createElement('li');heading.textContent='Complexity review: '+m.status+' · '+m.analyzed_files+'/'+m.observed_files+' Python files · '+m.observed_functions+' functions observed; estimates, not quality scores.';$('offline-findings').append(heading);
 for(const f of m.functions){const li=document.createElement('li');li.textContent=f.path+':'+f.line+' · complexity '+f.complexity_estimate+' · '+f.lines+' lines · nesting '+f.control_nesting;$('offline-findings').append(li)}
 }
 const js=report.static_javascript;
 if(js!==undefined){
 if(!js||!['ok','partial','unavailable','not_applicable'].includes(js.status)||![js.observed_files,js.selected_files,js.analyzed_files,js.observed_findings].every(count)||js.analyzed_files>js.selected_files||js.selected_files>js.observed_files||js.selected_files>200||!Array.isArray(js.findings)||js.findings.length>100||js.findings.length>js.observed_findings||!js.findings.every(f=>f&&typeof f.path==='string'&&['JS001','JS002','JS003'].includes(f.rule)&&count(f.line)&&f.line>0))throw new Error('Invalid JavaScript review section.');
 const labels={JS001:'Debugger statement candidate',JS002:'Direct eval candidate',JS003:'Disabled TLS verification candidate'};
 const heading=document.createElement('li');heading.textContent='JavaScript-family review: '+js.status+' · '+js.analyzed_files+'/'+js.observed_files+' files · '+js.observed_findings+' textual candidates; not confirmed vulnerabilities.';$('offline-findings').append(heading);
 for(const f of js.findings){const li=document.createElement('li');li.textContent=f.path+':'+f.line+' · '+labels[f.rule];$('offline-findings').append(li)}
 reviewLocations.push(...js.findings);
 }
 renderOfflineSteps(reviewLocations,m);
 $('offline-result').hidden=false;$('offline-status').textContent='Imported locally; evidence supplied by the file, not independently verified.';
 }catch(err){$('offline-status').textContent=err instanceof SyntaxError?'Invalid JSON report.':err.message||'Import failed.'}finally{$('offline-submit').disabled=false}
});
