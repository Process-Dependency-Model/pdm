/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

const $ = id => document.getElementById(id);
const invBody=$('inventory-body'), monitoredBody=$('monitored-body');
const startButton=$('start-monitoring'), filterInput=$('process-filter');
const statusNode=$('process-status'), pageNode=$('process-page');
const sortNode=$('process-sort'), prevButton=$('process-prev'), nextButton=$('process-next');
let inventory=[], monitored=[], selectedPid=null, busy=false, page=1, total=0, pageSize=15;
let authenticated=false, authGeneration=0;

function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function api(url,options={}) {
 if(!authenticated) throw new Error('Authentication required');
 const generation=authGeneration;
 const r=await fetch(url,{cache:'no-store',credentials:'same-origin',...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});
 if(!authenticated||generation!==authGeneration) throw new Error('Session no longer active');
 if(r.status===401){
  showLogin('Your session has expired. Please sign in again.');
  throw new Error('Authentication required');
 }
 let data={}; try{data=await r.json();}catch(_){}
 if(!authenticated||generation!==authGeneration) throw new Error('Session no longer active');
 if(!r.ok) throw new Error(data.error||`HTTP ${r.status}`); return data;
}
function renderInventory(){
 if(!inventory.length) invBody.innerHTML='<tr><td colspan="9" class="empty"><strong>No eligible processes</strong>Try another search.</td></tr>';
 else invBody.innerHTML=inventory.map((p,index)=>{
  const on=!!p.monitoring, picked=Number(p.pid)===Number(selectedPid);
  const serial=(page-1)*pageSize+index+1;
  return `<tr><td class="serial">${serial}</td><td>${on?'—':`<input type="radio" name="selected-process" value="${Number(p.pid)}" ${picked?'checked':''} aria-label="Select PID ${Number(p.pid)}">`}</td>
  <td>${Number(p.pid)}</td><td>${esc(p.name)}</td><td>${esc(p.exe_path)}</td>
  <td>${(Number(p.rss_kb||0)/1024).toFixed(1)}</td><td>${Number(p.thread_count||0)}</td>
  <td>${Number(p.cpu_percent||0).toFixed(1)}</td><td>${on?'<span class="pill">Monitoring</span>':'<span class="pill">Available</span>'}</td></tr>`;
 }).join('');
 invBody.querySelectorAll('input[name="selected-process"]').forEach(el=>el.addEventListener('change',()=>{selectedPid=Number(el.value);syncAction();}));
 pageNode.textContent=`Page ${page} · ${total} eligible processes`;
 prevButton.disabled=busy||page<=1; nextButton.disabled=busy||page*pageSize>=total; syncAction();
}
function renderMonitored(){
 if(!monitored.length){monitoredBody.innerHTML='<tr><td colspan="5" class="empty"><strong>No monitored processes</strong>Select a process above to begin.</td></tr>';return;}
 monitoredBody.innerHTML=monitored.map((p,index)=>`<tr><td class="serial">${index+1}</td><td>${Number(p.pid)}</td><td>${esc(p.name)}</td><td>${esc(p.exe_path)}</td><td><button data-stop="${Number(p.pid)}" ${busy?'disabled':''}>Stop</button></td></tr>`).join('');
 monitoredBody.querySelectorAll('[data-stop]').forEach(b=>b.addEventListener('click',()=>stopMonitoring(Number(b.dataset.stop))));
}
function syncAction(){
 // Selection survives page changes/refresh; eligibility is confirmed by backend when action is attempted.
 startButton.disabled=busy||selectedPid===null;
}
function renderFootprint(d){
 $('footprint-cpu').textContent=d.cpu_valid?`${Number(d.cpu_percent).toFixed(1)}%`:'Unavailable';
 $('footprint-rss').textContent=Number.isFinite(Number(d.rss_kb))?`${(Number(d.rss_kb)/1024).toFixed(1)} MB`:'Unavailable';
 $('footprint-threads').textContent=Number.isFinite(Number(d.thread_count))?String(Number(d.thread_count)):'Unavailable';
 $('footprint-status').textContent=d.available?'Live':'Partial';
 $('footprint-detail').textContent=`PID ${Number(d.pid)} · host-process metrics${d.sample_age_ms!=null?` · CPU sample age ${Number(d.sample_age_ms)} ms`:''}`;
}
async function refreshFootprint(){
 if(!authenticated)return;
 const generation=authGeneration;
 try{
  const data=await api('/api/v1/footprint');
  if(!authenticated||generation!==authGeneration)return;
  renderFootprint(data);
 }
 catch(e){
  if(!authenticated||generation!==authGeneration)return;
  $('footprint-status').textContent='Unavailable';
  $('footprint-detail').textContent=`Footprint endpoint unavailable: ${e.message}`;
 }
}

async function refreshSdkInfo(){
 if(!authenticated)return;
 const generation=authGeneration;
 try{
  const d=await api('/api/v1/sdk-info');
  if(!authenticated||generation!==authGeneration)return;
  $('sdk-version').textContent=d.version||'1.0';
  $('sdk-http-status').textContent=d.http_interface==='connected'?'Connected':'Unavailable';
  $('sdk-runtime-status').textContent=d.runtime_status||'Unknown';
  $('runtime-provider-count').textContent=`${Number(d.evidence_providers?.active_count||0)} active / ${Number(d.evidence_providers?.total||0)} registered`;
  $('sdk-capability-count').textContent=`${Number(d.kernel_capabilities?.available_count||0)} available / ${Number(d.kernel_capabilities?.total||0)} detected`;
  $('sdk-pid').textContent=String(d.pid??'--');
  $('sdk-platform').textContent=`${d.kernel||'--'} ${d.kernel_release||''} · ${d.machine||'--'}`;
  const ps=d.evidence_providers?.providers||[];
  $('sdk-provider-list').innerHTML=ps.length?`<ul class="sdk-status-list">${ps.map(p=>`<li><span>${esc(p.name)}</span><span class="pill">${esc(p.status)}</span><small>${esc(p.evidence)}</small></li>`).join('')}</ul>`:'No registered providers';
  const cs=d.kernel_capabilities?.capabilities||[];
  $('sdk-capability-list').innerHTML=cs.length?`<ul class="sdk-status-list">${cs.map(c=>`<li><span>${esc(c.name)}</span><span class="pill">${c.available?'Available':'Unavailable'}</span></li>`).join('')}</ul>`:'No capability information';
  $('refresh-time').textContent=new Date().toLocaleTimeString();
 }catch(e){
  if(!authenticated||generation!==authGeneration)return;
  $('sdk-http-status').textContent='Unavailable';$('sdk-runtime-status').textContent='Unavailable';
  $('runtime-provider-count').textContent='Unavailable';$('sdk-capability-count').textContent='Unavailable';
  $('sdk-provider-list').textContent=`Provider status unavailable: ${e.message}`;
  $('sdk-capability-list').textContent=`Capability status unavailable: ${e.message}`;
 }
}

async function refresh(){
 if(!authenticated)return;
 const generation=authGeneration;
 try{
  const q=new URLSearchParams({page:String(page),page_size:String(pageSize),sort:sortNode.value,search:filterInput.value.trim()});
  const [inv,mon]=await Promise.all([api('/api/v1/processes?'+q),api('/api/v1/processes/monitored')]);
  if(!authenticated||generation!==authGeneration)return;
  refreshFootprint();refreshSdkInfo();
  inventory=inv.processes||[];monitored=mon.processes||[];total=Number(inv.total||0);
  const monitoredCount=$('overview-monitored'); if(monitoredCount) monitoredCount.textContent=String(monitored.length);
  if(selectedPid!==null && !inventory.some(p=>Number(p.pid)===Number(selectedPid)) && inv.selected_pid_visible===false) {
    // Do not clear: selected process may be on another page.
  }
  renderInventory();renderMonitored();statusNode.textContent=`Inventory refreshed · ${total} eligible processes`;
 }catch(e){if(authenticated&&generation===authGeneration)statusNode.textContent=`Unable to refresh: ${e.message}`;}
}
async function startMonitoring(){
 if(!authenticated||busy||selectedPid===null)return;
 const generation=authGeneration;
 const pid=selectedPid;busy=true;syncAction();statusNode.textContent=`Starting monitoring for PID ${pid}…`;
 try{
  await api('/api/v1/processes/monitored',{method:'POST',body:JSON.stringify({pids:[pid]})});
  if(!authenticated||generation!==authGeneration)return;
  selectedPid=null;await refresh();
  if(authenticated&&generation===authGeneration)statusNode.textContent=`Monitoring started for PID ${pid}`;
 }
 catch(e){if(authenticated&&generation===authGeneration)statusNode.textContent=`Start failed: ${e.message}`;}
 finally{if(authenticated&&generation===authGeneration){busy=false;renderInventory();renderMonitored();syncAction();}}
}
async function stopMonitoring(pid){
 if(!authenticated||busy)return;
 const generation=authGeneration;
 busy=true;renderMonitored();statusNode.textContent=`Stopping monitoring for PID ${pid}…`;
 try{
  await api('/api/v1/processes/monitored',{method:'DELETE',body:JSON.stringify({pids:[pid]})});
  if(!authenticated||generation!==authGeneration)return;
  if(Number(selectedPid)===pid)selectedPid=null;
  await refresh();
  if(authenticated&&generation===authGeneration)statusNode.textContent=`Monitoring stopped for PID ${pid}`;
 }
 catch(e){if(authenticated&&generation===authGeneration)statusNode.textContent=`Stop failed: ${e.message}`;}
 finally{if(authenticated&&generation===authGeneration){busy=false;renderInventory();renderMonitored();syncAction();}}
}
let searchTimer;
filterInput.addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>{page=1;refresh();},250);});
sortNode.addEventListener('change',()=>{page=1;refresh();});
prevButton.addEventListener('click',()=>{if(page>1){page--;refresh();}});
nextButton.addEventListener('click',()=>{if(page*pageSize<total){page++;refresh();}});
startButton.addEventListener('click',startMonitoring);
let dashboardStarted=false;
let dashboardIntervals=[];
function stopDashboard(){
 authenticated=false;
 authGeneration++;
 busy=false;
 dashboardIntervals.forEach(id=>clearInterval(id));
 dashboardIntervals=[];
 dashboardStarted=false;
 clearTimeout(searchTimer);
 searchTimer=null;
}
function startDashboard(){
 if(!authenticated||dashboardStarted)return;
 dashboardStarted=true;
 refresh();
 refreshTemporalGraph();
 dashboardIntervals.push(setInterval(refresh,10000));
 dashboardIntervals.push(setInterval(refreshTemporalGraph,10000));
 dashboardIntervals.push(setInterval(()=>$('refresh-time').textContent=new Date().toLocaleTimeString(),1000));
 $('refresh-time').textContent=new Date().toLocaleTimeString();
}

/* Compact 2-D pattern-strength graph. Details and evidence export are per observation. */
let temporalGraph={nodes:[],edges:[]}, temporalSelectedId=null, temporalBusy=false;
const strengthOf=n=>Number(n.pattern_strength??n.strength??n.pattern_weight);
function graphTime(value){
  const n=Number(value);
  if(!Number.isFinite(n))return {x:NaN,label:String(value??'--')};

  // PDM event timestamps originate from eBPF monotonic nanoseconds.
  // Convert to seconds for elapsed-time graphing; do not interpret as epoch time.
  const elapsedSec=n/1e9;
  return Number.isFinite(elapsedSec)
    ?{x:elapsedSec,label:`+${elapsedSec.toFixed(3)} sec`}
    :{x:NaN,label:String(value)};
}
function relColor(r){return ({INITIAL:'#8fc0ff',CONTINUITY:'#4bd6a0',EXPANSION:'#f0bd62',CONTRACTION:'#c39aff',UNRELATED:'#ff727c'}[String(r||'').toUpperCase()]||'#8fc0ff');}
function renderTemporalGraph(){
  const svg=$('temporal-svg'), empty=$('temporal-empty'), viewport=$('temporal-viewport');
  const nodes=temporalGraph.nodes||[];
  if(!nodes.length){
    svg.innerHTML='';svg.setAttribute('viewBox','0 0 900 300');svg.setAttribute('width','100%');svg.setAttribute('height','300');
    empty.hidden=false;viewport.hidden=true;
    $('temporal-detail').textContent='No pattern observation selected.';
    return;
  }
  empty.hidden=true;viewport.hidden=false;
  const valid=nodes.map(n=>({n,t:graphTime(n.timestamp),s:strengthOf(n)})).filter(p=>Number.isFinite(p.t.x)&&Number.isFinite(p.s));
  if(!valid.length){
    svg.innerHTML='';svg.setAttribute('viewBox','0 0 900 300');svg.setAttribute('width','100%');svg.setAttribute('height','300');
    $('temporal-detail').textContent='Graph data is missing valid timestamps or pattern strengths.';
    return;
  }
  const W=Math.max(900,Math.min(1800,valid.length*36+110)),H=330,L=78,R=26,T=22,B=60;
  const plotW=W-L-R,plotH=H-T-B;
  const tx=valid.map(p=>p.t.x), sv=valid.map(p=>p.s);
  let tmin=Math.min(...tx),tmax=Math.max(...tx),smin=Math.min(...sv),smax=Math.max(...sv);
  if(tmin===tmax){tmin-=1;tmax+=1;} if(smin===smax){const pad=Math.max(Math.abs(smin)*.1,.5);smin-=pad;smax+=pad;}
  const x=t=>L+(t-tmin)/(tmax-tmin)*plotW;
  const y=s=>T+plotH-(s-smin)/(smax-smin)*plotH;
  let m='';
  // Axes and five horizontal guide lines.
  m+=`<line class="plot-axis" x1="${L}" y1="${T}" x2="${L}" y2="${T+plotH}"/><line class="plot-axis" x1="${L}" y1="${T+plotH}" x2="${W-R}" y2="${T+plotH}"/>`;
  for(let i=0;i<=4;i++){
    const yy=T+plotH-i*plotH/4, val=smin+(smax-smin)*i/4;
    m+=`<line class="plot-grid" x1="${L}" y1="${yy}" x2="${W-R}" y2="${yy}"/><text class="plot-tick" x="${L-9}" y="${yy+4}" text-anchor="end">${esc(Number(val.toPrecision(4)))}</text>`;
  }
  m+=`<text class="plot-label" x="18" y="${T+plotH/2}" text-anchor="middle" transform="rotate(-90 18 ${T+plotH/2})">Pattern strength</text>`;
  m+=`<text class="plot-label" x="${L+plotW/2}" y="${H-12}" text-anchor="middle">Time</text>`;
  // X-axis labels are elapsed seconds from the earliest plotted observation.
  // Keep the underlying monotonic timestamps for ordering and spacing.
  const tickCount=4;
  for(let i=0;i<=tickCount;i++){
    const tickX=tmin+(tmax-tmin)*i/tickCount;
    const elapsedSec=tickX-tmin;
    const label=`+${Number(elapsedSec.toFixed(2))} sec`;
    const xx=x(tickX);
    m+=`<text class="plot-tick" x="${xx}" y="${T+plotH+24}" text-anchor="middle">${esc(label)}</text>`;
  }
  // Build a stable node lookup. Accommodate API serializers that expose
  // observation_id as id, and that serialize graph links with varying keys.
  const nodeId = n => n.observation_id ?? n.observationId ?? n.id;
  const byId = new Map(valid.map(p => [String(nodeId(p.n)), {
    cx:x(p.t.x), cy:y(p.s), node:p.n
  }]));
  const normalizeRel = value => {
    const raw=String(value??'').toUpperCase();
    // Also accept C enum names such as PDM_TEMPORAL_CONTINUITY.
    for (const rel of ['CONTINUITY','EXPANSION','CONTRACTION']) {
      if (raw===rel || raw.endsWith('_'+rel)) return rel;
    }
    return raw;
  };

  // Prefer explicit backend links. Some graph response serializers omit the
  // links array, although the assembler carries previous_observation_id and
  // relationship on each destination node. Derive only those classified links.
  let links=temporalGraph.edges||temporalGraph.links||[];
  if (!Array.isArray(links) || links.length===0) {
    links=valid.map(({n})=>({
      from_observation_id:n.previous_observation_id ?? n.previousObservationId ?? n.from_observation_id,
      to_observation_id:nodeId(n),
      relationship:n.relationship ?? n.relationship_type
    })).filter(e=>e.from_observation_id!==null && e.from_observation_id!==undefined);
  }

  links.forEach(link=>{
    const fromId=String(link.from_observation_id ?? link.from_id ?? link.source_observation_id ?? link.source_id ?? link.from ?? '');
    const toId=String(link.to_observation_id ?? link.to_id ?? link.target_observation_id ?? link.target_id ?? link.to ?? '');
    const from=byId.get(fromId), to=byId.get(toId);
    if(!from||!to)return;
    const rel=normalizeRel(link.relationship ?? link.relationship_type ?? link.relation);
    if(!['CONTINUITY','EXPANSION','CONTRACTION'].includes(rel))return;
    const color=relColor(rel);
    const mx=(from.cx+to.cx)/2, my=(from.cy+to.cy)/2;
    m+=`<line class="plot-link" x1="${from.cx}" y1="${from.cy}" x2="${to.cx}" y2="${to.cy}" stroke="${color}" stroke-width="1.8" opacity="0.95"/>`;
    m+=`<text class="plot-link-label" x="${mx}" y="${my-8}" text-anchor="middle" fill="${color}">${esc(rel)}</text>`;
  });
  valid.forEach(({n,t,s})=>{
    const id=String(nodeId(n)),sel=id===String(temporalSelectedId),cx=x(t.x),cy=y(s);
    m+=`<g class="plot-point ${sel?'selected':''}" data-observation="${esc(id)}" tabindex="0" role="button" aria-label="Observation ${esc(id)}, strength ${esc(s)}">`;
    m+=`<circle class="plot-halo" cx="${cx}" cy="${cy}" r="${sel?8:5.5}"/><circle class="plot-dot" cx="${cx}" cy="${cy}" r="${sel?5:3.5}" style="fill:${relColor(n.relationship)}"/>`;
    m+='</g>';
  });
  svg.setAttribute('viewBox',`0 0 ${W} ${H}`);svg.setAttribute('width',W);svg.setAttribute('height',H);svg.innerHTML=m;
  svg.querySelectorAll('.plot-point').forEach(g=>{
    const select=()=>{temporalSelectedId=g.dataset.observation;renderTemporalGraph();renderTemporalDetail();};
    g.addEventListener('click',select);g.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select();}});
  });
  if(!nodes.some(n=>String(nodeId(n))===String(temporalSelectedId))){
    temporalSelectedId=String(nodeId(nodes[nodes.length-1]));renderTemporalGraph();return;
  }
  renderTemporalDetail();
}
function formatHealthEnrichment(value) {
  if (value == null || value === '') return 'Not available';
  let health;
  try { health = typeof value === 'string' ? JSON.parse(value) : value; }
  catch (_) { return esc(value); }
  if (!health || typeof health !== 'object' || Array.isArray(health)) return esc(value);

  const metrics = [
    ['CPU Usage', 'cpu_usage_pct', '%'],
    ['Memory Usage', 'memory_usage_pct', '%'],
    ['Load Average (1 min)', 'load_avg_1', ''],
    ['Load Average (5 min)', 'load_avg_5', ''],
    ['Load Average (15 min)', 'load_avg_15', ''],
    ['Process Count', 'process_count', '']
  ];
  return `<div class="health-compact">${metrics.map(([label,key,unit]) => {
    const raw=health[key], valid=raw!==null && raw!==undefined && raw!=='' && Number.isFinite(Number(raw));
    const formatted=!valid?'Not available':key==='process_count'?String(Number(raw)):`${Number(raw).toFixed(2)}${unit}`;
    return `<span class="health-compact-item"><strong>${esc(label)}:</strong> ${esc(formatted)}</span>`;
  }).join('<span class="health-separator" aria-hidden="true">,</span> ')}</div>`;
}

/* signal_provenance encodes associations as SIGNAL_TYPE:[source_id].
 * Display only numeric positive PID associations explicitly present there. */
function formatPidSignalAssociations(provenance) {
  if (provenance == null || provenance === '') return '<p class="muted">Participation associations unavailable (no provenance).</p>';
  let source=provenance;
  if (typeof source !== 'string') {
    try { source=JSON.stringify(source); } catch (_) { return '<p class="muted">Participation associations unavailable (invalid provenance).</p>'; }
  }
  const groups=new Map();
  const entry=/([A-Za-z][A-Za-z0-9_]*)\s*:\s*\[([^\]]*)\]/g;
  let match, found=false;
  while ((match=entry.exec(source))!==null) {
    found=true;
    const signal=match[1].trim(), ids=match[2].split(/[,;\s]+/).filter(Boolean);
    for (const id of ids) {
      if (!/^[1-9]\d*$/.test(id)) continue;
      const pid=Number(id);
      if (!Number.isSafeInteger(pid)) continue;
      if (!groups.has(pid)) groups.set(pid,new Set());
      groups.get(pid).add(signal);
    }
  }
  if (!found || !groups.size) return '<p class="muted">Participation associations unavailable (provenance contained no usable PID mappings).</p>';
  return `<div class="pid-signal-list"><p class="muted">Participation does not establish causality.</p><ul>${[...groups.entries()].sort((a,b)=>a[0]-b[0]).map(([pid,signals])=>
    `<li><strong>PID ${pid}</strong><span>${[...signals].sort().map(esc).join(', ')}</span></li>`).join('')}</ul></div>`;
}

function formatLinuxRelevance(value) {
  if (value == null || value === '') return 'Not available';
  let parsed = value;
  if (typeof value === 'string') {
    try { parsed = JSON.parse(value); }
    catch (_) { return value.trim() || 'Not available'; }
  }
  // Prefer resolved explanation text if the API provides it. The current
  // match-only payload contains IDs/types, which are not user-facing prose.
  if (parsed && Array.isArray(parsed.matches)) {
    const explanations = parsed.matches
      .map(m => m?.explanation ?? m?.description ?? m?.diagnostic_explanation)
      .filter(v => typeof v === 'string' && v.trim())
      .map(v => v.trim());
    if (explanations.length) return explanations.join('\n\n');
    return parsed.matches.length
      ? 'Linux relevance explanation is unavailable for the matched M-set entry.'
      : 'Not available';
  }
  if (parsed && typeof parsed === 'object') return 'Linux relevance explanation is unavailable.';
  return String(parsed).replace(/^\s*[A-Z]\d+\s*[—–:-]\s*/gm, '').trim() || 'Not available';
}
function renderTemporalDetail(){
  const n=(temporalGraph.nodes||[]).find(x=>String(x.observation_id??x.observationId??x.id)===String(temporalSelectedId));
  const host=$('temporal-detail');
  if(!n){host.textContent='Select a point to inspect pattern properties.';return;}
  const strength=strengthOf(n);
  const desc=n.pattern_description??n.interpretation??n.description??'Not available';
  const health=formatHealthEnrichment(n.health_enrichment??n.health_dimension);
  const relevance=formatLinuxRelevance(n.linux_relevance??n.mset_dimension);
  host.innerHTML=`<div class="pattern-properties">
    <div class="pattern-property"><span>Pattern strength</span><strong>${Number.isFinite(strength)?esc(strength.toFixed(2)):'Not available'}</strong></div>
    <div class="pattern-property"><span>Pattern description</span><div>${esc(desc||'Not available')}</div></div>
    <div class="pattern-property"><span>Participating PIDs and associated signals</span><div>${formatPidSignalAssociations(n.signal_provenance)}</div></div>
    <div class="pattern-property"><span>Server health status during pattern observed</span><div>${health}</div></div>
    <div class="pattern-property"><span>Linux relevance</span><div>${esc(relevance||'Not available')}</div></div>
    <div class="pattern-evidence-action"><button id="download-evidence" type="button">Download evidence</button><span id="evidence-status" role="status"></span></div>
  </div>`;
  $('download-evidence').addEventListener('click',()=>downloadEvidence(n));
}
async function downloadEvidence(n){
  const button=$('download-evidence'),status=$('evidence-status');
  if(!authenticated||!n||!n.observation_id)return;
  const generation=authGeneration;
  button.disabled=true;status.textContent='Preparing evidence…';
  try{
    // Backend contract: return CSV evidence associated with this observation, sourced from pdm_events.
    const response=await fetch(`/api/v1/pattern-observations/${encodeURIComponent(n.observation_id)}/evidence`,{cache:'no-store',credentials:'same-origin'});
    if(!authenticated||generation!==authGeneration)return;
    if(response.status===401){
      showLogin('Your session has expired. Please sign in again.');
      throw new Error('Authentication required');
    }
    if(!response.ok){
      let message=`HTTP ${response.status}`;try{const err=await response.json();message=err.error||message;}catch(_){}
      throw new Error(message);
    }
    const blob=await response.blob();
    if(!authenticated||generation!==authGeneration)return;
    if(!blob.size)throw new Error('Evidence export is empty.');
    const url=URL.createObjectURL(blob),a=document.createElement('a');
    a.href=url;a.download=`pdm-evidence-observation-${String(n.observation_id).replace(/[^a-zA-Z0-9_-]/g,'_')}.csv`;
    document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
    status.textContent='Evidence downloaded.';
  }catch(e){if(authenticated&&generation===authGeneration)status.textContent=`Evidence export unavailable: ${e.message}`;}
  finally{if(authenticated&&generation===authGeneration)button.disabled=false;}
}
async function refreshTemporalGraph(){
  if(!authenticated||temporalBusy)return;temporalBusy=true;
  const generation=authGeneration;
  const status=$('temporal-status');
  try{
    const data=await api('/api/v1/temporal-graph');
    if(!authenticated||generation!==authGeneration)return;
    if(!Array.isArray(data.nodes))throw new Error('Unexpected temporal graph response');
    temporalGraph=data;
    if(temporalSelectedId===null&&data.nodes.length){const last=data.nodes[data.nodes.length-1];temporalSelectedId=String(last.observation_id??last.observationId??last.id);}
    status.textContent=`${data.returned??data.nodes.length} observations · window limit ${data.window_limit??'bounded'} · updated ${new Date().toLocaleTimeString()}`;
    renderTemporalGraph();
  }catch(e){if(authenticated&&generation===authGeneration)status.textContent=`Temporal graph unavailable: ${e.message}`;}
  finally{temporalBusy=false;}
}
$('temporal-refresh').addEventListener('click',refreshTemporalGraph);

/* Authentication: dashboard polling begins only after the server confirms a session. */
const loginOverlay=$('login-overlay');
const loginForm=$('login-form');
const loginSubmit=$('login-submit');
const loginError=$('login-error');
const logoutButton=$('logout-button');
function showLogin(message=''){
 stopDashboard();
 $('dashboard-shell').classList.add('auth-locked');
 loginOverlay.hidden=false;
 logoutButton.hidden=true;
 loginError.textContent=message;
 if(!dashboardStarted)setTimeout(()=>$('login-username').focus(),0);
}
function showDashboard(){
 authGeneration++;
 authenticated=true;
 loginOverlay.hidden=true;
 $('dashboard-shell').classList.remove('auth-locked');
 logoutButton.hidden=false;
 loginError.textContent='';
 startDashboard();
}
async function checkExistingSession(){
 try{
  const response=await fetch('/api/v1/auth/session',{cache:'no-store',credentials:'same-origin'});
  if(!response.ok)throw new Error(`HTTP ${response.status}`);
  const state=await response.json();
  if(state.authenticated===true)showDashboard();
  else showLogin();
 }catch(e){showLogin(`Unable to verify session: ${e.message}`);}
}
loginForm.addEventListener('submit',async event=>{
 event.preventDefault();
 if(loginSubmit.disabled)return;
 loginSubmit.disabled=true;loginSubmit.textContent='Signing in…';loginError.textContent='';
 const username=$('login-username').value;
 const password=$('login-password').value;
 try{
  const response=await fetch('/api/v1/auth/login',{
   method:'POST',cache:'no-store',credentials:'same-origin',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({username,password})
  });
  let data={};try{data=await response.json();}catch(_){}
  if(!response.ok){
   if(response.status===429){
    const seconds=Number(data.retry_after_seconds||300);
    throw new Error(`Too many failed attempts. Please try again in ${seconds} seconds or restart PDM.`);
   }
   if(response.status===401)throw new Error('Invalid username or password.');
   throw new Error(data.error||`Login failed (HTTP ${response.status}).`);
  }
  $('login-password').value='';
  showDashboard();
 }catch(e){loginError.textContent=e.message;}
 finally{$('login-password').value='';loginSubmit.disabled=false;loginSubmit.textContent='Login';}
});
logoutButton.addEventListener('click',async()=>{
 if(!authenticated)return;
 stopDashboard();
 logoutButton.disabled=true;
 try{
  await fetch('/api/v1/auth/logout',{method:'POST',cache:'no-store',credentials:'same-origin'});
 }catch(_){}
 logoutButton.disabled=false;
 showLogin('You have been logged out.');
});
checkExistingSession();
