import SocialAuth from './SocialAuth';
import { useEffect, useMemo, useState, type CSSProperties } from 'react';
import { Activity, Shield, Globe, Search, Clock3, ArrowUpRight, RefreshCw, Trash2, Wifi, LockKeyhole, AlertTriangle, Download, LogOut, Database, FileText } from 'lucide-react';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';

type AuthUser = {id:number;email:string;display_name:string;role:string};
type AuthResponse = {access_token:string;token_type:string;user:AuthUser};
type MLResult = {available:boolean;phishing_probability:number|null;label:string;model_version:string|null};
type DomainIntel = {enabled?:boolean;domain?:string;status?:string;domain_age_days?:number;dns?:Record<string,string[]>;rdap_status?:string};
type ThreatIntel = {enabled?:boolean;provider?:string;status?:string;malicious?:number;suspicious?:number;harmless?:number;permalink?:string};
type Scan = {id:number;target:string;normalized_target?:string;target_type:string;severity:string;risk_score:number;verdict:string;signals:string[];recommendation?:string;disclaimer?:string;created_at:string;ml?:MLResult;threat_intel?:ThreatIntel;domain_intel?:DomainIntel;result?:Scan};
type Stats = {total_scans:number;critical:number;high:number;medium:number;low:number;recent_scans:Scan[]};
type Audit = {id:number;user_id:number|null;action:string;target:string|null;created_at:string};
// Browser traffic stays on this origin and is proxied to the API, so the
// session cookie is first-party and SameSite=Lax protects it.
const API = '';
const CSRF_COOKIE = 'sentinel_csrf';
const UNSAFE = new Set(['POST','PUT','PATCH','DELETE']);
const initialStats:Stats={total_scans:0,critical:0,high:0,medium:0,low:0,recent_scans:[]};
const palette:Record<string,string>={critical:'var(--color-sev-critical)',high:'var(--color-sev-high)',medium:'var(--color-sev-medium)',low:'var(--color-sev-low)'};

function csrfToken():string|null{
  if(typeof document==='undefined') return null;
  const entry=document.cookie.split('; ').find(row=>row.startsWith(`${CSRF_COOKIE}=`));
  return entry?decodeURIComponent(entry.slice(CSRF_COOKIE.length+1)):null;
}

async function api<T>(path:string, options:RequestInit = {}):Promise<T>{
  const headers:Record<string,string>={'Content-Type':'application/json',...(options.headers as Record<string,string>||{})};
  const method=(options.method||'GET').toUpperCase();
  if(UNSAFE.has(method)){
    const csrf=csrfToken();
    if(csrf) headers['X-CSRF-Token']=csrf;
  }
  const response = await fetch(`${API}${path}`,{...options,headers,credentials:'include',cache:'no-store'});
  const data = await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.detail||'Request failed');
  return data as T;
}

function App(){
  const [user,setUser]=useState<AuthUser|null>(null);
  const [booting,setBooting]=useState(true);
  useEffect(()=>{
    api<AuthUser>('/api/auth/me').then(setUser).catch(()=>{}).finally(()=>setBooting(false));
  },[]);
  async function logout(){
    try{await api('/api/auth/logout',{method:'POST'});}catch{}
    setUser(null);
  }
  if(booting) return <div className="boot"><Shield size={26}/><span>Loading Sentinel…</span></div>;
  if(!user) return <AuthScreen onAuth={data=>setUser(data.user)}/>;
  return <Dashboard user={user} onLogout={logout}/>;
}

function AuthScreen({onAuth}:{onAuth:(data:AuthResponse)=>void}){
  const [mode,setMode]=useState<'login'|'register'>('login');
  const [email,setEmail]=useState(''); const [name,setName]=useState(''); const [password,setPassword]=useState('');
  const [error,setError]=useState(''); const [busy,setBusy]=useState(false);
  const [sample,setSample]=useState(0)
  async function submit(){
    setBusy(true);setError('');
    try{
      const data = mode==='login'
        ? await api<AuthResponse>('/api/auth/login/json',{method:'POST',body:JSON.stringify({email,password})})
        : await api<AuthResponse>('/api/auth/register',{method:'POST',body:JSON.stringify({email,display_name:name,password})});
      onAuth(data);
    }catch(e){setError(e instanceof Error?e.message:'Authentication failed');}finally{setBusy(false);}
  }
  return <main className="auth-screen">
    <section className="signal">
      <span>Example scan</span>
      <svg viewBox="0 0 320 220" aria-hidden="true" fill="none" stroke="currentColor">
        {Array.from({length:18},(_,i)=><ellipse key={i} cx="160" cy="110" rx="108" ry="44" transform={`rotate(${10*i} 160 110)`}/>)}
        <circle cx="160" cy="110" r="39" fill="#07262c"/>
        <circle cx="160" cy="110" r="34" pathLength="100" strokeWidth="4" strokeDasharray={sample ? '12 100' : '78 100'} transform="rotate(-90 160 110)"/>
        <text x="160" y="118" textAnchor="middle" fill="currentColor" stroke="none" fontSize="24">{sample ? 12 : 78}</text>
        <path d="M10 110H115M205 110H310" strokeDasharray="3 5"/>
      </svg>
      <strong>See why a link<br/>was flagged.</strong>
      <div className="examples">
        <div role="group" aria-label="Sample URL">
          {['Flagged link','Low risk'].map((label,i)=>
            <button key={label} aria-pressed={sample===i} onClick={()=>setSample(i)}>{label}</button>)}
        </div>
        <div aria-live="polite">
          <code>{sample ? 'https://example.org/help' : 'http://verify-login.example'}</code>
          <p>{sample ? '12/100 · HTTPS and a short path. A low score does not guarantee safety.' : '78/100 · No HTTPS. The domain pairs “verify” with “login”.'}</p>
        </div>
      </div>
    </section>
    <form className="auth-card" onSubmit={e=>{e.preventDefault();void submit()}}><div className="brand auth-brand"><div className="brand-icon"><Shield size={20}/></div><div><b>Sentinel</b><small>Threat intelligence</small></div></div><h1>Analyst access</h1><p>Sign in to triage indicators and manage your investigation history.</p><div className="scan-tabs auth-tabs"><button type="button" className={mode==='login'?'selected':''} onClick={()=>setMode('login')}>Sign in</button><button type="button" className={mode==='register'?'selected':''} onClick={()=>setMode('register')}>Create account</button></div><SocialAuth/>{mode==='register'&&<div className="field"><label className="field-label" htmlFor="auth-name">Display name</label><input id="auth-name" className="target-input" value={name} onChange={e=>setName(e.target.value)} placeholder="Alex Analyst" autoComplete="name"/></div>}<div className="field"><label className="field-label" htmlFor="auth-email">Email</label><input id="auth-email" className="target-input" type="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="analyst@example.com" autoComplete="email"/></div><div className="field"><label className="field-label" htmlFor="auth-password">Password</label><input id="auth-password" className="target-input" type="password" value={password} onChange={e=>setPassword(e.target.value)} placeholder="At least 8 characters" autoComplete={mode==='login'?'current-password':'new-password'}/></div>{error&&<div className="error">{error}</div>}<button className="primary full" disabled={busy||!email||!password||(mode==='register'&&!name)} type="submit">{busy?<span className="spinner"/>:<LockKeyhole size={16}/>} {mode==='login'?'Sign in':'Create account'}</button><div className="auth-note"><LockKeyhole size={13}/> Accounts are stored in Sentinel's database and your session is held in an httpOnly cookie.</div></form></main>;
}

function Dashboard({user,onLogout}:{user:AuthUser;onLogout:()=>void}){
  const [tab,setTab]=useState<'overview'|'scanner'|'history'|'audit'>('overview');
  const [kind,setKind]=useState<'url'|'ip'>('url'); const [target,setTarget]=useState('https://secure-account-verify.example.com/login');
  const [enrich,setEnrich]=useState(true); const [stats,setStats]=useState<Stats>(initialStats); const [scans,setScans]=useState<Scan[]>([]);
  const [audit,setAudit]=useState<Audit[]>([]); const [result,setResult]=useState<Scan|null>(null);
  const [loading,setLoading]=useState(false); const [error,setError]=useState(''); const [online,setOnline]=useState(false);
  async function refresh(){
    try{
      const [s,h,a]=await Promise.all([api<Stats>('/api/stats'),api<Scan[]>('/api/scans'),user.role==='admin'?api<Audit[]>('/api/audit'):Promise.resolve([])]);
      setStats(s);setScans(h);setAudit(a);setOnline(true);
    }catch{setOnline(false);}
  }
  useEffect(()=>{refresh();const t=setInterval(refresh,12000);return()=>clearInterval(t)},[]);
  async function scan(){
    setLoading(true);setError('');setResult(null);
    try{
      const data=await api<Scan>('/api/scan',{method:'POST',body:JSON.stringify({target,target_type:kind,enrich})});
      setResult(data);setTab('scanner');await refresh();
    }catch(e){setError(e instanceof Error?e.message:'Could not connect to Sentinel API.')}finally{setLoading(false);}
  }
  async function remove(id:number){await api(`/api/scans/${id}`,{method:'DELETE'});await refresh();if(result?.id===id)setResult(null);}
  async function download(id:number){
    const response=await fetch(`${API}/api/scans/${id}/report.pdf`,{credentials:'include'});
    if(!response.ok)return;
    const blob=await response.blob(); const url=URL.createObjectURL(blob); const link=document.createElement('a');
    link.href=url;link.download=`sentinel-incident-${id}.pdf`;link.click();URL.revokeObjectURL(url);
  }
  const chart=useMemo(()=>[{name:'Critical',value:stats.critical,color:palette.critical},{name:'High',value:stats.high,color:palette.high},{name:'Medium',value:stats.medium,color:palette.medium},{name:'Low',value:stats.low,color:palette.low}].filter(x=>x.value>0),[stats]);
  return <div className="shell"><aside className="sidebar"><div className="brand"><div className="brand-icon"><Shield size={20}/></div><div><b>Sentinel</b><small>Threat intelligence</small></div></div><div className="workspace"><span className="dot green"/> {user.role} workspace</div><div className="nav-label">Monitor</div><button className={tab==='overview'?'nav active':'nav'} onClick={()=>setTab('overview')}><Activity size={17}/> Overview</button><button className={tab==='scanner'?'nav active':'nav'} onClick={()=>setTab('scanner')}><Search size={17}/> Threat scanner</button><button className={tab==='history'?'nav active':'nav'} onClick={()=>setTab('history')}><Clock3 size={17}/> Scan history <span className="nav-count">{scans.length}</span></button>{user.role==='admin'&&<button className={tab==='audit'?'nav active':'nav'} onClick={()=>setTab('audit')}><Database size={17}/> Audit log</button>}<div className="side-bottom"><div className="status-card"><div className="status-top"><span className="dot green"/> System status</div><b>{online?'API connected':'API disconnected'}</b><small>{online?'Monitoring service operational':'Backend unreachable'}</small></div><div className="profile"><div className="avatar">{user.display_name.slice(0,1).toUpperCase()}</div><div><b>{user.display_name}</b><small>{user.email}</small></div><button className="icon-btn logout" onClick={onLogout} title="Log out"><LogOut size={15}/></button></div></div></aside>
  <main className="main"><header className="topbar"><div className="crumb">Workspace <span>/</span> <b>{tab==='overview'?'Overview':tab==='scanner'?'Threat scanner':tab==='history'?'Scan history':'Audit log'}</b></div><div className="top-right"><span className="live"><span className="dot green"/> {online?'API live':'API offline'}</span><button className="icon-btn" onClick={refresh} title="Refresh"><RefreshCw size={16}/></button><div className="avatar small">{user.display_name.slice(0,1).toUpperCase()}</div></div></header><SocialAuth account/>
  {tab==='overview'&&<><section className="welcome"><div><h1>Threat intelligence overview</h1><p>Triage URLs and IPs with explainable rules, a trained classifier and optional threat feeds.</p></div><button className="primary" onClick={()=>setTab('scanner')}><Search size={16}/> Run a scan</button></section><section className="metrics"><Metric label="Total scans" value={stats.total_scans} note="Saved analyses"/><Metric label="Critical threats" value={stats.critical} note="Requires investigation" tone="critical"/><Metric label="High risk" value={stats.high} note="Review recommended" tone="high"/><Metric label="Low risk" value={stats.low} note="No obvious red flags" tone="low"/></section><section className="grid-two"><div className="panel"><div className="panel-head"><div><h3>Threat distribution</h3><p>Severity breakdown across your saved scans</p></div><span className="subtle-tag">All time</span></div><div className="chart-wrap">{chart.length?<><ResponsiveContainer width="55%" height={210}><PieChart><Pie data={chart} dataKey="value" nameKey="name" innerRadius={62} outerRadius={88} paddingAngle={4}>{chart.map((d,i)=><Cell key={i} fill={d.color}/>)}</Pie><Tooltip contentStyle={{background:'var(--color-paper-3)',border:'1px solid var(--color-rule-2)',borderRadius:4,color:'var(--color-ink)',fontSize:12}}/></PieChart></ResponsiveContainer><div className="legend">{[{name:'Critical',value:stats.critical},{name:'High',value:stats.high},{name:'Medium',value:stats.medium},{name:'Low',value:stats.low}].map(x=><div key={x.name}><i style={{background:palette[x.name.toLowerCase()]}}/>{x.name}<b>{x.value}</b></div>)}</div></>:<div className="empty-chart"><Shield size={30}/><b>No scan data yet</b><span>Run your first scan to populate analytics.</span></div>}</div></div><div className="panel"><div className="panel-head"><div><h3>Quick scan</h3><p>Analyze a URL or IP address</p></div><span className="subtle-tag">On demand</span></div><ScanControls kind={kind} setKind={setKind} target={target} setTarget={setTarget} enrich={enrich} setEnrich={setEnrich} scan={scan} loading={loading} online={online}/>{error&&<div className="error">{error}</div>}</div></section><section className="panel table-panel"><div className="panel-head"><div><h3>Recent investigations</h3><p>Latest indicators submitted for analysis</p></div><button className="text-btn" onClick={()=>setTab('history')}>View history <ArrowUpRight size={14}/></button></div><ScanTable scans={stats.recent_scans} onDelete={remove} onReport={download}/></section></>}
  {tab==='scanner'&&<><section className="welcome"><div><h1>Threat scanner</h1><p>Inspect URLs and IP addresses using explainable risk signals.</p></div></section><div className="panel scanner-panel"><ScanControls kind={kind} setKind={setKind} target={target} setTarget={setTarget} enrich={enrich} setEnrich={setEnrich} scan={scan} loading={loading} online={online}/>{error&&<div className="error">{error}</div>}<div className="helper"><LockKeyhole size={13}/> Sentinel does not visit submitted URLs or connect to submitted IPs. Optional enrichment queries DNS/RDAP and VirusTotal with attributed results.</div></div>{result&&<ResultPanel result={result} onReport={()=>download(result.id)}/>}</>}
  {tab==='history'&&<><section className="welcome"><div><h1>Scan history</h1><p>Review previously analyzed indicators and export incident reports.</p></div><button className="secondary" onClick={refresh}><RefreshCw size={15}/> Refresh</button></section><div className="panel table-panel"><ScanTable scans={scans} onDelete={remove} onReport={download}/>{scans.length===0&&<div className="empty-state">No investigations yet. Run a scan to get started.</div>}</div></>}
  {tab==='audit'&&user.role==='admin'&&<><section className="welcome"><div><h1>Audit log</h1><p>Recent account, scan and report actions across the workspace.</p></div></section><div className="panel table-panel"><div className="table-scroll"><table><thead><tr><th>Action</th><th>User</th><th>Target</th><th>Date</th></tr></thead><tbody>{audit.map(item=><tr key={item.id}><td><b>{item.action}</b></td><td>#{item.user_id??'system'}</td><td className="target-cell">{item.target||'—'}</td><td className="date-cell">{new Date(item.created_at).toLocaleString()}</td></tr>)}</tbody></table></div>{audit.length===0&&<div className="empty-state">No audit events yet.</div>}</div></>}
  <footer><span>Sentinel <i>·</i> Defensive security toolkit</span><span>Heuristic and model results are indicators, not proof of malicious activity.</span></footer></main></div>;
}

function ScanControls({kind,setKind,target,setTarget,enrich,setEnrich,scan,loading,online}:{kind:'url'|'ip';setKind:(k:'url'|'ip')=>void;target:string;setTarget:(v:string)=>void;enrich:boolean;setEnrich:(v:boolean)=>void;scan:()=>void;loading:boolean;online:boolean}){
  return <><div className="scan-tabs"><button className={kind==='url'?'selected':''} onClick={()=>{setKind('url');setTarget('https://secure-account-verify.example.com/login')}}><Globe size={15}/> URL</button><button className={kind==='ip'?'selected':''} onClick={()=>{setKind('ip');setTarget('8.8.8.8')}}><Wifi size={15}/> IP address</button></div><label className="field-label" htmlFor="scan-target">{kind==='url'?'URL or domain':'IP address'}</label><div className="input-row"><input id="scan-target" className="target-input" value={target} onChange={e=>setTarget(e.target.value)} placeholder={kind==='url'?'https://example.com':'8.8.8.8'}/><button className="primary" disabled={loading||!online} onClick={scan}>{loading?<span className="spinner"/>:<Search size={16}/>} Analyze</button></div><label className="check-line"><input type="checkbox" checked={enrich} onChange={e=>setEnrich(e.target.checked)}/> Enable DNS, RDAP and VirusTotal enrichment</label></>;
}

function ResultPanel({result,onReport}:{result:Scan;onReport:()=>void}){
  return <div className="panel result-panel"><div className="panel-head"><div><h3>Analysis result</h3><p>Scan #{result.id} · {new Date(result.created_at).toLocaleString()}</p></div><span className={`severity ${result.severity}`}>{result.severity} risk</span></div><div className="result-score"><div className="score-ring" style={{'--score':`${result.risk_score*3.6}deg`} as CSSProperties}><div><b>{result.risk_score}</b><small>/ 100</small></div></div><div><div className="result-kicker">Risk score</div><h2>{result.verdict.replace(/_/g,' ')}</h2><p>{result.recommendation}</p><button className="secondary report-btn" onClick={onReport}><Download size={14}/> Download PDF report</button></div></div><h4>Detection signals</h4><div className="signals">{result.signals.map((s,i)=><div key={i}><AlertTriangle size={15}/>{s}</div>)}</div>{result.ml?.available&&<><h4>Machine-learning assessment</h4><div className="enrichment"><span className="type-pill">{result.ml.model_version}</span><b>{result.ml.label}</b><span>Phishing probability: {((result.ml.phishing_probability||0)*100).toFixed(1)}%</span></div></>}{result.domain_intel&&<><h4>Domain intelligence</h4><div className="enrichment"><span className="type-pill">{result.domain_intel.domain||'n/a'}</span><span>Status: {String(result.domain_intel.status)}</span>{result.domain_intel.domain_age_days!==undefined&&<span>Age: {String(result.domain_intel.domain_age_days)} days</span>}</div></>}{result.threat_intel&&<><h4>Threat-intelligence source</h4><div className="enrichment"><span className="type-pill">{String(result.threat_intel.provider||'VirusTotal')}</span><span>Status: {String(result.threat_intel.status)}</span>{result.threat_intel.malicious!==undefined&&<span>Malicious detections: {String(result.threat_intel.malicious)}</span>}</div></>}<div className="disclaimer">{result.disclaimer}</div></div>;
}

function Metric({label,value,note,tone='default'}:{label:string;value:number;note:string;tone?:string}){return <div className={`metric tone-${tone}`}><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-note">{note}</div></div>}
function ScanTable({scans,onDelete,onReport}:{scans:Scan[];onDelete:(id:number)=>void;onReport:(id:number)=>void}){if(!scans.length)return <div className="empty-state">No scan records to display.</div>;return <div className="table-scroll"><table><thead><tr><th>Indicator</th><th>Type</th><th>Risk score</th><th>Severity</th><th>Date</th><th><span className="visually-hidden">Actions</span></th></tr></thead><tbody>{scans.map(s=><tr key={s.id}><td><div className="target-cell"><span className="target-icon">{s.target_type==='ip'?<Wifi size={15}/>:<Globe size={15}/>}</span><b>{s.target}</b></div></td><td><span className="type-pill">{s.target_type}</span></td><td><b>{s.risk_score}<small className="muted"> / 100</small></b></td><td><span className={`severity ${s.severity}`}>{s.severity}</span></td><td className="date-cell">{new Date(s.created_at).toLocaleString()}</td><td><div className="row-actions"><button className="icon-btn" title="Download PDF report" onClick={()=>onReport(s.id)}><FileText size={14}/></button><button className="delete-btn" title="Delete scan" onClick={()=>onDelete(s.id)}><Trash2 size={15}/></button></div></td></tr>)}</tbody></table></div>}
export default App;
