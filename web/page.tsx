// SPDX-License-Identifier: Apache-2.0
import {Emergency} from './Emergency'
import {useEffect,useMemo,useId,useState,useRef,type FormEvent} from 'react'
import {Bookmark,BookmarkCheck,Check,ChevronDown,ChevronRight,CircleAlert,CircleCheck,Clock3,Copy,Download,ExternalLink,Eye,EyeOff,Globe2,KeyRound,Layers,LockKeyhole,LogOut,Mail,Radio,RefreshCw,Search,ShieldCheck,X,ScanLine,Inbox,History,Database,BookOpen,SignalHigh,SignalMedium,UserRound,UsersRound} from 'lucide-react'
import {defang,infobloxDataset,infobloxLicense,type InfobloxEvidence,type Entry,type Feed,type Role,type Stage,type Lead,type Conf,type Review} from './model'

import {makeMail, type Mail as MailReport} from './ioc-mail'
import {Users} from './Users'
import {Security,Passkey,challenge,type Ceremony} from './Security'
import {download,EmailList} from './EmailList'
import {SourceHealth,RunHealth} from './SourceHealth'
import {snapshot,hostKey,hostRows,findingRows,type Snapshot,type HostGroup} from './results'

class RequestError extends Error {
 status:number
 constructor(status:number,detail:string){super(detail);this.status=status}
}
async function api(path:string,body?:object){
 const r=await fetch('/api/'+path,{cache:'no-store',headers:{'Content-Type':'application/json','X-Watch':'browser','X-Watch-Api':'1'},...(body?{method:'POST',body:JSON.stringify(body)}:{})})
 const data=await r.json().catch(()=>null) as (Feed & {error?:string;canRegister?:boolean;stage:Stage;username:string;expires:number})|null
 if(r.status===401&&path.startsWith('feed')) location.reload()
 if(!data||!r.ok)throw new RequestError(r.status,data?.error||'Unable to reach Watchtower. Please try again.')
 return data
}
const prettyDate=(d:string)=>new Date(d+'T12:00:00Z').toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric',timeZone:'UTC'})
const time=(n:number)=>new Date(n).toLocaleString('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'})
const message=(e:unknown)=>e instanceof Error?e.message:'Something went wrong. Try again.'
function Brand(){return <div className="brand" title="Watchtower 1.3.0"><img src="/favicon.svg" width="35" height="35" alt=""/>Watchtower</div>}
function CopyButton({value,label='Copy'}:{value:string;label?:string}){
 const [state,set]=useState('')
 return <button className="icon copy" title={state||label} aria-label={state||label} type="button" onClick={async()=>{try{await navigator.clipboard.writeText(value);set('Copied')}catch{set('Select text to copy')}setTimeout(()=>set(''),1600)}}>{state==='Copied'?<Check/>:<Copy/>}{state&&<small>{state}</small>}</button>
}
function Password({label,auto,name='password'}:{label:string;auto:string;name?:string}){
 const [visible,set]=useState(false)
 const id=useId()
 return <div className="field"><label htmlFor={id}>{label}</label><span className="input"><LockKeyhole/><input id={id} name={name} type={visible?'text':'password'} autoComplete={auto} maxLength={256} minLength={auto==='new-password'?15:1} required placeholder={name==='confirm'?'Repeat your password':auto==='new-password'?'At least 15 characters':'Enter your password'}/><button type="button" className="icon" onClick={()=>set(!visible)} aria-label={(visible?'Hide ':'Show ')+label.toLowerCase()}>{visible?<EyeOff/>:<Eye/>}</button></span></div>
}
function NewPassword({current=false}:{current?:boolean}){
 return <>{current&&<Password name="current" label="Current password" auto="current-password"/>}<Password label="New password" auto="new-password"/><Password name="confirm" label="Confirm new password" auto="new-password"/></>
}
function ErrorBox({text}:{text:string}){return text?<div role="alert" className="error"><CircleAlert/>{text}</div>:null}
function Shell({children}:{children:React.ReactNode}){
 return <main className="auth"><aside className="art"><Brand/><div className="visual"><img src="/orbit.svg" alt="" fetchPriority="high"/></div><div className="caption"><h2>DNS threat intelligence</h2><div><span><Database/>CISA KEV</span><i/><span><BookOpen/>Public threat research</span></div></div></aside><section className="gate">{children}<footer><ShieldCheck/> Password protected</footer></section></main>
}
function AccessTabs({register,busy,select}:{register:boolean;busy:boolean;select:(register:boolean)=>void}){
 return <div className="access-tabs" role="tablist" aria-label="Watchtower account" onKeyDown={e=>{
  if(busy||!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return
  e.preventDefault()
  const next=e.key==='End'||(e.key!=='Home'&&!register)
  e.currentTarget.querySelectorAll('button')[Number(next)].focus()
  select(next)
 }}>
  {['Sign in','Create account'].map((label,i)=>{
   const selected=register===!!i
   return <button type="button" role="tab" id={'access-'+i} key={label} aria-controls="access-form"
    aria-selected={selected} tabIndex={selected?0:-1} disabled={busy} onClick={()=>select(!!i)}>{label}</button>
  })}
 </div>
}
export default function App(){
 const [passkey,setPasskey]=useState<Ceremony>()
 const [stage,setStage]=useState<Stage>(),[username,setUsername]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false)
 const [invite,setInvite]=useState<{role:Role;expires:number}>()
 const [invalidLink,setInvalidLink]=useState(false)
 const [canRegister,setCanRegister]=useState(false)
 const [register,setRegister]=useState(false)
 const init=useRef(false),inviteToken=useRef(''),requestId=useRef(0)

 function rejectInvite(){
  inviteToken.current=''
  setStage(undefined);setInvite(undefined);setUsername('');setError('');setInvalidLink(true)
 }

 async function load(){
  const id=++requestId.current
  setError('');setStage(undefined);setInvite(undefined);setInvalidLink(false);setCanRegister(false);setRegister(false)
  if(location.hash.startsWith('#recover=')){
   const matched=/^#recover=([a-f0-9]{64})$/.exec(location.hash)
   history.replaceState(history.state,'',location.pathname+location.search)
   if(!matched)return rejectInvite()
   setPasskey({stage:'emergency',token:matched[1]})
   return
  }
  if(location.hash.startsWith('#invite')){
   const matched=/^#invite=([a-f0-9]{64})$/.exec(location.hash)
   history.replaceState(history.state,'',location.pathname+location.search)
   if(!matched)return rejectInvite()
   inviteToken.current=matched[1]
  }
  try{
   const token=inviteToken.current
   const a=await api('account',token?{action:'inspect',token}:undefined)
   if(id!==requestId.current)return
   if(token&&(a.stage!=='invite'||!a.role||!a.username||!Number.isFinite(a.expires)))return rejectInvite()
   setUsername(a.username||'')
   setCanRegister(a.stage==='login'&&a.canRegister===true)
   if(a.stage==='invite'&&a.role)setInvite({role:a.role,expires:a.expires})
   setStage(a.stage)
  }catch(e){
   if(id!==requestId.current)return
   if(inviteToken.current&&e instanceof RequestError&&[400,401,403,404,409,410].includes(e.status))return rejectInvite()
   setError(message(e))
  }
 }

 useEffect(()=>{
  if(!init.current){init.current=true;void load()}
  const openInvitation=()=>{if(/^#(invite|recover)/.test(location.hash))void load()}
  window.addEventListener('hashchange',openInvitation)
  return ()=>window.removeEventListener('hashchange',openInvitation)
 },[])

 function backToLogin(){inviteToken.current='';void load()}

 async function login(event:FormEvent<HTMLFormElement>){
  event.preventDefault()
  if(busy)return
  setBusy(true);setError('')
  const id=requestId.current
  try{
   const form=Object.fromEntries(new FormData(event.currentTarget))
   if((register||stage==='invite')&&form.password!==form.confirm)throw Error('The passwords do not match.')
   const token=inviteToken.current
   const result=await api('account',stage==='invite'
    ?{action:'accept',password:form.password,token}
    :{action:register&&canRegister?'register':'login',password:form.password,username:form.username})
   if(id!==requestId.current)return
   inviteToken.current=''
   if(challenge(result))return setPasskey(result as unknown as Ceremony)
   setInvite(undefined);setRegister(false);setUsername(result.username||String(form.username||username));setStage(result.stage)
  }catch(e){
   if(id!==requestId.current)return
   if(inviteToken.current&&e instanceof RequestError&&[401,403,404,409,410].includes(e.status))return rejectInvite()
   setError(message(e))
  }finally{setBusy(false)}
 }

 if(passkey)return <Shell><div className="authbox"><Passkey step={passkey} back={()=>{setPasskey(undefined);backToLogin()}}/></div></Shell>
 if(invalidLink)return <Shell><div className="authbox">
  <div className="overline">Workspace invitation</div>
  <h1>Invitation unavailable</h1>
  <p role="alert">This link may have expired, been replaced or already been used. Open your latest invitation or ask an admin for a new one.</p>
  <button className="primary big" onClick={backToLogin}>Return to sign in</button>
 </div></Shell>
 if(stage==='ready')return <Dashboard username={username} logout={async()=>{await api('account',{action:'logout'});await load()}}/>
 if(stage==='invite'&&invite)return <Shell><div className="authbox">
  <div className="overline">Workspace invitation</div>
  <h1>Join Watchtower</h1>
  <p>You’re invited as <strong>{{viewer:'a Viewer',analyst:'an Analyst',admin:'an Admin'}[invite.role]}</strong>. Set your password to accept. Next time, sign in with your email and password.</p>
  <form onSubmit={login}>
   <label className="field">Invited email<span className="input"><Mail/><input readOnly autoComplete="username" type="email" value={username}/></span></label>
   <NewPassword/><ErrorBox text={error}/>
   <button className="primary big" disabled={busy}>{busy?'Joining…':'Accept invitation'}</button>
   <div className="hint"><Clock3/>Expires {time(invite.expires)}</div>
   {error&&<button className="link auth-link" type="button" disabled={busy} onClick={load}>Refresh invitation</button>}
   {inviteToken.current&&<button className="link auth-link" type="button" disabled={busy} onClick={backToLogin}>Return to sign in</button>}
  </form>
 </div></Shell>
 if(stage==='login')return <Shell><div className="authbox public-auth">
  <h1>{register?'Join Watchtower':canRegister?'Welcome back':'Sign in'}</h1>
  {canRegister?<AccessTabs register={register} busy={busy} select={next=>{if(next!==register){setRegister(next);setError('')}}}/>:
    <p>Use your username or email and password. If you have an invitation, open its link to set your password.</p>}
  <div role={canRegister?'tabpanel':undefined} id="access-form" aria-labelledby={canRegister?'access-'+Number(register):undefined}>
   <form key={register?'register':'login'} onSubmit={login}>
    {register?<><p>You’ll join as an <strong>Analyst</strong>. Only you can see your bookmarks and review status.</p><p>Your username, password verifier and personal reviews are stored for account access. Use Account security to download or delete your data. Security events are retained separately.</p>
     <label className="field">Username<span className="input"><UserRound/>
      <input type="text" name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} placeholder="Choose a username"
       required minLength={4} maxLength={32} pattern="[A-Za-z][A-Za-z0-9_\-]{3,31}" aria-describedby="username-help"/>
     </span></label>
     <small id="username-help">Start with a letter. Use 4–32 letters, numbers, underscores or hyphens.</small>
     <NewPassword/>
    </>:<>
     <label className="field">Username or email<span className="input"><UserRound/>
      <input name="username" type="text" autoComplete="username" autoCapitalize="none" spellCheck={false} placeholder="Username or invited email" maxLength={254} required defaultValue={username}/>
     </span></label>
     <Password label="Password" auto="current-password"/>
    </>}
    <ErrorBox text={error}/>
    <button className="primary big" disabled={busy}>{busy?(register?'Creating account…':'Signing in…'):register?'Create account and sign in':'Sign in'}</button>
   </form>
  </div>
 </div></Shell>
 return <Shell><div className="authbox">
  <div className="overline">Account access</div>
  <h1>Watchtower</h1>
  {error?<><ErrorBox text={error}/><button className="primary big" onClick={load}>Retry</button>{inviteToken.current&&<button className="link auth-link" onClick={backToLogin}>Return to sign in</button>}</>:<div className="loading" role="status"><RefreshCw className="spin"/>Checking access…</div>}
 </div></Shell>
}
function Confidence({value}:{value:Conf}){return <span className={'confidence '+value}>{value==='High'?<SignalHigh/>:<SignalMedium/>}{value}</span>}
const states:Review[]=['New','In review','Reviewed']
function Status({status}:{status:Review}){return <span className={'status s'+states.indexOf(status)}><i/>{status}</span>}
function Select({label,value,items,change}:{label:string;value:string;items:string[];change:(v:string)=>void}){
 return <label className="select"><select aria-label={label} value={value} onChange={e=>change(e.target.value)}>{items.map(x=><option key={x}>{x}</option>)}</select><ChevronDown/></label>
}
function Drawer({title,onClose,children,small=false}:{title:string;onClose:()=>void;children:React.ReactNode;small?:boolean}){
 const ref=useRef<HTMLDialogElement>(null)
 useEffect(()=>{const d=ref.current!;d.showModal();return ()=>d.close()},[])
 return <dialog ref={ref} className={small?'small':''} aria-label={title} onCancel={onClose} onClick={e=>{if(e.target===ref.current)onClose()}}><div className="inside"><div className="drawerTop"><b>{title}</b><button className="icon" onClick={onClose} aria-label="Close"><X/></button></div>{children}</div></dialog>
}
function Detail({item:a,update,close,error,canReview}:{item:Entry;canReview:boolean;update:(a:Entry,v:object)=>Promise<void>;close:()=>void;error:string}){
 return <Drawer title="Finding details" onClose={close}><div className="reader">
 <div className="row"><span className="sourceTag">{a.kevAdded?'CISA KEV':'Research'}</span><span className="sub">{a.category}</span>{canReview&&<button className={'icon push '+(a.saved?'active':'')} onClick={()=>update(a,{saved:!a.saved})} aria-label={(a.saved?'Remove bookmark for ':'Save finding ')+a.title}>{a.saved?<BookmarkCheck/>:<Bookmark/>}</button>}</div>
 <h2>{a.title}</h2><p className="meta">Report ID · {a.id} {a.lifecycle&&<strong>Evidence · {a.lifecycle}</strong>}</p><div className="meta"><span>{a.sources[0].name}</span><span>Published {prettyDate(a.published)}</span>{a.updatedOn&&<span>Updated {prettyDate(a.updatedOn)}</span>}</div>
 {a.cve&&<p className="meta"><strong>{a.cve}</strong> {a.kevAdded?'Added to KEV '+prettyDate(a.kevAdded):'Research reference'}</p>}
 <p>{a.summary}</p>{a.observed&&<p className="sub">Observed · {a.observed}</p>}
 <div className="evidence"><Confidence value={a.confidence}/><span>{a.evidence}</span></div>
 <h3>Indicators <span>{a.indicators.length}</span></h3>
 {a.indicators.length?a.indicators.map(i=><div className="ioc" key={i.name}><div className="row"><code>{defang(hostKey(i.name))}</code><CopyButton value={defang(hostKey(i.name))} label={'Copy defanged hostname '+defang(hostKey(i.name))}/></div><div className="row"><Confidence value={i.confidence}/><b>{i.role}</b></div><p>{i.evidence}</p>{i.infoblox&&<InfobloxNotes values={i.infoblox}/>}</div>):<p>No specific hostname was attributed to this exploit.</p>}
 <p className="sub">Confidence reflects the reported activity. Verify current use before taking action.</p>
 <div className="gap"><h3><ScanLine/>Potential protective DNS gap</h3>{a.gap}</div>
 <h3>Recommended checks</h3><ol>{a.checks.map(c=><li key={c}>{c}</li>)}</ol>
 <h3>Sources</h3>{a.sources.map(s=><SourceLink key={s.url} title={s.name} url={s.url}/>)}
 <p className="sub">Public reporting only. A DNS query alone cannot establish a successful connection or compromise.</p>
 </div>{canReview&&<div className="drawerBottom"><ErrorBox text={error}/><div className="row"><Select label="Review status" items={states} value={a.status} change={status=>update(a,{status})}/><button className="primary push" onClick={async()=>{await update(a,{status:a.status==='Reviewed'?'New':'Reviewed'})}}><CircleCheck/>{a.status==='Reviewed'?'Reopen':'Mark reviewed'}</button></div></div>}</Drawer>
}
function InfobloxNotes({values}:{values:InfobloxEvidence[]}) {
 if (!values.length) return null
 const entries = new Set(values.map(v => v.classification + ' · ' + prettyDate(v.detected.slice(0,10))))
 return <div className="infobloxNotes">
  <b>Infoblox classification</b>
  {[...entries].map(text => <div key={text}>{text}</div>)}
  <small>Publisher detection dates. A match alone does not establish role or current control.</small>
  <small>Selected, normalized, grouped and defanged from{' '}
   <a href={infobloxDataset} target="_blank" rel="noopener noreferrer">Infoblox Threat Intel</a>
   {' '}(<a href={infobloxLicense} target="_blank" rel="noopener noreferrer">CC BY 4.0</a>).
  </small>
 </div>
}

function HostRow({group,select}:{group:HostGroup;select:(id:string)=>void}) {
 const [open,show] = useState(false)
 const panelId = useId()
 const name = defang(group.name)
 const reports = new Set(group.evidence.map(({a})=>a.id))
 const roles = new Set(group.evidence.map(({i})=>i.role))
 const sources = new Set(group.evidence.flatMap(({a})=>a.sources.map(s=>s.name)))
 const extra = group.evidence.flatMap(({i})=>i.infoblox || [])
 if (extra.length) sources.add('Infoblox')
 const dates = [...group.evidence.map(({a})=>a.updatedOn||a.published), ...extra.map(v=>v.detected.slice(0,10))]
 const latest = dates.reduce((last, d)=>d>last ? d : last, '')
 const reportCount = reports.size + (reports.size===1?' report':' reports')
 return <div className="group">
  <div className="record hostrow">
   <div className="row hostName">
    <button type="button" className="textbtn" aria-expanded={open} aria-controls={panelId}
     onClick={()=>show(!open)}>
     {open?<ChevronDown/>:<ChevronRight/>}
     <span><code>{name}</code><small>{reportCount}</small></span>
    </button>
    <CopyButton value={name} label={'Copy defanged hostname '+ name}/>
   </div>
   <div><span className="compactLabel">Role · </span>{[...roles].join(' · ')}</div>
   <div className="publisher"><span className="compactLabel">Source · </span>{[...sources].join(' · ')}</div>
   <div className="hostDate"><span className="compactLabel">Latest evidence · </span>{prettyDate(latest)}</div>
  </div>
  <div id={panelId} className="hostEvidence" hidden={!open}>
   {open && <>
    {group.evidence.map(({a,i},idx) => <div className="support" key={a.id+'-'+idx}>
     <button type="button" className="textbtn" onClick={()=>select(a.id)}><b>{a.title}</b><ChevronRight/></button>
     <div className="meta">{a.sources.map(s=>s.name).join(' · ')} · {prettyDate(a.updatedOn||a.published)}</div>
     <div className="row"><Confidence value={i.confidence}/><span>{i.role}</span><Status status={a.status}/></div>
     <p>{i.evidence}</p>
    </div>)}
    <InfobloxNotes values={extra}/>
   </>}
  </div>
 </div>
}

type Authorize=(purpose:'download'|'draft')=>Promise<boolean>
function ExportOptions({data,close,email,authorize}:{data:Snapshot;authorize:Authorize;close:()=>void;email:(mail:MailReport)=>void}) {
 const hosts = data.groups.length
 const reports = data.findings.length
 const fullCount = new Set(data.findings.flatMap(a=>a.indicators.map(i=>hostKey(i.name)))).size
 async function json(scope:'hosts'|'findings') {
  if(!await authorize('download'))return
  const rows = scope==='hosts' ? hostRows(data) : findingRows(data)
  const file = new Blob([JSON.stringify(rows,null,2)], {type:'application/json'})
  download(file, 'watchtower-'+scope+'-'+new Date().toISOString().slice(0,10)+'.json')
 }
 return <Drawer title="Export results" onClose={close}>
  <div className="reader exportOptions">
   <div className="emailScope"><Download/><div>
    <b>{hosts} matching {hosts===1?'host':'hosts'} · {reports} {reports===1?'finding':'findings'}</b>
    <small>Eligible evidence across all filtered pages. Access is checked again before download.</small>
   </div></div>
   <section>
    <h2>Matching hosts</h2>
    <p>{hosts?'One row per defanged hostname, with its matching evidence.':'No matching hostnames to export.'}</p>
    <div className="exportActions">
     <button className="primary" disabled={!hosts} onClick={async()=>{
      if(!await authorize('download'))return
      const report=makeMail(data)
      download(new Blob([report.csv], {type:'text/csv;charset=utf-8'}),report.filename)
     }}><Download/>Download CSV</button>
     <button className="secondary" disabled={!hosts} onClick={()=>json('hosts')}><Download/>Hosts JSON</button>
     <button className="secondary" disabled={!hosts} onClick={async()=>{if(await authorize('draft'))email(makeMail(data))}}><Mail/>Email IOCs</button>
    </div>
   </section>
   <section>
    <h2>Complete findings</h2>
    <p>{reports} {reports===1?'report':'reports'} with {fullCount} unique {fullCount===1?'host':'hosts'}.
     {' '}Includes every host in each report, even those outside your filters. Findings without hosts are also included.</p>
    <button className="secondary" disabled={!reports} onClick={()=>json('findings')}><Download/>Complete findings JSON</button>
   </section>
  </div>
 </Drawer>
}
// Research leads may only link to known original publishers. No script
// fetches links from a feed or turns a reported host into a clickable URL.
const publishers = new Set([
 'www.microsoft.com', 'www.huntress.com', 'blog.talosintelligence.com',
 'unit42.paloaltonetworks.com', 'blog.cloudflare.com', 'cloud.google.com', 'www.kb.cert.org',
 'kb.cert.org', 'techcommunity.microsoft.com'
])

function SourceLink({title,url,lead=false}:{title:string;url:string;lead?:boolean}) {
 let source: URL
 try { source=new URL(url) } catch { return <span>{title}</span> }
 const catalog = source.hostname==='www.cisa.gov' || (
  ['github.com','raw.githubusercontent.com'].includes(source.hostname)
  && (source.pathname==='/cisagov/kev-data' || source.pathname.startsWith('/cisagov/kev-data/'))
 )
 if(source.protocol!=='https:' || source.username || source.password || source.port ||
    (!publishers.has(source.hostname) && (lead||!catalog)))
  return <span>{title}</span>
 return <a href={source.href} target="_blank" rel="noopener noreferrer" className="sourceLink">
  <span>{title}{lead&&<small className="byline">{source.hostname}</small>}</span><ExternalLink/>
 </a>
}

function Leads({leads}:{leads:Lead[]}) {
 return <details className="leads">
  <summary>{leads.length} {leads.length===1?'report':'reports'} for review</summary>
  <p>Unverified leads. Review the original evidence before treating any host as an indicator.</p>
  <ul>{leads.map(lead=><li key={lead.url}>
   <SourceLink lead title={lead.title} url={lead.url}/>
   {lead.published&&<small>{prettyDate(lead.published.slice(0,10))}</small>}
  </li>)}</ul>
 </details>
}

function Health({data}:{data:Feed}){
 return <div className="health">
  <div className="notice"><ShieldCheck/><div>
   <b>Public sources only</b>
   <p>Hourly checks look for DNS-related entries in CISA KEV and screen selected research feeds. Coverage varies by source. Watchtower has no access to agency logs and cannot change DNS policy.</p>
  </div></div>
  <SourceHealth data={data}/>
  <div className="panel history">
   <h2>Check history</h2>
   {!data.runs.length&&<p>The first scheduled check will appear here with source coverage and any collection errors.</p>}
   {data.runs.map(r=><div key={r.id} className="run">
    <div><strong>{time(r.checked)}</strong><div className="sub">{r.count} {r.outcome==='Baseline'?'initial findings':r.count===1?'change':'changes'}</div></div>
    <div>
     <b className={r.outcome==='Partial'?'amber':''}>{r.outcome}</b>
     <p>{r.detail}</p>
     <RunHealth run={r}/>
     {r.total>0&&<span className="sub">KEV {r.catalog} · {r.total.toLocaleString('en-US')} entries</span>}
     {!!r.leads?.length&&<Leads leads={r.leads}/>}
    </div>
   </div>)}
  </div>
  <div className="panel reference">
   <h2>Monitoring criteria</h2>
   <h3>What goes in the inbox</h3>
   <p>DNS exploitation affects DNS software or the protocol itself. A malicious host may instead support phishing, payload delivery or later command and control.</p>
   <p>Research leads stay in check history for analyst review. They don’t count as findings or appear in indicator exports.</p>
   <h3>How to read confidence</h3>
   <Confidence value="High"/><p>Direct observations or analysis tie the indicator or exploit to the reported activity.</p>
   <Confidence value="Moderate"/><p>Evidence has a limitation such as mixed legitimate use or indirect attribution.</p>
   <h3>Sources</h3>
   <SourceLink title="CISA KEV catalog" url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"/>
   <SourceLink title="CISA mirror" url="https://github.com/cisagov/kev-data"/>
  </div>
 </div>
}
const nav=['Threat inbox','Indicators','Saved','Monitor history','Users']
const icons=[Inbox,Globe2,Bookmark,History,UsersRound]
function Dashboard({username,logout}:{username:string;logout:()=>Promise<void>}){
 const [data,set]=useState<Feed>({iocSender:'',alerts:[],runs:[],lastComplete:null}),[loading,load]=useState(true),[error,err]=useState(''),[selected,select]=useState(''),[section,go]=useState(0),[menu,open]=useState(false),[change,show]=useState(false),[query,search]=useState(''),[status,state]=useState('All statuses'),[confidence,conf]=useState('All confidence'),[source,filter]=useState('All sources'),[limit,more]=useState(25),[toast,say]=useState('')
 const [exporting,setExporting]=useState<Snapshot|null>(null)
 const [mail,setMail]=useState<MailReport|null>(null)
 const input=useRef<HTMLInputElement>(null),latest=useRef(0)
 function reset(){search('');state('All statuses');conf('All confidence');filter('All sources');more(25)}
 function tab(n:number){go(n);reset();open(false)}
 type Page=Feed & {scheduleMinutes?:number;next?:string;contentVersion?:string;unchanged?:boolean;historyOnly?:boolean}
 const syncing=useRef(false), previous=useRef<Page|null>(null),retry=useRef(0),mutations=useRef(0)
 const approval=useRef<(purpose:'draft'|'download')=>Promise<boolean>>(async()=>false)
 const [preview,setPreview]=useState(false)
 const [operations,setOperations]=useState(false)
 async function refresh(manual=false){
  if(syncing.current || (!manual&&document.hidden))return
  syncing.current=true
  const baseline=mutations.current
  try{
   if(manual)load(true)
   const lastPage=previous.current
   const check=!manual&&lastPage?.version
   const result:Page=await api(check?'feed?since='+lastPage.version+'&content='+lastPage.contentVersion:'feed')
   if(result.unchanged){retry.current=0;err('');return}
   if(result.historyOnly&&lastPage)result.alerts=lastPage.alerts
   let cursor=result.next
   // Give the reader early access while keeping edits and exports tied to a complete view.
   if(cursor&&!lastPage&&!latest.current){
    setPreview(true)
    set({...result,alerts:[...result.alerts].sort((a,b)=>b.updated-a.updated||a.id.localeCompare(b.id))})
   }
   while(cursor){
    const batch:Page=await api('feed?cursor='+encodeURIComponent(cursor))
    if(result.version!==batch.version || result.snapshot?.id!==batch.snapshot?.id)
      throw Error('Monitoring data changed during refresh. Sync again.')
    if(cursor===batch.next)throw Error('Feed pagination failed. Refresh to retry.')
    result.alerts.push(...batch.alerts)
    cursor=batch.next
   }
   if(baseline!==mutations.current)return
   if(!result.historyOnly)result.alerts.sort((a,b)=>b.updated-a.updated||a.id.localeCompare(b.id))
   if(manual)say('Inbox synced')
   else if(latest.current&&result.runs[0]?.checked>latest.current&&result.runs[0]?.count)say('New findings available')
   latest.current=result.runs[0]?.checked||0
   previous.current=result
   retry.current=0
   set(result);setPreview(false);err('')
  }catch(e){retry.current=Math.min(4,retry.current+1);err(message(e))}
  finally{load(false);syncing.current=false}
 }
 useEffect(()=>{
  let timer:number|undefined,alive=true
  async function tick(){
    clearTimeout(timer)
    await refresh()
    if(!alive||document.hidden)return
    const base=Math.max(15,previous.current?.refreshSeconds||60)
    clearTimeout(timer)
    timer=window.setTimeout(tick,base*1000*2**retry.current*(.9+Math.random()*.2))
  }
  const onKey=(e:KeyboardEvent)=>{if(e.key==='Escape')open(false);if(e.key==='/'&&!document.querySelector('dialog[open]')&&!['INPUT','TEXTAREA','SELECT'].includes((e.target as HTMLElement)?.tagName)){e.preventDefault();input.current?.focus()}}
  const returnTo=()=>{if(document.hidden)clearTimeout(timer);else void tick()}
  void tick()
  document.addEventListener('keydown',onKey)
  document.addEventListener('visibilitychange',returnTo)
  return ()=>{alive=false;clearTimeout(timer);document.removeEventListener('keydown',onKey);document.removeEventListener('visibilitychange',returnTo)}
 },[])
 async function prepareExport(){
  if(!data.version||loading)return
  const filters={query,source,confidence,status,savedOnly:section===2,hostsOnly:section===1}
  const options={version:data.version,filters,scope:section===1?'hosts':'findings'}
  const entries:Entry[]=[]
  let cursor:string|undefined, seal:string|undefined
  load(true)
  try{
   do{
     const page=await api('export',{...options,cursor,seal}) as Page & {seal?:string}
     if(!page.seal||seal&&seal!==page.seal||cursor&&cursor===page.next)throw Error('Export changed. Sync and retry.')
     seal=page.seal;cursor=page.next;entries.push(...page.alerts)
   }while(cursor)
   const view=snapshot(entries.sort((a,b)=>b.updated-a.updated||a.id.localeCompare(b.id)),filters)
   if(!view.findings.length)throw Error('No matching evidence is eligible for export.')
   approval.current=async purpose=>{
    try{await api('export',{...options,seal,release:true,purpose});return true}
    catch(e){setExporting(null);setMail(null);err(message(e));return false}
   }
   setExporting(view);err('')
  }catch(e){err(message(e))}finally{load(false)}
 }
 useEffect(()=>{if(!toast)return;const h=setTimeout(()=>say(''),2200);return ()=>clearTimeout(h)},[toast])
 async function update(a:Entry,v:object){
  try{await api('feed',{id:a.id,revision:a.revision,...v});mutations.current++;previous.current=null;set(d=>({...d,alerts:d.alerts.map(x=>x.id===a.id?{...x,...v}:x)}));err('')}
  catch(e){err(message(e))}
 }
 const admin=data.role==='admin',canReview=!preview&&(admin||data.role==='analyst')
 const initials=username.split('@')[0].split(/[._-]+/).filter(Boolean).map(s=>s[0]).join('').toUpperCase()
 const avatar=initials.length>1?initials.slice(0,2):username.slice(0,2).toUpperCase()
 const items=data.alerts
 const active=items.find(x=>x.id===selected),last=data.runs[0]
 const lag=last&&Date.now()-last.checked>2.5*((data as Page).scheduleMinutes||60)*60000
 const degraded=last?.sources?.filter(s=>!['ok','unchanged'].includes(s.state))||[]
 const filtered=useMemo(()=>snapshot(items,{query,source,confidence,status,savedOnly:section===2,hostsOnly:section===1}),
  [items,query,source,confidence,status,section])
 const {findings:results,groups:hosts}=filtered
 const count=section===1?hosts.length:results.length
 const publishers=useMemo(()=>[...new Set(items.filter(a=>!a.kevAdded).flatMap(a=>a.sources.map(s=>s.name)))].sort(),[items])
 const review=items.filter(a=>a.status==='New').length
 const metrics=[
  {label:'New findings',num:review,icon:Inbox,action:()=>{tab(0);state('New')}},
  {label:'High confidence',num:items.filter(a=>a.confidence==='High').length,icon:ShieldCheck,action:()=>{tab(0);conf('High')}},
  {label:'KEV-linked',num:items.filter(a=>a.kevAdded).length,icon:Layers,action:()=>{tab(0);filter('CISA KEV')}},
  {label:'Unique hosts',num:hosts.length,icon:Globe2,action:()=>{go(1);more(25)}}
 ]
 return <div className="dashboard" onClick={()=>menu&&open(false)}>
 <header><div className="wrap top"><Brand/><nav>{nav.slice(0,admin?5:4).map((n,j)=>{const Icon=icons[j];return <button className={section===j?'chosen':''} aria-current={section===j?'page':undefined} key={n} onClick={()=>tab(j)}><Icon/>{n}</button>})}</nav>
 <div className="account"><button className="avatar" aria-label={'Account menu '+avatar} aria-expanded={menu} onClick={e=>{e.stopPropagation();open(!menu)}}><span>{avatar}</span><ChevronDown/></button>
 {menu&&<div className="dropdown"><b>{username}{data.role&&<span className="role-label">{data.owner?'Owner':data.role}{data.personalReviews?' · Personal reviews':''}</span>}</b>{admin&&<button onClick={()=>tab(4)}><UsersRound/>Users</button>}<Security/>{admin&&<button onClick={()=>setOperations(true)}>Operational controls</button>}<button onClick={()=>{err('');show(true)}}><KeyRound/>Change password</button><button onClick={()=>logout().catch(e=>err(message(e)))}><LogOut/>Sign out</button></div>}</div></div></header>
 <main className="wrap content">{section===4&&admin?<Users/>:<><div className="intro"><div><h1>{nav[section]}</h1><button className="syncDetail" onClick={()=>tab(3)}><i className={!last||lag||last.outcome==='Partial'?'amberDot':''}/>{!last?loading?'Syncing…':'Awaiting first check':(lag?'Check overdue':last.outcome==='Partial'?'Partial check':last.outcome==='Baseline'?'Baseline added':'Last checked')+' · '+time(last.checked)}</button></div>
 <div className="tools">
  <button className="secondary" title="Sync with saved checks" onClick={()=>refresh(true)} disabled={loading}><RefreshCw className={loading?'spin':''}/>Sync</button>
  {canReview&&section!==3&&<button disabled={loading||!count||data.importing} className="primary" aria-haspopup="dialog" onClick={()=>void prepareExport()}><Download/>Export CSV / JSON</button>}
 </div></div>
 <ErrorBox text={error}/>
 {preview&&<div className="warn" role="status">{error?'Incomplete view. Sync to retry.':'Showing the first page while the remaining findings load.'} Totals and filters cover this page only. Editing and export require a complete sync.</div>}
 {data.importing&&<div className="warn" role="status"><CircleAlert/>
  Finding import in progress. Results may be incomplete. Exports will resume after the next successful sync.
 </div>}
 {(lag||last?.outcome==='Partial'||!!degraded.length)&&<div className="warn" role="status"><CircleAlert/>
  <div>{lag&&'No recent check recorded. '}
   {degraded.length?'Coverage affected · '+degraded.map(s=>s.name+' ('+s.state+')').join(', ')+'. ':last?.outcome==='Partial'?last.detail+' ':''}
   {data.lastComplete?'Last full check '+time(data.lastComplete)+'. ':''}
   {section!==3&&<button className="link" onClick={()=>tab(3)}>View monitor history</button>}
  </div>
 </div>}
 {section===3?<Health data={data}/>:<>
 {section===0&&<div className="metrics panel">{metrics.map(m=><button onClick={m.action} key={m.label}><span className="micon"><m.icon/></span><span><span>{m.label}</span><strong>{m.num}</strong></span></button>)}</div>}
 <div className="panel list">
 <div className="toolbar"><label className="search"><Search/><input ref={input} value={query} placeholder="Search threats, hosts, CVEs" aria-label="Search findings" onChange={e=>search(e.target.value)}/>{query?<button className="icon" aria-label="Clear search" onClick={()=>search('')}><X/></button>:<kbd>/</kbd>}</label>
 <div className="filters"><Select label="Filter by source" items={['All sources','CISA KEV','Research',...publishers,'Infoblox']} value={source} change={filter}/><Select label="Confidence filter" items={['All confidence','High','Moderate']} value={confidence} change={conf}/><Select label="Filter by review status" items={['All statuses',...states]} value={status} change={state}/></div></div>
 {section===1?<div className="hostList">
  <div className="tableHead hostrow"><span>Defanged hostname</span><span>Reported roles</span><span>Publishers</span><span>Latest evidence</span></div>
  {hosts.slice(0,limit).map(group=><HostRow key={group.name} group={group} select={select}/>)}
 </div>:
 <div><div className="tableHead finding"><span>Finding</span><span>Source</span><span>Confidence</span><span>Status</span><span>Report date</span><span/></div>
 {results.slice(0,limit).map(a=>{const Icon=a.category==='DNS exploitation'?Radio:a.category==='Shared service'?Layers:Globe2
 const matched=filtered.matchCounts.get(a.id) || 0
 const hostCount=matched<a.indicators.length ? matched+' of '+a.indicators.length+' hosts' :
  matched ? matched+(matched===1?' host':' hosts') : 'DNS exploitation'
 return <div className="record finding" key={a.id}><button className="textbtn subject" onClick={()=>select(a.id)}><span className="subjectIcon"><Icon/></span><span><b>{a.title}</b><span className="sub">{a.cve&&<em>{a.cve}</em>}{hostCount}{a.baseline?' · Baseline':''}</span></span></button>
 <div className="publisher">{a.sources[0].name}{a.kevAdded&&<small>KEV</small>}</div><Confidence value={a.confidence}/><Status status={a.status}/><span className="date">{prettyDate(a.updatedOn||a.published)}</span>
 <div className="row actions">{canReview&&<button className={'icon '+(a.saved?'active':'')} aria-label={(a.saved?'Remove bookmark for ':'Save finding ')+a.title} onClick={()=>update(a,{saved:!a.saved})}>{a.saved?<BookmarkCheck/>:<Bookmark/>}</button>}<button className="icon" onClick={()=>select(a.id)} aria-label={'Open finding '+a.title}><ChevronRight/></button></div></div>})}</div>}
 {!count&&<div className="empty" role="status"><Inbox/>
  {loading?<h3>Syncing…</h3>
   :error?<h3>Couldn’t refresh results</h3>
   :!last&&!items.length?<><h3>Waiting for the first check</h3><p>Watchtower checks public sources hourly. You can review each run in Monitor history.</p></>
   :section===2&&!items.some(x=>x.saved)?<><h3>No saved findings yet</h3><button className="link" onClick={()=>tab(0)}>Browse the threat inbox</button></>
   :!items.length?<><h3>No findings yet</h3><button className="link" onClick={()=>tab(3)}>Review source coverage and research leads</button></>
   :section===1&&!items.some(x=>x.indicators.length)?<><h3>No exact hosts reported yet</h3><p>A finding can describe DNS exploitation without naming a host.</p></>
   :<><h3>No matching findings</h3><button className="link" onClick={reset}>Clear filters</button></>}
 </div>}
 <div className="listFoot"><span>{Math.min(count,limit)} of {count} {section===1?(count===1?'unique host':'unique hosts'):(count===1?'finding':'findings')}</span>{limit<count&&<button className="link" onClick={()=>more(limit+25)}>Show more</button>}<button className="link" onClick={reset}>Reset filters</button></div></div>
 <div className="foot"><ShieldCheck/>Public reporting only. Review before changing policy.</div></>}</>}</main>
 {toast&&<div className="toast" role="status"><Check/>{toast}</div>}
 {admin&&operations&&<Drawer title="Operational controls" onClose={()=>setOperations(false)}><Emergency/></Drawer>}
 {canReview&&exporting&&<ExportOptions authorize={approval.current} data={exporting} close={()=>setExporting(null)} email={draft=>{setExporting(null);setMail(draft)}}/>}
 {canReview&&mail&&<Drawer title="Email IOCs" onClose={()=>setMail(null)}><EmailList authorize={()=>approval.current('draft')} report={mail} from={data.iocSender}/></Drawer>}
 {active&&<Detail canReview={canReview} item={active} update={update} error={error} close={()=>select('')}/>}
 {change&&<Drawer title="Change password" small onClose={()=>show(false)}><form className="reader" onSubmit={async e=>{e.preventDefault();try{const form=Object.fromEntries(new FormData(e.currentTarget));if(form.password!==form.confirm)throw Error('Passwords do not match.');await api('account',{action:'change',...form});show(false);err('');say('Password changed')}catch(e){err(message(e))}}}><NewPassword current/><ErrorBox text={error}/><button className="primary big">Update password</button></form></Drawer>}
 </div>
}
