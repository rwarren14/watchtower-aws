import {useEffect,useId,useState,useRef,type FormEvent} from 'react'
import {Bookmark,BookmarkCheck,Check,ChevronDown,ChevronRight,CircleAlert,CircleCheck,Clock3,Copy,Download,ExternalLink,Eye,EyeOff,Globe2,KeyRound,Layers,LockKeyhole,LogOut,Mail,Radio,RefreshCw,Search,ShieldCheck,X,ScanLine,Inbox,History,Database,BookOpen,SignalHigh,SignalMedium,UserRound,UsersRound} from 'lucide-react'
import {defang,type Entry,type Feed,type Role,type Stage,type Lead,type Conf,type Review} from './model'

import {makeMail, type Mail as MailReport} from './ioc-mail'
import {Users} from './Users'
import {EmailList} from './EmailList'

class RequestError extends Error {
 status:number
 constructor(status:number,detail:string){super(detail);this.status=status}
}
async function api(path:string,body?:object){
 const r=await fetch('/api/'+path,{cache:'no-store',headers:{'Content-Type':'application/json','X-Watch':'browser'},...(body?{method:'POST',body:JSON.stringify(body)}:{})})
 const data=await r.json().catch(()=>null) as (Feed & {error?:string;canRegister?:boolean;stage:Stage;username:string;expires:number})|null
 if(r.status===401&&path.startsWith('feed')) location.reload()
 if(!data||!r.ok)throw new RequestError(r.status,data?.error||'Unable to reach Watchtower. Please try again.')
 return data
}
const prettyDate=(d:string)=>new Date(d+'T12:00:00Z').toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric',timeZone:'UTC'})
const time=(n:number)=>new Date(n).toLocaleString('en-US',{timeZone:'America/New_York',month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'})
const message=(e:unknown)=>e instanceof Error?e.message:'Something went wrong. Try again.'
function Brand(){return <div className="brand"><img src="/favicon.svg" width="35" height="35" alt=""/>Watchtower</div>}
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
  const openInvitation=()=>{if(location.hash.startsWith('#invite'))void load()}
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
   setInvite(undefined);setRegister(false);setUsername(result.username||String(form.username||username));setStage(result.stage)
  }catch(e){
   if(id!==requestId.current)return
   if(inviteToken.current&&e instanceof RequestError&&[401,403,404,409,410].includes(e.status))return rejectInvite()
   setError(message(e))
  }finally{setBusy(false)}
 }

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
    {register?<><p>You’ll join as an <strong>Analyst</strong>. Only you can see your bookmarks and review status.</p>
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
 <div className="row"><span className="sourceTag">{a.kevAdded?'CISA KEV':'Research'}</span><span className="sub">{a.category}</span>{canReview&&<button className={'icon push '+(a.saved?'active':'')} onClick={()=>update(a,{saved:!a.saved})} aria-label={a.saved?'Remove bookmark':'Save finding'}>{a.saved?<BookmarkCheck/>:<Bookmark/>}</button>}</div>
 <h2>{a.title}</h2><div className="meta"><span>{a.sources[0].name}</span><span>Published {prettyDate(a.published)}</span>{a.updatedOn&&<span>Updated {prettyDate(a.updatedOn)}</span>}</div>
 {a.cve&&<p className="meta"><strong>{a.cve}</strong> {a.kevAdded?'Added to KEV '+prettyDate(a.kevAdded):'Research reference'}</p>}
 <p>{a.summary}</p>{a.observed&&<p className="sub">Observed · {a.observed}</p>}
 <div className="evidence"><Confidence value={a.confidence}/><span>{a.evidence}</span></div>
 <h3>Indicators <span>{a.indicators.length}</span></h3>
 {a.indicators.length?a.indicators.map(i=><div className="ioc" key={i.name}><div className="row"><code>{defang(i.name)}</code><CopyButton value={defang(i.name)} label="Copy defanged hostname"/></div><div className="row"><Confidence value={i.confidence}/><b>{i.role}</b></div><p>{i.evidence}</p></div>):<p>No specific hostname was attributed to this exploit.</p>}
 <p className="sub">Confidence reflects the reported activity. Verify current use before taking action.</p>
 <div className="gap"><h3><ScanLine/>Potential protective DNS gap</h3>{a.gap}</div>
 <h3>Recommended checks</h3><ol>{a.checks.map(c=><li key={c}>{c}</li>)}</ol>
 <h3>Sources</h3>{a.sources.map(s=><SourceLink key={s.url} title={s.name} url={s.url}/>)}
 <p className="sub">Public reporting only. A DNS query alone cannot establish a successful connection or compromise.</p>
 </div>{canReview&&<div className="drawerBottom"><ErrorBox text={error}/><div className="row"><Select label="Review status" items={states} value={a.status} change={status=>update(a,{status})}/><button className="primary push" onClick={async()=>{await update(a,{status:a.status==='Reviewed'?'New':'Reviewed'})}}><CircleCheck/>{a.status==='Reviewed'?'Reopen':'Mark reviewed'}</button></div></div>}</Drawer>
}
function changeFile(items:Entry[]){
 const blob=new Blob([JSON.stringify(items.map(f=>({...f,indicators:f.indicators.map(i=>({...i,name:defang(i.name)})),updated:new Date(f.updated).toISOString()})),null,2)],{type:'application/json'})
 const url=URL.createObjectURL(blob),a=document.createElement('a')
 a.href=url;a.download='watchtower-'+new Date().toISOString().split('T')[0]+'.json';a.click()
 setTimeout(()=>URL.revokeObjectURL(url),500)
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
  <div className="panel history">
   <h2>Check history</h2>
   {!data.runs.length&&<p>The first scheduled check will appear here with source coverage and any collection errors.</p>}
   {data.runs.map(r=><div key={r.id} className="run">
    <div><strong>{time(r.checked)}</strong><div className="sub">{r.count} {r.outcome==='Baseline'?'initial findings':r.count===1?'change':'changes'}</div></div>
    <div>
     <b className={r.outcome==='Partial'?'amber':''}>{r.outcome}</b>
     <p>{r.detail}</p>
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
 const [mail,setMail]=useState<MailReport|null>(null)
 const input=useRef<HTMLInputElement>(null),latest=useRef(0)
 function reset(){search('');state('All statuses');conf('All confidence');filter('All sources');more(25)}
 function tab(n:number){go(n);reset();open(false)}
 async function refresh(manual=false){
  try{
   if(manual)load(true)
   const result:Feed & {next?:string}=await api('feed')
   let cursor=result.next
   while(cursor){
    const batch:Feed & {next?:string}=await api('feed?cursor='+encodeURIComponent(cursor))
    if(cursor===batch.next)throw Error('Feed pagination failed. Refresh to retry.')
    result.alerts.push(...batch.alerts)
    cursor=batch.next
   }
   result.alerts.sort((a,b)=>b.updated-a.updated||a.id.localeCompare(b.id))
   if(manual)say('Inbox synced')
   else if(latest.current&&result.runs[0]?.checked>latest.current&&result.runs[0]?.count)say('New findings available')
   latest.current=result.runs[0]?.checked||0
   set(result);err('')
  }catch(e){err(message(e))}finally{load(false)}
 }
 useEffect(()=>{
  void refresh()
  const id=setInterval(()=>void refresh(),60000)
  const onKey=(e:KeyboardEvent)=>{if(e.key==='Escape')open(false);if(e.key==='/'&&!document.querySelector('dialog[open]')&&!['INPUT','TEXTAREA','SELECT'].includes((e.target as HTMLElement)?.tagName)){e.preventDefault();input.current?.focus()}}
  document.addEventListener('keydown',onKey)
  const returnTo=()=>{if(!document.hidden)void refresh()}
  document.addEventListener('visibilitychange',returnTo)
  return ()=>{clearInterval(id);document.removeEventListener('keydown',onKey);document.removeEventListener('visibilitychange',returnTo)}
 },[])
 useEffect(()=>{if(!toast)return;const h=setTimeout(()=>say(''),2200);return ()=>clearTimeout(h)},[toast])
 async function update(a:Entry,v:object){
  try{await api('feed',{id:a.id,revision:a.revision,...v});set(d=>({...d,alerts:d.alerts.map(x=>x.id===a.id?{...x,...v}:x)}));err('')}
  catch(e){err(message(e))}
 }
 const admin=data.role==='admin',canReview=admin||data.role==='analyst'
 const initials=username.split('@')[0].split(/[._-]+/).filter(Boolean).map(s=>s[0]).join('').toUpperCase()
 const items=data.alerts
 const active=items.find(x=>x.id===selected),last=data.runs[0]
 const lag=last&&Date.now()-last.checked>2.5*3600000
 const term=query.trim().toLowerCase().replaceAll('[.]','.')
 const matches=(a:Entry)=>[a.title,a.category,a.cve,a.summary,...a.sources.map(s=>s.name)].join(' ').toLowerCase().includes(term)
 const results=items.filter(a=>(section!==2||a.saved)&&(section!==1||a.indicators.length)&&(status==='All statuses'||status===a.status)&&(confidence==='All confidence'||section===1||a.confidence===confidence)&&(source==='All sources'||(source==='CISA KEV'?!!a.kevAdded:!a.kevAdded))&&(matches(a)||a.indicators.some(i=>(i.name+' '+i.role).toLowerCase().includes(term))))
 const hosts=results.flatMap(a=>a.indicators.filter(i=>(confidence==='All confidence'||i.confidence===confidence)&&(matches(a)||(i.name+' '+i.role).toLowerCase().includes(term))).map(i=>({a,i})))
 const count=section===1?hosts.length:results.length
 const exportRows=section===1?results.map(a=>({...a,indicators:hosts.filter(h=>h.a.id===a.id).map(h=>h.i)})).filter(a=>a.indicators.length):results
 const review=items.filter(a=>a.status==='New').length
 const metrics=[
  {label:'New findings',num:review,icon:Inbox,action:()=>{tab(0);state('New')}},
  {label:'High confidence',num:items.filter(a=>a.confidence==='High').length,icon:ShieldCheck,action:()=>{tab(0);conf('High')}},
  {label:'KEV-linked',num:items.filter(a=>a.kevAdded).length,icon:Layers,action:()=>{tab(0);filter('CISA KEV')}},
  {label:'Unique hosts',num:new Set(items.flatMap(a=>a.indicators.map(i=>i.name))).size,icon:Globe2,action:()=>tab(1)}
 ]
 return <div className="dashboard" onClick={()=>menu&&open(false)}>
 <header><div className="wrap top"><Brand/><nav>{nav.slice(0,admin?5:4).map((n,j)=>{const Icon=icons[j];return <button className={section===j?'chosen':''} key={n} onClick={()=>tab(j)}><Icon/>{n}</button>})}</nav>
 <div className="account"><button className="avatar" aria-label="Account menu" aria-expanded={menu} onClick={e=>{e.stopPropagation();open(!menu)}}><span>{initials.length>1?initials.slice(0,2):username.slice(0,2).toUpperCase()}</span><ChevronDown/></button>
 {menu&&<div className="dropdown"><b>{username}{data.role&&<span className="role-label">{data.owner?'Owner':data.role}{data.personalReviews?' · Personal reviews':''}</span>}</b>{admin&&<button onClick={()=>tab(4)}><UsersRound/>Users</button>}<button onClick={()=>{err('');show(true)}}><KeyRound/>Change password</button><button onClick={()=>logout().catch(e=>err(message(e)))}><LogOut/>Sign out</button></div>}</div></div></header>
 <main className="wrap content">{section===4&&admin?<Users/>:<><div className="intro"><div><h1>{nav[section]}</h1><button className="syncDetail" onClick={()=>tab(3)}><i className={!last||lag||last.outcome==='Partial'?'amberDot':''}/>{!last?loading?'Syncing…':'Awaiting first check':(lag?'Check overdue':last.outcome==='Partial'?'Partial check':last.outcome==='Baseline'?'Baseline added':'Last checked')+' · '+time(last.checked)}</button></div>
 <div className="tools"><button className="secondary" title="Sync with saved checks" onClick={()=>refresh(true)} disabled={loading}><RefreshCw className={loading?'spin':''}/>Sync</button>{canReview&&section!==3&&<button className="secondary emailButton" disabled={loading||!hosts.length} onClick={()=>setMail(makeMail(hosts))}><Mail/>Email IOCs</button>}{canReview&&section!==3&&<button disabled={!count} className="primary" onClick={()=>changeFile(exportRows)}><Download/>Export <span>JSON</span></button>}</div></div>
 <ErrorBox text={error}/>
 {(lag||last?.outcome==='Partial')&&<div className="warn"><CircleAlert/>{lag?'No recent check recorded. Check monitoring history before relying on these results.':last.detail} {data.lastComplete?'Last full check '+time(data.lastComplete):''}</div>}
 {section===3?<Health data={data}/>:<>
 {section===0&&<div className="metrics panel">{metrics.map(m=><button onClick={m.action} key={m.label}><span className="micon"><m.icon/></span><span><span>{m.label}</span><strong>{m.num}</strong></span></button>)}</div>}
 <div className="panel list">
 <div className="toolbar"><label className="search"><Search/><input ref={input} value={query} placeholder="Search threats, hosts, CVEs" aria-label="Search findings" onChange={e=>search(e.target.value)}/>{query?<button className="icon" aria-label="Clear search" onClick={()=>search('')}><X/></button>:<kbd>/</kbd>}</label>
 <div className="filters"><Select label="Filter by source" items={['All sources','CISA KEV','Research']} value={source} change={filter}/><Select label="Confidence filter" items={['All confidence','High','Moderate']} value={confidence} change={conf}/><Select label="Filter by review status" items={['All statuses',...states]} value={status} change={state}/></div></div>
 {section===1?<div className="hostList"><div className="tableHead hostrow"><span>Defanged hostname</span><span>Reported role</span><span>Source</span><span>Confidence</span><span/></div>{hosts.slice(0,limit).map(({a,i})=><div className="hostrow record" key={a.id+i.name}><div className="row"><button className="textbtn" onClick={()=>select(a.id)}><code>{defang(i.name)}</code></button><CopyButton value={defang(i.name)}/></div><button className="textbtn" onClick={()=>select(a.id)}>{i.role}</button><span className="sub">{a.sources[0].name}</span><Confidence value={i.confidence}/><button className="icon" onClick={()=>select(a.id)} aria-label="Show evidence"><ChevronRight/></button></div>)}</div>:
 <div><div className="tableHead finding"><span>Finding</span><span>Source</span><span>Confidence</span><span>Status</span><span>Report date</span><span/></div>
 {results.slice(0,limit).map(a=>{const Icon=a.category==='DNS exploitation'?Radio:a.category==='Shared service'?Layers:Globe2
 return <div className="record finding" key={a.id}><button className="textbtn subject" onClick={()=>select(a.id)}><span className="subjectIcon"><Icon/></span><span><b>{a.title}</b><span className="sub">{a.cve&&<em>{a.cve}</em>}{a.indicators.length? a.indicators.length+' '+(a.indicators.length===1?'host':'hosts'):'DNS exploitation'}{a.baseline?' · Baseline':''}</span></span></button>
 <div className="publisher">{a.sources[0].name}{a.kevAdded&&<small>KEV</small>}</div><Confidence value={a.confidence}/><Status status={a.status}/><span className="date">{prettyDate(a.updatedOn||a.published)}</span>
 <div className="row actions">{canReview&&<button className={'icon '+(a.saved?'active':'')} aria-label={a.saved?'Remove bookmark':'Save finding'} onClick={()=>update(a,{saved:!a.saved})}>{a.saved?<BookmarkCheck/>:<Bookmark/>}</button>}<button className="icon" onClick={()=>select(a.id)} aria-label="Open finding"><ChevronRight/></button></div></div>})}</div>}
 {!count&&<div className="empty" role="status"><Inbox/>
  {loading?<h3>Syncing…</h3>
   :error?<h3>Couldn’t refresh results</h3>
   :!last&&!items.length?<><h3>Waiting for the first check</h3><p>Watchtower checks public sources hourly. You can review each run in Monitor history.</p></>
   :section===2&&!items.some(x=>x.saved)?<><h3>No saved findings yet</h3><button className="link" onClick={()=>tab(0)}>Browse the threat inbox</button></>
   :!items.length?<><h3>No findings yet</h3><button className="link" onClick={()=>tab(3)}>Review source coverage and research leads</button></>
   :section===1&&!items.some(x=>x.indicators.length)?<><h3>No exact hosts reported yet</h3><p>A finding can describe DNS exploitation without naming a host.</p></>
   :<><h3>No matching findings</h3><button className="link" onClick={reset}>Clear filters</button></>}
 </div>}
 <div className="listFoot"><span>{Math.min(count,limit)} of {count} {section===1?(count===1?'indicator':'indicators'):(count===1?'finding':'findings')}</span>{limit<count&&<button className="link" onClick={()=>more(limit+25)}>Show more</button>}<button className="link" onClick={reset}>Reset filters</button></div></div>
 <div className="foot"><ShieldCheck/>Public reporting only. Review before changing policy.</div></>}</>}</main>
 {toast&&<div className="toast" role="status"><Check/>{toast}</div>}
 {canReview&&mail&&<Drawer title="Email IOCs" onClose={()=>setMail(null)}><EmailList report={mail} from={data.iocSender}/></Drawer>}
 {active&&<Detail canReview={canReview} item={active} update={update} error={error} close={()=>select('')}/>}
 {change&&<Drawer title="Change password" small onClose={()=>show(false)}><form className="reader" onSubmit={async e=>{e.preventDefault();try{const form=Object.fromEntries(new FormData(e.currentTarget));if(form.password!==form.confirm)throw Error('Passwords do not match.');await api('account',{action:'change',...form});show(false);err('');say('Password changed')}catch(e){err(message(e))}}}><NewPassword current/><ErrorBox text={error}/><button className="primary big">Update password</button></form></Drawer>}
 </div>
}
