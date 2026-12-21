// SPDX-License-Identifier: Apache-2.0
import {useEffect, useState} from 'react'
import {ChevronLeft, ChevronRight, ExternalLink} from 'lucide-react'
import {infobloxDataset, infobloxLicense, type Feed, type InfobloxRow, type Run, type SourceHealth as Source} from './model'
import './source-health.css'

const labels = {
  ok:'Healthy', unchanged:'Unchanged', stale:'Stale', failed:'Unavailable',
  incomplete:'Incomplete', invalid:'Invalid format', unknown:'Unknown', paused:'Paused',quarantined:'Quarantined'
}
const clock = new Intl.DateTimeFormat('en-US',{
  month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZone:'America/New_York',timeZoneName:'short'
})
const stamp = (t?:number) => t == null ? 'Unknown' : clock.format(t)

function SourceList({sources}:{sources:Source[]}) {
  return <ul className="source-list">
    {sources.map(s=><li key={s.id}>
      <div className="source-name">
        <strong>{s.name}</strong>
        <span className={'read-state '+s.state}>{labels[s.state]}</span>
        {s.endpoint && <small>{s.endpoint}</small>}
      </div>
      <dl>
        <div><dt>Last attempt</dt><dd>{stamp(s.attempted)}</dd></div>
        <div><dt>Last success</dt><dd>{stamp(s.success)}</dd></div>
        <div><dt>Newest item</dt><dd>{s.newest?.slice(0,10) || 'Unknown'}</dd></div>
        <div><dt>Records</dt><dd>{s.count.toLocaleString('en-US')}</dd></div>
      </dl>
      {s.reason && <span className="read-issue">{s.reason}</span>}
    </li>)}
  </ul>
}

export function RunHealth({run}:{run:Run}) {
  if (!run.sources?.length) return <small>Source health unknown for this check</small>
  return <details className="run-sources">
    <summary>Source details ({run.sources.length})</summary>
    <SourceList sources={run.sources}/>
  </details>
}

function Review({snapshot}:{snapshot:NonNullable<Feed['snapshot']>}) {
  const [offset, jump] = useState(0)
  const [rows, show] = useState<InfobloxRow[]>()
  const [error, fail] = useState('')
  const [attempt, retry] = useState(0)
  useEffect(()=>{
    const controller = new AbortController()
    const params = new URLSearchParams({snapshot:snapshot.id, offset:String(offset)})
    void (async()=>{
      try {
        const res = await fetch('/api/feed?'+params, {cache:'no-store', headers:{'X-Watch-Api':'1'}, signal:controller.signal})
        if (res.status===401) {location.reload();return}
        if (!res.ok) throw Error(res.status===409 ? 'The dataset changed. Sync to refresh.' : 'Could not load this page.')
        const result = await res.json()
        if (!controller.signal.aborted) show(result.rows)
      } catch (e) {
        if (!controller.signal.aborted) fail(e instanceof Error ? e.message : 'Could not load this page.')
      }
    })()
    return ()=>controller.abort()
  },[snapshot.id,offset,attempt])
  function change(start:number) {
    show(undefined)
    jump(start)
  }
  return <div className="source-review">
    <p>These classifications describe publisher observations. They do not establish a role or current control. Only domains with separate qualifying evidence appear in the inbox or host exports.</p>
    <div className="source-pager">
      <button className="secondary" disabled={!rows || !offset} onClick={()=>change(offset-25)}><ChevronLeft/>Previous</button>
      <span role="status">{rows ? (offset+1)+'–'+(offset+rows.length)+' of '+snapshot.count.toLocaleString('en-US') : error || 'Loading…'}</span>
      <button className="secondary" disabled={!rows || offset+25>=snapshot.count} onClick={()=>change(offset+25)}>Next<ChevronRight/></button>
    </div>
    {error && <button className="link" onClick={()=>{fail('');retry(attempt+1)}}>Try again</button>}
    <ul>{rows?.map(row=><li key={row.name}>
      <code>{row.name}</code>
      <div>{row.evidence.map(e=><span key={e.detected+e.classification}>{e.classification} · detected {e.detected}</span>)}</div>
    </li>)}</ul>
  </div>
}

export function SourceHealth({data}:{data:Feed}) {
  const [open,toggle] = useState(false)
  const sources = data.runs[0]?.sources ?? []
  const healthy = sources.filter(s=>s.state==='ok'||s.state==='unchanged').length
  return <section className="panel coverage" aria-label="Source health">
    <div className="coverage-title">
      <h2>Source health</h2>
      {sources.length>0 && <strong>{healthy} of {sources.length} current</strong>}
    </div>
    {sources.length ? <SourceList sources={sources}/> :
      <p>{data.runs.length ? 'Source health is unknown for this check.' : 'Source status will appear after the first check.'}</p>}
    {data.role==='admin' && <FeedControls/>}
    {data.snapshot && <div className="dataset">
      <div><a href={infobloxDataset} target="_blank" rel="noopener noreferrer">Infoblox Threat Intel <ExternalLink size={15}/></a>
        {' · '}<a href={infobloxLicense} target="_blank" rel="noopener noreferrer">CC BY 4.0</a>
        <small>Watchtower selected, normalized, grouped and defanged these domains.</small>
      </div>
      {data.role!=='viewer' && <button className="secondary" aria-expanded={open} onClick={()=>toggle(!open)}>
        {open?'Close domain review':'Review Infoblox domains'}
      </button>}
    </div>}
    {open && data.snapshot && data.role!=='viewer' && <Review key={data.snapshot.id} snapshot={data.snapshot}/>}
  </section>
}

type Settings = {
  sources: {id:string;name:string;paused:boolean;count?:number;reason?:string;candidate?:Source['candidate']}[]
  rev:string|null;restore?:string;retained:{id:string;count:number;at:number}[]
}

function FeedControls() {
  const [settings,set] = useState<Settings>()
  const [busy,wait] = useState(false)
  const [error,fail] = useState('')
  const [ticket,identify] = useState('')
  const [target,select] = useState('')
  const [domain,host] = useState('')
  const [action,decide] = useState('disputed')
  const [restore,pick] = useState('')
  async function request(command?:Record<string,string>) {
    if (busy) return
    if (command && !/^[A-Za-z0-9_-]{8,64}$/.test(ticket)) {
      fail('Enter a change reference of 8–64 letters, digits, underscores or hyphens.')
      return
    }
    if (command && !window.confirm('Confirm '+command.action+' for '+(command.source||[command.finding,command.domain].filter(Boolean).join(' · ')||'this snapshot')+'?')) return
    wait(true)
    fail('')
    try {
      const res=await fetch('/api/feed-admin',{cache:'no-store',headers:{'X-Watch-Api':'1'},...(command?{
        method:'POST',headers:{'Content-Type':'application/json','X-Watch':'browser','X-Watch-Api':'1'},
        body:JSON.stringify({...command,rev:settings?.rev,reason:ticket})
      }:{})})
      const body=await res.json()
      if (!res.ok) throw Error(body.error||'Sign in again to administer sources.')
      if (command) {location.reload();return}
      set(body)
    } catch (e) {fail(e instanceof Error?e.message:'Unable to reach Watchtower.')}
    finally {wait(false)}
  }
  return <details className="feed-controls" onToggle={event=>{
    if(event.currentTarget.open && !settings) void request()
  }}>
    <summary>Manage source integrity</summary>
    <small>Every decision is audited. Source changes take effect on the next collection. Evidence withdrawals apply immediately.</small>
    <p role="alert">{error}</p>
    {!settings && !busy && <button className="link" onClick={()=>request()}>Reload</button>}
    {settings && <fieldset disabled={busy}>
      <label>Change reference
        <input placeholder="Ticket ID only" value={ticket} autoComplete="off" maxLength={64} onChange={e=>identify(e.target.value)}/>
      </label>
      {settings.sources.map(s=>{
        const hold=s.id==='infoblox' && settings.restore
        return <div className="feed-action" key={s.id}>
          <strong>{s.name}</strong>
          <button className="secondary" onClick={()=>request({action:s.paused||hold?'resume':'pause',source:s.id})}>
            {s.paused||hold?'Resume live collection':'Pause'} {s.name}
          </button>
          {s.candidate && <div>
            <p>{s.reason}. {s.count??0} accepted → {s.candidate.count} proposed. Newest {s.candidate.newest}. {s.candidate.rejected??0} invalid. Fingerprint <code>{s.candidate.digest.slice(0,16)}</code></p>
            <button className="secondary" onClick={()=>request({action:'approve',source:s.id,digest:s.candidate!.digest})}>Approve {s.name}</button>
            <button className="secondary" onClick={()=>request({action:'reject',source:s.id,digest:s.candidate!.digest})}>Reject {s.name}</button>
          </div>}
        </div>
      })}
      {!!settings.retained.length && <div className="feed-action">
        <label>Verified Infoblox snapshot
          <select value={restore} onChange={e=>pick(e.target.value)}>
            <option value="">Choose a version</option>
            {settings.retained.map(r=><option key={r.id} value={r.id}>{stamp(r.at)} · {r.count} · {r.id.slice(0,8)}</option>)}
          </select>
        </label>
        <button disabled={!restore} className="secondary" onClick={()=>request({action:'restore',digest:restore})}>Restore and pin</button>
      </div>}
      <div className="feed-action">
        <label>Evidence action
          <select value={action} onChange={e=>{decide(e.target.value);select('');host('')}}>
            <option value="disputed">Dispute report</option>
            <option value="archived">Archive report</option>
            <option value="clear">Clear dispute or archive</option>
            <option value="reviewed">Allow stale report for 24 hours</option>
            <option value="retracted">Permanently retract report</option>
            <option value="withdraw-indicator">Withdraw one domain from this report permanently</option>
            <option value="withdraw-observation">Withdraw Infoblox evidence for domain permanently</option>
          </select>
        </label>
        <label>{action==='withdraw-observation'?'Defanged domain':'Report ID'}
          <input value={target} maxLength={510} onChange={e=>select(e.target.value)}/>
        </label>
        {action==='withdraw-indicator' && <label>Defanged domain
          <input value={domain} maxLength={510} onChange={e=>host(e.target.value)}/>
        </label>}
        <button className="secondary" disabled={!target||(action==='withdraw-indicator'&&!domain)}
          onClick={()=>request(action==='withdraw-observation'?{action,domain:target}:
            action==='withdraw-indicator'?{action,domain,finding:target}:{action,finding:target})}>Apply decision</button>
      </div>
    </fieldset>}
  </details>
}
