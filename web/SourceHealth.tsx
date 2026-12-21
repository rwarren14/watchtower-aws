import {useEffect, useState} from 'react'
import {ChevronLeft, ChevronRight, ExternalLink} from 'lucide-react'
import {infobloxDataset, infobloxLicense, type Feed, type InfobloxRow, type Run, type SourceHealth as Source} from './model'
import './source-health.css'

const labels = {
  ok:'Healthy', unchanged:'Unchanged', stale:'Stale', failed:'Unavailable',
  incomplete:'Incomplete', invalid:'Invalid format', unknown:'Unknown'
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
        const res = await fetch('/api/feed?'+params, {cache:'no-store', signal:controller.signal})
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
