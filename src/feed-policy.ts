// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto'
import type { Entry, InfobloxRow, Lifecycle, Run, SourceHealth } from '../web/model.ts'
import { get } from './store.ts'

export const day = 86400000
export const sources = ['kev','microsoft','google','huntress','talos','unit42','cloudflare','certcc','infoblox'] as const
export type Source = typeof sources[number]
export type Decision = { approved:boolean; digest:string; base?:string; expires:number }
export type Policy = {
  rev:string|null
  paused:Partial<Record<Source,boolean>>
  decisions:Partial<Record<Source,Decision>>
  restore?:string
  states:Record<string,{state:Lifecycle|'reviewed'; revision:string; changed:number}>
}

export function positiveInt(key:string, fallback:number, max=3650) {
  const n = Number(process.env[key])
  return Number.isInteger(n) && n>0 && n<=max ? n : fallback
}
export const emptyPolicy = ():Policy => ({rev:null, paused:{}, decisions:{}, states:{}})
export async function feedPolicy():Promise<Policy> {
  const row = await get('F','policy')
  return row ? { ...row.policy,rev:row.rev } : emptyPolicy()
}

export function pausedSource(id:string,name:string,attempted:number,prior?:SourceHealth):SourceHealth {
  return { ...prior, id,name,attempted,count:prior?.count ?? 0,state:'paused',reason:'Collection suspended by an operator.' }
}

// Only valid inputs reach this function. An approval is bound to the exact
// candidate and previous accepted digest, and can never waive schema validation.
export function inspect(candidate:SourceHealth, prior:SourceHealth|undefined, policy:Policy,
  stats:{rejected?:number; attempts?:number; shift?:number; changed?:number}={}):SourceHealth {
  const {attempted,id,name,count,digest,newest} = candidate
  if (!digest) throw Error('Validated candidate requires a digest')
  const limit = positiveInt('FEED_CHANGE_PERCENT',50,100) / 100
  const selected = policy.decisions[id as Source]
  const decision = selected?.digest===digest && selected.base===prior?.digest && selected.expires>attempted ? selected : undefined
  if (decision?.approved) return candidate
  const priorCount = prior?.count ?? 0
  const anomaly = decision ? 'Rejected by an operator' :
    !prior?.success && process.env.FEED_REVIEW_BASELINE==='true' ? 'Initial baseline needs approval' :
    (stats.attempts??0)>=20 && (stats.rejected??0)/(stats.attempts||1)>=limit ? 'Excessive invalid records' :
    prior?.newest && newest && newest < prior.newest ? 'Newest timestamp regressed' :
    priorCount>=20 && Math.abs(priorCount-count)/priorCount>=limit ? 'Abnormal record count change' :
    (stats.shift??0)>=limit ? 'Classification distribution changed' :
    (stats.changed??0)>=limit ? 'Most sampled records disappeared or changed classification' :
    undefined
  if (!anomaly) return candidate
  return {id,name,attempted,state:'quarantined',reason:anomaly,count:priorCount,
    newest:prior?.newest,success:prior?.success,digest:prior?.digest,
    candidate:{digest,count,newest,rejected:stats.rejected,
      detected:prior?.candidate?.digest===digest && attempted-prior.candidate.detected<positiveInt('QUARANTINE_DAYS',30)*day
        ? prior.candidate.detected : attempted}}
}

// Advancing past an individual review deadline also invalidates outstanding
// export seals, even when the shared policy row itself has not changed.
export function reviewEpoch(policy:Policy, now=Date.now()) {
  return Object.values(policy.states).filter(d=>d.state==='reviewed' && d.changed<=now-day).length
}

const known = (id:string) => sources.some(valid=>valid===id)
export function allowed(sourceId:string,personal:boolean):boolean {
  if (!personal || !process.env.RESTRICTED_FEEDS) return true
  const restricted = process.env.RESTRICTED_FEEDS.split(',').map(i=>i.trim())
  return known(sourceId) && restricted.every(known) && !restricted.includes(sourceId)
}
export function visibleRuns(runs:Run[],personal:boolean):Run[] {
  const restricted=personal && !!process.env.RESTRICTED_FEEDS
  return runs.map(run=>{
    // Explicit allowlists also handle pre-1.3 runs with unstructured summaries
    // and unattributed leads. Do not spread a historical record into a response.
    const sourceRows=run.sources?.filter(s=>allowed(s.id,personal)).map(
      ({id,name,state,attempted,success,newest,count,reason,endpoint})=>
        ({id,name,state,attempted,success,newest,count,reason,endpoint}))
    const leads=run.leads?.filter(l=>allowed(l.sourceId??'legacy',personal))
      .map(({sourceId,url,title,published})=>({sourceId,url,title,published}))
    const kev=allowed('kev',personal)
    return {id:run.id,checked:run.checked,outcome:run.outcome,
      catalog:kev?run.catalog:'Restricted',total:kev?run.total:0,
      count:restricted ? 0 : run.count,detail:restricted?'Only permitted sources are shown.':run.detail,
      sources:sourceRows,leads}
  })
}
export function domainKey(name:string) {
  return 'domain-' + createHash('sha256').update(name.toLowerCase().replaceAll('[.]','.').replace(/\.$/,'')).digest('hex')
}
export function filterRows(rows:InfobloxRow[],policy:Policy) {
  return rows.filter(r=>!policy.states[domainKey(r.name)])
}

function classify(published:string, checked:number):Lifecycle {
  const age = (checked-Date.parse(published))/day
  return !Number.isFinite(age) || age< -1 ? 'disputed' : age>=365 ? 'expired' :
    age>=180 ? 'stale' : age>=90 ? 'aging' : 'active'
}
function actionable(status:Lifecycle) {
  return status==='active' || status==='aging'
}

// A withdrawn report cannot taint corroborating independent reports. Evidence
// removals survive re-import, domain reclassification and snapshot restoration.
export function evidenceView(entries:Entry[],policy:Policy,personal:boolean,exporting:boolean, checked=Date.now()):Entry[] {
  // Drop monitor-only notes before any response path, including legacy rows.
  // Work on copies so filtering never changes the stored review revision.
  return entries.flatMap(({gap: _privateNote, ...entry})=>{
    const source = entry.provenance?.sourceId ?? (entry.cve ? 'kev' : 'microsoft')
    if (!allowed(source,personal)) return []
    if (entry.indicators?.length) {
      entry.indicators = entry.indicators.map(i => ({
        ...i, evidence: i.evidence?.replace(/\b(?:PDNS|protective DNS) policy\b/gi, 'resolver policy')
      }))
    }
    if (!entry.indicators || !entry.published) {
      if (exporting || (personal && !!process.env.RESTRICTED_FEEDS) || Object.keys(policy.states).length) return []
      return [entry]
    }
    const override = policy.states[entry.id]
    const lifecycle = override && override.state!=='reviewed' ? override.state : classify(entry.published,checked)
    const reviewed = lifecycle==='stale' && override?.state==='reviewed' &&
      override.revision===entry.revision && override.changed>checked-day
    if (exporting && !actionable(lifecycle) && !reviewed) return []
    const eligible = entry.indicators.filter(i=>!policy.states[entry.id+'#'+domainKey(i.name)])
    if (entry.indicators.length && !eligible.length) {
      return exporting ? [] : [{...entry,indicators:[],lifecycle:'retracted' as const}]
    }
    const indicators = eligible.map(i=>{
      const evidence = allowed('infoblox',personal) && !policy.states[domainKey(i.name)]
        ? i.infoblox?.map(e=>({...e,lifecycle:classify(e.detected,checked)}))
          .filter(e=>!exporting || actionable(e.lifecycle))
        : undefined
      return {...i,infoblox:evidence?.length ? evidence : undefined}
    })
    return [{...entry, lifecycle, indicators}]
  })
}
