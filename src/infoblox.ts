// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto'
import type { InfobloxEvidence, InfobloxRow, SourceHealth } from '../web/model.ts'
import { inspect, emptyPolicy, pausedSource, type Policy } from './feed-policy.ts'
import { get } from './store.ts'
import { retainedSnapshot, pruneSnapshots, stageSnapshot, type Snapshot } from './infoblox-store.ts'
export { getMatches, reviewPage, type Snapshot } from './infoblox-store.ts'

const source = 'https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/combined.csv'
const byteLimit = 6_000_000
const rowLimit = 80_000
const day = 86_400_000
const columns = ['type', 'indicator', 'classification', 'detected_date']
class BudgetError extends Error {}

// Linear scan, including quoted commas, escaped quotes and embedded line breaks.
// Only strictly four-column records are valid, even for excluded indicator types.
function* records(text: string) {
  let i = 0
  while (i < text.length) {
    const row: string[] = []
    for (;;) {
      if (row.length === 4) throw Error('Unexpected column')
      let value = ''
      if (text[i] === '"') {
        i++
        for (;;) {
          if (i >= text.length) throw Error('Unclosed quote')
          if (text[i] === '"') {
            i++
            if (text[i] !== '"') break
          }
          value += text[i++]
          if (value.length > 8192) throw new BudgetError()
        }
      } else {
        const start = i
        while (i < text.length && !',\r\n'.includes(text[i])) {
          if (text[i] === '"') throw Error('Invalid quote')
          if (++i - start > 8192) throw new BudgetError()
        }
        value = text.slice(start, i)
      }
      row.push(value)
      if (text[i] !== ',') break
      i++
    }
    if (text[i] === '\r') i++
    if (text[i] === '\n') i++
    else if (i < text.length) throw Error('Invalid CSV record')
    if (row.length !== 4) throw Error('Missing column')
    yield row
  }
}

function domain(value: string) {
  const host = value.trim().replace(/\.$/, '')
  if (host.length > 253 || !/^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/.test(host)) return
  return host.toLowerCase()
}

export function parseInfoblox(text: string, checked: number) {
  const hosts = new Map<string, Map<string, InfobloxEvidence>>()
  const today = new Date(checked).toISOString().slice(0, 10)
  let newest = ''
  let n = 0, attempts = 0, accepted = 0
  for (const record of records(text.replace(/^\ufeff/, ''))) {
    if (++n === 1) {
      if (columns.some((c,i) => c !== record[i])) throw Error('Invalid schema')
      continue
    }
    if (n > rowLimit + 1) throw new BudgetError()
    const [type, value, classification, detected] = record
    if (type !== 'domain') continue
    attempts++
    if ((classification !== 'malicious' && classification !== 'suspicious')) continue
    const name = domain(value)
    if (!name || !/^\d{4}-\d\d-\d\d$/.test(detected) || detected > today) continue
    const date = Date.parse(detected)
    if (!Number.isFinite(date) || new Date(date).toISOString().slice(0,10) !== detected) continue
    accepted++
    const observations = hosts.get(name) ?? new Map<string, InfobloxEvidence>()
    observations.set(detected + classification, { classification, detected })
    if (observations.size > 32) throw new BudgetError()
    hosts.set(name, observations)
    if (detected > newest) newest = detected
  }
  if (!hosts.size) throw Error('Empty domain dataset')
  const rows: InfobloxRow[] = [...hosts.keys()].sort().map(name => {
    const observations = hosts.get(name)!
    return { name, evidence: [...observations.keys()].sort().reverse().map(k => observations.get(k)!) }
  })
  const id = createHash('sha256').update(JSON.stringify(rows)).digest('hex')
  return { rows, newest, id, attempts, rejected:attempts-accepted }
}

async function download(fetcher: typeof fetch, previous?: Snapshot) {
  const headers = new Headers({ 'User-Agent': 'Watchtower/1.3.0 (defensive threat research)' })
  if (previous?.etag) headers.set('If-None-Match', previous.etag)
  const response = await fetcher(source, { headers, credentials:'omit', redirect:'error', signal:AbortSignal.timeout(10_000) })
  if (!response.redirected && response.status === 304 && previous?.etag) return
  if (response.status !== 200 || !response.body || response.redirected) {
    await response.body?.cancel()
    throw Error('Unavailable')
  }
  if (Number(response.headers.get('content-length')) > byteLimit) {
    await response.body.cancel()
    throw new BudgetError()
  }
  const chunks: Uint8Array[] = []
  let bytes = 0
  const reader = response.body.getReader()
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    if ((bytes += value.byteLength) > byteLimit || chunks.length >= 8192) {
      await reader.cancel()
      throw new BudgetError()
    }
    chunks.push(value)
  }
  const tag = response.headers.get('etag')
  return { data:Buffer.concat(chunks, bytes), etag:tag && /^(?:W\/)?"[!#-~]{1,192}"$/.test(tag) ? tag : undefined }
}

export async function collectInfoblox(previous: Snapshot | undefined, checked: number, fetcher: typeof fetch = fetch,
  policy:Policy=emptyPolicy(), prior?:SourceHealth):
  Promise<{ snapshot?: Snapshot; health: SourceHealth }> {
  const base = { id:'infoblox', name:'Infoblox', attempted:checked }
  if (policy.paused.infoblox) return {snapshot:previous,health:pausedSource('infoblox','Infoblox',checked,prior)}
  let failure: 'failed' | 'invalid' | 'incomplete' = 'failed'
  try {
    if (policy.restore) {
      const snapshot = previous?.id===policy.restore ? previous : await retainedSnapshot(policy.restore)
      return {snapshot,health:{...base,state:'paused',digest:snapshot.id,count:snapshot.count,
        newest:snapshot.newest,success:prior?.success,reason:'Using pinned verified snapshot. Resume live collection to replace it.'}}
    }
    const file = await download(fetcher, previous)
    let snapshot = previous!
    if (file) {
      failure = 'invalid'
      const { rows, newest, id, attempts, rejected } = parseInfoblox(new TextDecoder('utf-8', { fatal:true }).decode(file.data), checked)
      const fraction = rows.filter(r=>r.evidence[0].classification==='malicious').length/rows.length
      const shift = previous?.fraction!=null && previous.count>=20 ? Math.abs(fraction-previous.fraction) : 0
      // Sample deterministic identities across the sorted list, compare with the
      // full next set to distinguish a wholesale swap from count-preserving churn.
      const sample = rows.filter((_,i)=>i % Math.ceil(rows.length/128)===0)
        .map(r=>r.name+'|'+r.evidence[0].classification)
      let changed = 0
      failure = 'incomplete'
      if (previous && previous.count>=20 && previous.id!==id) {
        const before:string[]|undefined = (await get('B','m#'+previous.id))?.sample
        if (before?.length) {
          const keys = new Set(rows.map(r=>r.name+'|'+r.evidence[0].classification))
          changed = before.filter(key=>!keys.has(key)).length/before.length
        }
      }
      const accepted = previous ? { ...base,state:'ok' as const,digest:previous.id,count:previous.count,
        newest:previous.newest,success:prior?.success??previous.verified??previous.collected,candidate:prior?.candidate } : prior
      const health = inspect({...base,state:'ok',count:rows.length,digest:id,newest},accepted,policy,
        {shift,changed,attempts,rejected})
      if (health.state==='quarantined') return {snapshot:previous,health}
      snapshot = { id, count:rows.length, newest,fraction,verified:checked,
        collected:previous?.id===id ? previous.collected??checked : checked,
        ...(file.etag ? { etag:file.etag } : {}) }
      if (id !== previous?.id) await stageSnapshot(id, rows, checked, undefined, snapshot,sample)
    }
    // Maintenance errors must not discard a validated import. Retry on the next poll.
    await pruneSnapshots(checked).catch(() => console.warn('Infoblox cleanup deferred'))
    snapshot = {...snapshot, verified:checked}
    const stale = checked - Date.parse(snapshot.newest) > 180 * day
    const health: SourceHealth = { ...base, digest:snapshot.id, success:checked, newest:snapshot.newest, count:snapshot.count,
      state:stale ? 'stale' : previous?.id === snapshot.id ? 'unchanged' : 'ok',
      ...(stale ? { reason:'No publisher detection in the last 180 days.' } : {}) }
    return { snapshot, health }
  } catch (e) {
    const state = e instanceof BudgetError ? 'incomplete' : failure
    const reason = e instanceof BudgetError ? 'Dataset exceeds import limits.' :
      state === 'incomplete' ? 'Snapshot staging interrupted.' :
      state === 'invalid' ? 'Invalid domain dataset.' : 'Source unavailable.'
    return { snapshot:previous, health:{ ...base, state, digest:previous?.id, count:previous?.count ?? 0, newest:previous?.newest, reason } }
  }
}
