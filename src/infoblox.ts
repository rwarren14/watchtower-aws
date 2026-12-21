import { createHash } from 'node:crypto'
import type { InfobloxEvidence, InfobloxRow, SourceHealth } from '../web/model.ts'
import { pruneSnapshots, stageSnapshot, type Snapshot } from './infoblox-store.ts'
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
  let n = 0
  for (const record of records(text.replace(/^\ufeff/, ''))) {
    if (++n === 1) {
      if (columns.some((c,i) => c !== record[i])) throw Error('Invalid schema')
      continue
    }
    if (n > rowLimit + 1) throw new BudgetError()
    const [type, value, classification, detected] = record
    if (type !== 'domain' || (classification !== 'malicious' && classification !== 'suspicious')) continue
    const name = domain(value)
    if (!name || !/^\d{4}-\d\d-\d\d$/.test(detected) || detected > today) continue
    const date = Date.parse(detected)
    if (!Number.isFinite(date) || new Date(date).toISOString().slice(0,10) !== detected) continue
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
  return { rows, newest, id }
}

async function download(fetcher: typeof fetch, previous?: Snapshot) {
  const headers = new Headers({ 'User-Agent': 'Watchtower/1.2.0 (defensive threat research)' })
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

export async function collectInfoblox(previous: Snapshot | undefined, checked: number, fetcher: typeof fetch = fetch):
  Promise<{ snapshot?: Snapshot; health: SourceHealth }> {
  const base = { id:'infoblox', name:'Infoblox', attempted:checked }
  let failure: 'failed' | 'invalid' | 'incomplete' = 'failed'
  try {
    const file = await download(fetcher, previous)
    let snapshot = previous!
    if (file) {
      failure = 'invalid'
      const { rows, newest, id } = parseInfoblox(new TextDecoder('utf-8', { fatal:true }).decode(file.data), checked)
      failure = 'incomplete'
      if (id !== previous?.id) await stageSnapshot(id, rows, checked)
      snapshot = { id, count:rows.length, newest, ...(file.etag ? { etag:file.etag } : {}) }
    }
    // Maintenance errors must not discard a validated import. Retry on the next poll.
    await pruneSnapshots(checked).catch(() => console.warn('Infoblox cleanup deferred'))
    const stale = checked - Date.parse(snapshot.newest) > 180 * day
    const health: SourceHealth = { ...base, success:checked, newest:snapshot.newest, count:snapshot.count,
      state:stale ? 'stale' : previous?.id === snapshot.id ? 'unchanged' : 'ok',
      ...(stale ? { reason:'No publisher detection in the last 180 days.' } : {}) }
    return { snapshot, health }
  } catch (e) {
    const state = e instanceof BudgetError ? 'incomplete' : failure
    const reason = e instanceof BudgetError ? 'Dataset exceeds import limits.' :
      state === 'incomplete' ? 'Snapshot staging interrupted.' :
      state === 'invalid' ? 'Invalid domain dataset.' : 'Source unavailable.'
    return { snapshot:previous, health:{ ...base, state, count:previous?.count ?? 0, newest:previous?.newest, reason } }
  }
}
