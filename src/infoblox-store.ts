// SPDX-License-Identifier: Apache-2.0
import { createHash, randomUUID } from 'node:crypto'
import { check, get, list, put, remove, write, type Row } from './store.ts'
import { day, feedPolicy, positiveInt } from './feed-policy.ts'
import { infobloxDataset, type InfobloxEvidence, type InfobloxRow } from '../web/model.ts'

export type Snapshot = { id: string; count: number; newest: string; etag?: string; collected?:number; verified?:number; fraction?:number }
const pageSize = 100
const markerKey = (id: string) => 'm#' + id
const indexKey = (id: string) => 'i#' + id
const pageKey = (id: string, page: number) => 'p#' + id + '#' + page

// The Bloom filter avoids fetching a whole range page for almost every miss.
// A positive result is only a hint. Always verify the exact host in the page.
function positions(name: string, bytes: number) {
  const digest = createHash('sha256').update(name).digest()
  return Array.from({length:6}, (_, i) => digest.readUInt32LE(i * 4) % (bytes * 8))
}

// A content-addressed snapshot is only exposed when the monitor commits its
// pointer in M/state. The marker advances in the same transaction as its pages.
// Re-reading the same file after an interruption resumes at the first missing page.
export async function stageSnapshot(id: string, rows: InfobloxRow[], checked: number, commit = write, snapshot?:Snapshot, sample?:string[]) {
  const sk = markerKey(id)
  const pages = Math.ceil(rows.length / pageSize)
  const ends = Array.from({ length: pages }, (_, n) => rows[Math.min((n + 1) * pageSize, rows.length) - 1].name)
  const bits = Buffer.alloc(Math.ceil(rows.length * 12 / 8))
  for (const {name} of rows) {
    for (const bit of positions(name, bits.length)) bits[bit >> 3] |= 1 << (bit % 8)
  }
  let marker = await get('B', sk)
  if (marker?.complete) {
    // Reuse a historical digest without attempting a duplicate immutable put.
    if (!await commit([put({...marker,rev:randomUUID(),touched:checked,snapshot,sample},marker.rev)]))
      throw Error('Concurrent snapshot update')
    return
  }
  for (;;) {
    const ops = []
    let next: number = marker?.next ?? 0
    let bytes = 0
    // Reserve room for the marker and the final page index. Even with all
    // 80,000 names, the index has at most 800 names (253 ASCII bytes each) plus a <=160 KB base64 filter.
    while (next < pages && ops.length < 93) {
      const body = rows.slice(next * pageSize, (next + 1) * pageSize)
      const row = { pk: 'B', sk: pageKey(id, next), rev: id, body }
      const size = Buffer.byteLength(JSON.stringify(row))
      if (size > 300_000) throw Error('Oversized page')
      if (bytes + size > 2_500_000) break
      bytes += size
      ops.push(put(row, null))
      next++
    }
    if (next === pages && !marker?.complete) {
      ops.push(put({ pk: 'B', sk: indexKey(id), rev: id, ends, mask:bits.toString('base64') }, null))
    }
    const updated: Row = { pk: 'B', sk, rev: randomUUID(), next, complete: next === pages, touched: checked, snapshot, sample }
    if (!await commit([...ops, put(updated, marker?.rev ?? null)])) throw Error('Snapshot staging interrupted')
    if (updated.complete) return
    marker = updated
  }
}

// Never put a TTL on a live snapshot. Clean up at most two obsolete or abandoned
// versions per poll. Check both the pointer and the marker revision on every
// deletion so a concurrent promotion or resumed import cancels cleanup.
export async function pruneSnapshots(checked: number) {
  const state = await get('M', 'state')
  if (!state || state.pending) return
  const markers = await list('B', Infinity, false, ['m#', 'm#~'])
  const policy = await feedPolicy()
  const obsolete = markers.filter(m => {
    if (m.pinned || m.sk === markerKey(state.infoblox?.id) || m.sk === markerKey(policy.restore || '')) return false
    const days = m.complete ? positiveInt('SNAPSHOT_DAYS',90) : 1
    return checked - m.touched >= days * day
  })
  for (let marker of obsolete.sort((a,b) => a.touched - b.touched).slice(0, 2)) {
    const id = marker.sk.slice(2)
    while (marker.next > 0) {
      const next = Math.max(0, marker.next - 92)
      const ops = [check('M', 'state', state.rev), check('F','policy',policy.rev)]
      if (marker.complete) ops.push(remove('B', indexKey(id), id))
      for (let n = next; n < marker.next; n++) ops.push(remove('B', pageKey(id, n), id))
      const updated: Row = { ...marker, rev: randomUUID(), complete: false, next }
      ops.push(next ? put(updated, marker.rev) : remove('B', marker.sk, marker.rev))
      if (!await write(ops)) break
      marker = updated
    }
  }
}

// Preflight restoration against immutable content. Ensure archived pages are
// intact and still accepted by the current parser before switching pointers.
export async function retainedSnapshot(id:string):Promise<Snapshot> {
  const marker = await get('B',markerKey(id))
  if (!marker?.complete || marker.snapshot?.id !== id || !await get('B',indexKey(id))) throw Error('Snapshot unavailable')
  const snapshot:Snapshot = marker.snapshot
  const rows:InfobloxRow[] = []
  for (let first=0; first<marker.next; first+=8) {
    const size = Math.min(8,marker.next-first)
    const batch = await Promise.all(Array.from({length:size},(_,i)=>loadPage(snapshot,first+i)))
    rows.push(...batch.flat().map(({name,evidence})=>({
      name,evidence:evidence.map(({classification,detected})=>({classification,detected}))
    })))
  }
  if (rows.length!==snapshot.count || createHash('sha256').update(JSON.stringify(rows)).digest('hex')!==id)
    throw Error('Snapshot damaged')
  return snapshot
}

async function loadPage(snapshot: Snapshot, n: number): Promise<InfobloxRow[]> {
  const row = await get('B', pageKey(snapshot.id, n))
  if (!row) throw Error('Snapshot page unavailable')
  return row.body
}

function withProvenance(snapshot:Snapshot,row:InfobloxRow):InfobloxRow {
  const collected = snapshot.collected
  if (!collected) return row // v1.2.0 snapshots have no trusted collection time.
  return {name:row.name,evidence:row.evidence.map(e=>({...e,provenance:{
    sourceId:'infoblox',reference:infobloxDataset,publication:e.detected,
    collected, verified:snapshot.verified??collected, parser:'infoblox-csv/1',
    snapshot:snapshot.id, fingerprint:createHash('sha256').update(JSON.stringify([row.name,e])).digest('hex')
  }}))}
}

export async function reviewPage(snapshot: Snapshot, offset: number): Promise<InfobloxRow[]> {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset >= snapshot.count) return []
  const n = Math.floor(offset / pageSize)
  const start = offset % pageSize
  const result = (await loadPage(snapshot, n)).slice(start, start + 25)
  if (result.length < 25 && offset + result.length < snapshot.count) {
    result.push(...(await loadPage(snapshot, n + 1)).slice(0, 25 - result.length))
  }
  return result.map(row=>withProvenance(snapshot,row))
}

// One small sorted index and only the pages containing possible exact matches.
// Never send the bulk file or index to the browser.
export async function getMatches(snapshot: Snapshot, names: string[]) {
  const result = new Map<string, InfobloxEvidence[]>()
  if (!names.length) return result
  const index = await get('B', indexKey(snapshot.id))
  if (!index) throw Error('Snapshot index unavailable')
  const ends: string[] = index.ends
  const bits = Buffer.from(index.mask, 'base64')
  const wanted = new Set(names.map(n => n.toLowerCase().replaceAll('[.]', '.').replace(/\.$/, '')))
  const pages = new Set<number>()
  let n = 0
  for (const name of [...wanted].sort()) {
    if (positions(name, bits.length).some(bit => !(bits[bit >> 3] & (1 << (bit % 8))))) continue
    while (n < ends.length && name > ends[n]) n++
    if (n < ends.length) pages.add(n)
  }
  const pending = [...pages]
  while (pending.length) {
    const batches = await Promise.all(pending.splice(0, 8).map(i => loadPage(snapshot, i)))
    for (const rows of batches) for (const row of rows) {
      if (wanted.has(row.name)) result.set(row.name, withProvenance(snapshot,row).evidence)
    }
  }
  return result
}
