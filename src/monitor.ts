// SPDX-License-Identifier: Apache-2.0
import { createHash, randomUUID } from 'node:crypto'
import { SNSClient, PublishCommand } from '@aws-sdk/client-sns'
import { collect, type Checkpoints, type Report } from './collector.ts'
import { controls } from './controls.ts'
import { feedPolicy, positiveInt, day } from './feed-policy.ts'
import { batchGet, check, get, list, put, remove, write, type Row } from './store.ts'
import type { Entry, Finding, Run, SourceHealth } from '../web/model.ts'

const hour = 3600_000
type Notice = { id: string, count: number, outage: boolean, lost?: string[], recovered?: string[] }
type Completion = { state: Row, run: Run, notice: Notice, quarantined?:Row }
type Pending = Completion & { prefix: string, cursor: number, pages: number }
type Publish = (notice: Notice) => Promise<void>
type Options = {
  checked?: number
  scheduled?: number
  read?: (since: number, context: Checkpoints) => Promise<Report>
  commit?: typeof write
  publish: Publish
}

function canonical(f: Finding) {
  const hosts = new Map(f.indicators.map(({infoblox: _enrichment, ...i}) => {
    const name = i.name.toLowerCase().replaceAll('[.]', '.').replace(/\.$/, '')
    return [name, { ...i, name }] as const
  }))
  return { ...f, indicators: [...hosts.values()].sort((a, b) => a.name.localeCompare(b.name)) }
}

// Store the notice in the same transaction as its findings. A retry can deliver
// pending work without reimporting a report or losing an analyst's review.
// The topic is at-least-once. Subscribers can deduplicate by the stable run ID.
async function flush(publish: Publish) {
  const queue = await list('M', 12, false, ['notice#', 'notice#~'])
  for (const row of queue) {
    if (row.leaseUntil > Date.now()) continue
    const claim = { ...row, rev: randomUUID(), leaseUntil: Date.now() + 120_000 }
    if (!await write([put(claim, row.rev)])) continue
    try {
      await publish(row.notice)
    } catch (error) {
      await write([put({ ...row, rev: randomUUID(), leaseUntil: 0 }, claim.rev)])
      throw error
    }
    await write([remove('M', row.sk, claim.rev)])
  }
}

function transitions(previous: Row | undefined, sources: SourceHealth[] | undefined) {
  const down = (s: SourceHealth) => ['failed', 'invalid', 'stale', 'incomplete','paused','quarantined'].includes(s.state)
  const prior = new Map<string, SourceHealth>(previous?.sources?.map((s: SourceHealth) => [s.id, s]))
  const lost: string[] = [], recovered: string[] = []
  for (const source of sources ?? []) {
    const then = prior.get(source.id)
    if (down(source) && (!then || !down(then))) lost.push(source.name)
    else if (then && down(then) && ['ok', 'unchanged'].includes(source.state)) recovered.push(source.name)
  }
  return { lost, recovered }
}

function completion(slot: string, checked: number, previous: Row | undefined, report: Report, count: number): Completion {
  const retained = !report.total && previous?.total
  const run: Run = {
    id: 'scan-' + slot.slice(0, 13).replaceAll('-', '') + (slot.slice(14,16)==='00'?'':slot.slice(14,16)) + 'Z', checked,
    outcome: report.partial ? 'Partial' : previous ? 'Complete' : 'Baseline',
    catalog: retained ? previous!.catalog : report.catalog,
    total: retained ? previous!.total : report.total, count, leads: report.leads,
    sources: report.sources?.map(({digest, candidate, ...status}) => status),
    detail: [report.detail, retained ? 'Showing the last verified KEV catalog.' : ''].filter(Boolean).join(' ')
  }
  const state: Row = { pk: 'M', sk: 'state', rev: randomUUID(), slot, partial: report.partial,
    dataVersion:count || previous?.pending ? randomUUID() : previous?.dataVersion || previous?.rev || randomUUID(),
    started: previous?.started ?? checked, lastComplete: report.partial ? previous?.lastComplete ?? null : checked,
    catalog: run.catalog, total: run.total, sources: report.sources, infoblox: report.infoblox ?? previous?.infoblox }
  const { lost, recovered } = transitions(previous, report.sources)
  const outage = lost.length > 0 || (report.partial && !previous?.partial)
  const notice: Notice = { id: run.id, count: previous ? count : 0, outage }
  if (lost.length) notice.lost = lost
  if (recovered.length) notice.recovered = recovered
  // Store sanitized candidate deltas only. Never persist untrusted payloads.
  const changes = report.sources?.filter(s=>s.state==='quarantined' && s.candidate &&
    previous?.sources?.find((p:SourceHealth)=>s.id===p.id)?.candidate?.digest!==s.candidate.digest)
  const quarantined = changes?.length ? {
    pk:'M',sk:'quarantine#'+slot,rev:randomUUID(),
    ttl:Math.floor((checked+positiveInt('QUARANTINE_DAYS',30)*day)/1000),
    candidates:changes.map(s=>({source:s.id,reason:s.reason,previous:s.count,...s.candidate}))
  } : undefined
  return { state, run, notice, quarantined }
}

function finish({state, run, notice, quarantined}: Completion, previous?: Row) {
  const ops = [put(state, previous?.rev ?? null), put({pk:'H', sk:state.slot, rev:randomUUID(), run,
    ttl:Math.floor((run.checked+positiveInt('HISTORY_DAYS',90)*day)/1000)}, null)]
  if (quarantined) ops.push(put(quarantined,null))
  if (notice.count || notice.outage || notice.recovered?.length) {
    ops.push(put({ pk: 'M', sk: 'notice#' + state.slot, rev: randomUUID(), notice }, null))
  }
  return ops
}

function batches<T>(values: T[], maxBytes: number, maxItems = 95) {
  const groups: T[][] = []
  let bytes = 0
  for (const value of values) {
    const size = Buffer.byteLength(JSON.stringify(value)) + 1
    if (size > maxBytes) throw Error('Single source record exceeds storage budget.')
    if (!groups.length || groups.at(-1)!.length >= maxItems || bytes + size > maxBytes) {
      groups.push([])
      bytes = 0
    }
    groups.at(-1)!.push(value)
    bytes += size
  }
  return groups
}

// Stage only when one transaction cannot hold all changed findings. A competing
// run cannot attach its pages to this cursor. The state revision protects both
// the cursor and the final checkpoint. Each page is consumed exactly once.
async function stage(entries: Entry[], result: Completion, previous: Row | undefined, commit: typeof write) {
  const prefix = 'work#' + Date.now() + '#' + randomUUID() + '#'
  const groupsOfEntries = batches(entries, 330_000)
  // Final page needs room for cursor removal, up to four completion rows and two policy checks.
  const maxFinal = result.quarantined ? 93 : 94
  if (groupsOfEntries.at(-1)!.length>maxFinal)
    groupsOfEntries.push(groupsOfEntries.at(-1)!.splice(maxFinal))
  const pages = groupsOfEntries.map((items, index) => ({
    pk: 'M', sk: prefix + index, rev: randomUUID(), items
  }))
  const pending: Pending = { ...result, prefix, cursor: 0, pages: pages.length }
  const cursor = put({ ...previous, pk:'M', sk:'state', rev:randomUUID(), pending }, previous?.rev ?? null)
  // Reserve a slot and bytes for the cursor in the final transaction. A lost
  // acknowledgement can never leave a fully written batch without its cursor.
  const groups = batches(pages, 2_900_000 - Buffer.byteLength(JSON.stringify(cursor)), 94)
  const last = groups.pop()!
  for (const group of groups) {
    if (!await commit(group.map(p => put(p, null)))) throw Error('Could not stage changes.')
  }
  return [...last.map(p => put(p, null)), cursor]
}

// A timeout or competing writer before the cursor was attached can leave
// orphaned pages. Never expire active work, even after a prolonged outage.
async function cleanStaging(previous: Row) {
  const rows = await list('M', 8, false, ['work#', 'work#' + (Date.now() - 24 * hour)])
  if (rows.length) await write([check('M', 'state', previous.rev), ...rows.map(r => remove('M',r.sk,r.rev))])
}

function mutations(entries: Entry[], old: Map<string, Row>) {
  return entries.map(entry => {
    const prior = old.get(entry.id)
    return put({ pk: 'A', sk: entry.id, rev: randomUUID(),
      entry: { ...entry, saved: prior?.entry.saved ?? false } }, prior?.rev ?? null)
  })
}

export async function monitor({ checked = Date.now(), scheduled = checked,
  read = (since, context) => collect(since, fetch, context), publish, commit = write }: Options) {
  const interval = positiveInt('SCHEDULE_MINUTES',60,1440)*60_000
  const slot = new Date(Math.floor(scheduled / interval) * interval).toISOString()
  let result: Run | undefined
  let conflicts = 0
  let report: Report | undefined
  let readRevision: string | undefined
  let policyRevision: string | null | undefined
  const previousRows = async (entries:Finding[]) =>
    new Map((await batchGet('A',[...new Set(entries.map(item=>item.id))])).map(r=>[r.sk,r]))
  for (;;) {
    if (conflicts >= 4) throw Error('Could not record monitoring run after concurrent updates.')
    const [previous,policy,flags] = await Promise.all([get('M','state'),feedPolicy(),controls()])
    if (flags.collection || flags.readOnly) return
    const guard = [check('F','policy',policy.rev),check('L','controls',flags.rev)]
    if (previous && previous.slot >= slot) break
    const pending: Pending | undefined = previous?.pending
    if (pending && previous) {
      const row = await get('M', pending.prefix + pending.cursor)
      if (!row) {
        if ((await get('M','state'))?.rev !== previous.rev) continue
        throw Error('Missing staged changes.')
      }
      const old = await previousRows(row.items)
      const last = pending.cursor + 1 === pending.pages
      const progress = last ? finish(pending, previous) :
        [put({ ...previous, rev: randomUUID(), pending: { ...pending, cursor: pending.cursor + 1 } }, previous.rev)]
      if (await commit([...mutations(row.items, old), remove('M', row.sk, row.rev), ...progress,...guard])) {
        conflicts = 0
        if (!last) continue
        if (slot === pending.state.slot) result = pending.run
      } else conflicts++
      report = undefined
      continue
    }
    if (!report || readRevision !== previous?.rev || policyRevision!==policy.rev) {
      policyRevision = policy.rev
      readRevision = previous?.rev
      if (previous) await cleanStaging(previous)
      report = await read((previous?.lastComplete ?? previous?.started ?? checked) - 48 * hour,
        { checked, policy, catalog: previous?.catalog, sources: previous?.sources, infoblox: previous?.infoblox })
    }
    const old = await previousRows(report.findings)
    const entries: Entry[] = []
    for (const f of new Map(report.findings.map(item => [item.id, canonical(item)])).values()) {
      const revision = createHash('sha256').update(JSON.stringify(f)).digest('hex')
      if (old.get(f.id)?.entry.revision === revision) continue
      const sourceId = f.cve ? 'kev' : 'microsoft'
      const source = report.sources?.find(s=>s.id===sourceId)
      entries.push({ ...f, revision, status:'New', saved:false, updated:checked, baseline: !previous,
        provenance:{sourceId,reference:f.sources[0]?.url??'',publication:f.published,collected:checked,
          verified:checked,fingerprint:revision,parser:sourceId+'-1',snapshot:source?.digest??revision}
      })
    }
    const done = completion(slot, checked, previous, report, entries.length)
    const large = batches(entries, 2_700_000, done.quarantined ? 94 : 95).length > 1
    const ops = large ? await stage(entries, done, previous, commit) :
      [...mutations(entries, old), ...finish(done, previous)]
    if (await commit([...ops,...guard])) {
      if (large) { conflicts = 0; continue }
      result = done.run
      break
    }
    conflicts++
  }
  const final = await controls()
  if (!final.readOnly && !final.collection) await flush(publish)
  return result
}

const publish: Publish = async ({ id, count, outage, lost, recovered }) => {
  const client = new SNSClient({})
  await client.send(new PublishCommand({
    TopicArn: process.env.TOPIC_ARN,
    Subject: outage ? 'Watchtower coverage interruption' : recovered?.length ? 'Watchtower coverage recovery' : 'Watchtower findings updated',
    Message: [id, count ? 'New or changed findings for review — ' + count : '',
      lost?.length ? 'Coverage interrupted: ' + lost.join(', ') :
        outage ? 'Source coverage is incomplete. Review monitor history.' : '',
      recovered?.length ? 'Coverage restored: ' + recovered.join(', ') : '',
      process.env.APP_ORIGIN + '/'].filter(Boolean).join('\n')
  }))
}

// Log only bounded worker and fixed publisher dimensions, never event or feed data.
function emit(values:Record<string,number>,source?:string) {
  const dimensions = {Worker:'Monitor',...(source ? {Source:source}:{})}
  console.log(JSON.stringify({
    _aws:{Timestamp:Date.now(),CloudWatchMetrics:[{Namespace:'Watchtower',Dimensions:[Object.keys(dimensions)],
      Metrics:Object.keys(values).map(Name=>({Name,Unit:Name==='SnapshotAge'?'Seconds':'Count'}))}]},
    ...dimensions,...values
  }))
}

// Never read URLs or source content from the invocation event.
export async function handler(event: { time?: string } = {}) {
  try {
    const scheduled = event.time ? Date.parse(event.time) : Date.now()
    const run = await monitor({ scheduled, publish })
    if (!run) return {duplicate:true}
    emit({Completed:1,Partial:Number(run.outcome==='Partial'),Failed:0})
    for (const source of run.sources??[]) {
      emit({SourceHealthy:Number(['ok','unchanged'].includes(source.state))},source.id)
      if (source.id==='infoblox' && source.success)
        emit({SnapshotAge:Math.max(0,Math.floor((Date.now()-source.success)/1000))})
    }
    return { id: run.id, outcome: run.outcome, count: run.count }
  } catch {
    emit({Failed:1})
    throw Error('Monitoring failed. Inspect the worker and pending work.')
  }
}
