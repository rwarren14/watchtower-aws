import { createHash, randomUUID } from 'node:crypto'
import { SNSClient, PublishCommand } from '@aws-sdk/client-sns'
import { collect, type Checkpoints, type Report } from './collector.ts'
import { check, get, list, put, remove, write, type Row } from './store.ts'
import type { Entry, Finding, Run, SourceHealth } from '../web/model.ts'

const hour = 3600_000
type Notice = { id: string, count: number, outage: boolean, lost?: string[], recovered?: string[] }
type Completion = { state: Row, run: Run, notice: Notice }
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
  const down = (s: SourceHealth) => ['failed', 'invalid', 'stale', 'incomplete'].includes(s.state)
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
    id: 'scan-' + slot.slice(0, 13).replaceAll('-', '') + 'Z', checked,
    outcome: report.partial ? 'Partial' : previous ? 'Complete' : 'Baseline',
    catalog: retained ? previous!.catalog : report.catalog,
    total: retained ? previous!.total : report.total, count, leads: report.leads,
    sources: report.sources?.map(({digest, ...status}) => status),
    detail: [report.detail, retained ? 'Showing the last verified KEV catalog.' : ''].filter(Boolean).join(' ')
  }
  const state: Row = { pk: 'M', sk: 'state', rev: randomUUID(), slot, partial: report.partial,
    started: previous?.started ?? checked, lastComplete: report.partial ? previous?.lastComplete ?? null : checked,
    catalog: run.catalog, total: run.total, sources: report.sources, infoblox: report.infoblox ?? previous?.infoblox }
  const { lost, recovered } = transitions(previous, report.sources)
  const outage = lost.length > 0 || (report.partial && !previous?.partial)
  const notice: Notice = { id: run.id, count: previous ? count : 0, outage }
  if (lost.length) notice.lost = lost
  if (recovered.length) notice.recovered = recovered
  return { state, run, notice }
}

function finish({state, run, notice}: Completion, previous?: Row) {
  const ops = [put(state, previous?.rev ?? null), put({pk:'H', sk:state.slot, rev:randomUUID(), run}, null)]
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
  const pages = batches(entries, 330_000).map((items, index) => ({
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
  const slot = new Date(Math.floor(scheduled / hour) * hour).toISOString()
  let result: Run | undefined
  let conflicts = 0
  let report: Report | undefined
  let readRevision: string | undefined
  let old: Map<string, Row> | undefined
  for (;;) {
    if (conflicts >= 4) throw Error('Could not record monitoring run after concurrent updates.')
    const previous = await get('M', 'state')
    if (previous && previous.slot >= slot) break
    const pending: Pending | undefined = previous?.pending
    if (pending && previous) {
      const row = await get('M', pending.prefix + pending.cursor)
      if (!row) {
        if ((await get('M','state'))?.rev !== previous.rev) { old = undefined; continue }
        throw Error('Missing staged changes.')
      }
      old ??= new Map((await list('A')).map(r => [r.sk, r]))
      const last = pending.cursor + 1 === pending.pages
      const progress = last ? finish(pending, previous) :
        [put({ ...previous, rev: randomUUID(), pending: { ...pending, cursor: pending.cursor + 1 } }, previous.rev)]
      if (await commit([...mutations(row.items, old), remove('M', row.sk, row.rev), ...progress])) {
        conflicts = 0
        if (!last) continue
        if (slot === pending.state.slot) result = pending.run
      } else conflicts++
      old = undefined
      report = undefined
      continue
    }
    if (!report || readRevision !== previous?.rev) {
      readRevision = previous?.rev
      if (previous) await cleanStaging(previous)
      report = await read((previous?.lastComplete ?? previous?.started ?? checked) - 48 * hour,
        { checked, catalog: previous?.catalog, sources: previous?.sources, infoblox: previous?.infoblox })
    }
    old = new Map((await list('A')).map(r => [r.sk, r]))
    const entries: Entry[] = []
    for (const f of new Map(report.findings.map(item => [item.id, canonical(item)])).values()) {
      const revision = createHash('sha256').update(JSON.stringify(f)).digest('hex')
      if (old.get(f.id)?.entry.revision === revision) continue
      entries.push({ ...f, revision, status:'New', saved:false, updated:checked, baseline: !previous })
    }
    const done = completion(slot, checked, previous, report, entries.length)
    const large = batches(entries, 2_700_000).length > 1
    const ops = large ? await stage(entries, done, previous, commit) :
      [...mutations(entries, old), ...finish(done, previous)]
    if (await commit(ops)) {
      if (large) { conflicts = 0; continue }
      result = done.run
      break
    }
    old = undefined
    conflicts++
  }
  await flush(publish)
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

// EventBridge invokes this Lambda directly. Neither a URL nor report content
// from the event is passed to the collector or to subscribers.
export async function handler(event: { time?: string } = {}) {
  const scheduled = event.time ? Date.parse(event.time) : Date.now()
  const run = await monitor({ scheduled, publish })
  return run ? { id: run.id, outcome: run.outcome, count: run.count } : { duplicate: true }
}
