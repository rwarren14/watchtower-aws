import { createHash, randomUUID } from 'node:crypto'
import { SNSClient, PublishCommand } from '@aws-sdk/client-sns'
import { collect } from './collector.ts'
import { get, list, put, remove, write, type Row } from './store.ts'
import type { Entry, Finding, Run } from '../web/model.ts'

const hour = 3600_000
type Notice = { id: string, count: number, outage: boolean }
type Publish = (notice: Notice) => Promise<void>
type Options = {
  checked?: number
  scheduled?: number
  read?: (since: number) => ReturnType<typeof collect>
  publish: Publish
}

function canonical(f: Finding) {
  const hosts = new Map(f.indicators.map(i => {
    const name = i.name.toLowerCase().replaceAll('[.]', '.').replace(/\.$/, '')
    return [name, { ...i, name }] as const
  }))
  return { ...f, indicators: [...hosts.values()].sort((a, b) => a.name.localeCompare(b.name)) }
}

// Store the notice in the same transaction as its findings. A retry can deliver
// pending work without reimporting a report or losing an analyst's review.
// The topic is at-least-once. Subscribers can deduplicate by the stable run ID.
async function flush(publish: Publish) {
  const queue = (await list('M')).filter(r => r.sk.startsWith('notice#')).slice(0, 12)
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

export async function monitor({ checked = Date.now(), scheduled = checked, read = collect, publish }: Options) {
  const slot = new Date(Math.floor(scheduled / hour) * hour).toISOString()
  let previous = await get('M', 'state')
  let result: Run | undefined
  if (!previous || previous.slot < slot) {
    const report = await read((previous?.lastComplete ?? previous?.started ?? checked) - 48 * hour)
    const findings = new Map(report.findings.map(f => [f.id, canonical(f)]))
    for (let attempt = 0; attempt < 4; attempt++) {
      if (attempt) previous = await get('M', 'state')
      if (previous && previous.slot >= slot) break
      const baseline = !previous
      const old = new Map((await list('A')).map(r => [r.sk, r]))
      const updates: ReturnType<typeof put>[] = []
      let bytes = 0
      let overflow = false
      for (const f of findings.values()) {
        const prior = old.get(f.id)
        const revision = createHash('sha256').update(JSON.stringify(f)).digest('hex')
        if (prior?.entry.revision === revision) continue
        const entry: Entry = { ...f, revision, status: 'New', saved: prior?.entry.saved ?? false,
          updated: checked, baseline }
        // Leave capacity for state, run history and the notification outbox.
        const size = Buffer.byteLength(JSON.stringify(entry))
        if (size > 330_000 || bytes + size > 3_000_000 || updates.length >= 95) {
          overflow = true
          continue
        }
        bytes += size
        updates.push(put({ pk: 'A', sk: f.id, rev: randomUUID(), entry }, prior?.rev ?? null))
      }

      const partial = report.partial || overflow
      const retained = !report.total && previous?.total
      const run: Run = {
        id: 'scan-' + slot.slice(0, 13).replaceAll('-', '') + 'Z', checked,
        outcome: partial ? 'Partial' : baseline ? 'Baseline' : 'Complete',
        catalog: retained ? previous!.catalog : report.catalog,
        total: retained ? previous!.total : report.total, count: updates.length,
        leads: report.leads,
        detail: [report.detail, retained ? 'Showing the last verified KEV catalog.' : '',
          overflow ? 'Batch limit reached. Remaining findings will be reconsidered on the next feed read.' : '']
          .filter(Boolean).join(' ')
      }
      const state: Row = { pk: 'M', sk: 'state', rev: randomUUID(), slot, partial,
        started: previous?.started ?? checked, lastComplete: partial ? previous?.lastComplete ?? null : checked,
        catalog: run.catalog, total: run.total }
      const notice: Notice = { id: run.id, count: baseline ? 0 : run.count, outage: partial && !previous?.partial }
      const ops = [
        ...updates, put(state, previous?.rev ?? null),
        put({ pk: 'H', sk: slot, rev: randomUUID(), run }, null)
      ]
      if (notice.count || notice.outage) {
        ops.push(put({ pk: 'M', sk: 'notice#' + slot, rev: randomUUID(), notice }, null))
      }
      if (await write(ops)) { result = run; break }
      if (attempt === 3) throw Error('Could not record monitoring run after concurrent updates.')
    }
  }
  await flush(publish)
  return result
}

const publish: Publish = async ({ id, count, outage }) => {
  const client = new SNSClient({})
  await client.send(new PublishCommand({
    TopicArn: process.env.TOPIC_ARN,
    Subject: outage ? 'Watchtower coverage interruption' : 'Watchtower findings updated',
    Message: [id, count ? 'New or changed findings for review — ' + count : '',
      outage ? 'Source coverage is incomplete. Review monitor history.' : '',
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
