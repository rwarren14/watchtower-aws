import { strict as assert } from 'node:assert'
import test from 'node:test'
import type { Finding } from '../web/model.ts'

process.env.LOCAL_TEST = '1'
const { monitor } = await import('../src/monitor.ts')
const { list, get, put, write, remove } = await import('../src/store.ts')
const start = Date.parse('2026-01-01T20:05:00Z')
const hour = 3600_000
const finding: Finding = {
  id: 'a', title: 'Test report', published: '2026-01-01',
  category: 'Malicious host', confidence: 'Moderate', summary: 'Summary', evidence: 'Report',
  indicators: [{ name: 'HOST[.]example.test.', role: 'Delivery', confidence: 'Moderate', evidence: 'Test' }],
  gap: 'Unclassified host', checks: ['Check DNS logs', 'Review endpoint evidence'],
  sources: [{ name: 'Fixture', url: 'https://research.example.test/report' }]
}
const report = {
  catalog: '2026.01.01', total: 7, partial: false, detail: 'Read fixtures.',
  leads: [{ title: 'Lead', url: 'https://research.example.test/post', published: '2026-01-01' }],
  findings: [finding, finding]
}
const reset = async () => {
  for (const pk of ['M', 'A', 'H']) {
    const rows = await list(pk)
    if (rows.length) await write(rows.map(r => remove(pk, r.sk, r.rev)))
  }
}

test('baseline is silent, parallel retries create one hour, and material revisions preserve bookmarks', async () => {
  await reset()
  const notices: string[] = []
  const run = (checked: number, data = report) => monitor({
    checked, read: async () => data, publish: async notice => { notices.push(notice.id) }
  })
  const first = await run(start)
  assert.equal(first?.outcome, 'Baseline')
  assert.equal(first.count, 1)
  assert.deepEqual(first.leads, report.leads)
  const prior = (await get('A', 'a'))!
  assert.equal(prior.entry.indicators[0].name, 'host.example.test')
  await write([put({ ...prior, rev: 'reviewed', entry: { ...prior.entry, saved: true, status: 'Reviewed' } }, prior.rev)])
  const normalized = { ...finding, indicators: [{ ...finding.indicators[0], name: 'host.example.test' }] }
  assert.equal((await run(start + hour, { ...report, findings: [normalized] }))?.count, 0)
  assert.equal((await get('A', 'a'))!.entry.status, 'Reviewed')
  assert.equal(notices.length, 0)
  const edited = { ...report, findings: [{ ...finding, evidence: 'Additional evidence' }] }
  await Promise.all([run(start + 2 * hour, edited), run(start + 2 * hour + 50, edited)])
  const after = (await get('A', 'a'))!.entry
  assert.equal(after.saved, true)
  assert.equal(after.status, 'New')
  assert.equal(after.baseline, false)
  assert.notEqual(after.revision, prior.entry.revision)
  assert.equal(notices.length, 1)
  assert.equal((await list('H')).length, 3)
  assert.equal(await run(start + hour), undefined)
  assert.equal((await get('A', 'a'))!.entry.revision, after.revision)
})

test('partial checks retain the last good catalog and keep a 48-hour overlap until recovery', async () => {
  await reset()
  const sent: boolean[] = []
  const windows: number[] = []
  const run = (n: number, partial: boolean) => monitor({
    checked: start + n * hour,
    read: async since => {
      windows.push(since)
      return partial ? { ...report, findings: [], catalog: 'Unavailable', total: 0, partial } : report
    },
    publish: async notice => { sent.push(notice.outage) }
  })
  await run(0, false)
  const interrupted = await run(1, true)
  assert.equal(interrupted?.outcome, 'Partial')
  assert.equal(interrupted.catalog, report.catalog)
  assert.equal(interrupted.total, report.total)
  await run(2, true)
  assert.equal((await get('M', 'state'))?.lastComplete, start)
  await run(3, false)
  assert.deepEqual(windows, Array(4).fill(start - 48 * hour))
  assert.deepEqual(sent, [true])
  assert.equal((await list('A')).length, 1)
  await run(4, true)
  assert.equal(windows[4], start - 45 * hour)
  assert.deepEqual(sent, [true, true])
})

test('a publish failure leaves retryable notification data but no private IOC evidence in the notice', async () => {
  await reset()
  const publish = async () => { throw Error('SNS offline') }
  await monitor({ checked: start, read: async () => report, publish })
  const checked = start + hour
  await assert.rejects(monitor({
    checked, read: async () => ({ ...report, findings: [{ ...finding, id: 'b' }] }), publish
  }), /SNS offline/)
  const retry = {
    checked: checked + hour, scheduled: checked,
    read: async (): Promise<never> => { throw Error('A retry must not recollect') },
    publish: async (item: object) => {
      assert.deepEqual(Object.keys(item).sort(), ['count', 'id', 'outage'])
      assert.doesNotMatch(JSON.stringify(item), /example\.test/)
    }
  }
  await monitor(retry)
  assert.equal((await list('H')).length, 2)
  assert.equal((await list('M')).length, 1)
})
