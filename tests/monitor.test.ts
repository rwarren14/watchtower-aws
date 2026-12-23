// SPDX-License-Identifier: Apache-2.0
import { strict as assert } from 'node:assert'
import test from 'node:test'
import type { Finding, SourceHealth } from '../web/model.ts'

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
    while (rows.length) await write(rows.splice(0,95).map(r => remove(pk, r.sk, r.rev)))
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

test('old state upgrades, overlapping outages and recoveries are independent, metadata never reopens findings', async () => {
  await reset()
  const sent: {lost?:string[], recovered?:string[]}[] = []
  const publish = async (note: (typeof sent)[number]) => { sent.push(note) }
  await monitor({ checked:start, read:async()=>report, publish })
  const old = (await get('A','a'))!
  await write([put({...old, rev:'reviewed', entry:{...old.entry, status:'Reviewed', saved:true}}, old.rev)])
  const run = async (n:number, missing:string[]) => {
    const checked = start+n*hour
    const sources: SourceHealth[] = ['Huntress','CISA KEV'].map(name=>({
      id:name==='Huntress'?'huntress':'kev', name, attempted:checked, count:1,
      state:missing.includes(name)?'failed':'unchanged', digest:'fixture digest'
    }))
    const row = { ...finding, indicators: finding.indicators.map(i => ({...i,
      infoblox:[{classification:'suspicious' as const, detected:'2026-01-01'}]})) }
    return monitor({checked, publish, read:async()=>({...report,findings:[row],sources,partial:!!missing.length})})
  }
  await run(1,['Huntress'])
  await run(2,['Huntress','CISA KEV'])
  await run(3,['Huntress','CISA KEV'])
  await run(4,['CISA KEV'])
  const restored = await run(5,[])
  await run(6,[])
  assert.equal(restored?.count,0)
  assert.equal(restored?.sources?.[0].digest,undefined)
  assert.equal((await get('M','state'))?.sources[0].digest,'fixture digest')
  assert.equal((await get('A','a'))?.entry.status,'Reviewed')
  assert.equal((await get('A','a'))?.entry.saved,true)
  assert.deepEqual(sent.map(s=>s.lost || s.recovered),[['Huntress'],['CISA KEV'],['Huntress'],['CISA KEV']])
  assert.doesNotMatch(JSON.stringify(sent), /fixture|indicator|example/)
})

test('an interrupted batch resumes from durable pages, even if the publisher has rotated', async () => {
  await reset()
  const notices: number[] = []
  const publish = async (notice: {count:number}) => { notices.push(notice.count) }
  await monitor({checked:start, read:async()=>report, publish})
  const checked = start+hour
  const items = Array.from({length:196},(_,n)=>({...finding,id:'report-'+n}))
  const commit: typeof write = async ops => {
    const ok = await write(ops)
    if (ops.some(op=>op.kind==='put' && op.row.pk==='A')) throw Error('offline interruption')
    return ok
  }
  await assert.rejects(monitor({checked,publish,commit,read:async()=>({...report,findings:items})}),/offline interruption/)
  assert.equal((await list('A')).length,96)
  assert.equal((await get('M','state'))?.lastComplete,start)
  assert.equal(notices.length,0)
  const result = await monitor({checked,publish,read:async()=>{throw Error('must resume before another read')}})
  assert.equal(result?.count,196)
  assert.equal(result?.outcome,'Complete')
  assert.equal((await list('A')).length,197)
  assert.equal((await list('M')).length,1)
  assert.equal((await get('M','state'))?.lastComplete,checked)
  assert.equal(await monitor({checked,publish}),undefined)
  assert.deepEqual(notices,[196])
})

test('byte budget splits a large initial import and keeps it silent', async () => {
  await reset()
  const items = Array.from({length:12},(_,n)=>({...finding,id:'report-'+n, summary:'x'.repeat(260_000)}))
  const baseline = await monitor({checked:start, read:async()=>({...report,findings:items}), publish:async()=>assert.fail(),
    commit:async ops=>{
      assert.ok(Buffer.byteLength(JSON.stringify(ops))<=3_000_000)
      return write(ops)
    }})
  assert.equal(baseline?.outcome,'Baseline')
  assert.equal(baseline?.count,12)
  assert.equal((await list('A')).length,12)
})

test('last staging page and pending cursor commit together before any input can rotate', async () => {
  await reset()
  const notices: number[] = []
  const publish = async (notice: {count:number}) => { notices.push(notice.count) }
  await monitor({checked:start, read:async()=>report, publish})
  const checked = start+hour
  const items = Array.from({length:96},(_,n)=>({...finding,id:'staged-'+n}))
  const commit: typeof write = async ops => {
    const ok = await write(ops)
    if (ops.some(op=>op.kind==='put' && op.row.sk.startsWith('work#'))) throw Error('lost staging acknowledgement')
    return ok
  }
  await assert.rejects(monitor({checked,publish,commit,read:async()=>({...report,findings:items})}),/lost staging acknowledgement/)
  assert.equal((await get('M','state'))?.pending?.cursor,0)
  assert.equal((await list('A')).length,1)
  const run = await monitor({checked,publish,read:async()=>({...report,findings:[]})})
  assert.equal(run?.count,96)
  assert.equal((await list('A')).length,97)
  assert.equal((await list('M')).length,1)
  assert.deepEqual(notices,[96])
})
