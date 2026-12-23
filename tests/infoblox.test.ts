// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { collectInfoblox, getMatches, parseInfoblox, reviewPage } from '../src/infoblox.ts'
import { pruneSnapshots, stageSnapshot } from '../src/infoblox-store.ts'
import { get, list, put, write } from '../src/store.ts'

process.env.LOCAL_TEST = '1'
const checked = Date.parse('2026-03-02T12:00:00Z')
const day = 86_400_000
const header = 'type,indicator,classification,detected_date\n'
const sample = header + [
  '"domain","Alpha.zz.","malicious","2026-03-02"',
  'domain,alpha.zz,malicious,2026-03-02',
  'domain,alpha.zz,suspicious,2026-02-21',
  'domain,child.alpha.zz,malicious,2026-02-27',
  'ip,192.0.2.1,malicious,2026-03-01',
  'url,"https://fixture.zz/quoted,\n""field""",malicious,2026-03-01',
  'domain,https://fixture.zz/invalid,malicious,2026-03-01',
  'domain,192.0.2.2,suspicious,2026-03-01',
  'domain,*.alpha.zz,suspicious,2026-03-01',
  'domain,invalid..zz,suspicious,2026-03-01',
  'domain,unknown.zz,other,2026-03-01',
  'domain,invalid.zz,malicious,2026-02-30',
  'domain,future.zz,malicious,2026-03-03'
].join('\r\n')

test('quoted domain rows keep distinct evidence, normalize hostnames and never assign roles', () => {
  const parsed = parseInfoblox('\ufeff' + sample, checked)
  assert.deepEqual(parsed.rows, [
    {name:'alpha.zz', evidence:[
      {classification:'malicious',detected:'2026-03-02'},
      {classification:'suspicious',detected:'2026-02-21'}
    ]},
    {name:'child.alpha.zz', evidence:[{classification:'malicious', detected:'2026-02-27'}]}
  ])
  const reordered = header + 'domain,alpha.zz,suspicious,2026-02-21\ndomain,child.alpha.zz,malicious,2026-02-27\ndomain,alpha.zz,malicious,2026-03-02'
  assert.equal(parseInfoblox(reordered, checked).id, parsed.id)
  const many = header + Array.from({length:33}, (_, n) =>
    'domain,many.zz,malicious,' + new Date(checked - day * n).toISOString().slice(0,10)).join('\n')
  assert.throws(() => parseInfoblox(many, checked))
})

test('only the fixed HTTPS endpoint is fetched, ETag and unchanged content keep the same snapshot', async () => {
  const calls: string[] = []
  const original = await collectInfoblox(undefined, checked, async (input, init) => {
    calls.push(String(input))
    assert.equal(init?.credentials, 'omit')
    assert.equal(init?.redirect, 'error')
    assert.ok(init?.signal)
    return new Response(sample, {headers:{etag:'"v1"'}})
  })
  assert.deepEqual(calls, ['https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/combined.csv'])
  const snapshot = original.snapshot!
  assert.equal(original.health.state, 'ok')
  assert.equal(snapshot.count, 2)
  const prior = await get('B','m#'+snapshot.id)
  const unchanged = await collectInfoblox(snapshot, checked + day, async (_, init) => {
    assert.equal(new Headers(init?.headers).get('if-none-match'), '"v1"')
    return new Response(null, {status:304})
  })
  assert.equal(unchanged.health.state, 'unchanged')
  const repeated = await collectInfoblox(snapshot, checked + 3600000, async () => new Response(sample))
  assert.equal(repeated.health.state, 'unchanged')
  assert.deepEqual(await get('B', 'm#'+snapshot.id), prior)
  const stale = await collectInfoblox(snapshot, checked + 181 * day, async () => new Response(null,{status:304}))
  assert.equal(stale.health.state, 'stale')
  const hits = await getMatches(snapshot, ['ALPHA[.]zz.', 'zz', 'other.alpha.zz'])
  assert.deepEqual([...hits.keys()], ['alpha.zz'])
  assert.equal(hits.get('alpha.zz')?.length, 2)
})

test('bad formats, oversized responses and failed reads retain the last validated data', async () => {
  const snapshot = (await collectInfoblox(undefined, checked, async () => new Response(sample))).snapshot!
  const examples: [string, () => Response][] = [
    ['invalid', () => new Response('wrong,indicator,classification,detected_date\n'+sample)],
    ['invalid', () => new Response(sample + '\n"domain,broken.zz,suspicious,2026-02-20')],
    ['invalid', () => new Response(sample + '\ndomain,bad.zz,malicious')],
    ['invalid', () => new Response(header + 'domain,*.zz,malicious,2026-03-01')],
    ['invalid', () => new Response(new Uint8Array([0xff]))],
    ['incomplete', () => new Response(sample, {headers:{'content-length':'6000001'}})],
    ['incomplete', () => new Response('x'.repeat(6_000_001))],
    ['incomplete', () => new Response(header + 'domain,one.zz,malicious,2026-03-01\n'.repeat(80_001))],
    ['failed', () => Response.redirect('https://redirect.example.test')],
    ['failed', () => new Response(null,{status:429})],
    ['failed', () => { throw Error('fixture details') }]
  ]
  for (const [expected, response] of examples) {
    const next = await collectInfoblox(snapshot, checked, async () => response())
    assert.deepEqual(next.snapshot, snapshot)
    assert.equal(next.health.state, expected)
    assert.doesNotMatch(next.health.reason!, /fixture details|alpha|redirect/)
  }
})

test('interrupted bulk import resumes, reads bounded pages, and safely retires inactive snapshots', async () => {
  const source = header + Array.from({length:10_125}, (_, n) =>
    'domain,a' + String(n).padStart(5,'0') + '.zz,malicious,2026-02-10').join('\n')
  const { rows, id, newest } = parseInfoblox(source, checked)
  const snapshot = {id, count:rows.length, newest}
  const old = (await collectInfoblox(undefined, checked, async () => new Response(sample))).snapshot!
  assert.ok(await write([put({pk:'M',sk:'state',rev:'one',infoblox:old}, null)]))
  const batches: number[] = []
  const commit: typeof write = async ops => {
    batches.push(ops.length)
    assert.ok(ops.length <= 95)
    assert.ok(Buffer.byteLength(JSON.stringify(ops)) <= 3_000_000)
    if (batches.length === 2) throw Error('Interrupted')
    return write(ops)
  }
  await assert.rejects(stageSnapshot(id, rows, checked, commit), /Interrupted/)
  assert.equal((await get('M','state'))?.infoblox.id, old.id)
  assert.equal(await get('B', 'i#'+id), undefined)
  assert.equal((await reviewPage(old, 0)).length, 2)
  await stageSnapshot(id, rows, checked + 100, commit)
  assert.equal(batches.length, 3)
  assert.ok(await write([put({pk:'M',sk:'state',rev:'two',infoblox:snapshot}, 'one')]))
  assert.deepEqual(await reviewPage(snapshot, 90), rows.slice(90, 115))
  assert.deepEqual(await reviewPage(snapshot, 10120), rows.slice(10120))
  assert.deepEqual(await reviewPage(snapshot, 10125), [])
  const matches = await getMatches(snapshot, [rows.at(-1)!.name, rows[0].name, rows[9212].name])
  assert.equal(matches.size, 3)
  await pruneSnapshots(checked + 2 * day)
  assert.equal((await reviewPage(old, 0)).length, 2)
  await pruneSnapshots(checked + 90 * day)
  assert.equal(await get('B','m#'+old.id), undefined)
  assert.equal((await list('B')).length, 104)
  assert.deepEqual(await reviewPage(snapshot, 0), rows.slice(0, 25))
})
