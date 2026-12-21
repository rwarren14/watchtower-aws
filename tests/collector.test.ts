// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { collect } from '../src/collector.ts'
import { monitor } from '../src/monitor.ts'
import { get } from '../src/store.ts'

process.env.LOCAL_TEST = '1'
const start = Date.parse('2025-01-01T00:00Z')
const primary = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
const mirror = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
const context = { checked:start }
const intel = 'https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/combined.csv'
const csv = 'type,indicator,classification,detected_date\ndomain,fixture.zz,malicious,2024-12-30\n'
const pages: Record<string,string> = {
  'www.microsoft.com': 'https://www.microsoft.com/en-us/security/blog/2025/01/01/research/',
  'feeds.feedburner.com': 'https://cloud.google.com/blog/topics/threat-intelligence/report',
  'www.huntress.com': 'https://www.huntress.com/blog/report',
  'blog.talosintelligence.com': 'https://blog.talosintelligence.com/report/',
  'unit42.paloaltonetworks.com': 'https://unit42.paloaltonetworks.com/report/',
  'blog.cloudflare.com': 'https://blog.cloudflare.com/report/',
  'www.kb.cert.org': 'https://kb.cert.org/vuls/id/123456/'
}
const example = (product: string, suffix: number, name: string) => ({
  product, cveID: 'CVE-2025-9000'+suffix, dateAdded: '2024-12-30',
  vulnerabilityName: name, shortDescription: 'Malware used a domain for C2 after exploitation.'
})
const entries = [
  example('Example DNS Server', 1, 'DNS server packet parser failure'),
  example('DNS-320', 2, 'NAS file upload'),
  example('Mail server', 3, 'Mail handler issue')
]
const catalog = JSON.stringify({ catalogVersion:'2025.01.01', count:3, vulnerabilities:entries })
const item = (link: string, content = '', date='2025-01-01') =>
  '<item><title>DNS investigation</title><link>'+link+'</link><pubDate>'+date+
  '</pubDate><content:encoded><![CDATA['+content+']]></content:encoded></item>'
const rss = (body: string) => '<rss xmlns:content="urn:test"><channel>'+body+'</channel></rss>'
const atom = '<feed><entry><title>DNS advisory</title><updated>2025-01-01T00:00:00Z</updated>'+
  '<link href="'+pages['www.kb.cert.org']+'"/></entry></feed>'
function fixture(overrides: Record<string,string | (()=>Response)> = {}) {
  const requests: string[] = []
  const fetcher: typeof fetch = async (input, init) => {
    const url = String(input)
    requests.push(url)
    assert.equal(init?.redirect, 'error')
    assert.equal(init?.credentials, 'omit')
    const host = new URL(url).hostname
    const value = overrides[url] ?? overrides[host]
    if (value !== undefined) return typeof value === 'string' ? new Response(value) : value()
    if (url === intel) return new Response(csv)
    if ([primary,mirror].includes(url)) return new Response(catalog)
    assert.ok(host in pages)
    return new Response(host === 'www.kb.cert.org' ? atom : rss(item(pages[host])))
  }
  return {fetcher,requests}
}

test('walks KEV for revisions, filters NAS and ordinary infrastructure, applies inclusive cutoff to RSS and Atom', async () => {
  const {fetcher, requests} = fixture()
  const first = await collect(start, fetcher, context)
  assert.equal(first.partial, false)
  assert.equal(first.total, 3)
  assert.deepEqual(first.findings.map(f => f.cve), ['CVE-2025-90001'])
  assert.equal(first.findings[0].kevAdded, '2024-12-30')
  assert.equal(first.leads.length, 7)
  assert.ok(first.leads.some(lead=>lead.url === pages['www.kb.cert.org']))
  assert.equal(requests.length, 9)
  assert.ok(!requests.includes(mirror))
  assert.ok(requests.includes(intel))
  assert.equal(first.sources.length, 9)
  assert.equal(first.infoblox?.count, 1)
  const later = await collect(start + 1, fetcher, context)
  assert.equal(later.leads.length, 0)
  assert.deepEqual(first.findings, later.findings)
})

test('rejects duplicate CVEs and falls back to the official mirror', async () => {
  const {fetcher, requests} = fixture({[primary]:JSON.stringify({
    catalogVersion:'2025.01.01', count:2, vulnerabilities:[entries[0],entries[0]]})})
  const result = await collect(start, fetcher, context)
  assert.equal(result.partial, false)
  assert.equal(result.total, 3)
  assert.ok(requests.includes(mirror))
  assert.match(result.detail,/CISA mirror/)
  assert.deepEqual(result.sources.filter(s=>s.id==='kev').map(s=>s.endpoint), ['Mirror'])
})

test('only Microsoft role-bearing exact defanged hosts become findings and stale or unsafe link targets are never fetched', async () => {
  // Synthetic names ending in .zz are fixture text only. All network inputs are intercepted.
  const report = pages['www.microsoft.com']
  const rows = [['FIxTure[.]zz','C2'],['fixture[.]zz','C2'],['untrusted[.]zz','not C2'],
    ['example[.]org','C2'],['raw[.]githubusercontent[.]com','Malware download'],
    ['192[.]0[.]2[.]7','C2'],['test[.]zz/route','loader'],['bad[.]zz','Legitimate C2 example'],
    ['phish[.]zz','phishing: possible'], ['abc[.]more.zz','C2']]
  const html = '<h3>Indicators of compromise</h3><table><tr><th>Indicator</th><th>Role</th></tr>'+
    rows.map(([host,role])=>'<tr><td>'+host+'</td><td>'+role+'</td></tr>').join('')+
    '</table><table><tr><th>Indicator</th><th>Type</th><th>Description</th></tr>'+
    '<tr><td>Second[.]zz</td><td>Domain</td><td>Payload delivery</td></tr></table>'
  const {fetcher,requests} = fixture({'www.microsoft.com':rss(
    item(report+'?tracking=1#section',html)+item('https://www.microsoft.com.bad.invalid/page',html)+
    item('https://www.microsoft.com@bad.invalid/page',html)+item('http://www.microsoft.com/feed/',html))})
  const result = await collect(start,fetcher,context)
  assert.equal(result.partial,false)
  assert.equal(result.findings.length,2)
  const ms = result.findings.find(f=>f.id.startsWith('microsoft-'))!
  assert.deepEqual(ms.indicators.map(i=>i.name),['fixture.zz','second.zz'])
  assert.equal(ms.confidence,'Moderate')
  assert.equal(ms.sources[0].url,report)
  assert.ok(!requests.includes(report))
  assert.equal(requests.length,9)
})

test('source failures are isolated and XML declarations, oversized bodies and redirects fail closed', async () => {
  const {fetcher,requests}=fixture({
    [primary]:()=>Response.redirect('https://redirect.invalid/'),
    [mirror]:'{}',
    'www.huntress.com':'<!DOCTYPE rss [<!ENTITY demo SYSTEM "https://entity.invalid/">]>'+rss(item(pages['www.huntress.com'])),
    'blog.cloudflare.com':()=>new Response('too large',{headers:{'content-length':'99999999'}}),
    'blog.talosintelligence.com':rss(item('https://untrusted.invalid/')),
    'unit42.paloaltonetworks.com':()=>new Response('x'.repeat(4_000_001))
  })
  const result=await collect(start,fetcher,context)
  assert.equal(result.partial,true)
  assert.equal(result.total,0)
  assert.equal(result.findings.length,0)
  assert.equal(result.leads.length,3)
  for (const publisher of ['CISA and mirror','Huntress','Cloudflare','Talos','Unit 42']) assert.ok(result.detail.includes(publisher))
  assert.equal(requests.length,10)
  assert.equal(result.sources.find(s=>s.id==='huntress')?.state,'invalid')
  assert.equal(result.sources.find(s=>s.id==='cloudflare')?.state,'incomplete')
})

test('successful publisher windows advance independently, failures preserve prior checkpoints, and unchanged feeds age', async () => {
  const first = await collect(start, fixture().fetcher, context)
  const then = start + 3 * 86_400_000
  const interrupted = await collect(start, fixture({
    'www.huntress.com': () => { throw Error('do not expose fixture details') },
    [intel]: 'bad file'
  }).fetcher, { checked: then, sources: first.sources, infoblox: first.infoblox })
  const huntress = interrupted.sources.find(s => s.id==='huntress')!
  assert.equal(huntress.state, 'failed')
  assert.equal(huntress.success, start)
  assert.equal(huntress.newest, '2025-01-01')
  assert.equal(huntress.count, 1)
  assert.equal(huntress.attempted, then)
  assert.doesNotMatch(huntress.reason!, /fixture/)
  assert.equal(interrupted.sources.find(s => s.id==='google')?.state, 'unchanged')
  assert.equal(interrupted.sources.find(s => s.id==='google')?.success, then)
  assert.equal(interrupted.sources.find(s => s.id==='infoblox')?.success, start)
  assert.deepEqual(interrupted.infoblox, first.infoblox)
  const restored = await collect(start, fixture().fetcher, { checked: then + 3_600_000, sources: interrupted.sources })
  assert.deepEqual(restored.leads.map(l => l.url), [pages['www.huntress.com']])
  assert.equal(restored.sources.find(s => s.id==='huntress')?.state, 'unchanged')
  const stale = await collect(start, fixture().fetcher, { checked:start + 46 * 86_400_000, sources:first.sources })
  assert.equal(stale.sources.find(s => s.id==='kev')?.state, 'stale')
  assert.equal(stale.sources.find(s => s.id==='talos')?.state, 'stale')
  assert.equal(stale.sources.find(s => s.id==='certcc')?.state, 'unchanged')
  assert.equal(stale.partial,true)
})

test('hourly pipeline commits the Infoblox pointer only after validation and never creates findings from that feed', async () => {
  const notices: {lost?:string[], recovered?:string[], count:number}[] = []
  const run = (n:number, overrides:Parameters<typeof fixture>[0] = {}) => monitor({
    checked: start + n * 3_600_000,
    read: (since, state) => collect(since,fixture(overrides).fetcher,state),
    publish: async notice => { notices.push(notice) }
  })
  const baseline = await run(0)
  const active = (await get('M','state'))?.infoblox
  assert.equal(baseline?.count, 1)
  assert.equal(active.count, 1)
  assert.equal(notices.length, 0)
  assert.equal((await run(1,{[intel]:'bad input'}))?.outcome, 'Partial')
  assert.deepEqual((await get('M','state'))?.infoblox,active)
  await run(2,{[intel]:'bad input',[primary]:'{}',[mirror]:'{}'})
  const recovery = await run(3,{[intel]:csv.replace('malicious','suspicious')})
  assert.equal(recovery?.count,0)
  assert.notEqual((await get('M','state'))?.infoblox.id,active.id)
  assert.deepEqual(notices.map(n=>n.lost || n.recovered),[['Infoblox'],['CISA KEV'],['CISA KEV','Infoblox']])
  assert.ok(notices.every(n=>n.count===0))
  const older = catalog.replace('2025.01.01','2024.12.31').replace('DNS server packet parser','Earlier DNS server')
  const prior = await get('A','kev-cve-2025-90001')
  const regressed = await run(4,{[primary]:older,[mirror]:'{}'})
  assert.equal(regressed?.outcome, 'Partial')
  assert.equal(regressed?.catalog,'2025.01.01')
  assert.equal(regressed?.total,3)
  assert.equal(regressed?.count,0)
  assert.deepEqual(await get('A','kev-cve-2025-90001'),prior)
  assert.equal((await get('M','state'))?.lastComplete,start + 3 * 3_600_000)
  assert.equal((await get('M','state'))?.catalog,'2025.01.01')
})

test('stale KEV primary checks the mirror and keeps the fresher valid response', async () => {
  const old = catalog.replaceAll('2024-12-30','2024-10-01').replace('2025.01.01','2024.10.01')
  const { fetcher, requests } = fixture({ [primary]:old })
  const result = await collect(start,fetcher,context)
  assert.equal(requests.filter(url=>url===mirror).length,1)
  assert.equal(result.sources[0].endpoint,'Mirror')
  assert.equal(result.sources[0].state,'ok')
  assert.equal(result.catalog,'2025.01.01')
  assert.equal(result.partial,false)
  const noCurrent = await collect(start,fixture({[primary]:old,[mirror]:'{}'}).fetcher,context)
  assert.equal(noCurrent.sources[0].state,'stale')
  assert.equal(noCurrent.sources[0].endpoint,'Primary')
  assert.equal(noCurrent.partial,true)
})

test('neither an older KEV revision nor a regressing newest date replaces the last verified data', async () => {
  const current = catalog.replace('2025.01.01','2025.01.01.10')
  const older = current.replace('2025.01.01.10','2025.01.01.9').replace('DNS server packet parser','Earlier DNS server')
  const regressedDate = current.replaceAll('2024-12-30','2024-12-28')
  const first = await collect(start,fixture({[primary]:current}).fetcher,context)
  const next = { checked:start + 3600_000, sources:first.sources, catalog:first.catalog }
  const covered = await collect(start,fixture({[primary]:older,[mirror]:current}).fetcher,next)
  assert.equal(covered.sources[0].endpoint,'Mirror')
  assert.equal(covered.sources[0].state,'unchanged')
  const retained = await collect(start,fixture({[primary]:older,[mirror]:regressedDate}).fetcher,next)
  assert.equal(retained.sources[0].state,'stale')
  assert.equal(retained.sources[0].newest,first.sources[0].newest)
  assert.equal(retained.sources[0].success,start)
  assert.equal(retained.sources[0].count,first.total)
  assert.equal(retained.total,0) // Monitor retains the last catalog metadata on no accepted replacement.
  assert.equal(retained.findings.length,0)
  assert.equal(retained.partial,true)
})

test('the manual lead preview reports both its limit and total without freezing successful source reads', async () => {
  const articles = Array.from({length:25}, (_,i)=>item(pages['www.huntress.com'] + i))
  const result = await collect(start, fixture({'www.huntress.com':rss(articles.join(''))}).fetcher, context)
  assert.equal(result.leads.length,20)
  assert.match(result.detail,/Showing 20 of 31 research leads for review .*limit 20 per run/)
  assert.equal(result.sources.find(s=>s.id==='huntress')?.success,start)
  assert.equal(result.partial,false)
})
