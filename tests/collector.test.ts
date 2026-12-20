import assert from 'node:assert/strict'
import { test } from 'node:test'
import { collect } from '../src/collector.ts'

const start = Date.parse('2025-01-01T00:00Z')
const primary = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
const mirror = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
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
    if ([primary,mirror].includes(url)) return new Response(catalog)
    assert.ok(host in pages)
    return new Response(host === 'www.kb.cert.org' ? atom : rss(item(pages[host])))
  }
  return {fetcher,requests}
}

test('walks KEV for revisions, filters NAS and ordinary infrastructure, applies inclusive cutoff to RSS and Atom', async () => {
  const {fetcher, requests} = fixture()
  const first = await collect(start, fetcher)
  assert.equal(first.partial, false)
  assert.equal(first.total, 3)
  assert.deepEqual(first.findings.map(f => f.cve), ['CVE-2025-90001'])
  assert.equal(first.findings[0].kevAdded, '2024-12-30')
  assert.equal(first.leads.length, 7)
  assert.ok(first.leads.some(lead=>lead.url === pages['www.kb.cert.org']))
  assert.equal(requests.length, 8)
  assert.ok(!requests.includes(mirror))
  const later = await collect(start + 1, fetcher)
  assert.equal(later.leads.length, 0)
  assert.deepEqual(first.findings, later.findings)
})

test('rejects duplicate CVEs and falls back to the official mirror', async () => {
  const {fetcher, requests} = fixture({[primary]:JSON.stringify({
    catalogVersion:'2025.01.01', count:2, vulnerabilities:[entries[0],entries[0]]})})
  const result = await collect(start, fetcher)
  assert.equal(result.partial, false)
  assert.equal(result.total, 3)
  assert.ok(requests.includes(mirror))
  assert.match(result.detail,/CISA mirror/)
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
  const result = await collect(start,fetcher)
  assert.equal(result.partial,false)
  assert.equal(result.findings.length,2)
  const ms = result.findings.find(f=>f.id.startsWith('microsoft-'))!
  assert.deepEqual(ms.indicators.map(i=>i.name),['fixture.zz','second.zz'])
  assert.equal(ms.confidence,'Moderate')
  assert.equal(ms.sources[0].url,report)
  assert.ok(!requests.includes(report))
  assert.equal(requests.length,8)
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
  const result=await collect(start,fetcher)
  assert.equal(result.partial,true)
  assert.equal(result.total,0)
  assert.equal(result.findings.length,0)
  assert.equal(result.leads.length,3)
  for (const publisher of ['CISA and mirror','Huntress','Cloudflare','Talos','Unit 42']) assert.ok(result.detail.includes(publisher))
  assert.equal(requests.length,9)
})
