import { createHash } from 'node:crypto'
import { XMLParser } from 'fast-xml-parser'
import { z } from 'zod'
import type { Finding, Lead } from '../web/model.ts'

// All requests originate here. Never dereference a link, hostname, or
// enclosure found in a feed, even when the publisher is on this list.
const kev = [
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
]
const publishers = [
  ['Microsoft', 'https://www.microsoft.com/en-us/security/blog/feed/', ['www.microsoft.com','techcommunity.microsoft.com']],
  ['Google', 'https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v', ['cloud.google.com']],
  ['Huntress', 'https://www.huntress.com/blog/rss.xml', ['www.huntress.com']],
  ['Talos', 'https://blog.talosintelligence.com/rss/', ['blog.talosintelligence.com']],
  ['Unit 42', 'https://unit42.paloaltonetworks.com/feed/', ['unit42.paloaltonetworks.com']],
  ['Cloudflare', 'https://blog.cloudflare.com/rss/', ['blog.cloudflare.com']],
  ['CERT/CC', 'https://www.kb.cert.org/vuls/atomfeed/', ['www.kb.cert.org','kb.cert.org']],
] as const

async function read(fetcher: typeof fetch, url: string, limit: number) {
  const response = await fetcher(url, {
    signal: AbortSignal.timeout(10_000), redirect: 'error', credentials: 'omit',
    headers: { 'User-Agent': 'Watchtower/1.0 (defensive threat research)' }
  })
  if (response.status !== 200 || !response.body || response.redirected ||
      Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel()
    throw Error('Source unavailable')
  }
  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    size += value.byteLength // fetch delivers decoded bytes, so enforce the limit again here.
    if (size > limit || chunks.length >= 8192) {
      await reader.cancel()
      throw Error('Response exceeds budget')
    }
    chunks.push(value)
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size))
}

const line = (v: string, n = 220) => v.replace(/<[^<>]{0,512}>/g, ' ')
  .replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')
  .replace(/\s+/g, ' ').trim().slice(0, n)
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10)
const catalogSchema = z.object({
  catalogVersion: z.string().regex(/^\d{4}\.\d{2}\.\d{2}(?:\.\d+)?$/),
  count: z.number().int().positive(),
  vulnerabilities: z.array(z.object({
    cveID: z.string().regex(/^CVE-\d{4}-\d{4,10}$/),
    dateAdded: z.string().date(), vulnerabilityName: z.string().min(1).max(600),
    product: z.string().min(1).max(500), shortDescription: z.string().min(1).max(10000)
  })).max(15000)
}).refine(d => d.count === d.vulnerabilities.length && new Set(d.vulnerabilities.map(v => v.cveID)).size === d.count)

// Require a DNS component or protocol mechanism. Exclude e.g. D-Link DNS-320
// NAS product numbers, and incidents in which DNS was only used to find C2.
const dnsTarget = /\b(?:m?dns(?:sec)?|domain name system) (?:server|resolver|parser|service|daemon|proxy|forwarder|packet|response|request|message|cache poisoning|client)s?\b|\b(?:dnsmasq|named\.conf|bind 9|powerdns|unbound dns)\b/i
const dnsProduct = /\b(?:dns(?:sec)?(?![- ]?\d)|domain name system|dnsmasq|powerdns|ISC BIND)\b/i

async function catalog(fetcher: typeof fetch) {
  for (const [index, url] of kev.entries()) {
    try {
      const data = catalogSchema.parse(JSON.parse(await read(fetcher, url, 6_000_000)))
      const findings: Finding[] = []
      for (const v of data.vulnerabilities) {
        if (!dnsProduct.test(v.product) && !dnsTarget.test(v.vulnerabilityName) &&
            !/\b(?:vulnerab\w+ (?:in|affecting) |malicious |crafted )(?:m?dns|domain name system) (?:packets?|requests?|responses?|servers?|messages?)\b/i.test(v.shortDescription)) continue
        findings.push({
          id: 'kev-' + v.cveID.toLowerCase(), title: line(v.vulnerabilityName, 150),
          published: v.dateAdded, cve: v.cveID, kevAdded: v.dateAdded,
          category: 'DNS exploitation', confidence: 'High',
          summary: line(v.shortDescription, 750),
          evidence: 'CISA lists this CVE as exploited. The DNS component is identified in the catalog. The date shown is the KEV addition date.',
          indicators: [],
          gap: 'A domain policy alone may leave vulnerable DNS packet processing exposed.',
          checks: [
            'Confirm affected versions, exposure and vendor remediation with the service owner.',
            'Check DNS service errors, unexpected configuration changes and endpoint evidence for the affected systems.'
          ],
          sources: [{ name: 'CISA KEV · ' + v.cveID, url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + v.cveID }]
        })
      }
      return { name: index ? 'CISA mirror' : 'CISA', catalog: data.catalogVersion, total: data.count, findings }
    } catch { /* A malformed or incomplete primary also warrants trying the official mirror. */ }
  }
  return null
}

const directRole = /\b(?:C2|C&C|command[ -]and[ -]control|phishing|malware|payload|beacon|exfiltration|delivery|downloads?|loader|campaign infrastructure)\b/i
const ambiguous = /\b(?:benign|legitimate|example|possible|potential|unverified|unconfirmed|sinkhol\w*|shared|unrelated|removed|no longer|not|false positive|do not block)\b/i

function exactHost(text: string) {
  if (!text.includes('[.]') || text.length > 510 || text.replace(/\.$/, '').replaceAll('[.]', '').includes('.')) return
  const host = text.toLowerCase().replaceAll('[.]', '.').replace(/\.$/, '')
  if (host.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) return
  if (/(^|\.)(?:example\.(?:com|net|org)|localhost|local|invalid|example|test)$/.test(host)) return
  // These domains are commonly cited for a particular path, never treat the
  // whole service as a malicious hostname. Preserve distinct tenant names.
  if (['github.com', 'www.github.com', 'raw.githubusercontent.com', 'drive.google.com',
       'dropbox.com', 'www.dropbox.com', 'discord.com', 'cdn.discordapp.com',
       'storage.googleapis.com', 's3.amazonaws.com', 'bit.ly', 't.co'].includes(host)) return
  return host
}

// Fail closed on other formats. Only complete, explicitly defanged names in
// a recognized IOC table paired with a concrete role can become findings.
function microsoftReport(lead: Lead, html: string): Finding | undefined {
  if (!lead.url.startsWith('https://www.microsoft.com/en-us/security/blog/') || html.length > 500_000) return
  const hosts = new Map<string, Finding['indicators'][number]>()
  for (const section of html.split(/<h[1-6]\b[^>]{0,512}>/i).slice(1)) {
    const heading = section.split(/<\/h[1-6]>/i, 1)[0]
    if (heading.length > 250 || !/\b(?:indicators of compromise|IOCs)\b/i.test(line(heading))) continue
    for (const table of section.split(/<table\b[^>]{0,512}>/i).slice(1)) {
      const end = table.search(/<\/table>/i)
      if (end < 0) continue
      const rows = table.slice(0, end).split(/<tr\b[^>]{0,512}>/i).slice(1)
      let format = ''
      for (const [idx, row] of rows.entries()) {
        const cells = row.split(/<t[hd]\b[^>]{0,512}>/i).slice(1)
          .map(c => c.split(/<\/t[hd]>/i, 1)[0].replace(/<\/?(?:strong|b|em|code)>/gi, '').trim())
        if (idx === 0) { format = cells.join('|').toLowerCase(); continue }
        if (format === 'indicator|role' && cells.length === 2) { /* exact two-column format */ }
        else if (format === 'indicator|type|description' && cells.length === 3 && /^(?:domain|fqdn|hostname)$/i.test(cells[1])) { /* typed format */ }
        else continue
        const name = exactHost(cells[0])
        const role = cells[cells.length-1]
        if (!name || role.length > 240 || /[<>]/.test(role) || !directRole.test(role) || ambiguous.test(role)) continue
        // Preserve the role as text, excluding paths and other unreviewed destinations.
        if (/[:/]/.test(role)) continue
        const safeRole = line(role, 120)
        if (!directRole.test(safeRole) || /\.[a-z]{2,}/i.test(safeRole)) continue
        hosts.set(name, { name, role: safeRole, confidence: 'Moderate',
          evidence: 'Microsoft lists this exact defanged hostname and role in its indicators table. Current control is unverified.' })
      }
    }
  }
  if (!hosts.size) return
  if (hosts.size > 120) throw Error('Report exceeds indicator budget')
  return {
    id: 'microsoft-' + createHash('sha256').update(lead.url).digest('hex').slice(0, 24),
    title: line(lead.title, 150), published: lead.published,
    category: 'Malicious host', confidence: 'Moderate',
    summary: 'Reported campaign infrastructure. The report alone does not establish an attack on DNS or a local incident.',
    evidence: 'Exact names and roles come from Microsoft’s original IOC table. Confirm the source and dates before acting.',
    indicators: [...hosts.values()].sort((a, b) => a.name.localeCompare(b.name)),
    gap: 'An exact hostname may be absent from the relevant category or may share infrastructure with unrelated tenants.',
    checks: [
      'Verify the report and hostname role. Review exact DNS matches with UTC timestamps, actions, answers and policy reasons.',
      'Correlate with firewall, proxy and endpoint evidence. A DNS lookup alone cannot establish a connection or compromise.'
    ],
    sources: [{ name: 'Microsoft Security Blog', url: lead.url }]
  }
}

function reportUrl(raw: unknown, allowed: readonly string[]) {
  if (typeof raw !== 'string' || raw.length > 800) return
  try {
    const u = new URL(raw)
    if (u.protocol !== 'https:' || !allowed.includes(u.hostname) || u.username || u.password || u.port || u.pathname === '/') return
    u.search = ''
    u.hash = ''
    return u.href
  } catch { return }
}

const relevant = /\b(?:DNS(?:SEC)?|domain name system|C2|command[ -]and[ -]control|phishing|malicious (?:domains?|hostnames?)|indicators of compromise|IOCs|DGA|domain (?:generation|hijacking|shadowing|fronting))\b/i
const asArray = (v: unknown): unknown[] => Array.isArray(v) ? v : v == null ? [] : [v]
const field = (v: unknown) => typeof v === 'string' ? v : ''

async function research(source: typeof publishers[number], since: number, fetcher: typeof fetch) {
  const [name, endpoint, allowed] = source
  const xml = await read(fetcher, endpoint, 4_000_000)
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) throw Error('XML declarations are disabled')
  const parser = new XMLParser({
    ignoreAttributes: false, processEntities: false, parseTagValue: false,
    maxNestedTags: 60, ignoreDeclaration: true
  })
  const doc = parser.parse(xml, true)
  const entries = asArray(doc?.rss?.channel?.item ?? doc?.feed?.entry)
  if (!entries.length || entries.length > 3000) throw Error('Invalid feed')
  const leads: Lead[] = []
  const findings: Finding[] = []
  let valid = 0
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue
    const row = entry as Record<string,unknown>
    const published = Date.parse(field(row.pubDate ?? row.published ?? row.updated))
    const updated = Date.parse(field(row.updated))
    const title = line(field(row.title) || field((row.title as Record<string,unknown>)?.['#text']), 150)
    const url = asArray(row.link).map(link => reportUrl(
      typeof link === 'string' ? link : (link as Record<string,unknown>)?.['@_href'], allowed
    )).find(Boolean)
    if (!title || !url || !Number.isFinite(published) || published > Date.now() + 86400000) continue
    valid++
    const lead = { title, url, published: day(published) }
    const html = field(row['content:encoded'])
    const finding = name === 'Microsoft' ? microsoftReport(lead, html) : undefined
    if (finding) findings.push(finding)
    else if (Math.max(published, updated || 0) >= since &&
      relevant.test([title, field(row.description), field(row.summary), html].join(' '))) leads.push(lead)
  }
  if (!valid) throw Error('No trusted entries')
  return { name, leads, findings }
}

export async function collect(sinceMs: number, fetcher: typeof fetch = fetch) {
  if (!Number.isFinite(sinceMs)) throw Error('Invalid lookback')
  const [data, feeds] = await Promise.all([
    catalog(fetcher), Promise.allSettled(publishers.map(p => research(p, sinceMs, fetcher)))
  ])
  const checked = data ? [data.name] : []
  const missing = data ? [] : ['CISA and mirror']
  const findings = data?.findings ?? []
  const leads = new Map<string, Lead>()
  feeds.forEach((r, i) => {
    if (r.status === 'rejected') { missing.push(publishers[i][0]); return }
    checked.push(r.value.name)
    findings.push(...r.value.findings)
    for (const item of r.value.leads) leads.set(item.url, item)
  })
  const unique = [...new Map(findings.map(f => [f.id, f])).values()]
  const limited = [...leads.values()].sort((a,b) => b.published.localeCompare(a.published)).slice(0, 20)
  const detail = [
    checked.length ? 'Read ' + checked.join(', ') + '.' : '',
    missing.length ? 'Unavailable or invalid feeds include ' + missing.join(', ') + '.' : '',
    leads.size ? 'Showing ' + limited.length + ' of ' + leads.size + ' research leads for review.' : ''
  ].filter(Boolean).join(' ')
  return { catalog: data?.catalog ?? 'Unavailable', total: data?.total ?? 0,
    partial: missing.length > 0, detail, findings: unique, leads: limited }
}
