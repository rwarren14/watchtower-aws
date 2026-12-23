// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto'
import { XMLParser } from 'fast-xml-parser'
import { z } from 'zod'
import type { Finding, Lead, SourceHealth } from '../web/model.ts'
import { emptyPolicy, inspect, pausedSource, type Policy } from './feed-policy.ts'
import { collectInfoblox, type Snapshot } from './infoblox.ts'

export type Checkpoints = { policy?:Policy; checked: number; catalog?: string; sources?: SourceHealth[]; infoblox?: Snapshot }
export type Report = {
  catalog: string; total: number; partial: boolean; detail: string
  findings: Finding[]; leads: Lead[]; sources?: SourceHealth[]; infoblox?: Snapshot
}

const msDay = 86_400_000
class Unavailable extends Error {}
class Incomplete extends Error {}
class RegressedCatalog extends Error {}
const kevDays = 30
const leadLimit = 20

function failure(id: string, name: string, error: unknown, checked: number, prior?: SourceHealth): SourceHealth {
  const [state, reason] = error instanceof RegressedCatalog ? ['stale', 'No replacement as recent as the verified catalog'] as const :
    error instanceof Unavailable ? ['failed', 'Request failed'] as const :
    error instanceof Incomplete ? ['incomplete', 'Response exceeds processing limits'] as const :
    ['invalid', 'Invalid source format or no trusted entries'] as const
  return { id, name, attempted: checked, state, reason, success: prior?.success,
    count: prior?.count ?? 0, newest: prior?.newest, digest: prior?.digest }
}

function success(id: string, name: string, checked: number, prior: SourceHealth | undefined,
  { newest, count, digest, endpoint }: Pick<SourceHealth, 'newest'|'count'|'digest'|'endpoint'>): SourceHealth {
  const days = id === 'kev' ? kevDays : id === 'certcc' ? 120 : 45
  const stale = newest && Date.parse(day(checked)) - Date.parse(newest) > days * msDay
  return { id, name, attempted: checked, success: checked, newest, count, digest, endpoint,
    state: stale ? 'stale' : digest === prior?.digest ? 'unchanged' : 'ok',
    reason: stale ? 'Newest entry is over ' + days + ' days old' : undefined }
}
const hash = (text:string) => createHash('sha256').update(text).digest('hex')

// Use only fixed request targets. Never dereference a link, hostname, or
// enclosure found in a feed, even when the publisher is on this list.
const kev = [
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
]
const publishers = [
  ['microsoft', 'Microsoft', 'https://www.microsoft.com/en-us/security/blog/feed/', ['www.microsoft.com','techcommunity.microsoft.com']],
  ['google', 'Google', 'https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v', ['cloud.google.com']],
  ['huntress', 'Huntress', 'https://www.huntress.com/blog/rss.xml', ['www.huntress.com']],
  ['talos', 'Talos', 'https://blog.talosintelligence.com/rss/', ['blog.talosintelligence.com']],
  ['unit42', 'Unit 42', 'https://unit42.paloaltonetworks.com/feed/', ['unit42.paloaltonetworks.com']],
  ['cloudflare', 'Cloudflare', 'https://blog.cloudflare.com/rss/', ['blog.cloudflare.com']],
  ['certcc', 'CERT/CC', 'https://www.kb.cert.org/vuls/atomfeed/', ['www.kb.cert.org','kb.cert.org']],
] as const

async function read(fetcher: typeof fetch, url: string, limit: number) {
  const response = await fetcher(url, {
    signal: AbortSignal.timeout(10_000), redirect: 'error', credentials: 'omit',
    headers: { 'User-Agent': 'Watchtower/1.3.0 (defensive threat research)' }
  }).catch(() => { throw new Unavailable() })
  if (response.status !== 200 || !response.body || response.redirected) {
    await response.body?.cancel()
    throw new Unavailable()
  }
  if (Number(response.headers.get('content-length')) > limit) {
    await response.body.cancel()
    throw new Incomplete()
  }
  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { value, done } = await reader.read().catch(() => { throw new Unavailable() })
    if (done) break
    size += value.byteLength // fetch delivers decoded bytes, so enforce the limit again here.
    if (size > limit || chunks.length >= 8192) {
      await reader.cancel()
      throw new Incomplete()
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
  catalogVersion: z.string().max(20).regex(/^\d{4}\.\d{2}\.\d{2}(?:\.\d+)?$/),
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

async function readCatalog(fetcher: typeof fetch, checked: number, index: number) {
  const url = kev[index]
  const data = catalogSchema.parse(JSON.parse(await read(fetcher, url, 6_000_000)))
  const versionDay = data.catalogVersion.slice(0,10).replaceAll('.', '-')
  if (!z.string().date().safeParse(versionDay).success || Date.parse(versionDay) > checked + msDay)
    throw Error('Invalid catalog version date')
  const findings: Finding[] = []
  let newest = ''
  for (const v of data.vulnerabilities) {
    if (v.dateAdded > newest) newest = v.dateAdded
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
  if (Date.parse(newest) > checked + msDay) throw Error('Future catalog')
  return { name: index ? 'CISA mirror' : 'CISA', catalog: data.catalogVersion, total: data.count, findings,
    newest, digest: hash(JSON.stringify(data)), endpoint: index ? 'Mirror' : 'Primary' }
}

// The date is zero-padded. Optional same-day revision numbers (e.g. 9 and 10)
// must be compared numerically, including across upgrades from older state.
function compareVersion(a: string, b: string) {
  return a.slice(0,10).localeCompare(b.slice(0,10)) || Number(a.slice(11)) - Number(b.slice(11))
}

async function catalog(fetcher: typeof fetch, { checked, catalog: previous }: Checkpoints, prior?: SourceHealth) {
  let best: Awaited<ReturnType<typeof readCatalog>> | undefined
  let error: unknown
  for (const index of kev.keys()) {
    try {
      const data = await readCatalog(fetcher, checked, index)
      if ((prior?.newest && data.newest < prior.newest) ||
          (previous && previous !== 'Unavailable' && compareVersion(data.catalog, previous) < 0)) {
        error = new RegressedCatalog()
        continue
      }
      if (!best || data.newest > best.newest ||
          (data.newest === best.newest && compareVersion(data.catalog, best.catalog) > 0)) best = data
      if (Date.parse(day(checked)) - Date.parse(best.newest) <= kevDays * msDay) return best
    } catch (e) {
      if (!(error instanceof RegressedCatalog)) error = e
    }
  }
  if (best) return best // A valid but stale read is still marked partial.
  throw error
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
  if (hosts.size > 120) throw new Incomplete()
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

async function research(source: typeof publishers[number], since: number, fetcher: typeof fetch, checked: number) {
  const [id, name, endpoint, allowed] = source
  const xml = await read(fetcher, endpoint, 4_000_000)
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) throw Error('XML declarations are disabled')
  const parser = new XMLParser({
    ignoreAttributes: false, processEntities: false, parseTagValue: false,
    maxNestedTags: 60, ignoreDeclaration: true
  })
  const doc = parser.parse(xml, true)
  const entries = asArray(doc?.rss?.channel?.item ?? doc?.feed?.entry)
  if (entries.length > 3000) throw new Incomplete()
  const leads: Lead[] = []
  const findings: Finding[] = []
  let valid = 0, newest = -Infinity
  const digest = createHash('sha256')
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue
    const row = entry as Record<string,unknown>
    const published = Date.parse(field(row.pubDate ?? row.published ?? row.updated))
    const updated = Date.parse(field(row.updated))
    const title = line(field(row.title) || field((row.title as Record<string,unknown>)?.['#text']), 150)
    const url = asArray(row.link).map(link => reportUrl(
      typeof link === 'string' ? link : (link as Record<string,unknown>)?.['@_href'], allowed
    )).find(Boolean)
    if (!title || !url || !Number.isFinite(published) || published > checked + msDay) continue
    const date = Number.isFinite(updated) && updated <= checked + msDay ? Math.max(published, updated) : published
    newest = Math.max(newest, date)
    digest.update(JSON.stringify([url, title, published, date, row.description, row.summary, row['content:encoded']]))
    valid++
    const lead = { sourceId:id, title, url, published: day(published) }
    const html = field(row['content:encoded'])
    const finding = id === 'microsoft' ? microsoftReport(lead, html) : undefined
    if (finding) findings.push(finding)
    else if (date >= since &&
      relevant.test([title, field(row.description), field(row.summary), html].join(' '))) leads.push(lead)
  }
  if (!valid) throw Error('No trusted entries')
  return { name, leads, findings, attempts:entries.length,rejected:entries.length-valid, count: valid, newest: day(newest), digest: digest.digest('hex') }
}

// State from older releases has no per-source checkpoint. Only those reads need
// the overall fallback. A down publisher never widens another feed's window.
export async function collect(sinceMs: number, fetcher: typeof fetch = fetch,
  context: Checkpoints = { checked: Date.now() }) {
  if (!Number.isFinite(sinceMs) || !Number.isFinite(context.checked)) throw Error('Invalid lookback')
  const { checked, policy=emptyPolicy() } = context
  const prior = new Map(context.sources?.map(s => [s.id, s]))
  const [kevResult, feeds, intel] = await Promise.all([
    policy.paused.kev ? {error:null} : catalog(fetcher, context, prior.get('kev')).then(data => ({ data }), (error: unknown) => ({ error })),
    Promise.allSettled(publishers.map(async p => {
      if (policy.paused[p[0]]) throw new Unavailable()
      const checkpoint = prior.get(p[0])?.success
      return research(p, checkpoint == null ? sinceMs : checkpoint - 2 * msDay, fetcher, checked)
    })),
    collectInfoblox(context.infoblox, checked, fetcher, policy,prior.get('infoblox')).catch(() => ({
      snapshot: context.infoblox, health: { ...failure('infoblox', 'Infoblox', new Incomplete(), checked,
        prior.get('infoblox')), reason: 'Snapshot processing interrupted' }
    }))
  ])
  const lastKev = prior.get('kev')
  const status = 'error' in kevResult
    ? policy.paused.kev ? pausedSource('kev','CISA KEV',checked,lastKev)
      : failure('kev', 'CISA KEV', kevResult.error, checked, lastKev)
    : inspect(success('kev', 'CISA KEV', checked, lastKev,
      {...kevResult.data,count:kevResult.data.total}),lastKev,policy)
  const data = 'data' in kevResult && status.state!=='quarantined' ? kevResult.data : undefined
  const sources = [status]
  const findings = data?.findings ?? []
  const leads = new Map<string, Lead>()
  feeds.forEach((r, i) => {
    const [id, name] = publishers[i]
    if (r.status === 'rejected') {
      sources.push(policy.paused[id] ? pausedSource(id,name,checked,prior.get(id)) :
        failure(id, name, r.reason, checked, prior.get(id)))
      return
    }
    const verdict = inspect(success(id, name, checked, prior.get(id), r.value),prior.get(id),policy,r.value)
    sources.push(verdict)
    if (verdict.state==='quarantined') return
    findings.push(...r.value.findings)
    for (const item of r.value.leads) leads.set(item.url, item)
  })
  sources.push({ ...intel.health, success: intel.health.success ?? prior.get('infoblox')?.success })
  const unique = [...new Map(findings.map(f => [f.id, f])).values()]
  const limited = [...leads.values()].sort((a,b) => b.published.localeCompare(a.published)).slice(0, leadLimit)
  const read = sources.filter(s => s.state === 'ok' || s.state === 'unchanged')
  const issues = sources.filter(s => !read.includes(s))
  const detail = [
    read.length ? 'Read ' + read.map(s => s.id === 'kev' ? data?.name : s.name).join(', ') + '.' : '',
    issues.length ? 'Check coverage for ' + issues.map(s => s.id === 'kev' && !data ? 'CISA and mirror' : s.name).join(', ') + '.' : '',
    leads.size ? 'Showing ' + limited.length + ' of ' + leads.size + ' research leads for review (limit ' + leadLimit + ' per run).' : ''
  ].filter(Boolean).join(' ')
  return { catalog: data?.catalog ?? 'Unavailable', total: data?.total ?? 0, sources,
    partial: issues.length > 0, detail, findings: unique, leads: limited, infoblox: intel.snapshot }
}
