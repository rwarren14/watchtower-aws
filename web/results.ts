// SPDX-License-Identifier: Apache-2.0
import { defang, infobloxCredit, type Entry } from './model'

type Indicator = Entry['indicators'][number]
type Match = { a: Entry; i: Indicator }
export type HostGroup = { name: string; evidence: Match[] }
export type Snapshot = { findings: Entry[]; groups: HostGroup[]; matchCounts: Map<string, number> }
type Filters = {
  query?: string
  source?: string
  confidence?: string
  status?: string
  savedOnly?: boolean
  hostsOnly?: boolean
}

export const hostKey = (value: string) =>
  value.trim().toLowerCase().replaceAll('[.]', '.').replace(/\.$/, '')

export function groupHosts<T extends {i: {name: string}}>(matches: T[]) {
  const groups = new Map<string, {name: string; evidence: T[]}>()
  for (const match of matches) {
    const name = hostKey(match.i.name)
    if (!name) continue
    const group = groups.get(name)
    if (group) group.evidence.push(match)
    else groups.set(name, {name, evidence: [match]})
  }
  return [...groups.values()]
}

function publisherMatches(a: Entry, source: string) {
  switch (source) {
    case 'All sources': return true
    case 'CISA KEV': return !!a.kevAdded
    case 'Research': return !a.kevAdded
    // A match here depends on the exact indicator, not report membership.
    case 'Infoblox': return true
    default: return a.sources.some(s => s.name === source)
  }
}

// Always filter the particular user's evidence before grouping. Keep complete
// reports separate so a host export can't accidentally include sibling names.
export function snapshot(items: Entry[], {
  query = '', source = 'All sources', confidence = 'All confidence',
  status = 'All statuses', savedOnly = false, hostsOnly = false
}: Filters = {}): Snapshot {
  const term = hostKey(query)
  const exact = /^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/.test(term)
  const findings: Entry[] = []
  const matchCounts = new Map<string, number>()
  const evidence: Match[] = []
  const anyConfidence = confidence === 'All confidence'

  for (const a of items) {
    if ((savedOnly && !a.saved) || (status !== 'All statuses' && status !== a.status) ||
        !publisherMatches(a, source)) continue
    const reportMatch = !term || (!exact && [a.title, a.category, a.cve, a.summary, ...a.sources.map(s => s.name)]
      .join(' ').toLowerCase().includes(term))
    let matched = 0
    for (const i of a.indicators) {
      if (!anyConfidence && i.confidence !== confidence) continue
      if (source === 'Infoblox' && !i.infoblox?.length) continue
      const name = hostKey(i.name)
      if (!name) continue
      const context = i.infoblox?.length ? ' infoblox ' + i.infoblox.map(v => v.classification).join(' ') : ''
      const hostMatch = exact ? name === term : (name + ' ' + i.role.toLowerCase() + context).includes(term)
      if (!reportMatch && !hostMatch) continue
      matched++
      evidence.push({ a, i })
    }
    if (matched) matchCounts.set(a.id, matched)
    if (matched || (!hostsOnly && source !== 'Infoblox' && !a.indicators.length &&
        reportMatch && (anyConfidence || confidence === a.confidence))) findings.push(a)
  }
  return { findings, groups: groupHosts(evidence), matchCounts }
}

export function hostRows({ groups }: Snapshot) {
  return groups.map(({ name, evidence }) => ({
    name: defang(name),
    evidence: evidence.map(({ a, i }) => ({
      reportId: a.id, sources: a.sources, published: a.published, updatedOn: a.updatedOn,
      cve: a.cve, kevAdded: a.kevAdded, role: i.role, confidence: i.confidence, evidence: i.evidence,
      ...(i.infoblox?.length ? { infoblox: i.infoblox, attribution: infobloxCredit } : {})
    }))
  }))
}

// Preserve the existing full-report array contract, with additive attribution.
export function findingRows({ findings }: Snapshot) {
  return findings.map(a => ({
    ...a,
    indicators: a.indicators.map(i => ({
      ...i, name: defang(hostKey(i.name)),
      ...(i.infoblox?.length ? { attribution: infobloxCredit } : {})
    })),
    updated: new Date(a.updated).toISOString()
  }))
}
