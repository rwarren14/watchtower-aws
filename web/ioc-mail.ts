// SPDX-License-Identifier: Apache-2.0
import { defang, infobloxCredit, type Finding } from './model'
import { groupHosts, type Snapshot } from './results'

export type HostMatch = {
  a: Partial<Pick<Finding, 'id'>> & Pick<Finding, 'published' | 'updatedOn' | 'cve' | 'kevAdded' | 'sources'>
  i: Pick<Finding['indicators'][number], 'name' | 'role' | 'confidence' | 'infoblox'>
}

// The monitor accepts external reporting. Keep free text on one line and
// neutralize domains even when they appear in a role or a publisher name.
function label(value: string) {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, ' ')
    .replace(/\s+/g, ' ').trim().replace(/https?:\/\//gi, 'hxxps://')
    .replace(/\[\.\]/g, '.').replace(/\.(?=[a-z0-9_-])/gi, '[.]')
}

function cell(value: string) {
  const safe = /^[\s]*[=+@\-＝＋＠－]/u.test(value) ? "'" + value : value
  return '"' + safe.replaceAll('"', '""') + '"'
}

export function makeMail(input: HostMatch[] | Snapshot, now = new Date()) {
  const groups = Array.isArray(input) ? groupHosts(input) : input.groups
  if (!groups.length) throw new Error('No indicators to email.')
  const day = new Intl.DateTimeFormat('sv-SE', { timeZone: 'America/New_York' }).format(now)
  const hosts = groups.map(({name, evidence}) => {
    const entries = new Map<string, string[]>()
    const hasInfoblox = evidence.some(({i}) => i.infoblox?.length)
    for (const { a, i } of evidence) {
      const fields = [i.role, i.confidence, a.sources.map(s => s.name).join(', '), a.updatedOn || a.published,
        a.cve || '', a.kevAdded || '', a.id || '',
        i.infoblox?.map(v => v.classification + ' (' + v.detected + ')').join(', ') || ''].map(label)
      const [role, confidence, publisher, date, cve, kev, id, classification] = fields
      const caption = [role, confidence + ' confidence', cve, kev && 'KEV added ' + kev, publisher, date, id,
        classification && 'Infoblox ' + classification]
        .filter(Boolean).join(' · ')
      entries.set(caption, fields)
    }
    return { host: defang(name), entries, hasInfoblox }
  })
  const credited = hosts.some(h => h.hasInfoblox)
  const rows = hosts.map(({host, entries}) => [host, [...entries.keys()].join(' | ')])
  const count = rows.length
  const description = count + ' defanged DNS ' + (count === 1 ? 'indicator' : 'indicators')
  const subject = 'Watchtower | ' + description + ' | ' + day
  const summary = 'For review only. A DNS lookup alone does not establish a connection or compromise. Check report dates before taking action.' +
    (credited ? ' ' + infobloxCredit : '')
  const body = [summary, ...rows.map(([host, details]) => host + '\r\n' + details)].join('\r\n\r\n')
  const columns = ['Reported role', 'Confidence', 'Source', 'Report date', 'CVE', 'KEV added', 'Report ID']
  if (credited) columns.push('Infoblox classification (detected)')
  const records = hosts.map(({host, entries, hasInfoblox}) => {
    const details = [...entries.values()]
    // Keep the same report order across columns for a host with multiple sources.
    const row = [host, ...columns.map((_, k) => {
      const values = details.map(fields => fields[k])
      return values.some(Boolean) ? values.map(v => v || 'N/A').join(' | ') : ''
    })]
    if (credited) row.push(hasInfoblox ? infobloxCredit : '')
    return row
  })
  if (credited) columns.push('Attribution')
  const csv = '\ufeff' + [['Defanged hostname', ...columns], ...records]
    .map(row => row.map(cell).join(',')).join('\r\n') + '\r\n'
  return { subject, summary, body, csv, count, rows, filename: 'watchtower-iocs-' + day + '.csv' }
}
export type Mail = ReturnType<typeof makeMail>

// A single optional address. Disallow URI delimiters and encoded headers.
export function validRecipient(to: string) {
  if (!to) return true
  const local = to.split('@')[0]
  return to.length <= 254 && local.length <= 64 && !local.startsWith('.') && !local.endsWith('.') &&
    !to.includes('..') && /^[a-z\d_.+'-]+@(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i.test(to)
}

export function validSender(from: string) {
  return !!from && validRecipient(from)
}

// Gmail selects the signed-in account. The user still confirms From and Send.
export function composeLink(from: string, to: string, subject: string, body: string) {
  return from?.endsWith('@gmail.com') ? gmailDraftUrl(from, to, subject, body) : null
}

export function gmailDraftUrl(from: string, to: string, subject: string, body: string) {
  if (!validSender(from) || !validRecipient(to) || /[\r\n]/.test(subject)) return null
  const query = new URLSearchParams({authuser: from, view: 'cm', fs: '1', to, su: subject, body})
  const href = 'https://mail.google.com/mail/u/?' + query.toString()
  return href.length <= 1800 ? href : null
}

function mimeBase64(s: string) {
  const bytes = new TextEncoder().encode(s)
  let raw = ''
  for (let i = 0; i < bytes.length; i += 8192) raw += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return btoa(raw).match(/.{1,76}/g)?.join('\r\n') ?? ''
}

// For desktop mail clients that support opening unsent RFC 822 messages.
// Only generated ASCII headers are allowed. Both parts are always base64.
export function draftFile(from: string, to: string, mail: Mail) {
  if (!validSender(from) || !validRecipient(to) || /[^ -~]/.test(mail.subject) || !/^watchtower-iocs-[\d-]+\.csv$/.test(mail.filename))
    throw new Error('Invalid draft headers.')
  const boundary = 'watchtower-ioc-list'
  return ['X-Unsent: 1', 'From: ' + from, ...(to ? ['To: ' + to] : []), 'Subject: ' + mail.subject, 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="' + boundary + '"', '',
    '--' + boundary, 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '',
    mimeBase64(mail.summary + '\r\n\r\nSee the attached list of ' + mail.count + ' defanged DNS indicators.'),
    '--' + boundary, 'Content-Type: text/csv; charset=utf-8; name="' + mail.filename + '"',
    'Content-Disposition: attachment; filename="' + mail.filename + '"', 'Content-Transfer-Encoding: base64', '',
    mimeBase64(mail.csv), '--' + boundary + '--', ''].join('\r\n')
}
