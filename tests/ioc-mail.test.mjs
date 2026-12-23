// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import test from 'node:test'
import { makeMail, draftFile, composeLink, gmailDraftUrl, validRecipient } from '../web/ioc-mail.ts'

const sender = 'watchtower.test@example.org'
const row = (name, role='Delivery', confidence='High') => ({
  a: { published:'2026-01-01', sources:[{name:'Example Research', url:'https://research.example.test'}],
    saved:true, status:'Reviewed', evidence:'PRIVATE_TEST_MARKER', revision:'private-id' },
  i: { name, role, confidence, evidence:'also-private' }
})
test('snapshot combines exact hosts and retains distinct contexts', () => {
  const first = row('EXAMPLE.test.')
  const report = makeMail([first, row('example[.]test'),row('example.test', 'C2','Moderate'),row('a.example.test')], new Date('2026-12-20T01:00:00Z'))
  first.i.name = 'changed.test'
  assert.equal(report.count,2)
  assert.match(report.subject, /2026-12-19$/)
  assert.match(report.rows[0][1], /Delivery.*High.*C2.*Moderate/)
  assert.equal(report.rows[0][1].match(/Delivery/g).length,1)
  assert.match(report.csv, /"Delivery \| C2","High \| Moderate"/)
  assert.match(report.csv, /"CVE","KEV added"/)
  assert.match(report.body,/example\[\.\]test/)
  assert.doesNotMatch(JSON.stringify(report),/changed|PRIVATE_TEST_MARKER|private|Reviewed|example\.test/)
  assert.throws(() => makeMail([]))
})
test('free text and CSV are inert, quoted and defanged', () => {
  const report = makeMail([row('sample.test',' =SUM(1,2) "formula"\r\nhttps://host.test/path')])
  assert.match(report.csv, /"'=SUM\(1,2\) ""formula"" hxxps:\/\/host\[\.\]test/)
  assert.equal(report.csv.trim().split('\r\n').length,2)
})
test('only one optional recipient, no injected mail headers', () => {
  const m = makeMail([row('a.test')])
  for (const s of ['a@example.com\nBcc:x@example.org','a@example.com%0d%0a','a@example.com?bcc=x@example.org','a@example.com,x@example.org','a@example..com','a@','a@example.com\n']) {
    assert.equal(validRecipient(s),false)
    assert.equal(gmailDraftUrl(sender,s,m.subject,m.body),null)
    assert.throws(() => draftFile(sender,s,m))
  }
  assert.equal(validRecipient(''),true)
  const href = gmailDraftUrl(sender,'user+tag@example.org',m.subject,m.body)
  assert.equal(new URL(href).searchParams.get('body'),m.body)
  assert.equal(new URL(href).searchParams.get('su'),m.subject)
  const url = new URL(href)
  assert.equal(url.origin, 'https://mail.google.com')
  assert.equal(url.pathname, '/mail/u/')
  assert.equal(url.searchParams.get('view'),'cm')
  assert.equal(url.searchParams.get('to'),'user+tag@example.org')
  assert.deepEqual(url.searchParams.getAll('authuser'),[sender])
  assert.throws(() => draftFile(sender,'',{...m,subject:'a\r\nCc: bad@example.org'}))
})
test('long lists retain all pages and round-trip CSV in unsent MIME draft', () => {
  const report = makeMail(Array.from({length:800},(_,n) => row('h'+n+'.example.test','Exfiltration – Δ')))
  assert.equal(gmailDraftUrl(sender,'',report.subject,report.body),null)
  const eml = draftFile(sender,'user@example.org',report)
  assert.match(eml,/^X-Unsent: 1\r\nFrom: watchtower\.test@example\.org\r\nTo: user@example.org\r\nSubject: Watchtower/)
  const attachment=eml.split('Content-Transfer-Encoding: base64\r\n\r\n')[2].split('\r\n--')[0]
  assert.equal(Buffer.from(attachment,'base64').toString('utf8'),report.csv)
  assert.equal(report.csv.trim().split('\r\n').length,801)
  assert.match(report.csv,/h799\[\.\]example\[\.\]test/)
})

test('no sender fallback or header injection, even for an optional recipient', () => {
  const report = makeMail([row('a.test', 'test &authuser=other &bcc=other')])
  for (const bad of [undefined, '', 'not-an-email', 'a@example.com\r\nBcc: other@example.com', 'x&to=me@example.com']) {
    assert.equal(gmailDraftUrl(bad, '', report.subject, report.body), null)
    assert.equal(composeLink(bad, '', report.subject, report.body), null)
    assert.throws(() => draftFile(bad, '', report))
  }
  const url = new URL(gmailDraftUrl(sender, '', report.subject, report.body))
  assert.deepEqual(url.searchParams.getAll('authuser'), [sender])
  assert.equal(url.searchParams.has('bcc'), false)
  const headers = draftFile(sender, '', report).split('\r\n\r\n')[0]
  assert.deepEqual(headers.match(/^From: .*$/gm), ['From: ' + sender])
  assert.doesNotMatch(headers, /^(?:To|Bcc|Cc):/mi)
})

test('delegated accounts can export drafts using their own address without opening another Gmail account', () => {
 const report = makeMail([row('a.test')])
 const analyst = 'analyst@example.test'
 assert.equal(composeLink(analyst,'',report.subject,report.body), null)
 assert.match(draftFile(analyst,'',report),/From: analyst@example\.test/)
})
