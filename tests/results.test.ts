// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { makeMail } from '../web/ioc-mail.ts'
import { infobloxCredit, type Entry } from '../web/model.ts'
import { findingRows, hostRows, snapshot } from '../web/results.ts'

const report = (id: string, names: string[], saved = false): Entry => ({
  id, title: 'Analysis of alpha.example.test', category: 'Malicious host', confidence: 'Moderate',
  published: '2026-02-01', updated: Date.parse('2026-02-02'), summary: 'Research',
  indicators: names.map(name => ({name, role: 'Delivery', confidence: 'Moderate', evidence: 'Observed'})),
  sources: [{name: 'Publisher ' + id, url: 'https://publisher.example.test/' + id}],
  saved, status: 'New', revision: 'internal-marker', baseline: false, gap: '', checks: [], evidence: ''
})

test('one hostname stays one across hosts JSON, email and CSV even when it appears in the report title', () => {
  const source = report('one', ['alpha.example.test', 'bravo.example.test'], true)
  for (const section of [{}, {savedOnly: true}, {hostsOnly: true}]) {
    const filtered = snapshot([source], {query: 'ALPHA[.]example[.]test.', ...section})
    const hosts = hostRows(filtered)
    const full = findingRows(filtered)
    const mail = makeMail(filtered)
    assert.equal(filtered.groups.length, 1)
    assert.equal(filtered.matchCounts.get(source.id), 1)
    assert.equal(hosts[0].name, 'alpha[.]example[.]test')
    assert.equal(mail.count, 1)
    assert.match(mail.csv, /alpha\[\.\]example\[\.\]test/)
    assert.match(mail.body, /alpha\[\.\]example\[\.\]test/)
    assert.doesNotMatch(JSON.stringify({mail, hosts}), /bravo|internal-marker|alpha\.example\.test/)
    assert.equal(full[0].indicators[1].name, 'bravo[.]example[.]test')
    assert.equal(full[0].updated, '2026-02-02T00:00:00.000Z')
    assert.equal(full[0].revision, source.revision)
  }
})

test('two reports with four evidence records retain both assessments in three host groups', () => {
  const first = report('one', ['example.test', 'a.example.test'])
  const second = report('two', ['EXAMPLE[.]TEST.', 'b.example.test'])
  second.indicators[0].role = 'Phishing'
  second.indicators[0].confidence = 'High'
  const filtered = snapshot([first, second], {})
  const rows = hostRows(filtered)
  assert.deepEqual(filtered.groups.map(group => group.name), ['example.test', 'a.example.test', 'b.example.test'])
  assert.equal(rows.length, 3)
  assert.equal(rows.flatMap(row => row.evidence).length, 4)
  assert.deepEqual(rows[0].evidence.map(e => e.reportId), ['one', 'two'])
  const mail = makeMail(filtered)
  assert.equal(mail.count, 3)
  assert.match(mail.csv, /"Delivery \| Phishing","Moderate \| High"/)
  assert.match(mail.rows[0][1], /Publisher one.*Publisher two/)
  assert.equal(snapshot([first,second], {query:'example.test'}).groups.length, 1)
  assert.equal(snapshot([first,second], {query:'a.example.test'}).findings.length, 1)
})

test('saved, status, publisher, query and confidence filter evidence before host grouping', () => {
  const saved = report('saved', ['a.test','b.test'], true)
  saved.indicators[0].confidence = 'High'
  saved.status = 'Reviewed'
  const other = report('other', ['a.test'])
  other.status = 'Reviewed'
  other.indicators[0].confidence = 'High'
  const pending = report('pending', ['a.test'], true)
  pending.indicators[0].confidence = 'High'
  const items = [saved, other, pending]
  const filters = {confidence: 'High', savedOnly: true, status: 'Reviewed', query: 'delivery'}
  const filtered = snapshot(items, filters)
  assert.equal(filtered.groups.length, 1)
  assert.equal(filtered.groups[0].evidence.length, 1)
  assert.equal(filtered.groups[0].evidence[0].a.id, 'saved')
  assert.equal(snapshot(items, {...filters, source: 'Publisher other'}).findings.length, 0)
  assert.equal(snapshot(items, {source: 'Publisher other'}).groups[0].evidence.length, 1)
  // Same report and revision, but a different personal review overlay.
  assert.equal(snapshot([{...saved, saved:false}], filters).groups.length, 0)
  assert.doesNotMatch(makeMail(filtered).body, /Publisher (pending|other)/)
})

test('only explicit full-finding JSON includes a zero-host KEV and all pages are considered', () => {
  const kev = report('kev', [])
  kev.category = 'DNS exploitation'
  kev.cve = 'CVE-2025-90001'
  kev.kevAdded = '2026-02-01'
  kev.confidence = 'High'
  const only = snapshot([kev], {source: 'CISA KEV', query: kev.cve})
  assert.deepEqual(hostRows(only), [])
  assert.throws(() => makeMail(only))
  assert.equal(findingRows(only)[0].cve, kev.cve)
  assert.equal(snapshot([kev], {hostsOnly:true}).findings.length, 0)
  const items = Array.from({length: 115}, (_, k) => report('report-' + k, ['h' + k + '.test']))
  const filtered = snapshot([kev, ...items], {})
  assert.equal(filtered.groups.length, 115)
  assert.equal(findingRows(filtered).length, 116)
  assert.equal(hostRows(filtered).at(-1)?.name, 'h114[.]test')
  assert.match(makeMail(filtered).csv, /h114\[\.\]test/)
})

test('Infoblox narrows to correlated evidence, preserves confidence and credits each output', () => {
  const a = report('one', ['a.test', 'b.test'])
  a.indicators[0].infoblox = [{classification:'suspicious', detected:'2026-02-20'}]
  const filtered = snapshot([a], {source:'Infoblox'})
  const mail = makeMail(filtered)
  assert.equal(filtered.groups.length, 1)
  assert.equal(filtered.groups[0].name, 'a.test')
  assert.equal(hostRows(filtered)[0].evidence[0].confidence, 'Moderate')
  assert.equal(hostRows(filtered)[0].evidence[0].attribution, infobloxCredit)
  assert.equal(findingRows(filtered)[0].indicators[0].attribution, infobloxCredit)
  for(const output of [mail.csv, mail.body, mail.summary]) assert.ok(output.includes(infobloxCredit))
  assert.match(mail.csv, /suspicious.*2026-02-20/)
  assert.doesNotMatch(mail.csv, /b\[\.\]test/)
  const sibling = makeMail(snapshot([a], {query:'b.test'}))
  assert.doesNotMatch(sibling.csv + sibling.body, /Infoblox|suspicious/)
})
