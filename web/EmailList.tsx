// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'
import { Copy, Download, FileSpreadsheet, Mail, Share } from 'lucide-react'
import { composeLink, draftFile, validRecipient, validSender, type Mail as Report } from './ioc-mail'

export function download(file: Blob, name: string) {
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 30000)
}

export function EmailList({ report, from: accountEmail, authorize }: { authorize:()=>Promise<boolean>; report: Report; from: string }) {
  const [draftSender, setDraftSender] = useState('')
  const [address, setAddress] = useState('')
  const [note, setNote] = useState('')
  const [canShare, setCanShare] = useState(false)
  const [downloaded, setDownloaded] = useState(false)
  const [sharing, setSharing] = useState(false)
  const [file] = useState(() => new File([report.csv], report.filename, { type: 'text/csv' }))
  const to = address.trim()
  const valid = validRecipient(to)
  // A username has no associated mailbox. A typed sender belongs to this draft only.
  const from = accountEmail || draftSender.trim().toLowerCase()
  const senderReady = validSender(from)
  const inline = composeLink(from, valid ? to : '', report.subject, report.body)
  const brief = composeLink(from, to, report.subject, report.summary + '\r\n\r\nSee the attached file ' + report.filename + '.')
  useEffect(() => {
    try { setCanShare(!!navigator.canShare?.({ files: [file] })) }
    catch { setCanShare(false) }
  }, [file])
  async function share() {
    if(!await authorize())return
    setSharing(true)
    setNote('')
    try {
      await navigator.share({ files: [file], title: report.subject, text: report.summary })
    } catch (e) {
      if (!(e instanceof Error && e.name === 'AbortError')) setNote('Sharing is unavailable. Download the CSV and attach it in your mail app.')
    } finally { setSharing(false) }
  }
  async function copy() {
    if(!await authorize())return
    try {
      await navigator.clipboard.writeText(report.body)
      setNote('Copied the full list. Paste it into your email.')
    } catch {
      setNote('Clipboard access is unavailable. Use Download CSV or select the list below.')
    }
  }
  return <div className="reader emailReader">
    <div className="emailScope"><FileSpreadsheet/>
      <div><b>{report.count} unique {report.count === 1 ? 'host' : 'hosts'}</b>
        <small>All matching results across pages, with duplicates combined.</small></div>
    </div>
    {accountEmail ? <div className="emailFrom">
      <small>From</small>
      {senderReady ? <strong>{from}</strong> : <span role="alert">Sender unavailable. Refresh Watchtower.</span>}
    </div> : <label className="field">From <small>(for this draft only)</small>
      <span className="input"><Mail/><input type="email" autoComplete="off" placeholder="Your email address"
        value={draftSender} maxLength={254} autoCapitalize="none" spellCheck={false} aria-invalid={!!from && !senderReady}
        onChange={e => { setDraftSender(e.target.value); setNote('') }}/></span>
      {from && !senderReady && <small role="alert">Enter one valid sender address.</small>}
    </label>}
    <label className="field">To <small>(optional)</small>
      <span className="input"><Mail/><input type="email" autoComplete="off" placeholder="Recipient email address"
        value={address} maxLength={254} autoCapitalize="none" spellCheck={false} aria-invalid={!valid}
        onChange={e => { setAddress(e.target.value); setNote('') }}/></span>
      {!valid && <small role="alert">Enter one valid email address or leave it blank.</small>}
    </label>
    <div className="mailSubject"><small>Subject</small><strong>{report.subject}</strong></div>
    <p>{report.summary}</p>
    <div className="emailActions">
      {inline && <button className="primary" disabled={!valid} onClick={async () => {
        if(!await authorize())return
        window.open(inline, '_blank', 'noopener,noreferrer')
      }}><Mail/>Open Gmail</button>}
      <button className={inline ? 'secondary' : 'primary'} disabled={!valid || !senderReady} onClick={async () => {
        if(!await authorize())return
        download(new Blob([draftFile(from, to, report)], { type: 'message/rfc822' }), report.filename.replace(/csv$/, 'eml'))
        setNote('Draft prepared with ' + report.filename + ' attached. Review From before sending.')
      }}><Mail/>Download email draft</button>
      <button className="secondary" onClick={async () => {
        if(!await authorize())return
        download(file, report.filename)
        setDownloaded(true)
        setNote('Attach ' + report.filename + ' in your mail app before sending.')
      }}><Download/>Download CSV</button>
      {canShare && <button className="secondary" disabled={sharing} onClick={share}><Share/>Share CSV</button>}
    </div>
    <p className="emailHelp">{!from ? 'Enter your email address to prepare a draft, or download the CSV and attach it yourself.' :
      inline ? 'Gmail opens with the list in the message. The email draft includes a CSV attachment.' :
      'Open the .eml draft with its CSV attachment in your mail app, or download the CSV and attach it yourself.'}
      {senderReady && ' Check that From matches the address above before sending.'}
      {canShare && ' Share CSV uses the account you choose in the receiving app.'}</p>
    {downloaded && !inline && brief && <button className="link" disabled={!valid} onClick={async () => {
        if(!await authorize())return
      if (brief) window.open(brief, '_blank', 'noopener,noreferrer')
    }}>Open Gmail to attach the downloaded CSV</button>}
    <div role="status" className="emailNote">{note}</div>
    <div className="emailHeading"><h3>List preview</h3>
      <button className="link row" onClick={copy}><Copy/>Copy list</button>
    </div>
    <ul className="emailRows">{report.rows.map(([host, detail]) =>
      <li key={host}><code>{host}</code><small>{detail}</small></li>)}</ul>
  </div>
}
