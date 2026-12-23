// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { AlertCircle, Check, Eye, ListChecks, Mail, RefreshCw, Search, ShieldCheck, UserPlus, X } from 'lucide-react'
import { validRecipient } from './ioc-mail'
import './users.css'

const roles = {
  viewer: { label: 'Viewer', icon: Eye, help: 'Read findings, indicators and monitoring history.' },
  analyst: { label: 'Analyst', icon: ListChecks, help: 'Review and bookmark findings, export results and email IOCs.' },
  admin: { label: 'Admin', icon: ShieldCheck, help: 'All analyst permissions, plus user creation, invitations and access management.' }
}
type Role = keyof typeof roles
type User = {
  email: string
  role: Role
  status: 'pending' | 'expired' | 'active' | 'disabled'
  owner: boolean
  self: boolean
  selfRegistered?: boolean
  expires: number | null
  version: string
  delivery?: 'draft' | 'queued' | 'sending' | 'sent' | 'failed' | 'self'
  issue?: string | null
  sentAt?: number | null
}
type Roster = { users: User[], sender: string, lastCheck: number | null }
const labels = {
  create: 'Create user', send: 'Send invite', role: 'Change role',
  disable: 'Disable user', restore: 'Restore access', revoke: 'Revoke invite', renew: 'Renew invite'
}
type Action = keyof typeof labels
type Selection = { action: 'create' } | { action: Exclude<Action, 'create'>, user: User }
const roleNames = Object.keys(roles) as Role[]
const errorMessage = (e: unknown) => e instanceof Error ? e.message : 'Unable to update users. Try again.'
const formatTime = (expires: number) => new Date(expires).toLocaleString('en-US', {
  month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short'
})

async function requestUsers(body?: object, signal?: AbortSignal): Promise<Roster> {
  const response = await fetch('/api/users', {
    method: body ? 'POST' : 'GET', cache: 'no-store', signal,
    headers: { 'Content-Type': 'application/json', 'X-Watch': 'browser', 'X-Watch-Api': '1' },
    body: body ? JSON.stringify(body) : undefined
  })
  const data = await response.json().catch(() => null) as (Roster & {error?: string}) | null
  if (!response.ok || !data || !Array.isArray(data.users)) throw Error(data?.error || 'Unable to load the user list. Please refresh.')
  return data
}

function RoleHelp() {
  return <aside className="panel user-guide" aria-label="Role permissions">
    <h2>Roles</h2>
    {roleNames.map(role => {
      const { icon: Icon, label, help } = roles[role]
      return <div key={role}><h3 className="row"><Icon/>{label}</h3><p>{help}</p></div>
    })}
  </aside>
}

function buttonLabel(action: Action, user?: User) {
  if (action === 'send' && user?.delivery === 'sent') return 'Resend invite'
  if (action === 'send' && user?.delivery === 'failed') return 'Retry invite'
  return labels[action]
}

function Delivery({user}: {user: User}) {
  const labels = {draft: 'Not sent', queued: 'Queued', sending: 'Sending…', sent: 'Sent', failed: 'Delivery failed', self: 'Self-registered'}
  return <small className={user.delivery === 'failed' ? 'user-failure' : ''}>
    {labels[user.delivery ?? 'draft']}
    {user.delivery === 'sent' && user.sentAt ? ' ' + formatTime(user.sentAt) : ''}
    {user.delivery === 'failed' && user.issue && ' · ' + user.issue}
  </small>
}

function UserDialog({ selection, sender, close, complete }: {
  selection: Selection, sender: string, close: () => void, complete: (data: Roster, email: string) => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const action = selection.action
  const user = selection.action === 'create' ? undefined : selection.user
  const [email, setEmail] = useState(user?.email ?? '')
  const [role, setRole] = useState<Role>(user?.role ?? 'viewer')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const roleChoice = action === 'create' || action === 'role'
  const destructive = action === 'disable' || action === 'revoke'
  const details = {
    create: 'Use an email address only this person can access. You’ll confirm the invitation before sending it.',
    send: <>Watchtower will send a single-use link from <strong>{sender}</strong> through Amazon SES. The recipient opens the link to set a password, then signs in with their email and password.</>,
    role: 'Choose the permissions this user needs. They’ll need to sign in again.',
    disable: 'This ends their Watchtower sessions and prevents sign-in until an admin restores access.',
    restore: 'This user can sign in again with the role shown above.',
    revoke: 'This cancels the invitation and invalidates its link.',
    renew: 'This creates another seven-day invitation with the same role. You’ll confirm sending separately.'
  }
  useEffect(() => {
    const el = dialog.current!
    el.showModal()
    return () => el.close()
  }, [])
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const address = email.trim().toLowerCase()
    if (busy) return
    if (action === 'send' && (!user?.expires || user.expires <= Date.now())) return setError('This invite expired. Close this dialog and refresh the list to renew it.')
    if (user?.selfRegistered) {
      if (action !== 'disable' && action !== 'restore') return setError('Self-registered accounts can only be Analysts.')
    } else if (!address || !validRecipient(address)) return setError('Enter one valid email address.')
    setBusy(true)
    setError('')
    try {
      const data = await requestUsers({
        action, email: address, ...(user && {version: user.version}), ...(roleChoice && {role})
      })
      complete(data, address)
    } catch (e) {
      setError(errorMessage(e))
      setBusy(false)
    }
  }
  return <dialog className="small user-dialog" ref={dialog} aria-label={buttonLabel(action, user)}
    onCancel={event => { event.preventDefault(); if (!busy) close() }}>
    <div className="drawerTop"><h2>{buttonLabel(action, user)}</h2>
      <button className="icon" onClick={close} disabled={busy} aria-label="Close"><X/></button>
    </div>
    <div className="user-body">
      <form onSubmit={submit}>
          {user && <p className="user-recipient"><strong>{email}</strong><small>{roles[user.role].label}</small></p>}
          <p>{details[action]}</p>
          {action === 'send' && user && <>
            <p>Watchtower checks the invitation queue hourly. {user.expires && <>The invitation expires on {formatTime(user.expires)}.</>}</p>
            {user.delivery === 'sent' && <div className="warn"><AlertCircle/>Resending invalidates the previous link. The new link has the same expiration date.</div>}
            {user.delivery === 'failed' && <div className="warn"><AlertCircle/>{user.issue || 'Delivery failed. Check the recipient before retrying.'}</div>}
          </>}
          {action === 'create' && <label className="field">Email address
            <span className="input"><Mail/><input type="email" required autoComplete="off" autoCapitalize="none"
              spellCheck={false} maxLength={254} value={email} disabled={busy}
              placeholder="name@example.com" onChange={e => {setEmail(e.target.value); setError('')}}/></span>
          </label>}
          {roleChoice && <fieldset disabled={busy}>
            <legend>Role</legend>
            {roleNames.map(key => <label key={key}>
              <input type="radio" name="role" checked={role === key} value={key} onChange={() => setRole(key)}/>
              <span><b>{roles[key].label}</b><small>{roles[key].help}</small></span>
            </label>)}
          </fieldset>}
          {role === 'admin' && !destructive && <div className="warn" role="status"><AlertCircle/>Admins can grant admin access to other people. Only choose this role for a trusted administrator.</div>}
          {error && <div role="alert" className="error"><AlertCircle/>{error}</div>}
          <div className="user-actions">
            <button type="button" className="secondary" onClick={close} disabled={busy}>{action === 'send' ? 'Not now' : 'Cancel'}</button>
            <button type="submit" className={'primary' + (destructive ? ' user-danger' : '')}
              disabled={busy || (action === 'role' && role === user?.role)}>
              {action === 'send' && <Mail/>}
              {busy ? 'Saving…' : action === 'role' ? 'Save role' : buttonLabel(action, user)}
            </button>
          </div>
      </form>
    </div>
  </dialog>
}

function UserRow({ user, choose }: { user: User, choose: (selection: Selection) => void }) {
  const status = user.status
  const actions: Exclude<Action, 'create'>[] = user.self || user.owner ? [] :
    user.selfRegistered ? (status === 'active' ? ['disable'] : status === 'disabled' ? ['restore'] : []) :
    status === 'active' ? ['role', 'disable'] : status === 'disabled' ? ['restore'] :
    status === 'expired' ? ['renew', 'revoke'] : user.delivery === 'sending' ? [] :
    user.delivery === 'queued' ? ['revoke'] : ['send', 'revoke']
  return <li className="user-row">
    <div className="user-identity">
      <strong>{user.email}</strong>
      {user.selfRegistered && <small>Self-registered · Analyst only</small>}
      {(user.owner || user.self) && <small>{[user.owner && 'Owner',user.self && 'You'].filter(Boolean).join(' · ')}</small>}
      {status === 'pending' && <Delivery user={user}/>}
      {!!user.expires && (status === 'pending' || status === 'expired') &&
        <small>{status === 'pending' ? 'Expires ' : 'Expired '}{formatTime(user.expires)}</small>}
    </div>
    <span>{roles[user.role].label}</span>
    <span className={'user-status ' + status}>{status[0].toUpperCase() + status.slice(1)}</span>
    {!!actions.length && <div className="user-ops">{actions.map(action =>
      <button key={action} className={'link' + (['disable', 'revoke'].includes(action) ? ' user-risk' : '')}
        aria-label={buttonLabel(action, user) + ' for ' + user.email}
        onClick={() => choose({action, user})}>{buttonLabel(action, user)}</button>
    )}</div>}
  </li>
}

export function Users() {
  const [data, setData] = useState<Roster>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [selection, setSelection] = useState<Selection>()
  const [query, setQuery] = useState('')
  async function load(signal?: AbortSignal) {
    setLoading(true)
    setNotice('')
    setError('')
    try { setData(await requestUsers(undefined, signal)) }
    catch (e) { if (!signal?.aborted) { setData(undefined); setError(errorMessage(e)) } }
    finally { if (!signal?.aborted) setLoading(false) }
  }
  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [])
  const users = data?.users ?? []
  const results = users.filter(user => user.email.toLowerCase().includes(query.trim().toLowerCase()))
  function choose(next: Selection) {
    setNotice('')
    setSelection(next)
  }
  function complete(next: Roster, email: string) {
    setData(next)
    const action = selection?.action
    if (action === 'create' || action === 'renew') {
      setQuery('')
      const invited = next.users.find(u => u.email.toLowerCase() === email && u.status === 'pending')
      if (invited) return setSelection({action: 'send', user: invited})
    }
    setSelection(undefined)
    if (action === 'send') return setNotice('Invitation queued for ' + email + '. Delivery runs hourly. Refresh to check progress.')
    const changed = action === 'role' ? 'Role updated' : action === 'disable' ? 'Access disabled' :
      action === 'restore' ? 'Access restored' : action === 'revoke' ? 'Invitation revoked' : 'User updated'
    setNotice(changed + ' for ' + email + '.')
  }
  return <section className="users-page" aria-label="User management">
    <div className="intro">
      <div><h1>Users</h1><p>{data?.lastCheck ? 'Last delivery check · ' + formatTime(data.lastCheck) : 'Manage access to Watchtower.'}</p></div>
      <button className="primary" disabled={!data || loading} onClick={() => choose({action: 'create'})}><UserPlus/>Create user</button>
    </div>
    {data && users.some(u=>u.status==='pending' && (u.delivery==='sending'||u.delivery==='queued')) &&
      (!data.lastCheck || Date.now()-data.lastCheck>90*60*1000) &&
      <div className="warn" role="status"><AlertCircle/>No recent delivery check. Check the invitation schedule and Amazon SES configuration.</div>}
    <div className="user-layout">
      <div className="panel list">
        <div className="toolbar">
          <label className="search"><Search/><input type="search" placeholder="Search by username or email" aria-label="Search by username or email" value={query} onChange={e => setQuery(e.target.value)}/></label>
          <button className="icon" aria-label="Refresh users" title="Refresh users" disabled={loading} onClick={() => void load()}><RefreshCw className={loading ? 'spin' : ''}/></button>
        </div>
        {notice && <div className="user-feedback" role="status"><Check/>{notice}</div>}
        {error && <div role="alert" className="error"><AlertCircle/>{error}</div>}
        <div className="user-row user-head" aria-hidden="true"><span>Username or email</span><span>Role</span><span>Status</span><span>Actions</span></div>
        {loading ? <div className="empty" role="status">Loading users…</div> : data &&
          <><ul>{results.map(user => <UserRow key={user.email} user={user} choose={choose}/>)}</ul>
            {results.length === 0 && <div className="empty">No users match your search.</div>}
            <div className="listFoot">{results.length} of {users.length} {users.length === 1 ? 'user' : 'users'}
              {query && <button className="link" onClick={() => setQuery('')}>Clear search</button>}
            </div></>}
      </div>
      <RoleHelp/>
    </div>
    {selection && data && <UserDialog key={selection.action} selection={selection} sender={data.sender} close={() => setSelection(undefined)} complete={complete}/>}
  </section>
}
