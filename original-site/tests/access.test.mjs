import assert from 'node:assert/strict'
import { createHash, createHmac, pbkdf2Sync } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import ts from 'typescript'

// Exercise the actual route handlers, password hashing and SQL in memory. Mock
// only the hosting boundary. No browser, network, deployed credentials or data.
function database(t, seedBeforeInvites) {
  const sql = new DatabaseSync(':memory:')
  t.after(() => sql.close())
  for (const file of readdirSync('drizzle').filter(f => f.endsWith('.sql')).sort()) {
    if (file === '0003_email_invitations.sql') seedBeforeInvites?.(sql)
    sql.exec(readFileSync('drizzle/' + file, 'utf8'))
  }
  const data = { id: 'example', indicators: [], sources: [{url: 'https://research.example.test/'}] }
  sql.prepare("INSERT INTO alerts VALUES ('example',?,'v1',1,'New',0,0)").run(JSON.stringify(data))
  function prepare(query, args = []) {
    const stmt = sql.prepare(query)
    return {
      bind: (...values) => prepare(query, values),
      first(column) {
        const row = stmt.get(...args)
        return (column ? row?.[column] : row) ?? null
      },
      all() {
        if (stmt.columns().length) return { success: true, results: stmt.all(...args) }
        return this.run()
      },
      run: () => ({ success: true, results: [], meta: stmt.run(...args) }),
    }
  }
  return {
    prepare,
    batch(list) {
      sql.exec('BEGIN')
      try {
        const results = list.map(s => s.all())
        sql.exec('COMMIT')
        return results
      } catch (err) {
        sql.exec('ROLLBACK')
        throw err
      }
    },
  }
}

const require = createRequire(import.meta.url)
const code = new Map()
function handlers(env, getChatGPTUser) {
  const modules = new Map([['cloudflare:workers', { env }], [resolve('app/chatgpt-auth.ts'), { getChatGPTUser }]])
  function load(id) {
    if (modules.has(id)) return modules.get(id)
    if (!code.has(id)) {
      const src = readFileSync(id, 'utf8').replaceAll('import.meta.env.DEV', 'false')
      const result = ts.transpileModule(src, {
        fileName: id,
        compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS }
      })
      code.set(id, new Function('exports', 'require', 'fetch', result.outputText + '\n//# sourceURL=' + id))
    }
    const exports = {}
    modules.set(id, exports)
    const localRequire = dep => {
      if (dep.startsWith('.')) return load(resolve(id, '..', dep.endsWith('.ts') ? dep : dep + '.ts'))
      return modules.get(dep) ?? require(dep)
    }
    code.get(id)(exports, localRequire, () => assert.fail('Unexpected external request'))
    return exports
  }
  return name => load(resolve('app/api', name, 'route.ts'))
}

const origin = 'https://watchtower.example.test'
const hash = value => createHash('sha256').update(value).digest('hex')
const serviceHeaders = scope => ({'X-Watch':scope,'X-Watch-Proof':hash('fixture:'+scope)})
const ownerId = 'site-owner-identity'
const login = 'owner@example.test'
const password = 'synthetic password for access tests'
const pepper = 'local fixture only'
const sample = { id: 'example', revision: 'v1' }
const create = (email, role = 'viewer') => ({ action: 'create', email, role })
const change = ({email, version}, action, role) => ({ email, version, action, role })
const find = (data, email) => data.users.find(user => user.email === email)

async function send(admin, draft) {
  assert.equal(draft.delivery, 'draft')
  const invited = find(await admin.request('users', change(draft, 'send')), draft.email)
  assert.equal(invited.delivery, 'queued')
  return invited
}

function workspace(t, seedBeforeInvites) {
  let identity
  const DB = database(t, seedBeforeInvites)
  const route = handlers({
    DB, WATCH_MONITOR_HASH:hash(serviceHeaders('monitor')['X-Watch-Proof']),
    WATCH_INVITATIONS_HASH:hash(serviceHeaders('invitations')['X-Watch-Proof']), WATCH_OWNER_HASH: createHash('sha256').update(ownerId).digest('hex'),
    WATCH_OWNER_EMAIL: 'owner-chatgpt@example.test', WATCH_LOGIN: login, WATCH_PEPPER: pepper,
  }, async () => identity)
  function browser(email, userId = 'identity-' + email, cookie = '') {
    return {
      email,
      get cookie() { return cookie },
      async request(name, body, extra = {}, deny = false) {
        identity = email ? { userId, email, displayName: email, fullName: null } : null
        const method = body === undefined ? 'GET' : 'POST'
        const headers = { 'X-Watch': 'browser', 'Content-Type': 'application/json', cookie, ...extra }
        for (const [name, value] of Object.entries(extra)) if (value === null) delete headers[name]
        if (body !== undefined && (identity || headers['X-Watch'] === 'browser') && !('Origin' in extra)) headers.Origin = origin
        if (identity) {
          headers['oai-authenticated-user-id'] = userId
          headers['oai-authenticated-user-email'] = email
        }
        const req = new Request(origin + '/api/' + name, { method, headers, body: JSON.stringify(body) })
        const res = await route(name.split('?')[0])[method](req)
        const data = await res.json()
        const label = [method, name, body?.action, res.status, data.error].filter(Boolean).join(' ')
        assert.match(res.headers.get('cache-control'), /no-store/)
        if (Number.isInteger(deny)) assert.equal(res.status, deny, label)
        else if (deny) assert.ok(res.status >= 400 && res.status < 500, label)
        else assert.ok(res.ok, label)
        if (res.headers.has('set-cookie')) {
          const setCookie = res.headers.get('set-cookie')
          assert.match(setCookie, /HttpOnly/i)
          assert.match(setCookie, /Secure/i)
          assert.match(setCookie, /SameSite=Strict/i)
          cookie = setCookie.split(';')[0]
        }
        return data
      },
      deny(name, body, headers, status = true) { return this.request(name, body, headers, status) },
      async accept({token, email, role, expires}) {
        const invite = await this.request('account', {action:'inspect', token})
        assert.equal(invite.stage, 'invite')
        assert.equal(invite.username, email)
        assert.equal(invite.role, role)
        assert.equal(invite.expires, expires)
        const result = await this.request('account', {action:'accept', token, password})
        assert.equal(result.stage, 'ready')
        assert.equal(result.username, email)
        assert.ok(cookie)
      }
    }
  }
  const owner = browser('owner-chatgpt@example.test', ownerId)
  async function signIn() {
    assert.equal((await owner.request('account')).stage, 'start')
    const { temporary } = await owner.request('account', { action: 'issue' })
    const signIn = await owner.request('account', { action: 'login', username: login, password: temporary })
    assert.equal(signIn.stage, 'change')
    await owner.deny('users')
    await owner.deny('feed')
    const ready = await owner.request('account', { action: 'change', password })
    assert.equal(ready.stage, 'ready')
    return owner
  }
  // Simulate only the private dispatch handshake. No mail transport or Site grants.
  async function deliver(pending) {
    const service = browser(null)
    const dispatch = body => service.request('invitations', body, serviceHeaders('invitations'))
    const {invites} = await dispatch()
    assert.equal(invites.length, 1)
    const [{id}] = invites
    const item = await dispatch({ action: 'claim', id })
    assert.equal(item.id, id)
    assert.equal(item.email, pending.email)
    assert.equal(item.role, pending.role)
    assert.equal(item.expires, pending.expires)
    assert.match(item.token, /^[a-f0-9]{64}$/)
    assert.equal(JSON.stringify(DB.prepare('SELECT * FROM members').all()).includes(item.token), false)
    await dispatch({ action: 'sent', id })
    return item
  }
  return { browser, owner, signIn, DB, deliver }
}

test('admin access requires the original identity and a completed password setup', async t => {
  const { browser, owner, signIn, DB } = workspace(t)
  await owner.deny('users')
  await owner.deny('users', create('recipient@example.test'))
  await signIn()
  const list = await owner.request('users')
  assert.equal(list.users.length, 1)
  const [me] = list.users
  assert.equal(me.role, 'admin')
  assert.ok(me.owner && me.self)
  assert.doesNotMatch(JSON.stringify(list), /verifier|proof|salt|pepper|site-owner-identity/i)
  await owner.deny('users', change(me, 'disable'))
  await owner.deny('users', change(me, 'role', 'viewer'))
  await owner.deny('users', create(owner.email))
  await owner.deny('users', create(login))
  for (const email of [login, owner.email, 'unknown@example.test']) {
    const outsider = browser(email, 'wrong-id', owner.cookie)
    await outsider.deny('account', { action: 'issue' })
    await outsider.deny('users')
    await outsider.deny('feed')
  }
  const publicPage = browser(null)
  assert.deepEqual(await publicPage.request('account'), {stage:'login', username:'', owner:false})
  for (const username of [login, owner.email]) {
    await publicPage.deny('account', {action:'login',username,password})
    await publicPage.deny('account', {action:'issue',username})
  }
  // Even a valid owner cookie requires the original signed-in owner identity.
  await browser(null, null, owner.cookie).deny('users')
  await browser(null, null, owner.cookie).deny('feed')
  assert.equal(DB.prepare('SELECT COUNT(*) AS n FROM vault').first('n'), 1)
  // A leftover vault or session from before role enforcement grants no membership.
  DB.prepare("INSERT INTO vault SELECT 'legacy', salt, verifier, temporary, expires, failures, locked FROM vault WHERE id=?").bind(ownerId).run()
  const legacy = browser('legacy@example.test', 'legacy')
  await legacy.deny('account', { action: 'login', username: login, password })
  await legacy.deny('users')
  const service = browser(null)
  const monitor = serviceHeaders('monitor')
  await service.deny('users', undefined, monitor)
  await service.deny('feed', undefined, monitor)
  assert.ok((await service.request('monitor', undefined, monitor)).instructions)
  await owner.deny('monitor', undefined, monitor)
  await owner.request('account', { action: 'logout' })
  await owner.deny('users')
  await owner.request('account', { action: 'login', username: login, password })
  assert.equal((await owner.request('users')).users.length, 1)
})

test('a link works without ChatGPT exactly once, and a viewer is read only', async t => {
  const { browser, signIn, deliver } = workspace(t)
  const admin = await signIn()
  const email = 'guest@example.test'
  const guest = browser(null)
  await admin.deny('users', create(email, 'owner'))
  await admin.deny('users', create('bad@example.test\r\nBcc: next@example.test'))
  await admin.deny('users', create(email), { Origin: 'https://other.example.test' })
  await admin.deny('users', create(email), { 'X-Watch': null })
  await admin.deny('users', create(email), { 'Sec-Fetch-Site': 'cross-site' })
  const created = await admin.request('users', create(email))
  const draft = find(created, email)
  assert.deepEqual(await guest.request('account'), {stage:'login', username:'', owner:false})
  await guest.deny('account', { action: 'accept', password, version: draft.version })
  await guest.deny('users', change(draft, 'send'))
  await admin.deny('users', { action: 'send', email, version: 'malformed' })
  await admin.deny('users', { action: 'send', email, version: 'f'.repeat(32) }, undefined, 409)
  await admin.deny('users', change(draft, 'send'), { 'X-Watch': null })
  const pending = await send(admin, draft)
  assert.equal(pending.status, 'pending')
  assert.ok(pending.expires > Date.now())
  await admin.deny('users', create(email.toUpperCase(), 'admin'))
  const forged = { action:'accept', username:email, version:pending.version, password }
  await guest.deny('account', forged)
  await guest.deny('account', {action:'issue', username:email})
  await guest.deny('account', {action:'login', username:email, password})
  await guest.deny('users')
  await guest.deny('feed')
  const invite = await deliver(pending)
  assert.equal(JSON.stringify(await admin.request('users')).includes(invite.token), false)
  await guest.deny('account', forged)
  await guest.deny('account', { ...forged, token:invite.id })
  await guest.deny('account', { ...forged, token:pending.version })
  await guest.deny('account', { action:'inspect', token:'a'.repeat(64) })
  const accept = { action:'accept', token:invite.token, password }
  await guest.deny('account', {...accept, password:'too short'})
  await guest.deny('account', accept, { Origin: 'https://other.example.test' })
  await guest.deny('account', accept, { 'X-Watch':null })
  await guest.deny('account', accept, { 'Sec-Fetch-Site':'cross-site' })
  // Inspecting a valid link must neither establish a session nor consume it.
  await guest.request('account', {action:'inspect',token:invite.token})
  await guest.deny('feed')
  assert.equal(guest.cookie, '')
  await guest.accept(invite)
  const replay = browser(null)
  await replay.deny('account', accept)
  await replay.deny('account', {action:'inspect',token:invite.token})
  await replay.deny('feed')
  assert.deepEqual(await replay.request('account'), {stage:'login', username:'', owner:false})
  const queue = await browser(null).request('invitations', undefined, serviceHeaders('invitations'))
  assert.deepEqual(queue.invites, [])
  await guest.deny('users')
  await guest.deny('users', create('other@example.test', 'admin'))
  await guest.deny('feed', { ...sample, status: 'Reviewed' })
  await guest.deny('feed', { ...sample, saved: true })
  const feed = await guest.request('feed')
  assert.equal(feed.role, 'viewer')
  assert.equal(feed.iocSender, '')
  assert.equal(feed.alerts[0].status, 'New')
  assert.equal(feed.alerts[0].saved, false)
  await browser(email, 'different-id').deny('feed')
  const restoredSession = browser(null, null, guest.cookie)
  assert.equal((await restoredSession.request('account')).stage, 'ready')
  assert.equal((await restoredSession.request('feed')).role, 'viewer')
  await guest.request('account', {action:'logout'})
  await restoredSession.deny('feed')
  await guest.deny('feed')
  await guest.deny('account', {action:'login', username:email, password:'incorrect password'})
  const ready = await guest.request('account', {action:'login', username:email, password})
  assert.equal(ready.stage, 'ready')
  assert.equal(ready.username, email)
  assert.equal((await guest.request('feed')).role, 'viewer')
  const member = find(await admin.request('users'), email)
  assert.equal(member.role, 'viewer')
  assert.equal(member.status, 'active')
  await admin.deny('users', change(pending, 'revoke'))
  await admin.deny('users', create(email))
})

test('revocation, resend and expiration invalidate prior links, including before a resend is delivered', async t => {
  const { browser, signIn, deliver } = workspace(t)
  const admin = await signIn()
  const email = 'pending@example.test'
  const guest = browser(null)
  const add = async () => send(admin, find(await admin.request('users', create(email)), email))
  const reject = async ({token}) => {
    await guest.deny('account', {action:'inspect',token})
    await guest.deny('account', {action:'accept',token,password})
    await guest.deny('feed')
  }
  const initial = await deliver(await add())
  const entry = async () => find(await admin.request('users'), email)
  const resend = find(await admin.request('users', change(await entry(), 'send')), email)
  await reject(initial)
  const resent = await deliver(resend)
  assert.notEqual(resent.token, initial.token)
  await reject(initial)
  await guest.request('account',{action:'inspect',token:resent.token})
  await admin.request('users', change(await entry(), 'revoke'))
  await reject(resent)
  const replacement = await deliver(await add())
  await reject(resent)
  t.mock.timers.enable({ apis: ['Date'], now: replacement.expires + 1000 })
  await reject(replacement)
  await admin.request('account', { action: 'login', username: login, password })
  const expired = await entry()
  assert.equal(expired.status, 'expired')
  const renewed = find(await admin.request('users', change(expired, 'renew')), email)
  assert.equal(renewed.status, 'pending')
  const fresh = await deliver(await send(admin, renewed))
  await reject(replacement)
  await guest.accept(fresh)
})

test('an existing analyst keeps their password and role after migrating to direct sign-in', async t => {
  const email = 'legacy-analyst@example.test'
  const oldId = 'previous-platform-user-id'
  const oldPassword = 'existing analyst password fixture'
  const { browser, DB } = workspace(t, sql => {
    const salt = 'c'.repeat(32)
    const input = createHmac('sha256', pepper).update(oldPassword).digest()
    const verifier = pbkdf2Sync(input, salt, 100000, 32, 'sha256').toString('hex')
    sql.prepare(`INSERT INTO members(email,user_id,role,version,created,changed,changed_by,delivery)
      VALUES(?,?,'analyst',?,1,1,?,'sent')`).run(email, oldId, 'b'.repeat(32), ownerId)
    sql.prepare('INSERT INTO vault VALUES(?,?,?,0,0,0,0)').run(oldId, salt, verifier)
  })
  await browser(email, oldId).deny('feed')
  const guest = browser(null)
  assert.deepEqual(await guest.request('account'), {stage:'login', username:'', owner:false})
  const credentials = {action:'login', username:email.toUpperCase(), password:oldPassword}
  await guest.deny('account', {...credentials, password:'incorrect'}, {}, 403)
  const signedIn = await guest.request('account', credentials)
  assert.equal(signedIn.stage, 'ready')
  assert.equal(signedIn.username, email)
  assert.equal((await guest.request('feed')).role, 'analyst')
  await guest.request('feed', { ...sample, status: 'Reviewed' })
  await guest.deny('users')
  assert.equal(DB.prepare('SELECT user_id FROM members WHERE email=?').bind(email).first('user_id'), oldId)
  assert.equal(DB.prepare('SELECT COUNT(*) AS n FROM vault').first('n'), 1)
})

test('public sign-in limits each client address to 30 attempts per five minutes', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  const { browser, DB } = workspace(t)
  const first = '192.0.2.14'
  const second = '192.0.2.15'
  const attempt = (address, status) => browser(null).deny('account',
    {action:'login',username:'unknown@example.test',password}, {'CF-Connecting-IP':address}, status)
  for (let n=0; n<30; n++) await attempt(first, 403)
  await attempt(first, 429)
  await attempt(second, 403)
  const limits = JSON.stringify(DB.prepare('SELECT * FROM auth_limits').all())
  assert.ok(!limits.includes(first) && !limits.includes(second))
  t.mock.timers.tick(299999)
  await attempt(first, 429)
  t.mock.timers.tick(1)
  await attempt(first, 403)
})

test('member password changes retire previous sessions and leave the owner login separate', async t => {
  const {browser, signIn, deliver} = workspace(t)
  const admin = await signIn()
  const email = 'member@example.test'
  const member = browser(null)
  const dual = browser(null)
  const credentials = {action:'login',username:email,password}
  const draft = find(await admin.request('users',create(email)),email)
  await member.accept(await deliver(await send(admin,draft)))
  await dual.request('account',credentials)
  const newPassword = 'new synthetic password for the member'
  await member.deny('account', {action:'change',current:'incorrect password',password:newPassword})
  await member.request('account', {action:'change',current:password,password:newPassword})
  await dual.deny('feed')
  await dual.deny('account',credentials)
  await dual.request('account',{...credentials,password:newPassword})
  assert.equal((await dual.request('feed')).role, 'viewer')
  await member.deny('users')
  assert.equal((await admin.request('feed')).role, 'admin')
})

test('analysts can triage but cannot add people, and restoring access does not revive old sessions', async t => {
  const { browser, signIn, deliver } = workspace(t)
  const admin = await signIn()
  const email = 'analyst@example.test'
  const analyst = browser(null)
  const queued = await send(admin, find(await admin.request('users', create(email, 'analyst')), email))
  await analyst.accept(await deliver(queued))
  assert.equal((await analyst.request('feed')).role, 'analyst')
  await analyst.request('feed', { ...sample, status: 'Reviewed' })
  await analyst.request('feed', { ...sample, saved: true })
  const [shared] = (await admin.request('feed')).alerts
  assert.equal(shared.saved, true)
  assert.equal(shared.status, 'Reviewed')
  await analyst.deny('users')
  await analyst.deny('users', create('other@example.test', 'admin'))
  const draft = find(await admin.request('users', create('recipient@example.test')), 'recipient@example.test')
  await analyst.deny('users', change(draft, 'send'))
  assert.equal(find(await admin.request('users'), draft.email).delivery, 'draft')
  const active = find(await admin.request('users'), email)
  const disabled = find(await admin.request('users', change(active, 'disable')), email)
  assert.equal(disabled.status, 'disabled')
  await analyst.deny('feed')
  const credentials = { action: 'login', username: email, password }
  await browser(null).deny('account', credentials)
  const restored = find(await admin.request('users', change(disabled, 'restore')), email)
  assert.equal(restored.status, 'active')
  await analyst.deny('feed')
  await analyst.request('account', credentials)
  await analyst.request('feed')
  await admin.request('users', change(restored, 'role', 'viewer'))
  await admin.deny('users', change(restored, 'role', 'admin'))
  await analyst.deny('feed')
  await analyst.request('account', credentials)
  assert.equal((await analyst.request('feed')).role, 'viewer')
  await analyst.deny('feed', { ...sample, saved: false })
})

test('a delegated admin can create accounts but cannot change the owner or their own authority', async t => {
  const { browser, signIn, deliver } = workspace(t)
  const admin = await signIn()
  const email = 'delegate@example.test'
  const delegate = browser(null)
  const queued = await send(admin, find(await admin.request('users', create(email, 'admin')), email))
  await delegate.accept(await deliver(queued))
  assert.equal((await delegate.request('feed')).role, 'admin')
  const result = await delegate.request('users', create('recipient@example.test'))
  const owner = result.users.find(user => user.owner)
  const me = find(result, email)
  assert.ok(me.self && !me.owner)
  for (const member of [owner, me]) {
    await delegate.deny('users', change(member, 'disable'))
    await delegate.deny('users', change(member, 'role', 'viewer'))
  }
  await admin.request('users', change(me, 'role', 'analyst'))
  await delegate.deny('feed')
  await delegate.request('account', { action: 'login', username: email, password })
  await delegate.deny('users')
  await delegate.deny('users', create('blocked@example.test'))
  assert.equal(find(await admin.request('users'), 'blocked@example.test'), undefined)
})

test('delivery service is isolated and can only claim queued invitations once', async t => {
  const { browser, signIn } = workspace(t)
  const admin = await signIn()
  const service = browser(null)
  const headers = serviceHeaders('invitations')
  const sendService = body => service.request('invitations', body, headers)
  const queue = async () => (await sendService()).invites
  const email = 'delivery@example.test'
  await admin.deny('invitations', undefined, headers)
  await service.deny('invitations', undefined, serviceHeaders('monitor'))
  await service.deny('invitations', undefined, { 'X-Watch': null })
  await service.deny('invitations', undefined, { ...headers, Origin: origin })
  await service.deny('invitations', undefined, { ...headers, 'Sec-Fetch-Site': 'same-origin' })
  await service.deny('invitations', create(email), headers)
  await service.deny('users', create(email), headers)
  const draft = find(await admin.request('users', create(email)), email)
  assert.deepEqual(await queue(), [])
  const pending = await send(admin, draft)
  const jobs = await queue()
  assert.equal(jobs.length, 1)
  const [{ id }] = jobs
  assert.ok(id)
  assert.deepEqual(jobs, [{ id }])
  const claim = { action: 'claim', id }
  await admin.deny('invitations', claim, headers)
  await service.deny('invitations', { action: 'sent', id }, headers)
  await service.deny('invitations', { action: 'failed', id, reason: 'mail' }, headers)
  const item = await sendService(claim)
  assert.equal(item.id, id)
  assert.equal(item.email, email)
  assert.equal(item.role, 'viewer')
  assert.equal(item.expires, pending.expires)
  await service.deny('invitations', claim, headers, 409)
  assert.equal(find(await admin.request('users'), email).delivery, 'sending')
  await sendService({ action: 'sent', id })
  assert.deepEqual(await queue(), [])
  assert.equal(find(await admin.request('users'), email).delivery, 'sent')
  await service.deny('invitations', claim, headers)
  const receipt = await service.request('invitations?id=' + id, undefined, headers)
  assert.equal(receipt.delivery, 'sent')
  assert.ok(receipt.sentAt)
  assert.equal(JSON.stringify(receipt).includes(item.token), false)
  await browser(null).accept(item)
})

test('failed invitation delivery is retryable, and revocation cancels pending delivery', async t => {
  const { browser, signIn } = workspace(t)
  const admin = await signIn()
  const service = browser(null)
  const headers = serviceHeaders('invitations')
  const request = body => service.request('invitations', body, headers)
  const email = 'retry@example.test'
  await send(admin, find(await admin.request('users', create(email)), email))
  const [{ id }] = (await request()).invites
  const { token } = await request({ action: 'claim', id })
  await request({ action: 'failed', id, reason: 'mail' })
  await browser(null).deny('account', {action:'accept', token, password}, {}, 410)
  const failed = find(await admin.request('users'), email)
  assert.equal(failed.delivery, 'failed')
  assert.deepEqual((await request()).invites, [])
  const retry = find(await admin.request('users', change(failed, 'send')), email)
  assert.equal(retry.delivery, 'queued')
  const [job] = (await request()).invites
  await admin.request('users', change(retry, 'revoke'))
  assert.deepEqual((await request()).invites, [])
  await service.deny('invitations', { action: 'claim', id: job.id }, headers)
})

test('interrupted delivery becomes uncertain and does not resend automatically', async t => {
  const { browser, signIn } = workspace(t)
  const admin = await signIn()
  const service = browser(null)
  const headers = serviceHeaders('invitations')
  const request = body => service.request('invitations', body, headers)
  const email = 'interrupted@example.test'
  await send(admin, find(await admin.request('users', create(email)), email))
  const [{ id }] = (await request()).invites
  const { token } = await request({ action: 'claim', id })
  assert.equal((await request({ action: 'check' })).interrupted, 0)
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 31 * 60 * 1000 })
  const check = await request({ action: 'check' })
  assert.equal(check.interrupted, 1)
  await browser(null).deny('account', {action:'accept', token, password}, {}, 410)
  const list = await admin.request('users')
  assert.equal(list.lastCheck, check.checked)
  assert.equal(find(list, email).delivery, 'failed')
  assert.deepEqual((await request()).invites, [])
  await service.deny('invitations', { action: 'sent', id }, headers)
})

test('public requests and credentials from a different service cannot read or write either service',async t=>{
 const {browser}=workspace(t)
 const anonymous=browser(null)
 for(const scope of ['monitor','invitations']){
  for(const headers of [{}, {'X-Watch':scope}, {'X-Watch':scope,'X-Watch-Proof':'0'.repeat(64)},
   {...serviceHeaders(scope==='monitor'?'invitations':'monitor'),'X-Watch':scope}]){
   await anonymous.deny(scope,undefined,headers,403)
   await anonymous.deny(scope,{action:'check'},headers,403)
  }
 }
})
