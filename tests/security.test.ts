// SPDX-License-Identifier: Apache-2.0
import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, createHash, sign } from 'node:crypto'
import { isoCBOR } from '@simplewebauthn/server/helpers'
import { account, authenticate, bootstrap, deliver, recoverOwner, users } from '../src/identity.ts'
import { migrateIdentity, validEvent } from '../src/account-ledger.ts'
import { get, list, put, write } from '../src/store.ts'

const hostname='app.example.test'
const origin='https://'+hostname
const owner='owner@example.test'
const password=()=>randomBytes(22).toString('hex')
Object.assign(process.env,{LOCAL_TEST:'1',OWNER_EMAIL:owner,APP_ORIGIN:origin,
  REQUIRE_ADMIN_MFA:'true',ALLOW_PUBLIC_SIGNUP:'true'})
const req=(cookie='',body?:object)=>new Request(process.env.APP_ORIGIN!,{headers:{cookie},
  method:body?'POST':'GET',body:body?JSON.stringify(body):undefined})
let ip='192.0.2.11'
const post=(body:object,cookie='')=>account(req(cookie,body),ip)
function cookie(res:Response) {
  assert.ok(res.ok)
  const token=res.headers.get('set-cookie')?.split(';')[0]
  assert.ok(token)
  return token
}
async function begin(body:object) {
  const r=await post(body)
  assert.equal(r.status,200)
  assert.equal(r.headers.has('set-cookie'),false)
  return await r.json() as {token:string;stage:string;options:{challenge:string}}
}

// Synthetic conforming credential with no device or network dependency.
// Exercise the installed verifier rather than replacing its response.
function device(){
  const keys=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
  const pub=keys.publicKey.export({format:'jwk'})
  const raw=randomBytes(32), id=raw.toString('base64url')
  let count=0
  return function reply(s:Awaited<ReturnType<typeof begin>>,domain=hostname){
    const enroll=s.stage==='enroll'
    const client=Buffer.from(JSON.stringify({challenge:s.options.challenge,
      type:enroll?'webauthn.create':'webauthn.get',origin:'https://'+domain,crossOrigin:false}))
    const bytes=Buffer.concat([createHash('sha256').update(domain).digest(),Buffer.of(enroll?69:5,0,0,0,count++)])
    const cose=new Map<number,number|Uint8Array>([[1,2],[3,-7],[-1,1],
      [-2,Uint8Array.from(Buffer.from(pub.x!,'base64url'))],[-3,Uint8Array.from(Buffer.from(pub.y!,'base64url'))]])
    const reg=Buffer.concat([bytes,Buffer.alloc(16),Buffer.of(0,raw.length),raw,isoCBOR.encode(cose)])
    const encoded=isoCBOR.encode(new Map<string,string|Uint8Array|Map<string,string>>([
      ['fmt','none'],['authData',Uint8Array.from(reg)],['attStmt',new Map<string,string>()]]))
    const response=enroll ? {attestationObject:Buffer.from(encoded).toString('base64url')} : {
      authenticatorData:bytes.toString('base64url'),
      signature:sign('sha256',Buffer.concat([bytes,createHash('sha256').update(client).digest()]),keys.privateKey).toString('base64url')}
    return {action:'finish',token:s.token,response:{id,rawId:id,type:'public-key',clientExtensionResults:{},
      response:{...response,clientDataJSON:client.toString('base64url')}}}
  }
}

test('MFA, challenge isolation, loss of device, emergency recovery and restore safety',async t=>{
  const token=(await bootstrap()).url.split('=')[1],pass=password(),auth=device()
  const enroll=await begin({action:'accept',token,password:pass})
  assert.equal(enroll.stage,'enroll')
  assert.equal((await users(req())).status,403)
  const registration=auth(enroll), first=await post(registration)
  const old=cookie(first)
  const {codes}=await first.json() as {codes:string[]}
  assert.equal(codes.length,8)
  assert.ok(!JSON.stringify(await list('S')).includes(codes[0]))
  assert.equal((await post(registration)).status,403)
  const id=(await authenticate(req(old)))!.id
  const login={action:'login',username:owner,password:pass}
  assert.equal((await post(auth(await begin(login),'untrusted.example.test'))).status,403)
  const valid=auth(await begin(login))
  const second=cookie(await post(valid))
  assert.equal((await post(valid)).status,403)
  const pending=await begin(login)
  const reset={action:'recover',code:codes[0],token:pending.token,password:password()}
  const race=await Promise.all([post(reset),post(reset)])
  assert.equal(race.filter(r=>r.ok).length,1)
  const enrollment=await race.find(r=>r.ok)!.json() as typeof pending
  assert.equal(enrollment.stage,'enroll')
  assert.equal(await authenticate(req(old)), null)
  assert.equal(await authenticate(req(second)), null)
  const next=cookie(await post(device()(enrollment)))
  const retry=await begin({...login,password:reset.password})
  assert.equal((await post({...reset,token:retry.token})).status,403)
  const recovered=(await get('U',owner))!
  // A new client performs the owner recovery exercise.
  ip='192.0.2.12'
  const command={confirm:'RECOVER EXISTING OWNER',incident:'IR-32'}
  await assert.rejects(()=>recoverOwner(command))
  assert.equal((await post({action:'recoverOwner',...command},next)).status,400)
  process.env.RECOVERY_ENABLED='true'
  await assert.rejects(()=>recoverOwner({...command,confirm:'no'}))
  const grant=await recoverOwner(command)
  const pendingGrant=(await get('U',owner))!
  assert.equal(await authenticate(req(next)),null)
  assert.equal((await post({...login,password:reset.password})).status,403)
  const emergency={action:'emergency',token:grant.url.split('=')[1],password:password()}
  const step=await begin(emergency)
  assert.equal(step.stage,'enroll')
  assert.equal((await post(emergency)).status,403)
  const originalKey=device()
  const restored=cookie(await post(originalKey(step)))
  assert.equal((await authenticate(req(restored)))?.id,id)
  const alerts=await deliver(async()=>assert.fail(),async()=>{throw Error('Mock mail timeout')})
  assert.ok(alerts.failed)
  assert.equal((await deliver(async()=>assert.fail(),async()=>assert.fail())).failed,0)
  assert.equal((await list('U')).filter(u=>u.owner).length,1)
  const current=(await get('U',owner))!
  // Rewind the application record to an outstanding grant without rewinding
  // the independent ledger. Even that previously valid token stays consumed.
  await write([put(pendingGrant,current.rev)])
  assert.equal((await post(emergency)).status,403)
  await write([put(recovered,pendingGrant.rev)])
  assert.equal(await authenticate(req(next)),null)
  assert.equal((await post({...login,password:emergency.password})).status,403)
  await write([put(current,recovered.rev)])
  await t.test('sole owner migrates without the old origin and can reverse the move',async t=>{
    const custom='portal.example.test', originalRP=process.env.WEBAUTHN_RP_ID, oldIp=ip
    t.after(()=>{
      ip=oldIp
      process.env.APP_ORIGIN=origin
      if(originalRP===undefined)delete process.env.WEBAUTHN_RP_ID
      else process.env.WEBAUTHN_RP_ID=originalRP
    })
    ip='192.0.2.19'
    const beforeMove={...login,password:emergency.password}
    assert.ok((await users(req(restored))).ok)
    const outstanding=await begin(beforeMove)
    // From here the old origin is unavailable. Only the new host serves requests.
    process.env.APP_ORIGIN='https://'+custom
    process.env.WEBAUTHN_RP_ID=custom
    assert.equal((await post(originalKey(outstanding))).status,403)
    assert.equal((await post(originalKey(await begin(beforeMove)))).status,403)
    const move=await recoverOwner({...command,incident:'MOVE-1'})
    assert.equal(new URL(move.url).origin,process.env.APP_ORIGIN)
    assert.equal(await authenticate(req(restored)),null)
    const movedPassword=password(), customKey=device()
    const enroll=await begin({action:'emergency',token:move.url.split('=')[1],password:movedPassword})
    assert.equal(enroll.stage,'enroll')
    assert.equal((await users(req())).status,403)
    const activated=await post(customKey(enroll,custom))
    const migrated=cookie(activated)
    const {codes}=await activated.json() as {codes:string[]}
    assert.equal((await authenticate(req(migrated)))?.id,id)
    const movedLogin={...login,password:movedPassword}
    const customSession=cookie(await post(customKey(await begin(movedLogin),custom)))
    assert.ok((await users(req(customSession))).ok)

    // On rollback the replacement key is bound to the custom host. Use an
    // unused recovery code with the new password to enroll on the original RP.
    process.env.APP_ORIGIN=origin
    process.env.WEBAUTHN_RP_ID=hostname
    assert.equal((await post(customKey(await begin(movedLogin),custom))).status,403)
    assert.equal((await post(originalKey(await begin(movedLogin)))).status,403)
    const rollbackPassword=password(), rollbackKey=device()
    const rollback=await begin({action:'recover',token:(await begin(movedLogin)).token,
      code:codes[0],password:rollbackPassword})
    assert.equal(rollback.stage,'enroll')
    for(const old of [restored,migrated,customSession])assert.equal(await authenticate(req(old)),null)
    assert.equal((await users(req())).status,403)
    cookie(await post(rollbackKey(rollback)))
    const final=cookie(await post(rollbackKey(await begin({...login,password:rollbackPassword}))))
    assert.equal((await authenticate(req(final)))?.id,id)
    assert.ok((await users(req(final))).ok)
    assert.deepEqual((await list('U')).filter(row=>row.owner).map(row=>row.id),[id])
  })
  const expired=await recoverOwner(command)
  t.mock.timers.enable({apis:['Date'],now:expired.expires+10})
  assert.equal((await post({...emergency,token:expired.url.split('=')[1]})).status,403)
  const log=await list('J')
  assert.ok(log.some(r=>r.result==='uncertain'))
  assert.ok(validEvent(log[0],log[0].rev))
  assert.equal(validEvent({...log[0],recordVersion:2},log[0].rev),false)
  assert.equal(validEvent({...log[0],actor:'altered'},log[0].rev),false)
  for(const value of [owner,emergency.token,pass,codes[0]])assert.ok(!JSON.stringify(log).includes(value))
})

test('session revocation, deletion, handle reuse and migration keep review histories separate',async()=>{
  const username='researcher',pass=password()
  const join=()=>post({action:'register',username,password:pass})
  const first=cookie(await join())
  const login=cookie(await post({action:'login',username,password:pass}))
  const user=(await authenticate(req(first)))!
  const state=await (await post({action:'security'},first)).json() as {devices:{current:boolean,id:string}[]}
  const device=state.devices.find(d=>!d.current)!
  assert.equal((await post({action:'revokeSession',device:device.id},first)).status,200)
  assert.equal(await authenticate(req(login)),null)
  await write([put({pk:user.personal!,sk:'report',rev:'a',saved:true},null)])
  assert.match(await (await post({action:'personal'},first)).text(),/report/)
  assert.ok((await post({action:'delete',current:pass},first)).ok)
  assert.equal(await authenticate(req(first)),null)
  assert.equal((await list(user.personal!)).length,0)
  const second=(await authenticate(req(cookie(await join()))))!
  assert.notEqual(user.personal,second.personal)
  assert.doesNotMatch(second.personal!,/researcher/)
  const legacy={pk:'U',sk:'archived',rev:'1',delivery:'self',active:true,role:'analyst'}
  await write([put(legacy,null),put({pk:'P#archived',sk:'row',rev:'1',saved:true},null)])
  const migrated=(await migrateIdentity(legacy))!
  assert.equal((await get('P#id#'+migrated.id,'row'))?.saved,true)
  assert.equal((await list('P#archived')).length,0)
  assert.equal(await migrateIdentity(legacy),undefined)
})

test('legacy review migration and invitation backfill are safe to resume',async()=>{
  const {migrateAccounts}=await import('../scripts/migrate-accounts.ts')
  const dispatch=randomBytes(16).toString('hex')
  await write([
    put({pk:'U',sk:'legacy01',rev:'r',active:true,delivery:'self',role:'analyst'},null),
    put({pk:'P#legacy01',sk:'swatch',rev:'r',saved:true},null),
    put({pk:'U',sk:'pending@example.test',rev:'q',delivery:'sending',
      dispatch,expires:Date.now()+30000,changed:Date.now()},null)
  ])
  assert.equal((await migrateAccounts()).unclaimed,1)
  assert.equal(await get('Q',dispatch),undefined)
  await migrateAccounts(true)
  assert.equal((await get('Q',dispatch))?.email,'pending@example.test')
  assert.equal((await get('U','pending@example.test'))?.delivery,'sending')
  const migrated=await get('U','legacy01')
  assert.ok(migrated?.id)
  assert.equal((await get('P#id#'+migrated.id,'swatch'))?.saved,true)
  assert.equal((await migrateAccounts(true)).unclaimed,0)
})

test('passkeys reject stale origins, an interrupted replacement and expired sessions',async t=>{
  ip='192.0.2.13'
  const username='migration',pass=password()
  const session=cookie(await post({action:'register',username,password:pass}))
  const attempt=await post({action:'enroll',current:pass},session)
  const challenge=await attempt.json() as Awaited<ReturnType<typeof begin>>
  assert.equal(challenge.stage,'enroll')
  const responder=device()
  await post({action:'logout'},session)
  assert.equal((await post(responder(challenge))).status,403)
  const second=cookie(await post({action:'login',username,password:pass}))
  const challenge2=await (await post({action:'enroll',current:pass},second)).json() as typeof challenge
  process.env.APP_ORIGIN='https://new.example.test'
  try { assert.equal((await post(responder(challenge2))).status,403) }
  finally { process.env.APP_ORIGIN=origin }
  t.mock.timers.enable({apis:['Date'],now:Date.now()+11*60000})
  assert.equal((await post({action:'delete',current:pass},second)).status,403)
})

test('delivery suspension preserves claimed state and audit rows omit credentials',async()=>{
  const record={pk:'L',sk:'controls',rev:'stop',settings:{email:true,signup:true,exports:true,readOnly:true}}
  await write([put(record,null)])
  const dispatch=randomBytes(16).toString('hex')
  await write([put({pk:'Q',sk:dispatch,rev:'q',email:'hold@example.test'},null)])
  const result=await deliver(async()=>assert.fail())
  assert.ok(result.pending)
  assert.ok(await get('Q',dispatch))
  assert.equal((await post({action:'register',username:'person',password:password()})).status,403)
})
