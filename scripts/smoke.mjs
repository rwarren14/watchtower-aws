// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
import {randomBytes} from 'node:crypto'
const require=createRequire(import.meta.url)
process.env.LOCAL_TEST='1'
process.env.APP_ORIGIN='https://watchtower.example.test'
process.env.OWNER_EMAIL='owner@example.test'
process.env.SENDER_EMAIL='sender@example.test'
delete process.env.ALLOW_PUBLIC_SIGNUP
if(process.env.AWS_LAMBDA_FUNCTION_NAME) throw Error('Run smoke tests in a local shell only')
for(const part of ['api','monitor','delivery','bootstrap']) {
  const mod=require('../dist/'+part+'/index.js')
  assert.equal(typeof mod.handler,'function',part)
}
const {handler}=require('../dist/api/index.js')
function call(rawPath,method='GET',body,origin=process.env.APP_ORIGIN,cookies=[]){
  return handler({rawPath,rawQueryString:'',requestContext:{http:{method,sourceIp:'192.0.2.20'}},
    headers:{origin,'x-watch':'browser','content-type':'application/json'},cookies,body:JSON.stringify(body)})
}
const home=await call('/')
assert.equal(home.statusCode,200)
assert.match(home.body,/<title>Watchtower/)
assert.ok(home.headers['content-security-policy'].includes("frame-ancestors 'none'"))
const paths=[...home.body.matchAll(/(?:src|href)="(\/[^"]+)"/g)].map(v=>v[1])
assert.ok(paths.some(p=>p.endsWith('.js'))&&paths.some(p=>p.endsWith('.css')))
for(const path of [...paths,'/orbit.svg'])assert.equal((await call(path)).statusCode,200,path)
assert.equal((await call('/api/feed')).statusCode,401)
assert.equal((await call('/api/users')).statusCode,403)
assert.equal((await call('/api/account','POST',{action:'logout'},'https://cross.example.test')).statusCode,403)
assert.equal((await call('/api/account','POST',{action:'inspect',token:'0'.repeat(64)})).statusCode,410)
assert.equal(JSON.parse((await call('/api/account')).body).stage,'login')
const signup={action:'register',username:'sample_reader',password:randomBytes(24).toString('hex')}
assert.equal((await call('/api/account','POST',signup)).statusCode,403)
process.env.ALLOW_PUBLIC_SIGNUP='true'
assert.equal(JSON.parse((await call('/api/account')).body).canRegister,true)
assert.equal((await call('/api/account','POST',{...signup,role:'admin'})).statusCode,400)
const joined=await call('/api/account','POST',signup)
assert.equal(joined.statusCode,200)
const cookies=[joined.cookies[0].split(';')[0]]
const feed=JSON.parse((await call('/api/feed','GET',undefined,undefined,cookies)).body)
assert.equal(feed.role,'analyst')
assert.equal(feed.personalReviews,true)
assert.equal((await call('/api/users','GET',undefined,undefined,cookies)).statusCode,403)
assert.equal((await call('/api/account','POST',{action:'logout'},undefined,cookies)).statusCode,200)
assert.equal((await call('/api/feed','GET',undefined,undefined,cookies)).statusCode,401)
for(const path of ['/api/monitor','/api/invitations','/api/bootstrap','/../index.js','/assets/../../index.js','/package.json']){
  assert.equal((await call(path)).statusCode,404,path)
}
console.log('Offline smoke passed for Lambda exports, public assets, Analyst signup, session and origin checks, and private routes.')
