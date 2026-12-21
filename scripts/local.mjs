// SPDX-License-Identifier: Apache-2.0
import {createServer} from 'node:http'
import {createRequire} from 'node:module'
import {build} from 'esbuild'
import {cp,mkdir} from 'node:fs/promises'
import {resolve} from 'node:path'

if(process.env.AWS_LAMBDA_FUNCTION_NAME)throw Error('Preview runs on a local workstation only')
const demo=process.argv.includes('--demo')
const port=demo ? 5174 : 5173
const host=process.argv.includes('--localhost')?'localhost':'127.0.0.1'
const origin='http://'+host+':'+port
Object.assign(process.env,{APP_ORIGIN:origin,OWNER_EMAIL:'owner@example.test',
  SENDER_EMAIL:'sender@example.test',LOCAL_TEST:'1',REQUIRE_ADMIN_MFA:host==='localhost'?'true':'false',ALLOW_PUBLIC_SIGNUP:'true'})
// A separate preview bundle lets the web API and owner bootstrap share one
// in-memory table. No preview code or bootstrap route is packaged for Lambda.
await mkdir('dist/local',{recursive:true})
await cp('dist/api/public','dist/local/public',{recursive:true,force:true})
await build({stdin:{contents:"export {handler} from './src/api.ts';export {bootstrap} from './src/identity.ts'" + (demo ? ";export {seed} from './scripts/demo.mjs'" : ''),
  resolveDir:resolve('.')},bundle:true,platform:'node',format:'cjs',target:'node24',outfile:'dist/local/preview.cjs'})
const {handler,bootstrap,seed}=createRequire(import.meta.url)('../dist/local/preview.cjs')
const sampleCookie=demo ? await seed() : undefined
const server=createServer(async(req,res)=>{
  try{
    if(req.headers.host!==host+':'+port){res.writeHead(403).end();return}
    const url=new URL(req.url,origin)
    const chunks=[]
    let size=0
    for await (const part of req) {
      if((size+=part.length)>32768){res.writeHead(413).end();return}
      chunks.push(part)
    }
    if(demo && url.pathname==='/api/account' && req.method==='POST'){
      res.writeHead(403,{'Content-Type':'application/json'}).end(JSON.stringify({error:'Account changes are disabled in the local demo.'}))
      return
    }
    const r=await handler({rawPath:url.pathname,rawQueryString:url.search.slice(1),headers:req.headers,cookies:demo?[sampleCookie]:undefined,
      requestContext:{http:{method:req.method,sourceIp:host}},body:Buffer.concat(chunks).toString('utf8')})
    res.writeHead(r.statusCode,{...r.headers,...(r.cookies?{'Set-Cookie':r.cookies}:{})})
    res.end(r.body)
  }catch{res.writeHead(500).end()}
})
server.listen(port,'127.0.0.1',async()=>{
  if(demo)return console.log('Synthetic Analyst demo at '+origin+'/')
  const {url}=await bootstrap()
  console.log('Local Analyst signup and sign-in at '+origin+'/')
  console.log('One-time owner setup link. Open privately within 15 minutes.\n'+url)
})
