// SPDX-License-Identifier: Apache-2.0
// Local, synthetic data only. Imported only by the disposable preview bundle.
// The sample account uses the regular signup handler and in-memory partitions.
import {randomUUID, randomBytes} from 'node:crypto'
import {handler} from '../src/api.ts'
import {get, put, write} from '../src/store.ts'
import {parseInfoblox} from '../src/infoblox.ts'
import {stageSnapshot} from '../src/infoblox-store.ts'

export async function seed() {
  if (process.env.LOCAL_TEST !== '1' || process.env.AWS_LAMBDA_FUNCTION_NAME)
    throw Error('Local preview only')
  const now = Date.now()
  const date = days => new Date(now - days*86400000).toISOString().slice(0,10)
  const user = 'demo_analyst'
  const login = await handler({
    rawPath:'/api/account', rawQueryString:'',
    requestContext:{http:{method:'POST',sourceIp:'127.0.0.1'}},
    headers:{origin:process.env.APP_ORIGIN,'content-type':'application/json','x-watch':'browser'},
    body:JSON.stringify({action:'register', username:user, password:randomBytes(24).toString('hex')})
  })
  if (login.statusCode !== 200) throw Error('Could not seed sample user')
  const indicator = (name,role) => ({name, role, confidence:'Moderate',
    evidence:'This synthetic report names the exact host. Current control is unverified.'})
  const sample = {
    id:'sample-1', title:'Phishing campaign targets remote workers', published:date(2),
    category:'Malicious host', confidence:'Moderate', summary:'A sample report associates two hosts with a phishing campaign.',
    evidence:'This example illustrates an association in a published report.',
    indicators:[indicator('relay.example.test','Payload delivery'),indicator('alpha.example.test','Phishing')],
    gap:'A hostname may share infrastructure with unrelated tenants.',
    checks:['Review the original report and the date of the observation.','Correlate any DNS matches with endpoint and proxy evidence.'],
    sources:[{name:'Microsoft Security Blog',url:'https://www.microsoft.com/en-us/security/blog/'}],
    status:'New',saved:false,updated:now,revision:'sample',baseline:false
  }
  const other = {...sample,id:'sample-2',title:'Activity on a shared hosting service',published:date(4),updated:now-500,
    summary:'This sample report cites a second role for the same hostname.',
    indicators:[indicator('relay.example.test','Command and control'),
      indicator('long-hostname-for-checking-mobile-layouts-and-wrapping.subdomain.example.test','Malware delivery')]}
  const kev = {...sample,id:'sample-3',cve:'CVE-2025-90001',title:'Example DNS resolver packet handling issue',
    confidence:'High',indicators:[],category:'DNS exploitation',published:date(6),kevAdded:date(6),updated:now-1000,
    summary:'Synthetic record illustrating a DNS software issue.',evidence:'The date represents catalog inclusion.',
    gap:'Domain filtering alone does not protect a vulnerable DNS server.',checks:['Check affected versions.'],
    sources:[{name:'CISA KEV',url:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'}]}
  const csv = ['type,indicator,classification,detected_date','domain,relay.example.test,suspicious,'+date(1),
    ...Array.from({length:26},(_,i)=>'domain,unmatched-'+i+'.example.test,malicious,'+date(3))].join('\n')
  const {id,rows,newest} = parseInfoblox(csv,now)
  await stageSnapshot(id,rows,now)
  const checked = now-600000
  const sources = ['CISA KEV','Microsoft','Google','Talos','Huntress','Cloudflare','CERT/CC','Unit 42','Infoblox']
    .map((name,i)=>({id:name.toLowerCase(),name,attempted:checked,success:checked,
      count:i===8?rows.length:20+i,state:i%3?'ok':'unchanged',newest:date(1),...(i?{}:{endpoint:'CISA mirror'})}))
  const run = {id:'sample-run',checked,sources,catalog:'Sample',total:20,outcome:'Complete',count:2,
    detail:'Synthetic data for local layout and export tests. No sources were contacted.'}
  const row = (pk,sk,fields) => put({pk,sk,rev:randomUUID(),...fields},null)
  if (!await write([
    ...[sample,other,kev].map(entry=>row('A',entry.id,{entry})),
    row('P#id#'+(await get('U',user)).id,other.id,{revision:other.revision,status:'In review',saved:true}),
    row('M','state',{infoblox:{id,newest,count:rows.length},lastComplete:checked}),
    row('H','sample',{run})
  ])) throw Error('Could not seed sample data')
  return login.cookies[0].split(';')[0]
}
