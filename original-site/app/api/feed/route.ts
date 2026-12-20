import {context,db,json,fail,safePost,writeGuard,sender} from '../../server'
export const dynamic='force-dynamic'
const unauthorized=()=>fail('Sign in to see your threat inbox.',401)
export async function GET(req:Request){
 const c=await context(req)
 if(c?.stage!=='ready')return unauthorized()
 const [list,history,last]=await db().batch<Record<string,unknown>>([
  db().prepare('SELECT * FROM alerts ORDER BY updated DESC, id ASC'),
  db().prepare('SELECT * FROM runs ORDER BY checked DESC LIMIT 50'),
  db().prepare("SELECT max(checked) AS ts FROM runs WHERE outcome='Complete'")
 ])
 // Only expose the preferred sender to the signed-in dashboard. Keep it
 // independent of submitted login fields, imported reports and monitor data.
 return json({role:c.role,owner:c.owner,iocSender:c.role==='viewer'?'':sender(c),alerts:list.results.map(({data,saved,baseline,...x})=>({...JSON.parse(String(data)),...x,saved:!!saved,baseline:!!baseline})),runs:history.results,lastComplete:last.results[0]?.ts||null})
}
export async function POST(req:Request){
 if(!safePost(req))return fail('Reload this page and try again.',403)
 const c=await context(req)
 if(c?.stage!=='ready')return unauthorized()
 if(c.role==='viewer')return fail('Only analysts and admins can edit findings.',403)
 const {guard,args}=writeGuard(c)
 const body=await req.json().catch(()=>null) as Record<string,unknown>|null
 if(!body||typeof body.id!=='string'||typeof body.revision!=='string')return fail('Invalid selection.')
 const {id,revision,status,saved}=body
 let statement
 if(typeof status==='string'&&['New','In review','Reviewed'].includes(status))statement=db().prepare('UPDATE alerts SET status=? WHERE id=? AND revision=? AND '+guard).bind(status,id,revision,...args)
 else if(typeof saved==='boolean')statement=db().prepare('UPDATE alerts SET saved=? WHERE id=? AND revision=? AND '+guard).bind(+saved,id,revision,...args)
 else return fail('Choose a review status or bookmark.')
 const r=await statement.run()
 return r.meta.changes?json({ok:true}):fail('This finding changed. Refresh to review it.',409)
}
