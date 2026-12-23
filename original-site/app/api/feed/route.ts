import type {Finding} from '../../model'
import {context,db,json,fail,safePost,writeGuard,sender,selfRegistered} from '../../server'
export const dynamic='force-dynamic'
const unauthorized=()=>fail('Sign in to see your threat inbox.',401)
export async function GET(req:Request){
 const c=await context(req)
 if(c?.stage!=='ready')return unauthorized()
 const personalReviews=selfRegistered(c.member)
 const [list,history,last]=await db().batch<Record<string,unknown>>([
  personalReviews
   ? db().prepare(`SELECT a.id,a.data,a.revision,a.updated,a.baseline,
       CASE WHEN r.revision=a.revision THEN r.status ELSE 'New' END AS status,
       coalesce(r.saved,0) AS saved FROM alerts a
       LEFT JOIN personal_reviews r ON r.owner=? AND r.alert_id=a.id
       ORDER BY a.updated DESC,a.id ASC`).bind(c.id)
   : db().prepare('SELECT * FROM alerts ORDER BY updated DESC, id ASC'),
  db().prepare('SELECT * FROM runs ORDER BY checked DESC LIMIT 50'),
  db().prepare("SELECT max(checked) AS ts FROM runs WHERE outcome='Complete'")
 ])
 // Keep monitor-only analysis out of the dashboard and its JSON exports,
 // including for older findings. Leave the stored review revision intact.
 const alerts=list.results.map(({data,saved,baseline,...x})=>{
  const finding=JSON.parse(String(data)) as Finding & {gap?:string}
  delete finding.gap
  // Preserve the historical caveat in older evidence without naming a policy program.
  for(const indicator of finding.indicators){
   indicator.evidence=indicator.evidence?.replace(/\b(?:PDNS|protective DNS) policy\b/gi,'resolver policy')
  }
  return {...finding,...x,saved:!!saved,baseline:!!baseline}
 })
 // Only expose the preferred sender to the signed-in dashboard. Keep it
 // independent of submitted login fields, imported reports and monitor data.
 return json({role:c.role,owner:c.owner,personalReviews,iocSender:c.role==='viewer'?'':sender(c),alerts,runs:history.results,lastComplete:last.results[0]?.ts||null})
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
 const setStatus=typeof status==='string'&&['New','In review','Reviewed'].includes(status)
 if(!setStatus&&typeof saved!=='boolean')return fail('Choose a review status or bookmark.')
 if(selfRegistered(c.member)){
  // Public accounts have no write path into shared team triage. Only the
  // authenticated member can change their own state on a current revision.
  const change=setStatus?'status=excluded.status':`saved=excluded.saved,
    status=CASE WHEN personal_reviews.revision=excluded.revision THEN personal_reviews.status ELSE 'New' END`
  statement=db().prepare(`INSERT INTO personal_reviews(owner,alert_id,revision,status,saved)
    SELECT ?,id,revision,?,? FROM alerts WHERE id=? AND revision=? AND ${guard}
    ON CONFLICT(owner,alert_id) DO UPDATE SET revision=excluded.revision,${change}`)
    .bind(c.id,setStatus?status:'New',setStatus?0:Number(saved),id,revision,...args)
 }else if(setStatus)statement=db().prepare('UPDATE alerts SET status=? WHERE id=? AND revision=? AND '+guard).bind(status,id,revision,...args)
 else statement=db().prepare('UPDATE alerts SET saved=? WHERE id=? AND revision=? AND '+guard).bind(Number(saved),id,revision,...args)
 const r=await statement.run()
 return r.meta.changes?json({ok:true}):fail('This finding changed. Refresh to review it.',409)
}
