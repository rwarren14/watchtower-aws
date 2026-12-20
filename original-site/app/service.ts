import {env} from 'cloudflare:workers'
import {digest, same} from './server'

// The hosting layer consumes the Sites bearer header before invoking the
// application. Always require an independent, scope-specific proof as well.
// Store only the digest of each proof in the production environment.
export async function service(req:Request, scope:'monitor'|'invitations'){
 const h=req.headers
 if(h.get('X-Watch')!==scope||h.has('Origin')||h.has('Sec-Fetch-Site')||
    h.has('oai-authenticated-user-id')||h.has('oai-authenticated-user-email'))return false
 const reference=scope==='monitor'?env.WATCH_MONITOR_HASH:env.WATCH_INVITATIONS_HASH
 const proof=h.get('X-Watch-Proof')||''
 if(!reference||!/^[0-9a-f]{64}$/.test(reference)||!/^[0-9a-f]{64}$/.test(proof))return false
 return same(await digest(proof),reference)
}
