import type { Metadata } from "next"
import "./globals.css"
export const metadata: Metadata = {title:"Watchtower · DNS intelligence",description:"Private workspace for reviewing DNS exploitation, CISA KEV and domain threat reports.",robots:"noindex, nofollow",icons:{icon:"/favicon.svg"}}
export default function Layout({children}:{children:React.ReactNode}) {
 return <html lang="en"><body>{children}</body></html>
}
