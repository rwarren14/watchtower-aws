import type { Metadata } from "next"
import "./globals.css"
export const metadata: Metadata = {title:"Watchtower · DNS intelligence",description:"Sign in or create an Analyst account to review DNS threats, CISA KEV updates and public research.",robots:"noindex, nofollow",icons:{icon:"/favicon.svg"}}
export default function Layout({children}:{children:React.ReactNode}) {
 return <html lang="en"><body>{children}</body></html>
}
