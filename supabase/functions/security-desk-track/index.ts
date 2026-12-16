import { createClient } from "npm:@supabase/supabase-js@2.120.1";

const SITE_ORIGIN = "https://koromaalhajiabu.github.io";
const HEADERS = {
  "Access-Control-Allow-Origin": SITE_ORIGIN,
  "Vary": "Origin",
  "Access-Control-Allow-Headers": "apikey, authorization, x-client-info, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer"
};
function json(body: unknown, status=200) {
  return new Response(JSON.stringify(body), {status,headers:HEADERS});
}
function clean(value: unknown,max=200): string {
  if(typeof value!=="string")return "";
  return value.normalize("NFC").replace(/[\r\n\u0000-\u001F\u007F]/g," ").trim().slice(0,max);
}
function getSecretKey(): string {
  try {
    const keys=JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")||"{}");
    if(keys.default)return String(keys.default);
    const first=Object.values(keys).find(v=>typeof v==="string");
    if(first)return String(first);
  } catch { /* use legacy value below */ }
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")||"";
}
async function sha256(value:string):Promise<string>{
  const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("");
}
Deno.serve(async(req:Request)=>{
  const origin=req.headers.get("origin");
  if(origin&&origin!==SITE_ORIGIN)return new Response("Origin not allowed",{status:403});
  if(req.method==="OPTIONS")return new Response("ok",{headers:HEADERS});
  if(req.method!=="POST")return json({error:"Method not allowed."},405);
  try{
    const raw=await req.text();
    if(new TextEncoder().encode(raw).byteLength>5000)return json({error:"Request too large."},413);
    let body:Record<string,unknown>;
    try{
      const parsed=JSON.parse(raw);
      if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))return json({error:"Enter a valid case reference and tracking code."},400);
      body=parsed as Record<string,unknown>;
    }catch{return json({error:"Enter a valid case reference and tracking code."},400);}
    const reference=clean(body.reference_code,40).toUpperCase();
    const token=clean(body.tracking_token,64);
    if(!/^KLT-SEC-\d{4}-[A-Z0-9]{8}$/.test(reference)||!/^[A-Za-z0-9_-]{40,48}$/.test(token)){
      return json({error:"The case reference or tracking code is incorrect."},400);
    }
    const url=Deno.env.get("SUPABASE_URL")||"";
    const secret=getSecretKey();
    if(!url||!secret)return json({error:"The reporter tracking service is not configured."},503);
    const ip=clean(req.headers.get("cf-connecting-ip")||req.headers.get("x-real-ip")||(req.headers.get("x-forwarded-for")||"").split(",")[0],100);
    if(ip){
      const hourStart=new Date();
      hourStart.setUTCMinutes(0,0,0);
      const fingerprint=await sha256("security-desk-track-network|"+ip);
      const db=createClient(url,secret,{auth:{persistSession:false,autoRefreshToken:false}});
      const {data:allowed,error:limitError}=await db.rpc("security_desk_consume_rate_limit",{
        p_fingerprint_hash:fingerprint,p_window_started_at:hourStart.toISOString(),p_limit:12
      });
      if(limitError)return json({error:"The tracking service is temporarily unavailable. Try again later."},503);
      if(allowed!==true)return json({error:"Too many tracking attempts from this connection. Try again later."},429);
    }
    const tokenHash=await sha256("klt-security-desk-track|"+token);
    const db=createClient(url,secret,{auth:{persistSession:false,autoRefreshToken:false}});
    const {data:caseRecord,error:caseError}=await db.from("security_desk_cases")
      .select("id,reference_code,title,status,submitted_at,updated_at")
      .eq("reference_code",reference).eq("tracking_token_hash",tokenHash).maybeSingle();
    if(caseError||!caseRecord)return json({error:"The case reference or tracking code is incorrect."},404);
    const {data:events,error:eventError}=await db.from("security_desk_case_events")
      .select("from_status,to_status,created_at")
      .eq("case_id",caseRecord.id)
      .in("event_type",["status_changed","staff_update"])
      .not("to_status","is",null)
      .order("created_at",{ascending:true})
      .limit(40);
    if(eventError)return json({error:"The case status could not be loaded. Try again later."},503);
    return json({
      success:true,
      case:{
        reference_code:caseRecord.reference_code,
        title:caseRecord.title,
        status:caseRecord.status,
        submitted_at:caseRecord.submitted_at,
        updated_at:caseRecord.updated_at
      },
      timeline:(events||[]).filter((event:any)=>Boolean(event.from_status&&event.to_status&&event.from_status!==event.to_status)).map((event:any)=>({
        from_status:event.from_status,
        to_status:event.to_status,
        created_at:event.created_at
      }))
    });
  }catch(error){
    console.error("Security Desk reporter tracking failed:",error instanceof Error?error.message:"unknown error");
    return json({error:"The tracking service could not complete the request. Try again later."},500);
  }
});