import { createClient } from "npm:@supabase/supabase-js@2.120.1";

const SITE_ORIGIN = "https://koromaalhajiabu.github.io";
const HEADERS = {
  "Access-Control-Allow-Origin": SITE_ORIGIN,
  "Vary": "Origin",
  "Access-Control-Allow-Headers": "apikey, authorization, x-client-info, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};
const MAILBOX = "koromaalhajiabu0@gmail.com";

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: HEADERS });
}
function secretKey(): string {
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
    if (keys.default) return String(keys.default);
    const first = Object.values(keys).find(v => typeof v === "string");
    if (first) return String(first);
  } catch { /* use legacy value if available */ }
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
}
async function sameSecret(a: string, b: string): Promise<boolean> {
  if (!a || !b) return false;
  const encoder = new TextEncoder();
  const [left,right] = await Promise.all([
    crypto.subtle.digest("SHA-256",encoder.encode(a)),
    crypto.subtle.digest("SHA-256",encoder.encode(b))
  ]);
  const x = new Uint8Array(left), y = new Uint8Array(right);
  let diff = 0;
  for (let i=0;i<x.length;i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
function clean(value: unknown, max = 500): string {
  return String(value ?? "").replace(/[\r\n\u0000-\u001F\u007F]/g," ").trim().slice(0,max);
}
const encoder = new TextEncoder();
function generateTrackingToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
const decoder = new TextDecoder();
async function writeAll(conn: Deno.TlsConn, value: string) {
  const data = encoder.encode(value);
  let offset = 0;
  while (offset < data.length) offset += await conn.write(data.subarray(offset));
}
async function readReply(conn: Deno.TlsConn): Promise<string> {
  let buffer = "";
  const chunk = new Uint8Array(2048);
  while (true) {
    const n = await conn.read(chunk);
    if (n === null) throw new Error("SMTP connection closed");
    buffer += decoder.decode(chunk.subarray(0,n));
    const lines = buffer.split("\r\n");
    if (lines.length > 1 && /^\d{3} /.test(lines[lines.length-2])) return lines.slice(0,-1).join("\n");
    if (buffer.length > 16000) throw new Error("Unexpected SMTP response");
  }
}
async function command(conn: Deno.TlsConn, cmd: string, expected: number[]) {
  await writeAll(conn,cmd+"\r\n");
  const reply = await readReply(conn);
  const status = Number(reply.slice(0,3));
  if (!expected.includes(status)) throw new Error("SMTP command rejected (code "+status+")");
  return reply;
}
async function sendMail(recipient: string, subject: string, bodyText: string) {
  const password = (Deno.env.get("GMAIL_APP_PASSWORD") || "").replace(/\s/g,"");
  if (!password) throw new Error("Mail delivery is not configured.");
  const safeRecipient = clean(recipient,254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(safeRecipient)) throw new Error("Invalid mail recipient.");
  const encodedSubject = "=?UTF-8?B?"+btoa(unescape(encodeURIComponent(subject)))+"?=";
  const safeBody = bodyText.replace(/(^|\r\n)\./g,"$1..");
  let conn: Deno.TlsConn | null = null;
  try {
    conn = await Deno.connectTls({hostname:"smtp.gmail.com",port:465});
    const greeting = await readReply(conn);
    if (!greeting.startsWith("220")) throw new Error("SMTP greeting failed");
    await command(conn,"EHLO koromaleonetech.local",[250]);
    await command(conn,"AUTH LOGIN",[334]);
    await command(conn,btoa(MAILBOX),[334]);
    await command(conn,btoa(password),[235]);
    await command(conn,"MAIL FROM:<"+MAILBOX+">",[250]);
    await command(conn,"RCPT TO:<"+safeRecipient+">",[250,251]);
    await command(conn,"DATA",[354]);
    const headers = [
      "From: Koroma Leone Tech <"+MAILBOX+">",
      "To: <"+safeRecipient+">",
      "Subject: "+encodedSubject,
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=UTF-8",
      "Content-Transfer-Encoding: 8bit"
    ].join("\r\n");
    await writeAll(conn,headers+"\r\n\r\n"+safeBody+"\r\n.\r\n");
    const sent = await readReply(conn);
    if (!sent.startsWith("250")) throw new Error("SMTP message not accepted");
    await writeAll(conn,"QUIT\r\n");
  } finally {
    try { conn?.close(); } catch { /* close best-effort */ }
  }
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && origin !== SITE_ORIGIN) return new Response("Origin not allowed",{status:403});
  if (req.method === "OPTIONS") return new Response("ok",{headers:HEADERS});
  if (req.method !== "POST") return response({error:"Method not allowed."},405);

  const serverKey = secretKey();
  const auth = req.headers.get("authorization") || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!await sameSecret(bearer,serverKey)) return response({error:"Unauthorized."},401);
  if (!serverKey) return response({error:"Notification service is not configured."},503);

  try {
    const payload = await req.json();
    const kind = payload?.kind === "status_update" ? "status_update" : payload?.kind === "retry_failed" ? "retry_failed" : "initial";
    let trackingToken = clean(payload?.tracking_token,64);
    const fromStatus = clean(payload?.from_status,40);
    const caseId = clean(payload?.case_id,36);
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(caseId)) {
      return response({error:"A valid case reference is required."},400);
    }
    const url = Deno.env.get("SUPABASE_URL") || "";
    if (!url) return response({error:"Notification service is not configured."},503);
    const db = createClient(url,serverKey,{auth:{persistSession:false,autoRefreshToken:false}});
    const {data:caseRecord,error:caseError} = await db.from("security_desk_cases")
      .select("id,reference_code,organisation,contact_name,contact_email,asset,category,reported_priority,title,submitted_at,status,updated_at,tracking_token_hash")
      .eq("id",caseId).maybeSingle();
    if (caseError || !caseRecord) return response({error:"The case could not be found."},404);

    if (kind !== "status_update") {
      const {data:priorConfirmation} = await db.from("security_desk_notifications")
        .select("delivery_status").eq("case_id",caseId).eq("notification_type","reporter_confirmation").maybeSingle();
      if (!trackingToken && priorConfirmation?.delivery_status !== "sent") {
        trackingToken = generateTrackingToken();
        const tokenHash = await sha256("klt-security-desk-track|" + trackingToken);
        const {error:tokenUpdateError} = await db.from("security_desk_cases")
          .update({tracking_token_hash:tokenHash,updated_at:new Date().toISOString()}).eq("id",caseId);
        if (tokenUpdateError) return response({error:"A fresh tracking code could not be prepared for the reporter."},500);
      }
    }

    const date = new Date(caseRecord.submitted_at).toUTCString();
    const initialItems = [
      {
        type:"owner_alert",
        recipient:MAILBOX,
        subject:"New Security Desk report · "+caseRecord.reference_code,
        body:[
          "A new report has been received by the Koroma Leone Tech Security Desk.",
          "",
          "Case reference: "+clean(caseRecord.reference_code,80),
          "Organisation: "+clean(caseRecord.organisation,120),
          "Contact: "+clean(caseRecord.contact_name,120),
          "Contact email: "+clean(caseRecord.contact_email,254),
          "Affected asset: "+clean(caseRecord.asset,240),
          "Category: "+clean(caseRecord.category,100),
          "Reported priority: "+clean(caseRecord.reported_priority,100),
          "Finding title: "+clean(caseRecord.title,180),
          "Received: "+date,
          "",
          "Open the private case console to review the complete report and any evidence attachments:",
          "https://koromaalhajiabu.github.io/security-cases.html",
          "",
          "This notification intentionally excludes report contents and evidence attachments."
        ].join("\r\n")
      },
      {
        type:"reporter_confirmation",
        recipient:clean(caseRecord.contact_email,254).toLowerCase(),
        subject:"Security report received · "+clean(caseRecord.reference_code,80),
        body:[
          "Hello "+clean(caseRecord.contact_name,120)+",",
          "",
          "Koroma Leone Tech has received your Security Diagnostics & Remediation Desk report.",
          "",
          "Case reference: "+clean(caseRecord.reference_code,80),
          "Organisation: "+clean(caseRecord.organisation,120),
          "Finding title: "+clean(caseRecord.title,180),
          "Received: "+date,
          "",
          "Keep the case reference for follow-up. Your report is awaiting review; this acknowledgement does not confirm that the finding has been validated or that any active testing is authorised.",
          "",
          "Use the private reporter tracking page to view status updates:",
          "https://koromaalhajiabu.github.io/security-track.html",
          "Tracking access code (keep private): " + trackingToken,
          "",
          "Your tracking code is shown once. Keep it safe and do not share it with anyone.",
          "",
          "Koroma Leone Tech",
          "https://koromaalhajiabu.github.io/security-desk.html"
        ].join("\r\n")
      }
    ];

    const statusItem = {
      type:"reporter_status_update",
      recipient:clean(caseRecord.contact_email,254).toLowerCase(),
      subject:"Security report status updated · "+clean(caseRecord.reference_code,80),
      body:[
        "Hello "+clean(caseRecord.contact_name,120)+",",
        "",
        "There is a status update for your Koroma Leone Tech Security Desk report.",
        "",
        "Case reference: "+clean(caseRecord.reference_code,80),
        "Finding title: "+clean(caseRecord.title,180),
        "Previous status: "+(fromStatus.replaceAll("_"," ") || "Not supplied"),
        "Current status: "+clean(caseRecord.status,40).replaceAll("_"," "),
        "Updated: "+new Date(caseRecord.updated_at).toUTCString(),
        "",
        "View the limited reporter status page:",
        "https://koromaalhajiabu.github.io/security-track.html",
        "",
        "Enter your case reference and private tracking access code. This notice does not contain internal staff notes or evidence.",
        "",
        "Koroma Leone Tech"
      ].join("\r\n")
    };
    const items = kind === "status_update" ? [statusItem] :
      kind === "retry_failed" ? [...initialItems,statusItem] : initialItems;

    const outcomes: Record<string,{status:string;error?:string}> = {};
    for (const item of items) {
      const {data:prior,error:priorError} = await db.from("security_desk_notifications")
        .select("id,delivery_status,attempts")
        .eq("case_id",caseId).eq("notification_type",item.type).maybeSingle();
      if (priorError) {
        outcomes[item.type]={status:"failed",error:"Delivery status could not be read."};
        continue;
      }
      if (kind === "retry_failed" && item.type === "reporter_status_update" && !prior) continue;
      if (prior?.delivery_status === "sent" && kind !== "status_update") {
        outcomes[item.type]={status:"sent"};
        continue;
      }
      const attempt = Number(prior?.attempts || 0)+1;
      let notificationId = prior?.id;
      if (notificationId) {
        const {error:updateError}=await db.from("security_desk_notifications").update({
          recipient:item.recipient,delivery_status:"sending",attempts:attempt,last_error:"",updated_at:new Date().toISOString()
        }).eq("id",notificationId);
        if (updateError) {
          outcomes[item.type]={status:"failed",error:"Delivery record could not be updated."};
          continue;
        }
      } else {
        const {data:created,error:createError}=await db.from("security_desk_notifications").insert({
          case_id:caseId,notification_type:item.type,recipient:item.recipient,delivery_status:"sending",attempts:attempt
        }).select("id").single();
        if (createError || !created) {
          outcomes[item.type]={status:"failed",error:"Delivery record could not be created."};
          continue;
        }
        notificationId=created.id;
      }
      try {
        await sendMail(item.recipient,item.subject,item.body);
        await db.from("security_desk_notifications").update({
          delivery_status:"sent",last_error:"",sent_at:new Date().toISOString(),updated_at:new Date().toISOString()
        }).eq("id",notificationId);
        outcomes[item.type]={status:"sent"};
      } catch (error) {
        console.error("Security Desk notification failed:",item.type,error instanceof Error?error.message:"unknown error");
        await db.from("security_desk_notifications").update({
          delivery_status:"failed",last_error:"SMTP delivery failed. Check the notification function logs and Gmail app-password configuration.",
          updated_at:new Date().toISOString()
        }).eq("id",notificationId);
        outcomes[item.type]={status:"failed",error:"SMTP delivery failed."};
      }
    }
    const allSent = Object.values(outcomes).every(x=>x.status==="sent");
    return response({success:true,all_sent:allSent,kind,notifications:outcomes});
  } catch (error) {
    console.error("Security Desk notification handler failed:",error instanceof Error?error.message:"unknown error");
    return response({error:"The notification service could not process this request."},500);
  }
});