import { createClient } from "npm:@supabase/supabase-js@2.120.1";

const SITE_ORIGIN = "https://koromaalhajiabu.github.io";
const corsHeaders = {
  "Access-Control-Allow-Origin": SITE_ORIGIN,
  "Vary": "Origin",
  "Access-Control-Allow-Headers": "apikey, authorization, x-client-info, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};
const statuses = ["received","triage","awaiting_authorisation","accepted","in_progress","resolved","closed","rejected"];
const priorities = ["not_assessed","low","medium","high","critical"];

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}
function clean(value: unknown, max: number, multiline = false): string {
  if (typeof value !== "string") return "";
  let result = value.normalize("NFC").replace(/\u0000/g, "").replace(/\r\n?/g, "\n")
    .replace(/[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").trim();
  if (!multiline) result = result.replace(/\n+/g, " ");
  return result.slice(0, max);
}
function getKeyFromEnv(name: string): string {
  try {
    const keys = JSON.parse(Deno.env.get(name) || "{}");
    if (keys.default) return String(keys.default);
    const first = Object.values(keys).find(value => typeof value === "string");
    if (first) return String(first);
  } catch { /* use legacy value below */ }
  if (name === "SUPABASE_SECRET_KEYS") return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  return "";
}
function isUuid(value: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && origin !== SITE_ORIGIN) return new Response("Origin not allowed", { status: 403 });
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);

  try {
    const authorization = req.headers.get("authorization") || "";
    const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
    if (!token) return json({ error: "Sign in with an authorised developer account to continue." }, 401);

    const url = Deno.env.get("SUPABASE_URL") || "";
    const publicKey = getKeyFromEnv("SUPABASE_PUBLISHABLE_KEYS") || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const secretKey = getKeyFromEnv("SUPABASE_SECRET_KEYS");
    if (!url || !publicKey || !secretKey) return json({ error: "The case-management service is not configured." }, 503);

    const authClient = createClient(url, publicKey, { auth: { persistSession: false, autoRefreshToken: false } });
    const { data: authData, error: authError } = await authClient.auth.getUser(token);
    const user = authData?.user;
    if (authError || !user?.id || !user.email) return json({ error: "Your sign-in has expired. Sign in again." }, 401);

    const db = createClient(url, secretKey, { auth: { persistSession: false, autoRefreshToken: false } });
    const email = user.email.trim().toLowerCase();
    const { data: developer, error: developerError } = await db.from("platform_developer_emails")
      .select("email").ilike("email", email).maybeSingle();
    if (developerError) {
      console.error("Security Desk developer check failed:", developerError.message);
      return json({ error: "Developer access could not be verified." }, 503);
    }
    if (!developer) return json({ error: "This account is not authorised to access the Security Desk case queue." }, 403);

    const raw = await req.text();
    if (new TextEncoder().encode(raw).byteLength > 12000) return json({ error: "Request is too large." }, 413);
    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return json({ error: "Invalid request." }, 400);
      body = parsed as Record<string, unknown>;
    } catch { return json({ error: "Invalid request." }, 400); }

    const action = clean(body.action, 20);
    if (action === "list") {
      const requestedStatus = clean(body.status, 40);
      let query = db.from("security_desk_cases")
        .select("id,reference_code,organisation,contact_name,contact_email,asset,category,reported_priority,title,status,triage_priority,finding_source,finding_verification_status,remediation_status,retest_status,submitted_at,updated_at")
        .order("submitted_at", { ascending: false }).limit(150);
      if (requestedStatus && requestedStatus !== "all") {
        if (!statuses.includes(requestedStatus)) return json({ error: "Invalid status filter." }, 400);
        query = query.eq("status", requestedStatus);
      }
      const { data, error } = await query;
      if (error) {
        console.error("Security Desk case list failed:", error.message);
        return json({ error: "The case queue could not be loaded." }, 500);
      }
      return json({ success: true, cases: data || [] });
    }

    if (action === "detail") {
      const caseId = clean(body.case_id, 36);
      if (!isUuid(caseId)) return json({ error: "Select a valid case." }, 400);
      const { data: caseRecord, error: caseError } = await db.from("security_desk_cases")
        .select("*").eq("id", caseId).maybeSingle();
      if (caseError || !caseRecord) return json({ error: "The selected case could not be found." }, 404);
      const { data: events, error: eventError } = await db.from("security_desk_case_events")
        .select("id,event_type,from_status,to_status,note,actor_label,created_at")
        .eq("case_id", caseId).order("created_at", { ascending: false }).limit(100);
      if (eventError) {
        console.error("Security Desk case history failed:", eventError.message);
        return json({ error: "The case history could not be loaded." }, 500);
      }
      const {data:attachments,error:attachmentError}=await db.from("security_desk_case_attachments")
        .select("id,original_filename,mime_type,size_bytes,uploaded_at,scan_status,scan_engine,scanned_at,scan_detail,sha256_hex,review_status,reviewed_at")
        .eq("case_id",caseId).order("uploaded_at",{ascending:false});
      if (attachmentError) {
        console.error("Security Desk attachment metadata lookup failed:",attachmentError.message);
        return json({error:"Evidence attachment information could not be loaded."},500);
      }
      const {data:notifications,error:notificationError}=await db.from("security_desk_notifications")
        .select("notification_type,recipient,delivery_status,attempts,last_error,sent_at,updated_at")
        .eq("case_id",caseId).order("created_at",{ascending:true});
      if (notificationError) {
        console.error("Security Desk notification lookup failed:",notificationError.message);
        return json({error:"Notification delivery information could not be loaded."},500);
      }
      const safeCase={...caseRecord};
      delete safeCase.tracking_token_hash;
      return json({ success: true, case: safeCase, events: events || [], attachments:attachments||[], notifications:notifications||[] });
    }

    if (action === "scan_attachment") {
      const caseId=clean(body.case_id,36);
      const attachmentId=clean(body.attachment_id,36);
      if(!isUuid(caseId)||!isUuid(attachmentId))return json({error:"Select a valid case attachment."},400);
      const scannerUrl=Deno.env.get("KLT_MALWARE_SCANNER_URL")||"";
      const scannerToken=Deno.env.get("KLT_MALWARE_SCANNER_TOKEN")||"";
      if(!scannerUrl||!scannerToken)return json({error:"No malware scanner is configured. The file remains quarantined and cannot be downloaded."},503);
      try {
        const parsed=new URL(scannerUrl);
        if(parsed.protocol!=="https:"||parsed.username||parsed.password)throw new Error("Invalid scanner URL");
      } catch {
        return json({error:"The configured malware scanner URL must be a valid HTTPS endpoint."},503);
      }
      const {data:attachment,error:attachmentError}=await db.from("security_desk_case_attachments")
        .select("id,case_id,storage_path,original_filename,mime_type,sha256_hex")
        .eq("id",attachmentId).eq("case_id",caseId).maybeSingle();
      if(attachmentError||!attachment)return json({error:"The selected evidence file could not be found."},404);
      const {data:fileBlob,error:downloadError}=await db.storage.from("security-desk-evidence").download(attachment.storage_path);
      if(downloadError||!fileBlob)return json({error:"The quarantined evidence file could not be loaded for scanning."},500);
      const bytes=new Uint8Array(await fileBlob.arrayBuffer());
      const digest=await crypto.subtle.digest("SHA-256",bytes);
      const digestHex=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("");
      if(digestHex!==attachment.sha256_hex) {
        await db.from("security_desk_case_attachments").update({scan_status:"error",scan_engine:"",scan_detail:"Stored file hash did not match the recorded upload hash.",scanned_at:new Date().toISOString()}).eq("id",attachmentId);
        return json({error:"Evidence integrity check failed. The file remains quarantined."},409);
      }
      let scannerResponse:Response;
      try {
        scannerResponse=await fetch(scannerUrl,{
          method:"POST",
          headers:{
            "Authorization":"Bearer "+scannerToken,
            "Content-Type":"application/octet-stream",
            "X-File-SHA256":digestHex,
            "X-File-Name":encodeURIComponent(attachment.original_filename)
          },
          body:bytes,
          redirect:"error",
          signal:AbortSignal.timeout(30000)
        });
      } catch {
        await db.from("security_desk_case_attachments").update({scan_status:"error",scan_engine:"",scan_detail:"The configured malware scanner could not be reached.",scanned_at:new Date().toISOString()}).eq("id",attachmentId);
        return json({error:"The malware scanner could not be reached. The file remains quarantined."},502);
      }
      const scanResult=await scannerResponse.json().catch(()=>({}));
      const verdict=String(scanResult?.verdict||"").toLowerCase();
      const engine=clean(scanResult?.engine,100);
      const signature=clean(scanResult?.signature,240);
      if(!scannerResponse.ok||(verdict!=="clean"&&verdict!=="malicious")||!engine) {
        await db.from("security_desk_case_attachments").update({scan_status:"error",scan_engine:engine,scan_detail:"Scanner did not return a recognised completed verdict.",scanned_at:new Date().toISOString()}).eq("id",attachmentId);
        return json({error:"The scanner did not return a valid completed verdict. The file remains quarantined."},502);
      }
      const scanStatus=verdict==="clean"?"clean":"malicious";
      const scanDetail=verdict==="clean"?"Scanner returned a clean verdict.":("Scanner detected a threat: "+(signature||"signature not supplied"));
      const scannedAt=new Date().toISOString();
      const {error:scanUpdateError}=await db.from("security_desk_case_attachments").update({
        scan_status:scanStatus,scan_engine:engine,scan_detail:scanDetail,scanned_at:scannedAt
      }).eq("id",attachmentId);
      if(scanUpdateError)return json({error:"The scan result could not be saved. The file remains unavailable."},500);
      await db.from("security_desk_case_events").insert({
        case_id:caseId,event_type:"attachment_scan_completed",
        note:"Evidence scan result: "+scanStatus+"; engine: "+(engine||"unspecified")+".",
        actor_user_id:user.id,actor_label:email
      });
      return json({success:true,scan_status:scanStatus,scan_engine:engine,scan_detail:scanDetail,scanned_at:scannedAt});
    }

    if (action === "review_attachment") {
      const caseId=clean(body.case_id,36);
      const attachmentId=clean(body.attachment_id,36);
      const decision=body.decision==="approve"?"approved":body.decision==="reject"?"rejected":"";
      const note=clean(body.note,500);
      if(!isUuid(caseId)||!isUuid(attachmentId)||!decision)return json({error:"Select a valid file and review decision."},400);
      const {data:attachment,error:attachmentError}=await db.from("security_desk_case_attachments")
        .select("id,case_id,scan_status,review_status")
        .eq("id",attachmentId).eq("case_id",caseId).maybeSingle();
      if(attachmentError||!attachment)return json({error:"The selected evidence file could not be found."},404);
      if(attachment.scan_status!=="clean")return json({error:"Only files with a clean scanner verdict can be approved. The file remains quarantined."},423);
      if(attachment.review_status==="rejected"&&decision==="approve")return json({error:"A rejected file cannot be re-approved. Submit a replacement attachment for a new review."},409);
      const reviewedAt=new Date().toISOString();
      const {error:updateError}=await db.from("security_desk_case_attachments").update({
        review_status:decision,reviewed_by:user.id,reviewed_at:reviewedAt
      }).eq("id",attachmentId);
      if(updateError)return json({error:"The evidence review decision could not be saved."},500);
      const {error:eventError}=await db.from("security_desk_case_events").insert({
        case_id:caseId,event_type:"attachment_review_completed",
        note:"Evidence attachment "+decision+" for developer download."+(note?" Reviewer note: "+note:""),
        actor_user_id:user.id,actor_label:email
      });
      if(eventError)return json({error:"The review decision was saved, but its audit event failed. Contact the platform developer."},500);
      return json({success:true,review_status:decision,reviewed_at:reviewedAt});
    }

    if (action === "attachment_url") {
      const caseId=clean(body.case_id,36);
      const attachmentId=clean(body.attachment_id,36);
      if(!isUuid(caseId)||!isUuid(attachmentId))return json({error:"Select a valid case attachment."},400);
      const {data:attachment,error:attachmentError}=await db.from("security_desk_case_attachments")
        .select("storage_path,original_filename,mime_type,scan_status,review_status")
        .eq("id",attachmentId).eq("case_id",caseId).maybeSingle();
      if(attachmentError||!attachment)return json({error:"The selected evidence file could not be found."},404);
      if(attachment.scan_status!=="clean")return json({error:"This file is quarantined. A configured malware scanner must return a clean verdict before download is enabled."},423);
      if(attachment.review_status!=="approved")return json({error:"A developer must approve this clean file for download before a secure link can be generated."},423);
      const {data:signed,error:signedError}=await db.storage.from("security-desk-evidence")
        .createSignedUrl(attachment.storage_path,300,{download:attachment.original_filename});
      if(signedError||!signed?.signedUrl) {
        console.error("Security Desk signed evidence URL failed:",signedError?.message||"No URL returned");
        return json({error:"A temporary secure download link could not be created."},500);
      }
      return json({success:true,signed_url:signed.signedUrl,expires_in:300,filename:attachment.original_filename});
    }

    if (action === "resend_notifications") {
      const caseId=clean(body.case_id,36);
      if(!isUuid(caseId))return json({error:"Select a valid case."},400);
      const {data:exists,error:existsError}=await db.from("security_desk_cases").select("id").eq("id",caseId).maybeSingle();
      if(existsError||!exists)return json({error:"The selected case could not be found."},404);
      const notifyUrl=url+"/functions/v1/security-desk-notify";
      const notificationResponse=await fetch(notifyUrl,{
        method:"POST",
        headers:{"Content-Type":"application/json","Authorization":"Bearer "+secretKey,"apikey":publicKey},
        body:JSON.stringify({case_id:caseId,kind:"retry_failed"})
      });
      const notificationBody=await notificationResponse.json().catch(()=>({}));
      if(!notificationResponse.ok||!notificationBody?.success)return json({error:"The notification service could not process the retry."},502);
      return json({success:true,notifications:notificationBody.notifications||{},all_sent:notificationBody.all_sent===true});
    }


    if (action === "review_finding") {
      const caseId=clean(body.case_id,36), step=clean(body.step,40), note=clean(body.note,2000,true);
      if(!isUuid(caseId))return json({error:"Select a valid case."},400);
      const {data:current,error:currentError}=await db.from("security_desk_cases")
        .select("id,status,finding_source,finding_verification_status,remediation_status,retest_status")
        .eq("id",caseId).maybeSingle();
      if(currentError||!current)return json({error:"The selected case could not be found."},404);
      if(["resolved","closed"].includes(current.status))return json({error:"Reopen the case before changing its finding lifecycle record."},409);
      const now=new Date().toISOString(),patch:Record<string,unknown>={updated_at:now};
      let eventType="",eventNote="";
      if(step==="set_source"){
        const source=clean(body.finding_source,40);
        if(!["report_submission","offline_pattern","online_ai","manual_review"].includes(source))return json({error:"Select a valid finding origin."},400);
        patch.finding_source=source;eventType="finding_source_recorded";eventNote="Finding origin recorded as "+source.replaceAll("_"," ")+".";
      }else if(step==="verify"||step==="dismiss"){
        if(current.finding_verification_status!=="pending_review")return json({error:"A human review decision already exists. Reopen the case and use a documented correction process."},409);
        if(note.length<20)return json({error:"Enter at least 20 characters explaining the human review decision."},400);
        patch.finding_verification_status=step==="verify"?"human_verified":"not_a_finding";
        patch.verification_notes=note;patch.verified_by=user.id;patch.verified_at=now;
        eventType=step==="verify"?"finding_human_verified":"finding_marked_not_a_finding";
        eventNote=(step==="verify"?"Finding verified by an authorised human reviewer. ":"Finding marked as not a finding by an authorised human reviewer. ")+note;
      }else if(step==="remediation"){
        const state=clean(body.remediation_status,30);
        if(current.finding_verification_status!=="human_verified")return json({error:"A finding must be human-verified before remediation can be recorded."},409);
        if(!["in_progress","implemented"].includes(state))return json({error:"Select remediation in progress or implemented."},400);
        if(note.length<20)return json({error:"Enter at least 20 characters describing the change and its evidence."},400);
        patch.remediation_status=state;patch.remediation_notes=note;patch.remediation_recorded_by=user.id;patch.remediation_recorded_at=now;
        patch.retest_status="not_tested";patch.retest_notes=null;patch.retested_by=null;patch.retested_at=null;
        eventType="remediation_recorded";eventNote="Remediation "+state+". "+note+" Retest reset to not tested.";
      }else if(step==="retest"){
        const state=clean(body.retest_status,30);
        if(current.finding_verification_status!=="human_verified"||current.remediation_status!=="implemented")return json({error:"Human verification and implemented remediation are required before retesting."},409);
        if(!["passed","failed","inconclusive"].includes(state))return json({error:"Select passed, failed or inconclusive."},400);
        if(note.length<20)return json({error:"Enter at least 20 characters describing the retest method and observed result."},400);
        patch.retest_status=state;patch.retest_notes=note;patch.retested_by=user.id;patch.retested_at=now;
        eventType="retest_recorded";eventNote="Post-remediation retest "+state+". "+note;
      }else return json({error:"Select a recognised finding lifecycle action."},400);
      const {error:updateError}=await db.from("security_desk_cases").update(patch).eq("id",caseId);
      if(updateError){console.error("Finding lifecycle update failed:",updateError.message);return json({error:"The finding lifecycle update could not be saved."},500);}
      const {error:eventError}=await db.from("security_desk_case_events").insert({case_id:caseId,event_type:eventType,note:eventNote,actor_user_id:user.id,actor_label:email});
      if(eventError){console.error("Finding lifecycle audit failed:",eventError.message);return json({error:"The lifecycle change was saved, but its audit event failed. Contact the platform developer before continuing."},500);}
      return json({success:true,message:"Finding lifecycle record saved and audited."});
    }

    if (action === "update") {
      const caseId = clean(body.case_id, 36);
      if (!isUuid(caseId)) return json({ error: "Select a valid case." }, 400);
      const nextStatus = body.status === undefined ? "" : clean(body.status, 40);
      const nextPriority = body.triage_priority === undefined ? "" : clean(body.triage_priority, 30);
      const note = clean(body.note, 4000, true);
      if (nextStatus && !statuses.includes(nextStatus)) return json({ error: "Select a valid case status." }, 400);
      if (nextPriority && !priorities.includes(nextPriority)) return json({ error: "Select a valid triage priority." }, 400);
      if (!nextStatus && !nextPriority && !note) return json({ error: "Make a status, priority or internal-note change first." }, 400);

      const { data: current, error: currentError } = await db.from("security_desk_cases")
        .select("id,status,triage_priority,internal_notes,first_response_at,resolved_at,closed_at,finding_verification_status,remediation_status,retest_status")
        .eq("id", caseId).maybeSingle();
      if (currentError || !current) return json({ error: "The selected case could not be found." }, 404);

      const statusChanged = !!nextStatus && nextStatus !== current.status;
      if(statusChanged&&nextStatus==="resolved"){
        const isNotAFinding=current.finding_verification_status==="not_a_finding";
        const isRetestedFixed=current.finding_verification_status==="human_verified"&&current.remediation_status==="implemented"&&current.retest_status==="passed";
        if(!isNotAFinding&&!isRetestedFixed)return json({error:"Resolution blocked. Verify the finding, record implemented remediation and pass a retest, or document that it is not a finding."},409);
      }
      if(statusChanged&&nextStatus==="closed"&&current.status!=="resolved")return json({error:"A case must first reach the verified Resolved state before it can be Closed."},409);

      const priorityChanged = !!nextPriority && nextPriority !== (current.triage_priority || "not_assessed");
      if (!statusChanged && !priorityChanged && !note) return json({ error: "No case changes were detected." }, 400);

      const now = new Date().toISOString();
      const patch: Record<string, unknown> = { updated_at: now };
      if (statusChanged) {
        patch.status = nextStatus;
        if (!current.first_response_at && nextStatus !== "received") patch.first_response_at = now;
        if(nextStatus==="resolved")patch.resolved_at=now;else if(current.status==="resolved")patch.resolved_at=null;
        if(nextStatus==="closed")patch.closed_at=now;else if(current.status==="closed")patch.closed_at=null;
      }
      if (priorityChanged) patch.triage_priority = nextPriority;
      if (note) {
        const entry = "[" + now + "] " + email + ":\\n" + note;
        const previousNotes = String(current.internal_notes || "");
        const combined = previousNotes ? previousNotes + "\\n\\n" + entry : entry;
        if (combined.length > 30000) return json({ error: "The internal note history is full. Export or archive older notes before adding more." }, 409);
        patch.internal_notes = combined;
      }
      const { error: updateError } = await db.from("security_desk_cases").update(patch).eq("id", caseId);
      if (updateError) {
        console.error("Security Desk case update failed:", updateError.message);
        return json({ error: "The case update could not be saved." }, 500);
      }

      const fromStatus = current.status;
      const toStatus = statusChanged ? nextStatus : current.status;
      const eventType = note && (statusChanged || priorityChanged) ? "staff_update" :
        note ? "note_added" : priorityChanged ? "priority_changed" : "status_changed";
      const changeSummary = [];
      if (statusChanged) changeSummary.push("Status: " + fromStatus + " → " + nextStatus + ".");
      if (priorityChanged) changeSummary.push("Triage priority: " + (current.triage_priority || "not_assessed") + " → " + nextPriority + ".");
      if (note) changeSummary.push("Internal note: " + note);
      const eventNote = changeSummary.join("\\n\\n");
      const { error: auditError } = await db.from("security_desk_case_events").insert({
        case_id: caseId,
        event_type: eventType,
        from_status: fromStatus,
        to_status: toStatus,
        note: eventNote,
        actor_user_id: user.id,
        actor_label: email
      });
      if (auditError) {
        console.error("Security Desk case audit event failed:", auditError.message);
        return json({ error: "The case was updated, but its audit event could not be recorded. Contact the platform developer before making another change." }, 500);
      }
      let reporterNotification:Record<string,unknown>={status:"not_required"};
      if(statusChanged) {
        try {
          const notificationResponse=await fetch(url+"/functions/v1/security-desk-notify",{
            method:"POST",
            headers:{"Content-Type":"application/json","Authorization":"Bearer "+secretKey,"apikey":publicKey},
            body:JSON.stringify({case_id:caseId,kind:"status_update",from_status:fromStatus,to_status:toStatus})
          });
          const notificationBody=await notificationResponse.json().catch(()=>({}));
          reporterNotification=notificationResponse.ok&&notificationBody?.success
            ? {status:notificationBody.all_sent===true?"sent":"failed",notifications:notificationBody.notifications||{}}
            : {status:"failed"};
        } catch {
          reporterNotification={status:"failed"};
        }
      }
      return json({
        success:true,
        message:statusChanged
          ? (reporterNotification.status==="sent"?"Case update saved and reporter notified.":"Case update saved; reporter email needs attention.")
          : "Case update saved.",
        reporter_notification:reporterNotification
      });
    }

    if (action === "run_retention") {
      const terminalStatuses=["resolved","closed","rejected"];
      const ninetyDayCutoff=new Date(Date.now()-90*24*60*60*1000).toISOString();
      const twoYearDate=new Date();
      twoYearDate.setUTCFullYear(twoYearDate.getUTCFullYear()-2);
      const twoYearCutoff=twoYearDate.toISOString();
      const failedCaseIds=new Set<string>();
      let evidenceDeleted=0;
      let errors=0;
      const {data:attachments,error:attachmentsError}=await db.from("security_desk_case_attachments")
        .select("id,case_id,storage_path,security_desk_cases!inner(status,updated_at)")
        .in("security_desk_cases.status",terminalStatuses)
        .lt("security_desk_cases.updated_at",ninetyDayCutoff)
        .limit(5000);
      if(attachmentsError)return json({error:"Evidence retention records could not be loaded."},500);
      for(const attachment of attachments||[]) {
          const {data:removed,error:removeError}=await db.storage.from("security-desk-evidence").remove([attachment.storage_path]);
          if(removeError||!removed||removed.length===0) {
            failedCaseIds.add(attachment.case_id);
            errors++;
            continue;
          }
          const {error:metadataError}=await db.from("security_desk_case_attachments").delete().eq("id",attachment.id);
          if(metadataError) {
            failedCaseIds.add(attachment.case_id);
            errors++;
          } else {
            evidenceDeleted++;
          }
      }
      const {data:staleCases,error:staleCasesError}=await db.from("security_desk_cases")
        .select("id").in("status",terminalStatuses).lt("updated_at",twoYearCutoff).limit(500);
      if(staleCasesError)return json({error:"The case retention queue could not be inspected."},500);
      const candidateIds=(staleCases||[]).map((row:any)=>row.id);
      if(candidateIds.length) {
        const {data:remainingAttachments,error:remainingError}=await db.from("security_desk_case_attachments")
          .select("case_id").in("case_id",candidateIds).limit(5000);
        if(remainingError)return json({error:"The remaining evidence references could not be verified; case deletion was stopped."},500);
        for(const row of remainingAttachments||[])failedCaseIds.add(row.case_id);
      }
      const eligibleIds=candidateIds.filter((id:string)=>!failedCaseIds.has(id));
      let casesDeleted=0;
      for(let start=0;start<eligibleIds.length;start+=100) {
        const batch=eligibleIds.slice(start,start+100);
        const {data:deleted,error:deleteError}=await db.from("security_desk_cases").delete().in("id",batch).select("id");
        if(deleteError) {
          errors++;
        } else {
          casesDeleted+=(deleted||[]).length;
        }
      }
      const {error:runLogError}=await db.from("security_desk_retention_runs").insert({
        run_by:user.id,actor_label:email,evidence_files_deleted:evidenceDeleted,
        cases_deleted:casesDeleted,error_count:errors
      });
      if(runLogError)console.error("Security Desk retention run audit failed:",runLogError.message);
      return json({
        success:true,evidence_files_deleted:evidenceDeleted,cases_deleted:casesDeleted,
        error_count:errors,policy:"Evidence after 90 days; terminal case records after 24 months."
      });
    }

    return json({ error: "Unsupported case-management action." }, 400);
  } catch (error) {
    console.error("Security Desk admin error:", error instanceof Error ? error.message : "Unknown error");
    return json({ error: "The case-management service could not complete the request." }, 500);
  }
});