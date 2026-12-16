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

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}

function clean(value: unknown, max: number, multiline = false): string {
  if (typeof value !== "string") return "";
  let result = value.normalize("NFC")
    .replace(/\u0000/g, "")
    .replace(/\r\n?/g, "\n")
    .replace(/[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim();
  if (!multiline) result = result.replace(/\n+/g, " ");
  return result.slice(0, max);
}

function getSecretKey(): string {
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
    if (keys.default) return String(keys.default);
    const first = Object.values(keys).find(value => typeof value === "string");
    if (first) return String(first);
  } catch { /* use legacy secret below when present */ }
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
function generateTrackingToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function inspectEvidenceFile(file: File): Promise<{ extension: string; sha256Hex: string } | null> {
  const allowed = new Set(["image/jpeg","image/png","image/webp","application/pdf","text/plain"]);
  if (!allowed.has(file.type) || file.size < 1 || file.size > 5 * 1024 * 1024) return null;
  const bytes = new Uint8Array(await file.arrayBuffer());
  let valid = false;
  let extension = "";
  if (file.type === "image/jpeg") {
    valid = bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    extension = "jpg";
  } else if (file.type === "image/png") {
    valid = bytes.length > 8 && [137,80,78,71,13,10,26,10].every((v,i)=>bytes[i]===v);
    extension = "png";
  } else if (file.type === "image/webp") {
    valid = bytes.length > 12 && String.fromCharCode(...bytes.slice(0,4)) === "RIFF" &&
      String.fromCharCode(...bytes.slice(8,12)) === "WEBP";
    extension = "webp";
  } else if (file.type === "application/pdf") {
    valid = bytes.length > 5 && new TextDecoder().decode(bytes.slice(0,5)) === "%PDF-";
    extension = "pdf";
  } else if (file.type === "text/plain") {
    try {
      const text = new TextDecoder("utf-8",{fatal:true}).decode(bytes);
      valid = !/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text);
      extension = "txt";
    } catch { valid = false; }
  }
  if (!valid) return null;
  const digest = await crypto.subtle.digest("SHA-256",bytes);
  const sha256Hex = Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("");
  return {extension,sha256Hex};
}
function safeEvidenceName(value: string, extension: string): string {
  const base = value.normalize("NFC").replace(/[\\/\\\\]/g,"_")
    .replace(/[\r\n\u0000-\u001F\u007F]/g,"")
    .replace(/\.[^.]*$/,"").trim().slice(0,100) || "evidence";
  return base + "." + extension;
}
function getPublishableKey(): string {
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") || "{}");
    if (keys.default) return String(keys.default);
    const first = Object.values(keys).find(value => typeof value === "string");
    if (first) return String(first);
  } catch { /* key may not be exposed in this runtime */ }
  return Deno.env.get("SUPABASE_ANON_KEY") || "";
}

const categories = [
  "Broken access control",
  "Authentication or session management",
  "Cryptographic or transport security",
  "Injection or unsafe output handling",
  "Security misconfiguration",
  "Business logic defect",
  "Availability or reliability defect",
  "Other / needs triage"
];
const priorities = [
  "Not yet assessed",
  "Critical — pending validation",
  "High — pending validation",
  "Medium — pending validation",
  "Low — pending validation"
];
const vectorPattern = /^CVSS:4\.0\/AV:(N|A|L|P)\/AC:(L|H)\/AT:(N|P)\/PR:(N|L|H)\/UI:(N|P|A)\/VC:(H|L|N)\/VI:(H|L|N)\/VA:(H|L|N)\/SC:(H|L|N)\/SI:(H|L|N)\/SA:(H|L|N)$/;

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && origin !== SITE_ORIGIN) return new Response("Origin not allowed", { status: 403 });
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);

  try {
    const contentType = (req.headers.get("content-type") || "").toLowerCase();
    const announcedLength = Number(req.headers.get("content-length") || 0);
    if (announcedLength > 11 * 1024 * 1024) return json({ error: "The report and attachments exceed the allowed request size." }, 413);
    const requestBytes = await req.arrayBuffer();
    if (requestBytes.byteLength > 11 * 1024 * 1024) return json({ error: "The report and attachments exceed the allowed request size." }, 413);

    let body: Record<string, unknown> = {};
    let formData: FormData | null = null;
    if (contentType.includes("multipart/form-data")) {
      const formRequest = new Request(req.url,{method:"POST",headers:req.headers,body:requestBytes});
      formData = await formRequest.formData();
      for (const [key,value] of formData.entries()) {
        if (typeof value === "string") body[key] = value;
      }
    } else if (contentType.includes("application/json")) {
      try {
        const parsed = JSON.parse(new TextDecoder().decode(requestBytes));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return json({ error: "Invalid report data." }, 400);
        body = parsed as Record<string, unknown>;
      } catch { return json({ error: "Invalid report data." }, 400); }
    } else {
      return json({ error: "Use the secure report form to submit the case." }, 415);
    }

    // Quietly discard automated submissions that fill the hidden field.
    if (clean(body.website, 200)) return json({ success: true, reference_code: "Received" });

    const evidenceFiles = formData
      ? formData.getAll("evidence_files").filter((value): value is File => value instanceof File && value.size > 0 && !!value.name)
      : [];
    if (evidenceFiles.length > 3) return json({ error: "Upload no more than three evidence files." }, 400);
    const totalEvidenceBytes = evidenceFiles.reduce((total,file)=>total+file.size,0);
    if (totalEvidenceBytes > 10 * 1024 * 1024) return json({ error: "Evidence attachments must total no more than 10 MB." }, 413);
    const inspectedFiles: Array<{file:File;extension:string;sha256Hex:string;filename:string}> = [];
    for (const file of evidenceFiles) {
      const inspected = await inspectEvidenceFile(file);
      if (!inspected) return json({ error: "Evidence files must be valid JPG, PNG, WebP, PDF or UTF-8 text files, no larger than 5 MB each. Rename or export the file to a supported format and retry." }, 400);
      inspectedFiles.push({
        file,
        extension: inspected.extension,
        sha256Hex: inspected.sha256Hex,
        filename: safeEvidenceName(file.name,inspected.extension)
      });
    }

    const organisation = clean(body.organisation, 120);
    const contactName = clean(body.contact_name, 120);
    const contactEmail = clean(body.contact_email, 254).toLowerCase();
    const asset = clean(body.asset, 240);
    const category = clean(body.category, 80);
    const reportedPriority = clean(body.reported_priority, 80);
    const title = clean(body.title, 180);
    const reproduction = clean(body.reproduction_summary, 5000, true);
    const evidence = clean(body.evidence_summary, 5000, true);
    const impact = clean(body.impact_remediation, 5000, true);
    const vector = clean(body.cvss_vector, 128);
    const consent = body.consent_confirmed === true;
    const submissionKey = clean(body.submission_key, 36);
    const startedAt = Number(body.started_at);

    if (!organisation || !contactName || !contactEmail || !asset || !category ||
        !reportedPriority || !title || !reproduction || !impact || !consent) {
      return json({ error: "Complete the required report fields and confirm the authorisation and evidence-handling statement." }, 400);
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail)) return json({ error: "Enter a valid contact email address." }, 400);
    if (!categories.includes(category)) return json({ error: "Select a valid finding category." }, 400);
    if (!priorities.includes(reportedPriority)) return json({ error: "Select a valid provisional priority." }, 400);
    if (vector && !vectorPattern.test(vector)) return json({ error: "The CVSS vector format is invalid. Rebuild it using the vector composer." }, 400);
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(submissionKey)) {
      return json({ error: "Refresh the form and try again." }, 400);
    }
    const elapsed = Date.now() - startedAt;
    if (!Number.isFinite(startedAt) || elapsed < 2500 || elapsed > 24 * 60 * 60 * 1000) {
      return json({ error: "The form session expired or was completed too quickly. Refresh the page and submit again." }, 400);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
    const secretKey = getSecretKey();
    if (!supabaseUrl || !secretKey) return json({ error: "Secure intake is not configured. Please use the local report download or contact Koroma Leone Tech." }, 503);
    const db = createClient(supabaseUrl, secretKey, { auth: { persistSession: false, autoRefreshToken: false } });

    // Idempotency prevents a double tap or retry from creating duplicate case records.
    const { data: existing, error: existingError } = await db.from("security_desk_cases")
      .select("reference_code,submitted_at")
      .eq("submission_key", submissionKey).maybeSingle();
    if (existingError) {
      console.error("Security Desk idempotency lookup failed:", existingError.message);
      return json({ error: "The secure intake service could not validate this submission. Try again shortly." }, 503);
    }
    if (existing) return json({ success: true, reference_code: existing.reference_code, submitted_at: existing.submitted_at, duplicate: true });

    const now = new Date();
    const hourStart = new Date(Math.floor(now.getTime() / 3600000) * 3600000).toISOString();
    const emailFingerprint = await sha256("security-desk-email|" + contactEmail);
    const { data: emailAllowed, error: emailLimitError } = await db.rpc("security_desk_consume_rate_limit", {
      p_fingerprint_hash: emailFingerprint,
      p_window_started_at: hourStart,
      p_limit: 3
    });
    if (emailLimitError) {
      console.error("Security Desk email rate limit failed:", emailLimitError.message);
      return json({ error: "The secure intake service is temporarily unavailable. Try again shortly." }, 503);
    }
    if (emailAllowed !== true) return json({ error: "This contact email has reached the submission limit. Please try again later or contact Koroma Leone Tech." }, 429);

    const ip = clean(
      req.headers.get("cf-connecting-ip") ||
      req.headers.get("x-real-ip") ||
      (req.headers.get("x-forwarded-for") || "").split(",")[0],
      100
    );
    if (ip) {
      const ipFingerprint = await sha256("security-desk-network|" + ip);
      const { data: ipAllowed, error: ipLimitError } = await db.rpc("security_desk_consume_rate_limit", {
        p_fingerprint_hash: ipFingerprint,
        p_window_started_at: hourStart,
        p_limit: 6
      });
      if (ipLimitError) {
        console.error("Security Desk network rate limit failed:", ipLimitError.message);
        return json({ error: "The secure intake service is temporarily unavailable. Try again shortly." }, 503);
      }
      if (ipAllowed !== true) return json({ error: "The submission limit has been reached from this connection. Please try again later." }, 429);
    }

    const referenceCode = "KLT-SEC-" + now.getUTCFullYear() + "-" + crypto.randomUUID().slice(0, 8).toUpperCase();
    const trackingToken = generateTrackingToken();
    const trackingTokenHash = await sha256("klt-security-desk-track|" + trackingToken);
    const { data: saved, error: insertError } = await db.from("security_desk_cases").insert({
      submission_key: submissionKey,
      tracking_token_hash: trackingTokenHash,
      reference_code: referenceCode,
      organisation,
      contact_name: contactName,
      contact_email: contactEmail,
      asset,
      category,
      reported_priority: reportedPriority,
      title,
      reproduction_summary: reproduction,
      evidence_summary: evidence,
      impact_remediation: impact,
      cvss_vector: vector || null,
      consent_confirmed: true,
      status: "received",
      source: "security-desk-web"
    }).select("id,reference_code,submitted_at").single();

    if (insertError || !saved) {
      console.error("Security Desk case insert failed:", insertError?.message || "No case returned");
      return json({ error: "The report could not be saved. Your original information remains on this device; please try again." }, 500);
    }

    const uploadedPaths: string[] = [];
    const attachmentIds: string[] = [];
    try {
      for (const item of inspectedFiles) {
        const storagePath = saved.id + "/" + crypto.randomUUID() + "." + item.extension;
        const { error: uploadError } = await db.storage.from("security-desk-evidence").upload(
          storagePath,item.file,{contentType:item.file.type,upsert:false,cacheControl:"0"}
        );
        if (uploadError) throw uploadError;
        uploadedPaths.push(storagePath);
        const { data: attachment, error: metadataError } = await db.from("security_desk_case_attachments").insert({
          case_id:saved.id,
          storage_path:storagePath,
          original_filename:item.filename,
          mime_type:item.file.type,
          size_bytes:item.file.size,
          sha256_hex:item.sha256Hex
        }).select("id").single();
        if (metadataError || !attachment) throw metadataError || new Error("Attachment metadata was not saved.");
        attachmentIds.push(attachment.id);
      }
    } catch (uploadError) {
      console.error("Security Desk evidence upload failed:",uploadError instanceof Error?uploadError.message:"unknown error");
      if (uploadedPaths.length) await db.storage.from("security-desk-evidence").remove(uploadedPaths);
      await db.from("security_desk_cases").delete().eq("id",saved.id);
      return json({error:"The report was not completed because an evidence file could not be stored. Check each file type and size, then retry."},500);
    }

    const { error: eventError } = await db.from("security_desk_case_events").insert({
      case_id: saved.id,
      event_type: "submitted",
      to_status: "received",
      note: "Report submitted through the public Security Diagnostics & Remediation Desk.",
      actor_label: "Public submitter"
    });
    if (eventError) {
      console.error("Security Desk initial audit event failed:", eventError.message);
      if (uploadedPaths.length) await db.storage.from("security-desk-evidence").remove(uploadedPaths);
      await db.from("security_desk_cases").delete().eq("id", saved.id);
      return json({ error: "The report could not be fully recorded. Please submit again." }, 500);
    }
    if (attachmentIds.length) {
      const {error:attachmentEventError}=await db.from("security_desk_case_events").insert({
        case_id:saved.id,
        event_type:"attachments_uploaded",
        to_status:"received",
        note:attachmentIds.length+" evidence attachment(s) received into private storage.",
        actor_label:"Public submitter"
      });
      if (attachmentEventError) {
        console.error("Security Desk attachment audit event failed:",attachmentEventError.message);
        if (uploadedPaths.length) await db.storage.from("security-desk-evidence").remove(uploadedPaths);
        await db.from("security_desk_cases").delete().eq("id",saved.id);
        return json({error:"The report could not be fully recorded. Please retry the submission."},500);
      }
    }

    let notificationResult: Record<string,unknown> = {all_sent:false};
    try {
      const publishableKey = getPublishableKey();
      const notifyResponse = await fetch(supabaseUrl + "/functions/v1/security-desk-notify",{
        method:"POST",
        headers:{
          "Content-Type":"application/json",
          "Authorization":"Bearer "+secretKey,
          ...(publishableKey?{"apikey":publishableKey}:{})
        },
        body:JSON.stringify({case_id:saved.id,kind:"initial",tracking_token:trackingToken})
      });
      const parsedNotification = await notifyResponse.json().catch(()=>({}));
      if (notifyResponse.ok && parsedNotification && typeof parsedNotification === "object") {
        notificationResult = parsedNotification as Record<string,unknown>;
      } else {
        console.error("Security Desk notification endpoint returned:",notifyResponse.status);
        notificationResult = {all_sent:false,error:"Notification service did not confirm delivery."};
      }
    } catch (notificationError) {
      console.error("Security Desk notification request failed:",notificationError instanceof Error?notificationError.message:"unknown error");
      notificationResult = {all_sent:false,error:"Notification service could not be reached."};
    }


    return json({
      success: true,
      reference_code: saved.reference_code,
      tracking_token: trackingToken,
      submitted_at: saved.submitted_at,
      message: "Your report has been saved for Koroma Leone Tech triage.",
      attachment_count: attachmentIds.length,
      notifications: notificationResult
    });
  } catch (error) {
    console.error("Security Desk intake error:", error instanceof Error ? error.message : "Unknown error");
    return json({ error: "The secure intake service could not complete the request. Try again shortly." }, 500);
  }
});