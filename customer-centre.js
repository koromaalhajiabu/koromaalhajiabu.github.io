(() => {
"use strict";
const SUPABASE_URL="https://nclncqlgnxnijlumznnt.supabase.co";
const SUPABASE_KEY="sb_publishable_iPIsAysPnlvPCAoqntoNRg_dKcSZxKX";
const $=id=>document.getElementById(id);
const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt=v=>{if(!v)return "—";const d=new Date(v);return Number.isNaN(d.getTime())?esc(v):d.toLocaleString();};
const status=(id,msg,type="")=>{const e=$(id);if(e){e.textContent=msg;e.className="status"+(type?" "+type:"");}};
const setBusy=(b,id,label)=>{const e=$(id);if(e){e.disabled=b;if(label)e.textContent=label;}};
let client=null,portal=null,currentView="enquiries",loading=false;
function showAuth(){ $("authPanel").classList.remove("hidden");$("customerApp").classList.add("hidden"); }
function showApp(){ $("authPanel").classList.add("hidden");$("customerApp").classList.remove("hidden"); }
function authMode(mode){
 const signup=mode==="signup";
 $("signInForm").classList.toggle("hidden",signup);
 $("signUpForm").classList.toggle("hidden",!signup);
 $("signInTab").classList.toggle("active",!signup);$("signUpTab").classList.toggle("active",signup);
 $("signInTab").setAttribute("aria-selected",String(!signup));$("signUpTab").setAttribute("aria-selected",String(signup));
 status("authStatus","");
}
function openView(view){
 currentView=view;
 document.querySelectorAll("[data-view]").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
 $("viewEnquiries").classList.toggle("hidden",view!=="enquiries");
 $("viewSupport").classList.toggle("hidden",view!=="support");
 $("viewGuides").classList.toggle("hidden",view!=="guides");
}
function renderEnquiries(rows){
 const host=$("enquiryList");
 if(!rows.length){host.innerHTML='<div class="empty">No enquiries are linked to this email address yet. Use the website enquiry form with this email address, then return here after your email is verified.</div>';return;}
 host.innerHTML=rows.map(x=>{
  const state=String(x.status||"New").toLowerCase().replace(/[^a-z]/g,"");
  return '<article class="record"><div class="record-head"><div><h3>'+esc(x.interest||"Website enquiry")+'</h3><div class="meta">Submitted '+fmt(x.submitted_at)+'</div></div><span class="pill '+esc(state)+'">'+esc(x.status||"Received")+'</span></div>'+(x.message?'<p>'+esc(x.message)+'</p>':'')+'<div class="meta">Last updated '+fmt(x.updated_at)+'</div></article>';
 }).join("");
}
function renderTickets(rows){
 const host=$("ticketList");
 if(!rows.length){host.innerHTML='<div class="empty">No support requests yet. Use the form above to contact the support team.</div>';return;}
 host.innerHTML=rows.map(t=>{
  const messages=(t.messages||[]).map(m=>'<div class="message '+(m.author_role==="customer"?"customer":"")+'"><small>'+esc(m.author_role==="developer"?"Koroma Leone Tech support":"You")+' · '+fmt(m.created_at)+'</small>'+esc(m.message)+'</div>').join("");
  const closed=t.status==="closed";
  const form=closed?'<p class="meta">This request is closed. Submit a new request for further help.</p>':'<form class="ticket-reply" data-ticket="'+esc(t.id)+'"><div class="field"><label>Reply to support</label><textarea name="message" minlength="2" maxlength="5000" required placeholder="Add information or answer a support question…"></textarea></div><button class="btn outline" type="submit">Send reply</button></form>';
  return '<article class="record"><div class="record-head"><div><h3>'+esc(t.subject)+'</h3><div class="meta">'+esc(t.reference)+' · '+esc(t.category.replace(/_/g," "))+' · '+fmt(t.created_at)+'</div></div><span class="pill '+esc(t.status)+'">'+esc(t.status.replace(/_/g," "))+'</span></div><p>'+esc(t.description)+'</p><div class="messages">'+(messages||'<div class="meta">No message history yet.</div>')+'</div>'+form+'</article>';
 }).join("");
}
function render(){
 if(!portal)return;
 const p=portal.profile||{},enquiries=portal.enquiries||[],tickets=portal.support_tickets||[];
 $("welcomeName").textContent="Welcome, "+(p.full_name||"Customer");
 $("welcomeEmail").textContent=p.email||"";
 $("statEnquiries").textContent=enquiries.length;
 $("statOpenTickets").textContent=tickets.filter(t=>!["resolved","closed"].includes(t.status)).length;
 $("statClosedTickets").textContent=tickets.filter(t=>["resolved","closed"].includes(t.status)).length;
 renderEnquiries(enquiries);renderTickets(tickets);showApp();openView(currentView);
}
async function loadPortal(){
 if(loading||!client)return;loading=true;status("appStatus","Loading your secure customer records…");
 try{
  const {data,error}=await client.rpc("website_customer_portal_data");
  if(error)throw error;
  portal=data||{};render();status("appStatus","Your customer records are up to date.","success");
 }catch(error){
  console.error("Customer portal load failed:",error);
  if(String(error.message||"").toLowerCase().includes("verify your email")){
   await client.auth.signOut();showAuth();status("authStatus","Your email is not verified yet. Open the confirmation link sent to your inbox, then sign in here.","error");
  }else{
   status("appStatus",error.message||"Could not load customer records. Please retry.","error");
  }
 }finally{loading=false;}
}
async function refreshTickets(){
 const {data,error}=await client.rpc("website_customer_portal_data");
 if(error)throw error;portal=data||{};render();
}
async function init(){
 if(!window.supabase||typeof window.supabase.createClient!=="function"){
  status("authStatus","The secure account service could not load. Check your internet connection and refresh this page.","error");return;
 }
 client=window.supabase.createClient(SUPABASE_URL,SUPABASE_KEY,{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:true}});
 $("signInTab").onclick=()=>authMode("signin");$("signUpTab").onclick=()=>authMode("signup");
 $("signInForm").onsubmit=async e=>{
  e.preventDefault();setBusy(true,"signInButton","Signing in…");status("authStatus","Checking your account…");
  const {data,error}=await client.auth.signInWithPassword({email:$("signInEmail").value.trim(),password:$("signInPassword").value});
  setBusy(false,"signInButton","Sign in securely");
  if(error){status("authStatus","Sign-in failed. Check your email and password, or reset your password.","error");return;}
  if(data.session)await loadPortal();
 };
 $("signUpForm").onsubmit=async e=>{
  e.preventDefault();setBusy(true,"signUpButton","Creating account…");status("authStatus","Creating your customer account…");
  const email=$("signUpEmail").value.trim().toLowerCase(),fullName=$("signUpName").value.trim();
  const {data,error}=await client.auth.signUp({email,password:$("signUpPassword").value,options:{data:{full_name:fullName},emailRedirectTo:new URL("./customer-centre.html",location.href).href}});
  setBusy(false,"signUpButton","Create customer account");
  if(error){status("authStatus","Account creation failed: "+error.message,"error");return;}
  if(data.session){await loadPortal();}else{status("authStatus","Account created. Check "+email+" for the verification link. After confirming your email, return here and sign in with the same address.","success");$("signUpForm").reset();}
 };
 $("forgotPassword").onclick=async()=>{
  const email=$("signInEmail").value.trim();if(!email){status("authStatus","Enter your email address first, then select Forgot password again.","error");return;}
  const {error}=await client.auth.resetPasswordForEmail(email,{redirectTo:new URL("./customer-centre.html?mode=reset",location.href).href});
  status("authStatus",error?"Password reset could not be requested: "+error.message:"If an account exists for this address, a password-reset email has been sent.","success");
 };
 $("recoveryForm").onsubmit=async e=>{
  e.preventDefault();const pw=$("newPassword").value;
  const {error}=await client.auth.updateUser({password:pw});
  if(error){status("authStatus","Password update failed: "+error.message,"error");return;}
  history.replaceState(null,"",location.pathname);$("recoveryForm").classList.add("hidden");authMode("signin");status("authStatus","Password updated. Sign in with your new password.","success");
 };
 $("signOutButton").onclick=async()=>{await client.auth.signOut();portal=null;showAuth();authMode("signin");status("authStatus","You have signed out.","success");};
 document.querySelectorAll("[data-view]").forEach(b=>b.onclick=()=>openView(b.dataset.view));
 $("ticketForm").onsubmit=async e=>{
  e.preventDefault();setBusy(true,"ticketSubmit","Submitting…");status("ticketStatus","Creating your support request…");
  const payload={category:$("ticketCategory").value,subject:$("ticketSubject").value.trim(),description:$("ticketDescription").value.trim()};
  const {data,error}=await client.from("platform_support_tickets").insert(payload).select("id,reference").single();
  setBusy(false,"ticketSubmit","Submit support request");
  if(error){status("ticketStatus","Support request could not be created: "+error.message,"error");return;}
  $("ticketForm").reset();status("ticketStatus","Support request created. Reference: "+(data.reference||"created")+". You can follow replies below.","success");
  await refreshTickets();
 };
 $("ticketList").addEventListener("submit",async e=>{
  const form=e.target.closest(".ticket-reply");if(!form)return;e.preventDefault();
  const button=form.querySelector("button"),ticketId=form.dataset.ticket,message=form.elements.message.value.trim();
  button.disabled=true;button.textContent="Sending…";
  const {error}=await client.from("platform_support_ticket_messages").insert({ticket_id:ticketId,message});
  if(error){button.disabled=false;button.textContent="Send reply";status("appStatus","Reply could not be sent: "+error.message,"error");return;}
  await refreshTickets();status("appStatus","Your reply has been added to the support conversation.","success");
 });
 if(location.search.includes("mode=reset")){$("signInForm").classList.add("hidden");$("signUpForm").classList.add("hidden");$("recoveryForm").classList.remove("hidden");}
 const {data:{session}}=await client.auth.getSession();
 if(session){await loadPortal();}else{showAuth();}
 client.auth.onAuthStateChange((event,session)=>{if(event==="SIGNED_IN"&&session){loadPortal();}else if(event==="SIGNED_OUT"){portal=null;showAuth();}});
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init,{once:true});else init();
})();