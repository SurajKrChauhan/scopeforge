const API_TOKEN_KEY="scopeforge.api-token.session.v1";
const ACCOUNT_TOKEN_KEY="scopeforge.account-session.v1";
function apiFetch(url, options={}) {
 const headers = new Headers(options.headers || {});
 let token = "";
 try { token = sessionStorage.getItem(ACCOUNT_TOKEN_KEY) || sessionStorage.getItem(API_TOKEN_KEY) || ""; } catch {}
 if (token) headers.set("Authorization", "Bearer " + token);
 return fetch(url, {...options, headers});
}
const tokenInput=document.querySelector("#api-token");
try { tokenInput.value=sessionStorage.getItem(API_TOKEN_KEY)||""; } catch {}
tokenInput.addEventListener("change",()=>{
 try {
  if(tokenInput.value.trim()) sessionStorage.setItem(API_TOKEN_KEY,tokenInput.value.trim());
  else sessionStorage.removeItem(API_TOKEN_KEY);
  $("#token-note").textContent="Token saved for this browser tab session only.";
 } catch { $("#token-note").textContent="Session storage is unavailable; token will not be saved."; }
});
const $=s=>document.querySelector(s),workspace=$("#workspace"),fields=$("#tool-fields"),result=$("#result"),form=$("#tool-form");
const tools={
ip:{title:"Public IP Intelligence",label:"Public IPv4 or IPv6 address",placeholder:"8.8.8.8",run:v=>apiFetch("/api/v1/ip/"+encodeURIComponent(v))},
dns:{title:"DNS Records",label:"Domain name",placeholder:"example.com",run:v=>apiFetch("/api/v1/dns/"+encodeURIComponent(v))},
ptr:{title:"Reverse DNS",label:"Public IP address",placeholder:"8.8.8.8",run:v=>apiFetch("/api/v1/reverse-dns/"+encodeURIComponent(v))},
tls:{title:"TLS Certificate Inspector",label:"Domain name",placeholder:"example.com",run:v=>apiFetch("/api/v1/tls/"+encodeURIComponent(v))},
password:{title:"Password Strength (local heuristic)",label:"Sample text to analyze",placeholder:"Do not enter a password you actively use",type:"password",run:v=>apiFetch("/api/v1/analyze/password",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:v})})},
email:{title:"Email Header Parser (offline)",label:"Paste raw email headers",placeholder:"Received: from ...\\nAuthentication-Results: ...",type:"textarea",run:v=>apiFetch("/api/v1/analyze/email-headers",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({headers:v})})},headers:{title:"HTTP Security Headers",label:"Public HTTPS website URL",placeholder:"https://example.com",run:v=>apiFetch("/api/v1/web/security-headers?url="+encodeURIComponent(v))},robots:{title:"Robots.txt Inspector",label:"Public HTTPS website URL",placeholder:"https://example.com",run:v=>apiFetch("/api/v1/web/robots?url="+encodeURIComponent(v))},rdap:{title:"Domain Registration (RDAP)",label:"Domain name",placeholder:"example.com",run:v=>apiFetch("/api/v1/domain/registration/"+encodeURIComponent(v))},
emailsec:{title:"Email Domain Security",label:"Domain name (optional DKIM selector: domain.com|selector)",placeholder:"example.com",type:"emailsec",run:v=>{const [domain,selector]=v.split("|").map(x=>x.trim());const query=selector?"?dkim_selector="+encodeURIComponent(selector):"";return apiFetch("/api/v1/domain/email-security/"+encodeURIComponent(domain)+query)}},metadata:{title:"Website Metadata",label:"Public HTTPS website URL",placeholder:"https://example.com",run:v=>apiFetch("/api/v1/web/metadata?url="+encodeURIComponent(v))},file:{title:"Local File Metadata",label:"Choose a file (maximum 5 MB)",type:"file",run:v=>{const data=new FormData();data.append("file",v);return apiFetch("/api/v1/analyze/file-metadata",{method:"POST",body:data})}}};
tools.dnsprop={title:"DNS Propagation Check",label:"Domain name",placeholder:"example.com",run:v=>apiFetch("/api/v1/network/dns-propagation/"+encodeURIComponent(v))};
tools.subdomains={title:"Passive Subdomain Discovery",label:"Domain you own or are authorized to assess",placeholder:"example.com",run:v=>apiFetch("/api/v1/network/subdomains/"+encodeURIComponent(v))};
tools.certexpiry={title:"TLS Certificate Expiry",label:"Public hostname",placeholder:"example.com",run:v=>apiFetch("/api/v1/network/certificate-expiry/"+encodeURIComponent(v))};
let active="";
const historyList=$("#history-list");
const sessionsPanel = document.querySelector("#sessions-panel");
const sessionsList = document.querySelector("#sessions-list");
const sessionsNote = document.querySelector("#sessions-note");
const revokeOtherSessionsButton = document.querySelector("#revoke-other-sessions");
const historyNote=$("#history-note");
const clearHistoryButton=$("#clear-history");
const refreshHistoryButton=$("#refresh-history");
let serverHistory=[];
function historyToken(){
 try{return sessionStorage.getItem(ACCOUNT_TOKEN_KEY)||"";}catch{return "";}
}
function renderHistory(){
 historyList.replaceChildren();
 if(!historyToken()){
  historyNote.textContent="Sign in to view activity saved securely to your account.";
  clearHistoryButton.disabled=true;
  return;
 }
 if(!serverHistory.length){
  const empty=document.createElement("p");empty.className="history-empty";empty.textContent="No account activity yet.";
  historyList.append(empty);
 }
 for(const item of serverHistory){
  const row=document.createElement("div");row.className="history-row";
  const details=document.createElement("div");details.className="history-details";
  const title=document.createElement("strong");title.textContent=item.tool||"Unknown tool";
  const meta=document.createElement("small");meta.textContent=new Date(item.created_at).toLocaleString()+" · "+(item.status==="success"?"Completed":"Failed");
  details.append(title,meta);
  const remove=document.createElement("button");remove.type="button";remove.className="history-delete";remove.textContent="Delete";
  remove.addEventListener("click",async()=>{
   remove.disabled=true;
   try{
    const response=await apiFetch("/api/v1/history/"+encodeURIComponent(item.id),{method:"DELETE"});
    if(!response.ok)throw new Error("Could not delete this history item.");
    await loadHistory();
   }catch(error){historyNote.textContent=error.message;remove.disabled=false;}
  });
  row.append(details,remove);historyList.append(row);
 }
 clearHistoryButton.disabled=!serverHistory.length;
}
async function loadSessions(){
 const token=historyToken();
 if(!token){sessionsPanel.hidden=true;sessionsList.replaceChildren();return;}
 sessionsPanel.hidden=false;sessionsNote.textContent="Loading active sessions…";sessionsList.replaceChildren();
 try{
  const response=await apiFetch("/api/v1/auth/sessions");const data=await response.json();
  if(!response.ok)throw new Error(data.detail||"Could not load sessions.");
  const items=Array.isArray(data.items)?data.items:[];
  sessionsNote.textContent=items.length+" active session"+(items.length===1?"":"s")+". Session tokens are never displayed."; 
  for(const item of items){
   const row=document.createElement("div");row.className="session-row";
   const details=document.createElement("div");details.className="session-details";
   const title=document.createElement("strong");title.textContent=item.is_current?"This device · Current session":"Other active session";
   const meta=document.createElement("small");meta.textContent="Signed in: "+new Date(item.created_at).toLocaleString()+" · Expires: "+new Date(item.expires_at).toLocaleString();
   details.append(title,meta);row.append(details);
   if(!item.is_current){
    const revoke=document.createElement("button");revoke.type="button";revoke.className="history-delete";revoke.textContent="Sign out";
    revoke.addEventListener("click",async()=>{revoke.disabled=true;try{const result=await apiFetch("/api/v1/auth/sessions/"+encodeURIComponent(item.id),{method:"DELETE"});const body=await result.json();if(!result.ok)throw new Error(body.detail||"Could not revoke this session.");await loadSessions();}catch(error){sessionsNote.textContent=error.message;revoke.disabled=false;}});
    row.append(revoke);
   }
   sessionsList.append(row);
  }
  revokeOtherSessionsButton.disabled=!items.some(item=>!item.is_current);
 }catch(error){sessionsNote.textContent=error.message;revokeOtherSessionsButton.disabled=true;}
}
revokeOtherSessionsButton.addEventListener("click",async()=>{
 revokeOtherSessionsButton.disabled=true;
 try{const response=await apiFetch("/api/v1/auth/sessions/revoke-others",{method:"POST"});const data=await response.json();if(!response.ok)throw new Error(data.detail||"Could not sign out other sessions.");sessionsNote.textContent="Signed out "+data.revoked+" other session(s).";await loadSessions();}
 catch(error){sessionsNote.textContent=error.message;revokeOtherSessionsButton.disabled=false;}
});
async function loadHistory(){
 if(!historyToken()){serverHistory=[];renderHistory();return;}
 historyNote.textContent="Loading account activity…";
 try{
  const response=await apiFetch("/api/v1/history?limit=100");
  const data=await response.json();
  if(!response.ok)throw new Error(data.detail||"Could not load account history.");
  serverHistory=Array.isArray(data.items)?data.items:[];
  historyNote.textContent="Showing the latest "+serverHistory.length+" saved tool activities. Only tool names, status and timestamps are stored.";
  renderHistory();
 }catch(error){serverHistory=[];renderHistory();historyNote.textContent=error.message;}
}
clearHistoryButton.addEventListener("click",async()=>{
 if(!historyToken()||!serverHistory.length)return;
 clearHistoryButton.disabled=true;
 try{
  const response=await apiFetch("/api/v1/history",{method:"DELETE"});
  const data=await response.json();
  if(!response.ok)throw new Error(data.detail||"Could not clear account history.");
  serverHistory=[];historyNote.textContent="Cleared "+data.deleted+" history entries.";renderHistory();
 }catch(error){historyNote.textContent=error.message;clearHistoryButton.disabled=false;}
});
refreshHistoryButton.addEventListener("click",loadHistory);
function saveReport(name, content, type) {
 const blob = new Blob([content], {type});
 const url = URL.createObjectURL(blob);
 const link = document.createElement("a");
 link.href = url; link.download = name; document.body.append(link); link.click(); link.remove();
 setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function addReportDownloads(data) {
 const box = document.createElement("div");
 box.className = "report-actions";
 const json = document.createElement("button");
 json.type = "button"; json.textContent = "Download JSON";
 json.addEventListener("click", () => saveReport("scopeforge-report.json", JSON.stringify({project:"ScopeForge", generated_at:new Date().toISOString(), tool:active, result:data}, null, 2), "application/json"));
 const csv = document.createElement("button");
 csv.type = "button"; csv.textContent = "Download CSV";
 csv.addEventListener("click", () => {
   const rows = [["field","value"]];
   for (const [key, value] of Object.entries(data)) {
     let cell = typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "");
     if (/^[=+\-@\t\r]/.test(cell)) cell = "'" + cell;
     rows.push([key, cell]);
   }
   const content = rows.map(row => row.map(cell => '"' + String(cell).replace(/"/g,'""') + '"').join(",")).join("\r\n");
   saveReport("scopeforge-report.csv", content, "text/csv;charset=utf-8");
 });
 box.append(json,csv); result.append(box);
}

document.querySelectorAll("[data-tool]").forEach(b=>b.addEventListener("click",()=>openTool(b.dataset.tool)));
function openTool(key){active=key;const t=tools[key];$("#tool-title").textContent=t.title;fields.replaceChildren();const label=document.createElement("label");label.htmlFor="tool-input";label.textContent=t.label;fields.append(label);let input=document.createElement(t.type==="textarea"?"textarea":"input");input.id="tool-input";input.required=true;if(t.type==="file"){input.type="file";input.accept="*/*";}else{input.placeholder=t.placeholder;if(t.type==="password")input.type="password";else if(t.type!=="textarea")input.type="text";input.autocomplete="off";if(t.type==="emailsec")input.setAttribute("aria-describedby","emailsec-help");}fields.append(input);if(t.type==="emailsec"){const hint=document.createElement("small");hint.id="emailsec-help";hint.className="field-hint";hint.textContent="Optional: add |selector after the domain to check one DKIM selector (example.com|default).";fields.append(hint);}result.replaceChildren();workspace.hidden=false;workspace.scrollIntoView({behavior:"smooth",block:"start"});input.focus()}
$("#close-tool").addEventListener("click",()=>workspace.hidden=true);
form.addEventListener("submit",async e=>{e.preventDefault();const input=$("#tool-input");const value=tools[active].type==="file"?input.files[0]:input.value.trim();if(!value)return;result.textContent="Running…";try{const response=await tools[active].run(value),data=await response.json();if(!response.ok)throw new Error(data.detail||"Request failed");result.replaceChildren();const pre=document.createElement("pre");pre.textContent=JSON.stringify(data,null,2);result.append(pre);addReportDownloads(data);loadHistory()}catch(err){result.replaceChildren();const p=document.createElement("p");p.className="error";p.textContent=err.message;result.append(p);loadHistory()}});

tools.domainreport={title:"Combined Domain Security Report",label:"Domain name",placeholder:"example.com",run:v=>apiFetch("/api/v1/report/domain/"+encodeURIComponent(v))};


const accountForm = document.querySelector("#account-form");
const accountNote = document.querySelector("#account-note");
const accountIdentity = document.querySelector("#account-identity");
const accountPassword = document.querySelector("#account-password");
const accountLogout = document.querySelector("#account-logout");
const passwordChangePanel = document.querySelector("#password-change");
const currentPasswordInput = document.querySelector("#current-password");
const newPasswordInput = document.querySelector("#new-password");
const changePasswordButton = document.querySelector("#change-password");
function setAccountToken(token) {
 try {
  if (token) sessionStorage.setItem(ACCOUNT_TOKEN_KEY, token);
  else sessionStorage.removeItem(ACCOUNT_TOKEN_KEY);
 } catch { accountNote.textContent = "Browser session storage is unavailable; sign-in cannot be retained."; }
}
async function accountRequest(path, payload) {
 const response = await fetch(path, {
  method: "POST",
  headers: {"Content-Type":"application/json"},
  body: JSON.stringify(payload)
 });
 const data = await response.json();
 if (!response.ok) throw new Error(data.detail || "Account request failed.");
 return data;
}

const forgotPasswordButton = document.querySelector("#forgot-password");
const recoveryPanel = document.querySelector("#account-recovery");
const recoveryEmail = document.querySelector("#recovery-email");
const sendResetLinkButton = document.querySelector("#send-reset-link");
const recoveryNewPassword = document.querySelector("#recovery-new-password");
const confirmPasswordResetButton = document.querySelector("#confirm-password-reset");
const recoveryNote = document.querySelector("#recovery-note");

forgotPasswordButton.addEventListener("click", () => {
 recoveryPanel.hidden = !recoveryPanel.hidden;
 if (!recoveryPanel.hidden) recoveryEmail.focus();
});
sendResetLinkButton.addEventListener("click", async () => {
 const email = recoveryEmail.value.trim();
 if (!email) { recoveryNote.textContent = "Enter your registered email address."; return; }
 sendResetLinkButton.disabled = true;
 recoveryNote.textContent = "Requesting a reset link…";
 try {
  const data = await accountRequest("/api/v1/auth/password-reset/request", {email});
  recoveryNote.textContent = data.message || "If the account exists, a reset link will be sent.";
 } catch (error) { recoveryNote.textContent = error.message; }
 finally { sendResetLinkButton.disabled = false; }
});
confirmPasswordResetButton.addEventListener("click", async () => {
 const token = new URLSearchParams(location.hash.slice(1)).get("reset_token") || "";
 const new_password = recoveryNewPassword.value;
 if (!token) { recoveryNote.textContent = "Open the reset link from your email on this page first."; return; }
 if (!new_password) { recoveryNote.textContent = "Enter a new password of at least 12 characters."; return; }
 confirmPasswordResetButton.disabled = true;
 recoveryNote.textContent = "Updating your password…";
 try {
  const data = await accountRequest("/api/v1/auth/password-reset/confirm", {token, new_password});
  recoveryNote.textContent = data.message || "Password updated. Please sign in.";
  recoveryNewPassword.value = "";
  history.replaceState(null, "", location.pathname + location.search);
  recoveryPanel.hidden = true;
  accountNote.textContent = "Password reset complete. Sign in with your new password.";
 } catch (error) { recoveryNote.textContent = error.message; }
 finally { confirmPasswordResetButton.disabled = false; }
});
if (new URLSearchParams(location.hash.slice(1)).has("reset_token")) {
 recoveryPanel.hidden = false;
 recoveryNote.textContent = "Reset link detected. Choose a new password below.";
 confirmPasswordResetButton.scrollIntoView({block:"nearest"});
}

accountForm.addEventListener("submit", async event => {
 event.preventDefault();
 accountNote.textContent = "Signing in…";
 try {
  const data = await accountRequest("/api/v1/auth/login", {
   identity: accountIdentity.value.trim(), password: accountPassword.value
  });
  setAccountToken(data.access_token);
  accountNote.textContent = "Signed in as " + data.user.username + ". You can now use the tools.";
  accountLogout.hidden = false;
   passwordChangePanel.hidden = false;
  sessionsPanel.hidden = false;
  await loadHistory();
  await loadSessions();
  accountPassword.value = "";
 } catch (error) { accountNote.textContent = error.message; }
});
const registerButton = document.querySelector("#register-account");
const registerFields = document.querySelector("#register-fields");
const registerUsername = document.querySelector("#register-username");
const registerEmail = document.querySelector("#register-email");
registerButton.addEventListener("click", async () => {
 if (registerFields.hidden) {
  registerFields.hidden = false;
  registerButton.textContent = "Submit registration";
  accountNote.textContent = "Choose a username and enter your email address to create an account.";
  registerUsername.focus();
  return;
 }
 const username = registerUsername.value.trim();
 const email = registerEmail.value.trim();
 const password = accountPassword.value;
 if (!username || !email || !password) {
  accountNote.textContent = "Enter username, email and a password of at least 12 characters.";
  return;
 }
 accountNote.textContent = "Creating account…";
 registerButton.disabled = true;
 try {
  await accountRequest("/api/v1/auth/register", {username, email, password});
  accountIdentity.value = username;
  const data = await accountRequest("/api/v1/auth/login", {identity: username, password});
  setAccountToken(data.access_token);
  accountNote.textContent = "Account created. Signed in as " + data.user.username + ".";
  accountLogout.hidden = false;
   passwordChangePanel.hidden = false;
  registerFields.hidden = true;
  registerFields.reset?.();
  registerUsername.value = "";
  registerEmail.value = "";
  registerButton.textContent = "Create account";
  await loadHistory();
  sessionsPanel.hidden = false;
  await loadSessions();
  accountPassword.value = "";
 } catch (error) {
  accountNote.textContent = error.message;
 } finally {
  registerButton.disabled = false;
 }
});


changePasswordButton.addEventListener("click", async () => {
 const current_password = currentPasswordInput.value;
 const new_password = newPasswordInput.value;
 if (!current_password || !new_password) {
  accountNote.textContent = "Enter both your current and new password.";
  return;
 }
 let token = "";
 try { token = sessionStorage.getItem(ACCOUNT_TOKEN_KEY) || ""; } catch {}
 if (!token) {
  accountNote.textContent = "Please sign in again before changing your password.";
  return;
 }
 changePasswordButton.disabled = true;
 accountNote.textContent = "Updating password and signing out other sessions…";
 try {
  const response = await fetch("/api/v1/auth/change-password", {
   method: "POST",
   headers: {"Content-Type":"application/json", "Authorization":"Bearer " + token},
   body: JSON.stringify({current_password, new_password})
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.detail || "Password change failed.");
  setAccountToken(data.access_token);
  currentPasswordInput.value = "";
  newPasswordInput.value = "";
  accountNote.textContent = "Password updated. Other active sessions have been signed out.";
  await loadSessions();
 } catch (error) {
  accountNote.textContent = error.message;
 } finally {
  changePasswordButton.disabled = false;
 }
});

accountLogout.addEventListener("click", async () => {
 let token = "";
 try { token = sessionStorage.getItem(ACCOUNT_TOKEN_KEY) || ""; } catch {}
 try {
  if (token) await fetch("/api/v1/auth/logout", {method:"POST",headers:{Authorization:"Bearer "+token}});
 } finally {
  setAccountToken("");
  accountLogout.hidden = true;
   passwordChangePanel.hidden = true;
  sessionsPanel.hidden = true;
  accountNote.textContent = "Signed out. Sign in again to use the tools.";
  serverHistory=[];renderHistory();
 }
});
(async () => {
 let token = "";
 try { token = sessionStorage.getItem(ACCOUNT_TOKEN_KEY) || ""; } catch {}
 if (!token) return;
 try {
  const response = await fetch("/api/v1/auth/me", {headers:{Authorization:"Bearer "+token}});
  const data = await response.json();
  if (!response.ok) throw new Error("Session expired");
  accountNote.textContent = "Signed in as " + data.user.username + ".";
  accountLogout.hidden = false;
   passwordChangePanel.hidden = false;
  sessionsPanel.hidden = false;
  await loadHistory();
  await loadSessions();
 } catch {
  setAccountToken("");
  accountNote.textContent = "Your previous session expired. Please sign in again.";
  serverHistory=[];renderHistory();
 }
})();
