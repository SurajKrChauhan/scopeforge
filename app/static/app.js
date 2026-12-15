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
const HISTORY_KEY="scopeforge.activity.v1";
const HISTORY_PREF_KEY="scopeforge.activity.enabled.v1";
const historyToggle=$("#history-enabled");
const historyList=$("#history-list");
const historyNote=$("#history-note");
function readHistory(){
 try { const parsed=JSON.parse(localStorage.getItem(HISTORY_KEY)||"[]"); return Array.isArray(parsed)?parsed:[]; }
 catch { return []; }
}
function writeHistory(items){
 try { localStorage.setItem(HISTORY_KEY,JSON.stringify(items.slice(0,50))); return true; }
 catch { historyNote.textContent="Browser storage is unavailable. History could not be saved."; return false; }
}
function renderHistory(){
 const items=readHistory();
 historyList.replaceChildren();
 if(!items.length){const empty=document.createElement("p");empty.className="history-empty";empty.textContent="No saved activity yet.";historyList.append(empty);}
 for(const item of items){
  const row=document.createElement("div");row.className="history-row";
  const details=document.createElement("div");details.className="history-details";
  const title=document.createElement("strong");title.textContent=item.tool||"Unknown tool";
  const meta=document.createElement("small");meta.textContent=new Date(item.at).toLocaleString()+" · "+(item.status==="success"?"Completed":"Failed");
  details.append(title,meta);
  const remove=document.createElement("button");remove.type="button";remove.className="history-delete";remove.textContent="Delete";remove.setAttribute("aria-label","Delete "+(item.tool||"")+" history entry");
  remove.addEventListener("click",()=>{writeHistory(readHistory().filter(entry=>entry.id!==item.id));renderHistory();});
  row.append(details,remove);historyList.append(row);
 }
 $("#clear-history").disabled=!items.length;
}
function recordActivity(status){
 if(!historyToggle.checked)return;
 const items=readHistory();
 items.unshift({id:Date.now().toString(36)+"-"+Math.random().toString(36).slice(2,8),tool:tools[active]?.title||active,status,at:new Date().toISOString()});
 writeHistory(items);renderHistory();
}
try { historyToggle.checked=localStorage.getItem(HISTORY_PREF_KEY)==="true"; }
catch { historyToggle.disabled=true;historyNote.textContent="Browser storage is unavailable in this session."; }
historyToggle.addEventListener("change",()=>{
 try {localStorage.setItem(HISTORY_PREF_KEY,String(historyToggle.checked));historyNote.textContent=historyToggle.checked?"History is on. Only tool name, status and timestamp are stored on this device.":"History is off. Existing entries remain until you delete them.";}
 catch {historyToggle.checked=false;historyNote.textContent="Could not save this preference in browser storage.";}
});
$("#clear-history").addEventListener("click",()=>{try{localStorage.removeItem(HISTORY_KEY);}catch{}renderHistory();});
if(historyToggle.checked)historyNote.textContent="History is on. Only tool name, status and timestamp are stored on this device.";
renderHistory();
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
form.addEventListener("submit",async e=>{e.preventDefault();const input=$("#tool-input");const value=tools[active].type==="file"?input.files[0]:input.value.trim();if(!value)return;result.textContent="Running…";try{const response=await tools[active].run(value),data=await response.json();if(!response.ok)throw new Error(data.detail||"Request failed");result.replaceChildren();const pre=document.createElement("pre");pre.textContent=JSON.stringify(data,null,2);result.append(pre);addReportDownloads(data);recordActivity("success")}catch(err){result.replaceChildren();const p=document.createElement("p");p.className="error";p.textContent=err.message;result.append(p);recordActivity("error")}});

tools.domainreport={title:"Combined Domain Security Report",label:"Domain name",placeholder:"example.com",run:v=>apiFetch("/api/v1/report/domain/"+encodeURIComponent(v))};


const accountForm = document.querySelector("#account-form");
const accountNote = document.querySelector("#account-note");
const accountIdentity = document.querySelector("#account-identity");
const accountPassword = document.querySelector("#account-password");
const accountLogout = document.querySelector("#account-logout");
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
  accountPassword.value = "";
 } catch (error) { accountNote.textContent = error.message; }
});
document.querySelector("#register-account").addEventListener("click", async () => {
 const identity = accountIdentity.value.trim();
 const password = accountPassword.value;
 if (!identity || !password) {
  accountNote.textContent = "Enter a username and a password first; email is also required to register.";
  return;
 }
 const email = window.prompt("Enter your email address for account registration:");
 const username = window.prompt("Choose a username (3–32 letters, numbers, dot, underscore or hyphen):");
 if (!email || !username) return;
 accountNote.textContent = "Creating account…";
 try {
  await accountRequest("/api/v1/auth/register", {username, email, password});
  accountIdentity.value = username;
  const data = await accountRequest("/api/v1/auth/login", {identity: username, password});
  setAccountToken(data.access_token);
  accountNote.textContent = "Account created. Signed in as " + data.user.username + ".";
  accountLogout.hidden = false;
  accountPassword.value = "";
 } catch (error) { accountNote.textContent = error.message; }
});

accountLogout.addEventListener("click", async () => {
 let token = "";
 try { token = sessionStorage.getItem(ACCOUNT_TOKEN_KEY) || ""; } catch {}
 try {
  if (token) await fetch("/api/v1/auth/logout", {method:"POST",headers:{Authorization:"Bearer "+token}});
 } finally {
  setAccountToken("");
  accountLogout.hidden = true;
  accountNote.textContent = "Signed out. Sign in again to use the tools.";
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
 } catch {
  setAccountToken("");
  accountNote.textContent = "Your previous session expired. Please sign in again.";
 }
})();
