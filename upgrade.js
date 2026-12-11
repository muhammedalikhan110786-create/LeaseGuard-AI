const mk=(h)=>{const t=document.createElement("template");t.innerHTML=h.trim();return t.content.firstChild};
const store=(v)=>{try{if(v===undefined)return localStorage.getItem("lg-theme");localStorage.setItem("lg-theme",v)}catch{}};
document.body.classList.toggle("dark",store()==="dark");
const theme=mk('<button class="btn" type="button" title="Toggle dark mode">◐ Theme</button>');
theme.onclick=()=>store(document.body.classList.toggle("dark")?"dark":"light");
const pw=mk('<button class="btn" type="button">Change password</button>');
const chip=$(".user-chip");chip.prepend(theme,pw);chip.style.flexWrap="wrap";
pw.onclick=()=>{const f=$("#recordForm");delete f.dataset.edit;f.dataset.resource="password";$("#modalTitle").textContent="Change password";
f.innerHTML='<label>Current password<input name="current" type="password" required></label><label>New password (10+ characters)<input name="next" type="password" minlength="10" required></label><div class="modal-actions"><button class="primary">Update password</button></div>';$("#modal").classList.remove("hidden")};
const show=mk('<button type="button" class="text-btn">Show password</button>');
$("#authSubmit").before(show);
show.onclick=()=>{const i=$("#authForm").elements.password;i.type=i.type==="password"?"text":"password";show.textContent=i.type==="password"?"Show password":"Hide password"};

const baseOpen=window.openForm;
window.openForm=async key=>{delete $("#recordForm").dataset.edit;await baseOpen(key)};
async function editRecord(key,row){await window.openForm(key);const f=$("#recordForm");f.dataset.edit=row.id;$("#modalTitle").textContent="Edit record";
for(const el of f.elements)if(el.name&&row[el.name]!=null)el.value=row[el.name]}
$("#recordForm").onsubmit=async e=>{e.preventDefault();const f=e.target,key=f.dataset.resource,id=f.dataset.edit,o=Object.fromEntries(new FormData(f));
for(const k of ["rentable_area","base_rent","cam_share_pct","cam_cap","renewal_notice_days","coverage_amount","amount","recoverable"])if(k in o)o[k]=Number(o[k]||0);
try{if(key==="password"){await api("auth/password",{method:"POST",body:JSON.stringify(o)});closeModal();toast("Password updated");return}
await api(id?key+"/"+id:key,{method:id?"PUT":"POST",body:JSON.stringify(o)});closeModal();toast(id?"Changes saved":"Record saved");loadPage(key)}catch(err){toast(err.message)}};

function csv(key,rows){const names={};[...state.data.look.properties,...state.data.look.tenants].forEach(x=>names[x.id]=x.name);
const cols=configs[key].fields.map(x=>x[0]);
const cell=v=>{let s=String(names[v]??v??"");if(/^[=+\-@]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'};
const text=[cols.join(","),...rows.map(r=>cols.map(c=>cell(r[c])).join(","))].join("\n");
const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([text],{type:"text/csv"}));a.download=key+".csv";a.click();URL.revokeObjectURL(a.href)}
const baseResource=renderResource;
renderResource=async(c,key)=>{await baseResource(c,key);const wrap=c.querySelector(".table-wrap");if(!wrap)return;const rows=state.data[key],trs=[...wrap.querySelectorAll("tbody tr")];
trs.forEach((tr,i)=>{const b=mk('<button class="btn">Edit</button>');b.onclick=()=>editRecord(key,rows[i]);tr.lastElementChild.prepend(b," ")});
const tools=mk('<div class="tools"><input placeholder="Search…" aria-label="Search"><button class="btn">⬇ Export CSV</button></div>');
tools.querySelector("input").oninput=e=>{const q=e.target.value.toLowerCase();trs.forEach(tr=>tr.hidden=!tr.textContent.toLowerCase().includes(q))};
tools.querySelector("button").onclick=()=>csv(key,rows);wrap.before(tools)};

const baseOverview=renderOverview;
renderOverview=async c=>{await baseOverview(c);
c.querySelectorAll(".stat-value").forEach((el,i)=>{if(i===2)return;const final=el.textContent,n=Number(final.replace(/[^0-9.]/g,""));if(!n)return;const t0=performance.now();
const step=t=>{const p=Math.min((t-t0)/800,1);el.textContent=p<1?(final.startsWith("$")?money(n*p):Math.round(n*p)):final;if(p<1)requestAnimationFrame(step)};requestAnimationFrame(step)});
const [ex,props]=await Promise.all([api("expenses"),api("properties")]),look={properties:props,tenants:[]};
const year=String(new Date().getUTCFullYear()),ytd={},sums={};
ex.forEach(x=>{const cur=curOf(x,look),amt=Number(x.amount);(sums[cur]??={})[x.category]=(sums[cur]?.[x.category]||0)+amt;
if(Number(x.recoverable)&&String(x.expense_date).startsWith(year))ytd[cur]=(ytd[cur]||0)+amt});
const totals=Object.entries(ytd).map(([k,v])=>money(v,k));
const card=c.querySelectorAll(".stat-value")[2];card.textContent=totals.join(" · ")||money(0,props[0]?.currency||"USD");if(totals.length>1)card.style.fontSize="18px";
for(const [cur,group] of Object.entries(sums)){const list=Object.entries(group).sort((a,b)=>b[1]-a[1]),max=list[0][1]||1;
c.append(mk('<div class="panel"><h3>Expenses by category · '+esc(cur)+'</h3>'+list.map(([k,v])=>`<div class="result-row"><span>${esc(k)}</span><b>${money(v,cur)}</b></div><div class="bar" style="width:${Math.max(0,v/max*100)}%"></div>`).join("")+'</div>'))}};
