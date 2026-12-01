// TogetherTales admin API. Data and media live in Workers KV (binding DB). Password is the secret ADMIN_PASSWORD.
const CORS={"access-control-allow-origin":"*"};
const J=(d,s=200,h={})=>new Response(JSON.stringify(d),{status:s,headers:{"content-type":"application/json","cache-control":"no-store",...CORS,...h}});
const te=new TextEncoder();
async function sign(env,exp){const k=await crypto.subtle.importKey("raw",te.encode(env.ADMIN_PASSWORD),{name:"HMAC",hash:"SHA-256"},false,["sign"]);const s=await crypto.subtle.sign("HMAC",k,te.encode(""+exp));return exp+"."+[...new Uint8Array(s)].map(b=>b.toString(16).padStart(2,"0")).join("")}
async function authed(req,env){const m=(req.headers.get("cookie")||"").match(/tt=([^;]+)/);if(!m||!env.ADMIN_PASSWORD)return false;const exp=m[1].split(".")[0];return +exp>Date.now()&&(await sign(env,exp))===m[1]}
export default{async fetch(req,env){
const u=new URL(req.url),p=u.pathname,m=req.method;
if(m=="OPTIONS")return new Response(null,{headers:{...CORS,"access-control-allow-methods":"GET,OPTIONS","access-control-allow-headers":"content-type"}});
if(p=="/api/login"&&m=="POST"){if(!env.ADMIN_PASSWORD)return J({error:"ADMIN_PASSWORD is not set in Cloudflare yet"},500);const b=await req.json().catch(()=>({}));
 if(b.password!==env.ADMIN_PASSWORD){await new Promise(r=>setTimeout(r,800));return J({error:"Wrong password"},401)}
 const exp=Date.now()+30*864e5;return J({ok:true},200,{"set-cookie":`tt=${await sign(env,exp)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000`})}
if(p=="/api/logout")return J({ok:true},200,{"set-cookie":"tt=; Path=/; Max-Age=0"});
if(p=="/api/me")return J({ok:await authed(req,env)});
if(p=="/api/products"&&m=="GET"){const all=(await env.DB.get("products","json"))||[];if(u.searchParams.get("all")){if(!await authed(req,env))return J({error:"Login required"},401);return J(all)}return J(all.filter(x=>!x.hidden))}
if(p=="/api/categories"&&m=="GET")return J((await env.DB.get("categories","json"))||[]);
if(p.startsWith("/media/")&&m=="GET"){const {value,metadata}=await env.DB.getWithMetadata("m:"+p.slice(7),"arrayBuffer");if(!value)return new Response("Not found",{status:404});
 const h={"content-type":metadata?.type||"application/octet-stream","cache-control":"public,max-age=31536000,immutable","accept-ranges":"bytes",...CORS},n=value.byteLength,r=(req.headers.get("range")||"").match(/bytes=(\d*)-(\d*)/);
 if(r){const s=r[1]?+r[1]:0,e=r[2]?Math.min(+r[2],n-1):n-1;return new Response(value.slice(s,e+1),{status:206,headers:{...h,"content-range":`bytes ${s}-${e}/${n}`}})}
 return new Response(value,{headers:h})}
if(p.startsWith("/api/")){
 if(!await authed(req,env))return J({error:"Login required"},401);
 if(p=="/api/products"&&m=="PUT"){const b=await req.json().catch(()=>null);if(!Array.isArray(b))return J({error:"Bad data"},400);await env.DB.put("products",JSON.stringify(b));return J({ok:true})}
 if(p=="/api/categories"&&m=="PUT"){const b=await req.json().catch(()=>null);if(!Array.isArray(b))return J({error:"Bad data"},400);await env.DB.put("categories",JSON.stringify(b));return J({ok:true})}
 if(p=="/api/upload"&&m=="POST"){const buf=await req.arrayBuffer();if(buf.byteLength>24*1048576)return J({error:"File too large (max 24 MB). Compress the video first."},413);const id=crypto.randomUUID();await env.DB.put("m:"+id,buf,{metadata:{type:req.headers.get("content-type")||"application/octet-stream"}});return J({url:"/media/"+id})}
 if(p.startsWith("/api/media/")&&m=="DELETE"){await env.DB.delete("m:"+p.slice(11));return J({ok:true})}
}
return env.ASSETS.fetch(req)}}
