// 解密用 service worker：網站上只放加密檔（*.enc），輸入代號後在手機上解開
const DB='uplift-key';let KEY=null;const MEM=new Map();
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('message',e=>{if(e.data==='rekey'){KEY=null;MEM.clear()}});
const idb=()=>new Promise((ok,no)=>{const r=indexedDB.open(DB,1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
async function getKey(){if(KEY)return KEY;const d=await idb();const raw=await new Promise(ok=>{const q=d.transaction('k').objectStore('k').get('k');q.onsuccess=()=>ok(q.result);q.onerror=()=>ok(null)});if(!raw)return null;KEY=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);return KEY}
const T={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',css:'text/css; charset=utf-8',json:'application/json',mp3:'audio/mpeg',png:'image/png',svg:'image/svg+xml',jpg:'image/jpeg',webp:'image/webp',ico:'image/x-icon'};
const SCOPE=new URL(self.registration.scope).pathname;
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(u.origin!==location.origin||e.request.method!=='GET'||!u.pathname.startsWith(SCOPE))return;
 let rel=decodeURIComponent(u.pathname.slice(SCOPE.length));if(rel===''||rel==='index.html'||rel==='sw.js'||rel==='404.html'||rel.endsWith('.enc'))return;
 if(rel.endsWith('/'))rel+='index.html';e.respondWith(serve(e.request,rel))});
async function plain(rel){if(MEM.has(rel)){const v=MEM.get(rel);MEM.delete(rel);MEM.set(rel,v);return v}
 const key=await getKey();if(!key)return 'nokey';const r=await fetch(SCOPE+encodeURI(rel)+'.enc');if(!r.ok)return null;const b=await r.arrayBuffer();
 let p;try{p=await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(b,0,12)},key,new Uint8Array(b,12))}catch(x){return 'nokey'}
 MEM.set(rel,p);let s=0;for(const v of MEM.values())s+=v.byteLength;while(s>40e6&&MEM.size>1){const[k,v]=MEM.entries().next().value;MEM.delete(k);s-=v.byteLength}return p}
async function serve(req,rel){const p=await plain(rel);
 if(p==='nokey'){if(req.mode==='navigate')return Response.redirect(SCOPE+'index.html'+(new URL(req.url).hash||''),302);return new Response('',{status:403})}
 if(!p)return new Response('找不到',{status:404});const ty=T[rel.split('.').pop().toLowerCase()]||'application/octet-stream',n=p.byteLength;
 const rg=req.headers.get('range');const m=rg&&/bytes=(\d*)-(\d*)/.exec(rg);
 if(m){let a=m[1]===''?Math.max(0,n-+m[2]):+m[1],z=m[1]!==''&&m[2]!==''?Math.min(+m[2],n-1):n-1;if(m[1]==='')z=n-1;
  return new Response(p.slice(a,z+1),{status:206,headers:{'Content-Type':ty,'Content-Range':`bytes ${a}-${z}/${n}`,'Content-Length':String(z-a+1),'Accept-Ranges':'bytes'}})}
 return new Response(p,{headers:{'Content-Type':ty,'Content-Length':String(n),'Accept-Ranges':'bytes'}})}
