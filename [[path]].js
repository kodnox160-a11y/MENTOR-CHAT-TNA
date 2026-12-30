functions/api/[[path]].js
const json=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function hash(pw,salt){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
return hex(await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(salt),iterations:100000,hash:'SHA-256'},k,256))}
export async function onRequest({request,env}){
const url=new URL(request.url),path=url.pathname.slice(5),DB=env.DB;
const q=(sql,...a)=>DB.prepare(sql).bind(...a);
if(path=='ping')return json({ok:1});
if(path=='img'){const r=await q('SELECT img FROM posts WHERE id=?',url.searchParams.get('id')).first();
if(!r||!r.img)return json({},404);const b=Uint8Array.from(atob(r.img.split(',')[1]),c=>c.charCodeAt(0));return new Response(b,{headers:{'content-type':'image/jpeg'}})}
let body={};if(request.method=='POST'){try{body=await request.json()}catch(e){return json({error:'bad'},400)}}
const s=v=>String(v||'').trim();
const session=async u=>{const token=crypto.randomUUID()+crypto.randomUUID();await q('INSERT INTO sessions VALUES(?,?,?)',token,u.id,Date.now()+30*864e5).run();return json({token,user:{uid:u.id,name:u.name,admin:!!u.admin}})};
if(path=='signup'){const name=s(body.name).slice(0,40),email=s(body.email).toLowerCase(),pw=s(body.pw),code=s(body.code);
const admin=env.ADMIN_CODE&&code==env.ADMIN_CODE?1:0;
if(!admin&&(!env.MENTOR_CODE||code!=env.MENTOR_CODE))return json({error:'code'},403);
if(!name||!email.includes('@')||pw.length<8)return json({error:'input'},400);
const u={id:crypto.randomUUID(),name,admin},salt=crypto.randomUUID();
try{await q('INSERT INTO users VALUES(?,?,?,?,?,?)',u.id,name,email,salt,await hash(pw,salt),admin).run()}catch(e){return json({error:'exists'},409)}
return session(u)}
if(path=='login'){const u=await q('SELECT * FROM users WHERE email=?',s(body.email).toLowerCase()).first();
if(!u||u.hash!=await hash(s(body.pw),u.salt))return json({error:'wrong'},403);return session(u)}
const token=(request.headers.get('authorization')||'').slice(7);
const me=await q('SELECT u.id,u.name,u.admin FROM sessions x JOIN users u ON u.id=x.uid WHERE x.token=? AND x.exp>?',token,Date.now()).first();
if(!me)return json({error:'login'},401);
if(path=='news'){const u=url.searchParams.get('u')||'';if(!/^(news|company-news)\?/.test(u)||u.includes('token'))return json({},400);
const r=await fetch('https://finnhub.io/api/v1/'+u+'&token='+env.FINNHUB_KEY);return new Response(r.body,{status:r.status==401?502:r.status,headers:{'content-type':'application/json'}})}
if(path=='data'){const all=async sql=>(await DB.prepare(sql).all()).results;
const [posts,likes,cm,groups,messages]=await Promise.all(['SELECT id,uid,n,t,g,img IS NOT NULL AND img!=\'\' AS pic,ts FROM posts ORDER BY ts DESC LIMIT 50','SELECT post,uid FROM likes','SELECT post,txt FROM comments ORDER BY ts','SELECT name FROM groups ORDER BY ts','SELECT room,txt,ts FROM messages ORDER BY ts DESC LIMIT 300'].map(all));
return json({news:posts.map(p=>{const l=likes.filter(x=>x.post==p.id);return{id:p.id,n:p.n,t:p.t,g:JSON.parse(p.g),img:p.pic?'/api/img?id='+p.id:'',ts:p.ts,k:l.length,l:l.some(x=>x.uid==me.id),c:cm.filter(x=>x.post==p.id).map(x=>x.txt)}}),groups:groups.map(x=>x.name),messages:messages.reverse()})}
if(request.method!='POST')return json({},404);
if(path=='post'){const g=(Array.isArray(body.g)?body.g:[]).map(s).filter(x=>/^\w{1,20}$/.test(x)).slice(0,11),img=s(body.img);
if(g.includes('Admin')&&!me.admin)return json({error:'admin'},403);
if(img&&(!img.startsWith('data:image/jpeg;base64,')||img.length>700000))return json({error:'img'},400);
if(!s(body.t)&&!img)return json({error:'empty'},400);
await q('INSERT INTO posts VALUES(?,?,?,?,?,?,?)',crypto.randomUUID(),me.id,me.name,s(body.t).slice(0,5000),JSON.stringify(g),img,Date.now()).run()}
else if(path=='like'){const r=await q('DELETE FROM likes WHERE post=? AND uid=?',s(body.id),me.id).run();if(!r.meta.changes)await q('INSERT INTO likes VALUES(?,?)',s(body.id),me.id).run()}
else if(path=='comment'&&s(body.text))await q('INSERT INTO comments VALUES(?,?,?)',s(body.id),me.name+': '+s(body.text).slice(0,500),Date.now()).run();
else if(path=='del'){const r=await q('DELETE FROM posts WHERE id=? AND (uid=? OR ?=1)',s(body.id),me.id,me.admin).run();if(!r.meta.changes)return json({error:'owner'},403)}
else if(path=='group'&&me.admin&&s(body.name))await q('INSERT INTO groups VALUES(?,?)',s(body.name).slice(0,40),Date.now()).run();
else if(path=='msg'&&s(body.t)&&/^chat\d*$/.test(s(body.room)))await q('INSERT INTO messages VALUES(?,?,?)',s(body.room),me.name+': '+s(body.t).slice(0,2000),Date.now()).run();
else return json({error:'no'},403);
return json({ok:1})}
