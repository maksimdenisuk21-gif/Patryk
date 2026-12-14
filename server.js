// GDZ·AI shared configuration + one-time access keys (Node.js 18+, no dependencies).
// Deploy behind HTTPS. Persistent storage: DATA_DIR (attach a persistent disk on your host).
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = process.env.ADMIN_USER || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const CONFIG_FILE = path.join(DIR, 'config.json');
const KEYS_FILE = path.join(DIR, 'access-keys.json');
if (!ADMIN_USER || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 16) {
  console.error('Set ADMIN_USER and a strong ADMIN_PASSWORD (at least 16 characters).'); process.exit(1);
}
fs.mkdirSync(DIR, { recursive: true });
const EMPTY = { serviceUrl: '', key: '', models: [], chat: '', vis: '' };
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const safeEqual = (a,b) => { const x=Buffer.from(sha(a),'hex'), y=Buffer.from(sha(b),'hex'); return crypto.timingSafeEqual(x,y); };
function readJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file,'utf8')); } catch (_) { return fallback; } }
function writeJson(file, value) { const tmp=file+'.tmp'; fs.writeFileSync(tmp, JSON.stringify(value,null,2), {mode:0o600}); fs.renameSync(tmp,file); }
function cleanConfig(o) {
  const s=v => typeof v==='string'?v.trim():'';
  const models=Array.isArray(o.models)?[...new Set(o.models.map(s).filter(Boolean))].slice(0,200):[];
  return {serviceUrl:s(o.serviceUrl).replace(/\/+$/,''),key:s(o.key),models,chat:s(o.chat),vis:s(o.vis)};
}
function readConfig() { return cleanConfig(readJson(CONFIG_FILE, EMPTY)); }
function readKeys() { const x=readJson(KEYS_FILE, []); return Array.isArray(x)?x:[]; }
function send(res,code,obj) { res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}); res.end(JSON.stringify(obj)); }
function body(req, cb) { let raw=''; req.on('data',c=>{raw+=c;if(raw.length>100000){req.destroy();}}); req.on('end',()=>{try{cb(JSON.parse(raw||'{}'));}catch(_){send(req.res,400,{error:'invalid JSON'});}}); }
function admin(req) { return safeEqual(req.headers['x-admin-user']||'',ADMIN_USER) && safeEqual(req.headers['x-admin-password']||'',ADMIN_PASSWORD); }
function needAdmin(req,res) { if(!admin(req)){send(res,401,{error:'admin authentication required'});return false;} return true; }
function validRecord(r, deviceId) {
  if(!r || r.revoked || !r.activatedAt || r.deviceHash!==sha(deviceId)) return false;
  return !r.expiresAt || Date.now() < r.expiresAt;
}
function keyString(){const chars='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';let s='GDZ';for(let b=0;b<3;b++){let p='';for(let i=0;i<4;i++)p+=chars[crypto.randomInt(chars.length)];s+='-'+p;}return s;}
const server=http.createServer((req,res)=>{
  req.res=res;
  const u=new URL(req.url,'http://localhost'); const route=u.pathname;
  if(route==='/'&&req.method==='GET') return send(res,200,{ok:true,service:'GDZ-AI'});
  if(route==='/config'&&req.method==='GET') return send(res,200,readConfig());
  if(route==='/config'&&req.method==='PUT') {
    if(!needAdmin(req,res)) return;
    return body(req, obj=>{const c=cleanConfig(obj);if(!/^https:\/\//.test(c.serviceUrl)||!c.key||!c.models.length)return send(res,400,{error:'serviceUrl (https), key and models are required'});writeJson(CONFIG_FILE,c);send(res,200,{ok:true});});
  }
  if(route==='/admin/login'&&req.method==='POST') return body(req,obj=>{
    if(safeEqual(obj.username||'',ADMIN_USER)&&safeEqual(obj.password||'',ADMIN_PASSWORD))send(res,200,{ok:true});
    else send(res,401,{error:'wrong admin login or password'});
  });
  if(route==='/admin/keys'&&req.method==='GET') {
    if(!needAdmin(req,res)) return;
    const rows=readKeys().map(r=>({id:r.id,note:r.note||'',durationDays:r.durationDays,createdAt:r.createdAt,activatedAt:r.activatedAt||null,expiresAt:r.expiresAt||null,used:!!r.activatedAt,revoked:!!r.revoked}));
    return send(res,200,{keys:rows});
  }
  if(route==='/admin/keys'&&req.method==='POST') {
    if(!needAdmin(req,res)) return;
    return body(req,obj=>{
      const days=Number(obj.durationDays); if(![1,7,30,90,365,0].includes(days))return send(res,400,{error:'durationDays must be 1, 7, 30, 90, 365 or 0 (unlimited)'});
      const key=keyString(), rows=readKeys();
      rows.push({id:crypto.randomUUID(),hash:sha(key),note:String(obj.note||'').slice(0,80),durationDays:days,createdAt:Date.now(),activatedAt:null,expiresAt:null,deviceHash:null,revoked:false});
      writeJson(KEYS_FILE,rows); send(res,201,{ok:true,key,note:String(obj.note||'').slice(0,80),durationDays:days});
    });
  }
  const revoke=route.match(/^\/admin\/keys\/([a-f0-9-]+)$/i);
  if(revoke&&req.method==='DELETE') {
    if(!needAdmin(req,res))return;
    const rows=readKeys(),r=rows.find(x=>x.id===revoke[1]);if(!r)return send(res,404,{error:'key not found'});r.revoked=true;writeJson(KEYS_FILE,rows);return send(res,200,{ok:true});
  }
  if(route==='/activate'&&req.method==='POST') return body(req,obj=>{
    const key=String(obj.key||'').trim().toUpperCase(),device=String(obj.deviceId||'');if(!key||device.length<12)return send(res,400,{error:'key and deviceId required'});
    const rows=readKeys(),r=rows.find(x=>safeEqual(x.hash,sha(key)));
    if(!r||r.revoked)return send(res,403,{error:'invalid or revoked key'});
    const dh=sha(device);
    if(r.activatedAt&&r.deviceHash!==dh)return send(res,409,{error:'this one-time key has already been used on another device'});
    if(!r.activatedAt){r.activatedAt=Date.now();r.deviceHash=dh;r.expiresAt=r.durationDays? r.activatedAt+r.durationDays*86400000:0;writeJson(KEYS_FILE,rows);}
    if(r.expiresAt&&Date.now()>=r.expiresAt)return send(res,403,{error:'access key expired'});
    return send(res,200,{ok:true,expiresAt:r.expiresAt||null});
  });
  if(route==='/verify'&&req.method==='POST') return body(req,obj=>{
    const key=String(obj.key||'').trim().toUpperCase(),device=String(obj.deviceId||'');
    const r=readKeys().find(x=>safeEqual(x.hash,sha(key)));
    if(!validRecord(r,device))return send(res,403,{ok:false,error:r&&r.expiresAt&&Date.now()>=r.expiresAt?'access key expired':'access denied'});
    return send(res,200,{ok:true,expiresAt:r.expiresAt||null});
  });
  send(res,404,{error:'not found'});
});
server.listen(PORT,()=>console.log('GDZ-AI server listening on '+PORT));
