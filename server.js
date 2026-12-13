const express=require('express'),{Pool}=require('pg'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),cookies=require('cookie-parser'),helmet=require('helmet'),rateLimit=require('express-rate-limit');
const {DATABASE_URL,JWT_SECRET,ADMIN_EMAIL,ADMIN_PASSWORD,SEED_DEMO,PORT=3000,NODE_ENV}=process.env;
if(!DATABASE_URL||!JWT_SECRET||JWT_SECRET.length<32)throw new Error('Set DATABASE_URL and a JWT_SECRET of 32+ characters');
const pool=new Pool({connectionString:DATABASE_URL,ssl:/localhost|127\.0\.0\.1/.test(DATABASE_URL)?false:{rejectUnauthorized:false}});
const q=(s,p)=>pool.query(s,p).then(r=>r.rows);
const ROLES=['admin','staff','housekeeping'];
const san=v=>typeof v==='string'?v.replace(/[<>"']/g,c=>'&#'+c.charCodeAt(0)+';'):Array.isArray(v)?v.map(san):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).map(([k,x])=>[k,san(x)])):v;
const app=express();app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{useDefaults:false,directives:{defaultSrc:["'self'"],scriptSrc:["'self'","'unsafe-inline'"],scriptSrcAttr:["'unsafe-inline'"],styleSrc:["'self'","'unsafe-inline'","https://fonts.googleapis.com"],fontSrc:["https://fonts.gstatic.com"],imgSrc:["'self'","data:"],connectSrc:["'self'"]}}}));
app.use(express.json({limit:'5mb'}),cookies());
const auth=(req,res,next)=>{try{req.u=jwt.verify(req.cookies.t,JWT_SECRET);next()}catch{res.status(401).json({error:'Please sign in'})}};
const admin=(req,res,next)=>req.u.role==='admin'?next():res.status(403).json({error:'Admins only'});
app.post('/api/login',rateLimit({windowMs:15*60e3,max:20}),async(req,res)=>{
  const{email,password}=req.body||{};const[u]=await q('select * from users where email=$1',[String(email||'').toLowerCase()]);
  if(!u||!await bcrypt.compare(String(password||''),u.hash))return res.status(401).json({error:'Wrong email or password'});
  const p={id:u.id,name:u.name,role:u.role,email:u.email};
  res.cookie('t',jwt.sign(p,JWT_SECRET,{expiresIn:'12h'}),{httpOnly:true,sameSite:'strict',secure:NODE_ENV==='production',maxAge:12*3600e3});res.json(p)});
app.post('/api/logout',(req,res)=>{res.clearCookie('t');res.json({ok:1})});
app.get('/api/me',auth,(req,res)=>res.json(req.u));
app.get('/api/state',auth,async(req,res)=>{const[s]=await q('select data,version from state where id=1');res.json({data:s.data,version:s.version,demo:SEED_DEMO==='true'})});
app.put('/api/state',auth,async(req,res)=>{
  const{version,data:d}=req.body||{};
  if(!d||!['rooms','guests','res','pay'].every(k=>Array.isArray(d[k])))return res.status(400).json({error:'Invalid data'});
  const act=d.res.filter(r=>r.status!=='Cancelled');
  for(let i=0;i<act.length;i++)for(let j=i+1;j<act.length;j++)if(act[i].room===act[j].room&&act[i].ci<act[j].co&&act[i].co>act[j].ci)return res.status(400).json({error:'Two bookings overlap on the same room'});
  const c=san(d);
  if(req.u.role==='housekeeping'){const[s]=await q('select data from state where id=1'),o=s.data||{},same=(a,b)=>JSON.stringify(a)===JSON.stringify(b),strip=rs=>(rs||[]).map(({status,...r})=>r);
    if(!same(o.res,c.res)||!same(o.guests,c.guests)||!same(o.pay,c.pay)||!same(strip(o.rooms),strip(c.rooms)))return res.status(403).json({error:'Housekeeping can only update room status'})}
  const rows=await q('update state set data=$1,version=version+1 where id=1 and version=$2 returning version',[JSON.stringify(c),version]);
  if(!rows.length)return res.status(409).json({error:'Someone else updated the data. Reloading'});
  res.json({version:rows[0].version})});
app.get('/api/users',auth,admin,async(req,res)=>res.json(await q('select id,email,name,role from users order by id')));
app.post('/api/users',auth,admin,async(req,res)=>{
  const{email,name,role,password}=req.body||{};
  if(!/^\S+@\S+\.\S+$/.test(email||'')||!String(name||'').trim()||!ROLES.includes(role)||String(password||'').length<10)return res.status(400).json({error:'Enter a name, valid email, role and a password of 10+ characters'});
  try{await q('insert into users(email,name,role,hash) values($1,$2,$3,$4)',[email.toLowerCase(),san(name.trim()),role,await bcrypt.hash(password,12)])}catch{return res.status(400).json({error:'That email is already in use'})}
  res.json({ok:1})});
app.delete('/api/users/:id',auth,admin,async(req,res)=>{if(+req.params.id===req.u.id)return res.status(400).json({error:'You cannot remove yourself'});await q('delete from users where id=$1',[+req.params.id]);res.json({ok:1})});
app.use(express.static(__dirname+'/public'));
app.use((e,req,res,next)=>{console.error(e);res.status(500).json({error:'Server error'})});
(async()=>{
  await q('create table if not exists users(id serial primary key,email text unique not null,name text not null,role text not null,hash text not null)');
  await q('create table if not exists state(id int primary key,data jsonb,version int not null default 0)');
  await q('insert into state(id,data,version) values(1,null,0) on conflict do nothing');
  if(!(await q('select 1 from users limit 1')).length){
    if(!ADMIN_EMAIL||!ADMIN_PASSWORD||ADMIN_PASSWORD.length<10)throw new Error('Set ADMIN_EMAIL and ADMIN_PASSWORD (10+ characters) for the first admin');
    await q('insert into users(email,name,role,hash) values($1,$2,$3,$4)',[ADMIN_EMAIL.toLowerCase(),'Administrator','admin',await bcrypt.hash(ADMIN_PASSWORD,12)])}
  app.listen(PORT,()=>console.log('Paradise HMS running on port '+PORT))
})().catch(e=>{console.error(e);process.exit(1)});
