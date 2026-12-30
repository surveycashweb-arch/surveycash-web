// Isolated only. Run from repo root with @electric-sql/pglite 0.6.4 installed locally.
const {PGlite}=require('@electric-sql/pglite'),fs=require('fs'),vm=require('vm'),crypto=require('crypto'),eq=require('assert/strict').deepEqual;
const js=fs.readFileSync(process.argv[2] || 'index.js','utf8'),db=new PGlite(),q=async(sql,v=[])=> (await db.query(sql,v)).rows;
const u='00000000-0000-4000-8000-000000000001',v=u.slice(0,-1)+'2';
let handler,notes=[],calls=0,last;
const ctx={require,URL,app:{get:(url,fn)=>handler=fn},process:{env:{CPX_POSTBACK_TOKEN:'local',CPX_APP_SECURITY_HASH:'dummy'}},crypto,Buffer,console:{log(){},warn(){},error(){}},createNotification:async(...a)=>notes.push(a),findProfileByUserIdOrEmailSupabase:async id=>({user_id:id}),supabaseAdmin:{rpc:async(name,p)=>{eq(name,'apply_cpx_postback_v2');calls++;last=(await q('select public.apply_cpx_postback_v2($1,$2,$3,$4,$5) as val',[p.p_user_id,p.p_trans_id,p.p_type,p.p_cents,p.p_action]))[0].val;return {data:last}}}};
vm.runInNewContext(js.slice(js.indexOf('function md5('),js.indexOf('\n}',js.indexOf('function md5('))+2)+js.slice(js.indexOf("app.get('/cpx/postback'")).split('\n});')[0]+'\n});',ctx);
async function hit(id,status='1',patch={},want=200,source='157.90.97.92'){
 let code;last=null;
 const query={token:'local',status,trans_id:id,user_id:u,type:'complete',amount_local:'0.70',amount_usd:'1.00',hash:crypto.createHash('md5').update(id+'-dummy').digest('hex'),...patch};
 await handler({query,headers:{'cf-connecting-ip':source ?? undefined,'x-forwarded-for':'157.90.97.92'}},{status(n){code=n;return this},send(){}});
 eq(code,want);return last
}
async function balance(n){eq((await q('select balance_cents b from profiles order by user_id')).map(x=>x.b),[n,0])}
async function testSources(){
 const before=calls;
 for(const source of [null,'','127.0.0.1','157.90.97.93','2a01:4f8:d0a:30ff::3','157.90.97.92, 1.2.3.4',['157.90.97.92'],'2a01:4f8:d0a:30ff::2%test']){
   await hit('ip','1',{},403,source);
 }
 eq(calls,before);
 console.log('PASS 8 rejected IP cases');
}
(async()=>{
await testSources();
await db.exec(`create table profiles(user_id uuid primary key,balance_cents integer default 0,total_earned_cents integer default 0,completed_surveys integer default 0);
create table cpx_transactions(id serial primary key,user_id uuid, trans_id text,type text,cents integer,status integer,unique(trans_id,type));
CREATE ROLE anon; CREATE ROLE authenticated; CREATE ROLE service_role;
BEGIN;
` + fs.readFileSync('cpx_postbacks.sql','utf8')+'\nCOMMIT;');await q('insert into profiles(user_id) values ($1),($2)',[u,v]);
for(const type of ['complete','out','bonus']){
 notes=[];eq(await hit(type,'1',{type},200,'2a01:4f8:d0a:30ff::2'),'credited');await balance(70);
 eq(await hit(type,'1',{type}),'already_processed');await balance(70);
 eq(await hit(type,'2',{type}),'reversed:70');await balance(0);
 eq(await hit(type,'2',{type}),'already_processed');eq(await hit(type,'1',{type}),'already_processed');await balance(0);eq(notes.length,2);
 console.log(type,'PASS +70 duplicate reverse duplicate replay')
}
eq(await hit('late','2',{},503),'not_found');await hit('late');await balance(70);
let before=calls;for(const patch of [{token:'wrong'},{hash:'bad'},{hash:'0'.repeat(32)},{hash:undefined}])await hit('late','2',patch,403);eq(calls,before);await balance(70);
eq(await hit('late','2',{user_id:v},503),'mismatch');eq(await hit('late','2',{amount_local:'0.71'},503),'amount_exceeds_original');await balance(70);
await q('update profiles set balance_cents=0 where user_id=$1',[u]);eq(await hit('late','1',{type:'reversal'}),'reversed:70');await balance(-70);
console.log('PASS out-of-order, invalid auth, mismatch, excessive amount, spent reward, legacy reversal')
await hit('part');eq(await hit('part','2',{amount_local:'0.30'}),'reversed:30');
for(let i=0;i<2;i++)eq(await hit('part','2',{amount_local:'0.40'}),'review_required');
await balance(-30);
await hit('mixed');eq(await hit('mixed','1',{type:'bonus'}),'review_required');await balance(40);
eq(await hit('mixed','2'),'reversed:70');await balance(-30);
eq((await q('select * from cpx_postback_review')).length,2);
console.log('PASS mixed-type, reversal, partial and duplicate review');
await hit('neg');eq(await hit('neg','2',{amount_local:'-0.70'}),'reversed:70');await balance(-30);
eq(await hit('neg','2'),'already_processed');await balance(-30);
for(const amount_local of ['-0.70','0','Infinity','0x10','1e8','9999999999999',['0.70']])await hit('bad','1',{amount_local},503);
await balance(-30);
eq(await hit('usd','1',{amount_local:''}),'credited');await balance(40);
eq(await hit('usd','2',{amount_local:'',amount_usd:'-1,00'}),'reversed:70');await balance(-30);
console.log('PASS negative debit, invalid credits, USD fallback');
const batch=async action=>Promise.all(Array.from({length:20},(_,i)=>q("select public.apply_cpx_postback_v2($1,'burst',$2,70,$3) as result",[u,action==='reverse'?'reversal':i%2?'bonus':'complete',action])));
await batch('credit');await balance(40);await batch('reverse');await balance(-30);
console.log('PASS queued repeats (single DB connection)');
await db.close()
})().catch(e=>{console.error(e);process.exit(1)})

