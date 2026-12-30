const fs=require('fs'),vm=require('vm'),crypto=require('crypto'),eq=require('assert/strict').deepEqual;
const js=fs.readFileSync(process.argv[2] || 'index.js','utf8');let expected,params;const q=async(sql,v)=>{params=v;return [{val:expected}]};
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
for(const [status,patch,result,cents,code] of [
['1',{},'credited',70,200],['1',{type:'bonus'},'review_required',70,200],['2',{amount_local:'-0.30'},'reversed:30',30,200],['2',{amount_local:'0.40'},'review_required',40,200],['2',{amount_local:'',amount_usd:'-1,00'},'already_processed',70,200],['2',{},'not_found',70,503]]){
expected=result;eq(await hit('abc',status,patch,code,status==='2'?'2A01:04F8:0D0A:30FF:0:0:0:2':'157.90.97.92'),result);eq(params,[u,'abc',patch.type||'complete',cents,status==='2'?'reverse':'credit'])}
eq(notes.length,2);
for(const patch of [{token:'wrong'},{hash:'bad'},{hash:'0'.repeat(32)},{hash:undefined}])await hit('abc','2',patch,403);
for(const amount_local of ['-0.70','0','Infinity','0x10','1e8','9999999999999',['0.70']])await hit('bad','1',{amount_local},503);
eq(calls,6);console.log('PASS 17 handler cases');
})()



