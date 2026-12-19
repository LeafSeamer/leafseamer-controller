import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomBytes,randomUUID} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {readTrustedStandaloneProfile} from '../dist/trusted-pairing-profile.mjs';
import test from 'node:test';
import {digest} from '../dist/auth-clock-value.mjs';
import {createObsCutPreparation} from '../dist/obs-cut-preparation.mjs';

function startup(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'obs-startup-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=name=>path.join(dir,name);
 const write=(name,bytes)=>{fs.writeFileSync(file(name),bytes,{mode:0o600});return file(name);};
 const scope={service_id:randomUUID(),database_instance_id:randomUUID()},device_id=randomUUID();
 const credential={format:'leafseamer.obs-cut-evaluator/1',...scope,device_id,credential_id:randomUUID(),
  policy_ref:{id:randomUUID(),revision:'1',digest:digest({device_id})},secret:randomBytes(32).toString('base64url')};
 const key=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
 const profile={format:'leafseamer.controller-standalone-profile/1',bootstrap:{...scope,format:'leafseamer-core-bootstrap-policy/1',
  artifact_manifest_ref:{manifest_id:'manifest',revision:'1',digest:digest({})},platform_profile_ref:{profile_id:'profile',revision:'1'},
  policy_revision:'1',bootstrap_timeout_ms:5000,clock_backend_revision:'1'},
  https:{origin:'https://127.0.0.1:8443',certificate_file:write('cert','fixture'),private_key_file:write('key','fixture')},
  gui:{directory:dir,manifest_sha256:digest({})},clock:{policy_digest:digest({}),evidence_file:file('clock'),public_key_file:write('public',key)}};
 const launch=()=>readTrustedStandaloneProfile(file('profile'),'127.0.0.1',8443);
 function install(value=credential){
  const data=JSON.stringify(value);
  const entry={device_id,credential_file:write('credential',data),credential_sha256:'sha256:'+createHash('sha256').update(data).digest('hex')};
  write('profile',JSON.stringify({...profile,obs_cut_evaluators:[entry]}));
 }
 install();
 return {install,launch,credential,device_id,file,write};
}
test('启动配置绑定服务、数据库、设备和凭据原件，禁止跨实例或跨设备采用',t=>{
 const {install,launch,credential,device_id,write}=startup(t);
 const selected=launch().obsEvaluators;
 assert.equal(selected.read(device_id).credential_id,credential.credential_id);
 assert.equal(selected.has(randomUUID()),false);
 assert.ok(!JSON.stringify(selected).includes(credential.secret));
 for(const field of ['service_id','database_instance_id','device_id','secret']){
  install({...credential,[field]:randomUUID()});
  assert.throws(launch,{code:'standalone_profile_invalid'});
 }
 install();write('credential',JSON.stringify({...credential,secret:randomBytes(32).toString('base64url')}));
 assert.throws(launch,{code:'standalone_profile_invalid'});
});
test('改动配置、替换或撤下凭据均持续保护，只有重新启动才采用新原件',t=>{
 const {install,launch,device_id,file}=startup(t);
 for(const change of [()=>fs.appendFileSync(file('profile'),' '),()=>fs.appendFileSync(file('credential'),' '),
  ()=>fs.unlinkSync(file('credential'))]){
  const source=launch().obsEvaluators;
  change();
  assert.throws(()=>source.read(device_id),/obs_evaluator_unavailable/);
  install();
  assert.throws(()=>source.read(device_id),/obs_evaluator_unavailable/);
 }
 assert.ok(launch().obsEvaluators.has(device_id));
});

// 这里只隔离验证开闸前的拒绝路径，真实挑战、开闸与截止由受监督联测验证。
function fixture(){
 const actor={issuer_id:'controller',issuer_epoch:'epoch',principal_id:'person'};
 const catalog={status:'ready',device_session_id:'session'};
 const control={mode:'manual',holder:actor,pending_change:null,in_flight_command_ids:[],unresolved_command_ids:[],
  gate_state:'protected',record_digest:'original',control_epoch:'epoch',effective_version:'1'};
 const sessions={authorizeObsCutPreparation:()=>actor,getControl:()=>control,getSceneCatalog:()=>catalog};
 const request={request_id:randomUUID(),expected_catalog_digest:digest(catalog),expected_control_digest:control.record_digest};
 return {actor,catalog,control,sessions,request};
}
test('旧目录、控制变更、错误持有人及未决命令不会触及执行连接',async()=>{
 for(const patch of [{mode:'automatic'},{holder:null},{holder:{issuer_id:'other',issuer_epoch:'epoch',principal_id:'person'}},
  {pending_change:{}},{in_flight_command_ids:['in-flight']},{unresolved_command_ids:['unknown']},
  {gate_state:'ready'},{record_digest:'changed'},null]){
  const f=fixture();
  if(patch)Object.assign(f.control,patch);else f.catalog.device_session_id='next';
  const prepare=createObsCutPreparation(f.sessions,()=>assert.fail('不应取得执行连接'));
  await assert.rejects(prepare({},'csrf','device',f.request),{code:/^obs_prepare_(permission|conflict)$/});
 }
});
test('未装配的宿主拒绝准备，并发准备和刷新期间撤销均不发送隔离请求',async()=>{
 const f=fixture(),args=[{},'csrf','device',f.request];
 await assert.rejects(createObsCutPreparation(f.sessions,null)(...args),{code:'obs_prepare_unavailable'});
 const wait=Promise.withResolvers();
 const prepare=createObsCutPreparation(f.sessions,()=>({evaluator:{},refresh:()=>wait.promise,
  execution:{initialFence:()=>assert.fail('资格变化后不能继续')}}));
 const first=prepare(...args);
 await assert.rejects(prepare(...args),{code:'obs_prepare_conflict'});
 f.control.holder=null;wait.resolve();
 await assert.rejects(first,{code:'obs_prepare_permission'});
});
