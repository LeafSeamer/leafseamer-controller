import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import test from 'node:test';
import {digest} from '../dist/auth-clock-value.mjs';
import {createObsCutPreparation} from '../dist/obs-cut-preparation.mjs';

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
