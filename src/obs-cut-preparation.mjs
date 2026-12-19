import {randomUUID} from 'node:crypto';
import {digest} from './auth-clock-value.mjs';
import {IdentityError} from './identity-error.mjs';

const need=(ok,reason)=>{if(!ok)throw new IdentityError('obs_prepare_'+reason);};
const challengeRef=({id,revision,digest})=>({id,revision,digest});

export function supervisedObsCutRuntime({sessions,workerLaunches,supervision,authentication,obsEvaluators}){
 need(sessions&&workerLaunches?.obsCutSession&&supervision?.refreshCoreObservation&&authentication?.refresh,'unavailable');
 sessions.bindObsEvaluators(obsEvaluators);
 return device=>{
  if(!obsEvaluators.has(device))return null;
  const read=()=>{try{return obsEvaluators.read(device);}catch{need(false,'unavailable');}};
  const evaluator=read();
  let active;
  try{active=workerLaunches.obsCutSession(device);}catch(error){
   if(error.code?.startsWith('SQLITE_'))throw error;
   need(false,'unavailable');
  }
  return {execution:active.execution,tick:active.tick,evaluator,configure:active.configure,
   async refresh(){
    await active.refresh();
    await supervision.refreshCoreObservation();
    authentication.refresh();
    read();
   }};
 };
}

// 运行宿主提供已采用的设备执行会话与评估器。浏览器不能指定 Worker、凭据或时间。
export function createObsCutPreparation(sessions,resolve){
 const busy=new Set();
 return async function prepare(token,csrf,device,request){
  const {request_id,expected_catalog_digest,expected_control_digest}=request;
  function check(){
   const actor=sessions.authorizeObsCutPreparation(token,csrf);
   const control=sessions.getControl(token,device);
   need(control.mode==='manual'&&control.pending_change===null&&control.holder&&
    ['issuer_id','issuer_epoch','principal_id'].every(k=>control.holder[k]===actor[k]),'permission');
   need(!control.in_flight_command_ids.length&&!control.unresolved_command_ids.length,'conflict');
   const catalog=sessions.getSceneCatalog(token,device);
   need(catalog.status==='ready'&&digest(catalog)===expected_catalog_digest,'conflict');
   return control;
  }
  const initial=check();
  need(initial.gate_state==='protected'&&initial.record_digest===expected_control_digest&&!busy.has(device),'conflict');
  need(resolve,'unavailable');
  busy.add(device);
  try{
   const runtime=resolve(device);
   need(runtime?.execution&&runtime.evaluator,'unavailable');
   const {execution,evaluator}=runtime;
   function checkHolder(){
    const control=check();
    need(control.control_epoch===initial.control_epoch&&control.effective_version===initial.effective_version,'conflict');
    return control;
   }
   function sources(){
    checkHolder();
    const challenge=sessions.beginManualExecutionChallenge(token,device,randomUUID());
    const manual=sessions.completeManualExecutionChallenge(token,{request_id:randomUUID(),
     challenge_ref:challengeRef(challenge),nonce:challenge.nonce});
    const probe=sessions.beginDeviceEvaluatorChallenge({request_id:randomUUID(),policy_ref:evaluator.policy_ref,device_id:device});
    const evaluated=sessions.completeDeviceEvaluatorChallenge({request_id:randomUUID(),challenge_ref:challengeRef(probe),
     nonce:probe.nonce,credential_id:evaluator.credential_id,secret:evaluator.secret});
    return {device_id:device,manual_source_ref:manual.ref,evaluator_source_ref:evaluated.ref};
   }
   await runtime.refresh();
   need(checkHolder().record_digest===expected_control_digest,'conflict');
   let successor=false;
   if(runtime.configure){
    successor=(await runtime.configure()).successor;
    need(checkHolder().record_digest===expected_control_digest,'conflict');
   }
   if(!successor)await execution.initialFence(device);
   const inputs=sources(),context=sessions.currentManualAuthorizationContext(inputs);
   const recovery=sessions.requestDeviceAuthorizationRecovery(token,{...inputs,request_id,
    expected_state_ref:context.state_ref,expected_context_digest:context.context_digest});
   const selected=sessions.consumeDeviceAuthorizationRecovery(token,recovery.receipt.id);
   const select=(refs,previous)=>sessions.selectDeviceAuthorizationEvidence({...refs,request_id:randomUUID(),
    expected_state_ref:selected.ref,expected_evidence_ref:previous});
   const evidence=select(inputs,null);
   await runtime.refresh();
   const renewed=select(sources(),evidence.ref);
   const resources=sessions.selectInitialDeviceResources({request_id:randomUUID(),device_id:device,expected_evidence_ref:renewed.ref});
   need(resources.value.provider===(successor?'fixed_obs_cut_successor/1':'fixed_obs_cut_initial/1')&&
    resources.value.inventory.obs_cut_observation.scene_catalog_digest===expected_catalog_digest,'conflict');
   const opening=sessions.prepareInitialDeviceOpen({request_id:randomUUID(),device_id:device,expected_resource_ref:resources.ref});
   checkHolder();
   const {ready}=await execution.initialOpen(opening.ref,{ready:true});
   const current=()=>{
    const control=checkHolder();
    need(control.gate_state==='ready','conflict');
    const verified=execution.currentReady(ready.ref);
    const remaining=Number((BigInt(verified.value.expires_tick_ns)-runtime.tick())/1000000n);
    need(remaining>0&&remaining<=5000,'expired');
    return {request_id,catalog_digest:expected_catalog_digest,control,remaining_ms:remaining};
   };
   return {current,ready,opening,resources,renewed,selected,recovery};
  }finally{busy.delete(device);}
 };
}
