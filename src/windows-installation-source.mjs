import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {setTimeout as delay} from 'node:timers/promises';
import canonicalize from './runtime/canonicalize.mjs';
import {artifactImportVersion,decodeImportFrame} from './sdk/artifact-import.mjs';
import {BootstrapError} from './core-bootstrap.mjs';

const need=value=>{if(!value)throw new BootstrapError('windows_installation_unavailable');};
const same=(a,b)=>canonicalize(a)===canonicalize(b);
const digest=bytes=>'sha256:'+crypto.createHash('sha256').update(bytes).digest('hex');
function pin(file,expected,max){
  need(typeof file==='string'&&/^[A-Za-z]:[\\/]/.test(file)&&path.resolve(file)===fs.realpathSync.native(file));
  const info=fs.lstatSync(file,{bigint:true});
  need(info.isFile()&&info.nlink===1n&&info.size>0n&&info.size<=max);
  function check(){
    const current=fs.lstatSync(file,{bigint:true});
    need(current.isFile()&&['dev','ino','size','ctimeNs','mtimeNs','nlink'].every(key=>current[key]===info[key]));
  }
  const bytes=fs.readFileSync(file);
  check();need(digest(bytes)===expected);
  return {bytes,check};
}

export function readWindowsInstallation(config,policy,profileCurrent){
  need(process.platform==='win32'&&process.arch==='x64');
  const file=pin(config.binding_file,config.binding_sha256,36*1024*1024);
  const binding=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(file.bytes));
  const {coordinator,reader,entries}=binding;
  need(binding.format==='leafseamer.windows-controller-installation/1'&&binding.service_id===policy.service_id&&
    binding.database_instance_id===policy.database_instance_id&&coordinator.format==='leafseamer-installation-peer/1'&&
    Array.isArray(entries)&&entries.length>=1&&entries.length<=4);
  const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  for(const key of ['pipe_suffix','channel_id'])need(uuid.test(reader[key])&&uuid.test(coordinator[key])&&reader[key]!==coordinator[key]);
  const {authority_service_id,database_instance_id,host_installation_id}=coordinator;
  const identity=Object.freeze({authority_service_id,database_instance_id,host_installation_id});
  const byId=new Map();
  for(const {content,root} of entries){
    const {intake_ref:ref,receipt}=content;
    need(content.format==='leafseamer-intake-content/1'&&ref.authority_service_id===authority_service_id&&
      ref.database_instance_id===database_instance_id&&ref.object_id===receipt.intake_id&&!byId.has(ref.object_id)&&
      ref.digest===digest(canonicalize(receipt))&&receipt.target_authority_service_id===policy.service_id&&
      receipt.host_installation_id===host_installation_id&&path.isAbsolute(root.path)&&typeof root.root_identity==='string');
    byId.set(ref.object_id,{content,root});
  }
  const binary=config.peer_binary;
  need(path.basename(binary)==='leafseamer_installation_peer.node');
  const addon=pin(binary,config.peer_sha256,16*1024*1024);
  const current=()=>{profileCurrent();file.check();addon.check();};
  return {coordinator,async connect(supervision){
    current();supervision.assertCurrent();
    const native=createRequire(import.meta.url)(binary);
    const peer=native.capture(Number(coordinator.server_pid)),server=native.describe(peer);
    need(String(server.pid)===coordinator.server_pid&&server.creation_time===coordinator.server_creation_time&&
      String(server.session_id)===coordinator.session_id&&server.user_sid===coordinator.user_sid&&
      server.authentication_id===coordinator.authentication_id);
    const handle=native.endpoint('\\\\.\\pipe\\LeafSeamer.Install.'+reader.pipe_suffix,peer,false);
    let closed=false,tail=Promise.resolve(),pending=0,unsubscribe;
    const replies=new Set();
    function close(){if(!closed){closed=true;unsubscribe?.();native.close(handle);}}
    function active(){need(!closed);current();supervision.assertCurrent();}
    async function verify(entry){
      try{
        active();need(replies.size<4096);
        const sequence=String(replies.size+1),message_id=crypto.randomUUID(),channel_id=reader.channel_id;
        const payload={intake_id:entry.content.intake_ref.object_id,target_authority_service_id:policy.service_id};
        const request=Buffer.from(canonicalize({ipc_version:artifactImportVersion,type:'INTAKE_QUERY',
          channel_id,sequence,message_id,reply_to:null,payload}));
        await decodeImportFrame(request,'INTAKE_QUERY');
        active();native.send(handle,request);
        const deadline=performance.now()+5000;
        for(;;){
          need(!closed&&performance.now()<deadline);
          const {packet}=native.poll(handle);
          if(!packet.length){await delay(5);continue;}
          const response=await decodeImportFrame(packet,'INTAKE_RESULT');
          need(response.channel_id===channel_id&&response.sequence===sequence&&response.reply_to===message_id&&
            !replies.has(response.message_id)&&response.payload.intake_id===payload.intake_id&&
            response.payload.status==='available'&&same(response.payload.receipt,entry.content.receipt));
          replies.add(response.message_id);active();return;
        }
      }catch(error){close();throw error;}
    }
    function query(entry){
      need(entry&&!closed&&pending<16);pending++;
      const result=tail.then(()=>verify(entry)).finally(()=>{pending--;});
      tail=result.catch(()=>{});return result;
    }
    try{
      unsubscribe=supervision.subscribeLost(close);
      for(const entry of byId.values())await query(entry);
      return Object.freeze({identity,close,
        async describeIntake({intake_id,target_authority_service_id}){
          need(target_authority_service_id===policy.service_id);
          const entry=byId.get(intake_id);await query(entry);
          return {status:'available',content:structuredClone(entry.content)};
        },
        async resolveWorkerRoot(reference){
          const entry=byId.get(reference.object_id);need(entry&&same(reference,entry.content.intake_ref));
          await query(entry);return structuredClone(entry.root);
        }
      });
    }catch(error){close();throw error;}
  }};
}
