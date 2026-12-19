import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {isIP} from 'node:net';
import {setTimeout as delay} from 'node:timers/promises';
import {context,fields} from './auth-clock-value.mjs';
import {pairingUuid} from './peer-pairing-value.mjs';
import {validateBootstrapPolicy} from './core-bootstrap.mjs';
import {authenticationClockChallenge, verifyClockEvidence} from './clock-evidence-envelope.mjs';
import {readLinuxProtectedFile} from './linux-clock-evidence.mjs';
import {opaqueVerifier} from './opaque-secret.mjs';
import {readWindowsInstallation} from './windows-installation-source.mjs';

const hash = value => typeof value === 'string' && /^sha256:[a-f0-9]{64}$/.test(value);
const read = (file, limit = 65536) => {
  if (typeof file !== 'string' || !path.isAbsolute(file) || !fs.statSync(file).isFile()) throw new Error('local_file');
  const fd = fs.openSync(file, 'r');
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size < 1 || stat.size > limit) throw new Error('local_file_size');
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0, count;
    while (offset < bytes.length && (count = fs.readSync(fd, bytes, offset, bytes.length - offset, null)) > 0) offset += count;
    if (offset !== stat.size) throw new Error('local_file_size');
    return bytes.subarray(0, offset);
  } finally { fs.closeSync(fd); }
};
const json = bytes => JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
const need = (condition, code) => { if (!condition) throw Object.assign(new Error(code), {code}); };
function httpsOrigin(value) {
  const url = new URL(value);
  need(url.protocol === 'https:' && url.origin === value, 'pairing_profile_endpoint');
  return url;
}
function listener(https,host,port,readFile=read) {
  fields(https,['origin','certificate_file','private_key_file']);
  const site=httpsOrigin(https.origin),hostname=host==='::1'?'[::1]':host;
  need(site.hostname===hostname&&Number(site.port||443)===port,'pairing_profile_endpoint');
  return {origin:https.origin,cert:readFile(https.certificate_file,65536),key:readFile(https.private_key_file,65536)};
}
function trustedClock(clock) {
  fields(clock,['policy_digest','evidence_file','public_key_file']);
  need(hash(clock.policy_digest)&&typeof clock.evidence_file==='string'&&path.isAbsolute(clock.evidence_file),'pairing_profile_scope');
  const key=crypto.createPublicKey(read(clock.public_key_file,16384));
  need(key.asymmetricKeyType==='ed25519','pairing_profile_signer');
  return {...clock,key};
}
function trustedGui(gui) {
  fields(gui,['directory','manifest_sha256']);
  need(typeof gui.directory==='string'&&path.isAbsolute(gui.directory)&&hash(gui.manifest_sha256),'pairing_profile_gui');
  return gui;
}

const evaluatorFields=profile=>Object.hasOwn(profile,'obs_cut_evaluators')?['obs_cut_evaluators']:[];
const fingerprint=bytes=>'sha256:'+crypto.createHash('sha256').update(bytes).digest('hex');

// 只锁定启动时的原件。读取异常、撤下或换件均要求重新启动。
export function pinObsEvaluators(file,bytes,policy,entries){
  if(entries===undefined)return {};
  const protectedRead=process.platform==='linux'?readLinuxProtectedFile:read;
  const stamp=(name,secret)=>{
    need(typeof name==='string'&&path.isAbsolute(name)&&path.normalize(name)===name,'obs_evaluator_path');
    const s=fs.lstatSync(name,{bigint:true});
    need(s.isFile()&&s.nlink===1n&&(!secret||process.platform!=='linux'||(s.mode&0o077n)===0n),'obs_evaluator_path');
    return [s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join('/');
  };
  const pin=(name,expected,secret)=>{
    const original=stamp(name,secret);
    return ()=>{
      need(stamp(name,secret)===original,'obs_evaluator_changed');
      const value=protectedRead(name,secret?4096:65536);
      need(fingerprint(value)===expected&&stamp(name,secret)===original,'obs_evaluator_changed');
      return value;
    };
  };
  const profile=pin(file,fingerprint(bytes),false);
  profile();
  need(Array.isArray(entries)&&entries.length>=1&&entries.length<=4,'obs_evaluator_entries');
  const devices=new Map();
  for(const entry of entries){
    fields(entry,['device_id','credential_file','credential_sha256']);
    pairingUuid(entry.device_id);
    need(!devices.has(entry.device_id)&&hash(entry.credential_sha256),'obs_evaluator_entry');
    const credential=pin(entry.credential_file,entry.credential_sha256,true);
    const value=json(credential());
    fields(value,['format','service_id','database_instance_id','device_id','policy_ref','credential_id','secret']);
    fields(value.policy_ref,['id','revision','digest']);
    pairingUuid(value.credential_id);pairingUuid(value.policy_ref.id);
    need(value.format==='leafseamer.obs-cut-evaluator/1'&&value.service_id===policy.service_id&&
      value.database_instance_id===policy.database_instance_id&&value.device_id===entry.device_id&&
      value.policy_ref.revision==='1'&&hash(value.policy_ref.digest),'obs_evaluator_scope');
    opaqueVerifier('service_credential',value.secret).fill(0);
    let lost=false;
    devices.set(entry.device_id,()=>{
      try{
        need(!lost,'obs_evaluator_changed');
        profile();
        const {policy_ref,credential_id,secret}=json(credential());
        return {policy_ref,credential_id,secret};
      }catch{lost=true;throw new Error('obs_evaluator_unavailable');}
    });
  }
  return {obsEvaluators:Object.freeze({
    service_id:policy.service_id,database_instance_id:policy.database_instance_id,
    has:device=>devices.has(device),read:device=>devices.get(device)?.()
  })};
}

export function readTrustedStandaloneProfile(file,host,port) {
  try {
    const bytes=read(file),profile=json(bytes);
    const installed=Object.hasOwn(profile,'windows_installation');
    fields(profile,['format','bootstrap','https','clock','gui',...evaluatorFields(profile),...(installed?['windows_installation']:[])]);
    need(profile.format==='leafseamer.controller-standalone-profile/1'&&['127.0.0.1','::1'].includes(host)&&port>0,'standalone_profile_format');
    const policy=validateBootstrapPolicy(profile.bootstrap);
    pairingUuid(policy.service_id);pairingUuid(policy.database_instance_id);
    if(installed)fields(profile.windows_installation,['binding_file','binding_sha256','peer_binary','peer_sha256']);
    return {policy,tls:listener(profile.https,host,port),clock:trustedClock(profile.clock),gui:trustedGui(profile.gui),
      ...(installed&&{installation:readWindowsInstallation(profile.windows_installation,policy,()=>{
        need(bytes.equals(read(file)),'standalone_profile_changed');
      })}),
      ...pinObsEvaluators(file,bytes,policy,profile.obs_cut_evaluators)};
  } catch { throw Object.assign(new Error('standalone_profile_invalid'),{code:'standalone_profile_invalid'}); }
}

export function readTrustedPairingProfile(file, host, port, {linux = false} = {}) {
  try {
    const readFile = linux ? readLinuxProtectedFile : read;
    const bytes=readFile(file,65536),profile = json(bytes), {bootstrap, https, local, seamer, clock} = profile;
    fields(profile, ['format', 'bootstrap', 'https', 'local', 'seamer', ...(linux ? [] : ['clock']), ...(Object.hasOwn(profile, 'gui') ? ['gui'] : []),...evaluatorFields(profile)]);
    need(profile.format === 'leafseamer.controller-pairing-profile/'+(linux ? '2' : '1'), 'pairing_profile_format');
    const policy = validateBootstrapPolicy(bootstrap);
    pairingUuid(policy.service_id); pairingUuid(policy.database_instance_id);
    const tls=listener(https,host,port,readFile);
    fields(local, ['credential_id', 'host', 'port', 'certificate_file', 'private_key_file', 'ca_files',
      ...(Object.hasOwn(local,'network')?['network']:[]), ...(Object.hasOwn(local,'server_name')?['server_name']:[])]);
    fields(seamer, ['identity', 'origin', 'server_name', 'certificate_file', 'trust_bundle_digest']);
    fields(seamer.identity, ['service_id', 'database_instance_id', 'service_kind', 'issuer_id', 'issuer_epoch', 'credential_id']);
    const {service_kind, ...ids} = seamer.identity;
    Object.values(ids).forEach(pairingUuid); pairingUuid(local.credential_id);
    httpsOrigin(seamer.origin);
    const network=local.network===true;
    need(service_kind === 'seamer' && ids.service_id !== policy.service_id &&
      (['127.0.0.1', '::1'].includes(local.host)||network&&isIP(local.host)!==0) &&
      (!Object.hasOwn(local,'network')||typeof local.network==='boolean') &&
      (!Object.hasOwn(local,'server_name')||typeof local.server_name==='string'&&local.server_name.length>0&&local.server_name.length<=253) &&
      Number.isInteger(local.port) && local.port > 0 && local.port <= 65535 && !(local.host === host && local.port === port) &&
      Array.isArray(local.ca_files) && local.ca_files.length > 0 && local.ca_files.length <= 8 &&
      typeof seamer.server_name === 'string' && seamer.server_name.length > 0 && seamer.server_name.length <= 253 &&
      hash(seamer.trust_bundle_digest), 'pairing_profile_scope');
    const gui=Object.hasOwn(profile,'gui')?trustedGui(profile.gui):null;
    return {policy,gui,clock:linux ? null : trustedClock(clock),tls,...pinObsEvaluators(file,bytes,policy,profile.obs_cut_evaluators),
      pairing: {credential_id: local.credential_id, host: local.host, port: local.port, network, serverName:local.server_name??local.host, cert: readFile(local.certificate_file,65536),
        key: readFile(local.private_key_file,65536), ca: local.ca_files.map(file => readFile(file,65536)), peers: [{identity: seamer.identity,
          origin: seamer.origin, server_name: seamer.server_name, trust_bundle_digest: seamer.trust_bundle_digest,
          cert: readFile(seamer.certificate_file,65536).toString('utf8')}]}};
  } catch { throw Object.assign(new Error('pairing_profile_invalid'), {code: 'pairing_profile_invalid'}); }
}

export async function openTrustedControllerClock(profile, {scope, source}, binding, supervision, emit) {
  const {policy, clock} = profile, domain = binding.descriptor;
  supervision.assertCurrent();
  need(scope.service_id === policy.service_id && domain.authority_service_id === scope.service_id, 'pairing_profile_identity');
  const capture = source.capture();
  need(capture.continuity_available, 'pairing_clock_continuity');
  function current(allowPreviousBoot = false) {
    supervision.assertCurrent();
    let bytes;
    try { bytes = read(clock.evidence_file); }
    catch (error) { if (allowPreviousBoot && error.code === 'ENOENT') return null; throw error; }
    const evidence = verifyClockEvidence(bytes, clock.key);
    need(evidence.policy?.digest === clock.policy_digest && evidence.runtime?.service_id === scope.service_id, 'pairing_clock_policy');
    if (allowPreviousBoot && evidence.runtime.service_boot_id !== scope.service_boot_id) return null;
    context(evidence, scope, source.artifactDigest, source.tick());
    need(evidence.runtime.clock_domain_id === domain.clock_domain_id && evidence.runtime.descriptor_digest === domain.descriptor_digest &&
      evidence.runtime.continuity === capture.continuity, 'pairing_clock_domain');
    return evidence;
  }
  emit(authenticationClockChallenge(scope, policy.database_instance_id, source, capture, domain));
  const deadline = performance.now() + 10000;
  for (;;) {
    if (current(true)) return {read: () => current()};
    need(performance.now() < deadline, 'pairing_clock_evidence_unavailable');
    await delay(50);
  }
}
