import https from 'node:https';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {startAuthenticationClock} from '../dist/auth-clock.mjs';
import {createAuthenticationHttp} from '../dist/auth-http.mjs';
import {fixture} from './auth-clock-fixture.mjs';
import {peerCertificates} from './fixtures/peer-certificates.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import test from 'node:test';
import {initializeStorage, migrateStorage, openStorage} from '../dist/storage.mjs';

test('回环 HTTPS 管理命令读取权限并按修订授予，过期修订拒绝', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'leafseamer-account-admin-'));
  t.after(() => fs.rmSync(dir, {recursive:true,force:true}));
  initializeStorage(dir);
  await migrateStorage(dir,116);
  const storage = openStorage(dir);
  const login = {login:'test-manager', password:'synthetic-manager-password-for-enrollment'};
  const {token_id, secret} = storage.enrollment.begin();
  let clock, server;
  try {
    const admin = await storage.enrollment.complete({...login,mode:'standalone',token_id,secret});
    const evidence = fixture(storage.authenticationClock.scope);
    clock = startAuthenticationClock(evidence.source,storage.authenticationClock,evidence.provider,{schedule:false});
    const {ca,leaves:[tls]} = peerCertificates();
    const caFile = path.join(dir,'ca.pem');
    fs.writeFileSync(caFile,ca);
    let adapter;
    server = https.createServer(tls,(req,res) => {
      if (!adapter.handle(req,res)) { res.writeHead(404); res.end(); }
    });
    server.listen(0,'127.0.0.1');
    await once(server,'listening');
    const origin = 'https://127.0.0.1:'+server.address().port;
    adapter = createAuthenticationHttp({serviceId:storage.identity.service_id,databaseInstanceId:storage.identity.database_instance_id,
      serviceBootId:storage.serviceBootId,sessions:storage.sessions(clock),origin,localAccounts:true});
    async function cli(operation,request) {
      const child = spawn(process.execPath,[fileURLToPath(new URL('../dist/cli.mjs',import.meta.url)),
        'account-admin','--origin',origin,'--ca-file',caFile],{stdio:['pipe','pipe','pipe'],windowsHide:true});
      const stdout=[],stderr=[];
      child.stdout.on('data',chunk=>stdout.push(chunk));child.stderr.on('data',chunk=>stderr.push(chunk));
      child.stdin.end(JSON.stringify({...login,operation,request}));
      const [code] = await once(child,'close');
      return {code, stdout:Buffer.concat(stdout).toString(),stderr:Buffer.concat(stderr).toString()};
    }
    const who={principal_id:admin.principal_id};
    const lookup=await cli('lookup-account',{login:login.login});
    assert.equal(lookup.code,0,lookup.stderr);
    assert.deepEqual(JSON.parse(lookup.stdout),{login:login.login,principal_id:admin.principal_id,
      issuer_id:admin.issuer_id,issuer_epoch:admin.issuer_epoch});
    for(const other of [login.login.toUpperCase(),login.login+' ']){
      const miss=await cli('lookup-account',{login:other});
      assert.notEqual(miss.code,0);assert.match(miss.stderr,/local_authorization_unavailable/);
      assert.equal(miss.stdout,'');
    }
    const invalidName=await cli('lookup-account',{login:''});
    assert.notEqual(invalidName.code,0);assert.match(invalidName.stderr,/local_authorization_request/);
    const before=await cli('read-permissions',who);
    assert.equal(before.code,0,before.stderr);
    const grant=JSON.parse(before.stdout);
    assert.deepEqual(Object.keys(grant).sort(),['permissions','principal_id','revision','state']);
    const invalid=await cli('read-permissions',{principal_id:'invalid'});
    assert.notEqual(invalid.code,0);assert.match(invalid.stderr,/local_authorization_request/);
    const absent=await cli('read-permissions',{principal_id:randomUUID()});
    assert.notEqual(absent.code,0);assert.match(absent.stderr,/local_authorization_unavailable/);
    const change={...who,request_id:randomUUID(),expected_revision:grant.revision,permissions:[...grant.permissions,'control.accept']};
    const stored=await cli('replace-permissions',change);
    assert.equal(stored.code,0,stored.stderr);
    assert.equal(JSON.parse(stored.stdout).current_ref.revision,'2');
    const stale=await cli('replace-permissions',{...change,request_id:randomUUID()});
    assert.notEqual(stale.code,0);assert.match(stale.stderr,/local_authorization_revision/);
    const after=await cli('read-permissions',who);
    assert.equal(after.code,0,after.stderr);assert.ok(JSON.parse(after.stdout).permissions.includes('control.accept'));
  } finally {
    if (server?.listening) await new Promise(resolve=>server.close(resolve));
    clock?.stop();storage.close();
  }
});
