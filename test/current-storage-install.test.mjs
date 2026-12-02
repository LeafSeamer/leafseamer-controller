import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {promisify} from 'node:util';
import {DatabaseSync} from 'node:sqlite';
import {currentStorageRevision} from '../dist/storage-revision.mjs';

const cli=fileURLToPath(new URL('../dist/cli.mjs',import.meta.url));
const execute=promisify(execFile);

test('建库进程在发布后丢失回执时查回同一数据库',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'controller-install-interrupt-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true,maxRetries:3}));
  const directory=path.join(root,'data'),hook=path.join(root,'interrupt.mjs');
  fs.writeFileSync(hook,`import fs from 'node:fs';
const publish=fs.linkSync;
fs.linkSync=(source,destination)=>{
  publish(source,destination);
  process.kill(process.pid,'SIGKILL');
};`);
  await assert.rejects(execute(process.execPath,['--import',pathToFileURL(hook).href,cli,'init-storage',
    '--data-dir',directory,'--to-revision','current']),error=>error.stdout==='');
  const file=path.join(directory,'controller.sqlite');
  assert.equal(fs.statSync(file).nlink,2);
  const db=new DatabaseSync(file,{readOnly:true});
  let stored;
  try{stored=db.prepare('SELECT service_id,database_instance_id FROM service_state').get();}finally{db.close();}
  const read=JSON.parse((await execute(process.execPath,[cli,'storage-status','--data-dir',directory])).stdout);
  assert.equal(read.service_id,stored.service_id);
  assert.equal(read.database_instance_id,stored.database_instance_id);
  assert.equal(read.schema_revision,String(currentStorageRevision));
  await assert.rejects(execute(process.execPath,[cli,'init-storage','--data-dir',directory,'--to-revision','current']),
    error=>JSON.parse(error.stderr).error==='database_already_exists');
});

test('当前版本并发建库只发布一个实例，重查身份不登记启动',async t=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'controller-install-'));
  t.after(()=>fs.rmSync(directory,{recursive:true,force:true,maxRetries:3}));
  const run=(command,...args)=>execute(process.execPath,[cli,command,'--data-dir',directory,...args],{windowsHide:true});
  await assert.rejects(run('storage-status'),error=>JSON.parse(error.stderr).error==='database_missing');
  assert.deepEqual(fs.readdirSync(directory),[]);
  const journal=path.join(directory,'controller.sqlite-journal');
  fs.writeFileSync(journal,'original');
  await assert.rejects(run('init-storage','--to-revision','current'),error=>JSON.parse(error.stderr).error==='database_already_exists');
  assert.equal(fs.readFileSync(journal,'utf8'),'original');
  fs.unlinkSync(journal);
  const start=()=>run('init-storage','--to-revision','current');
  const results=await Promise.allSettled([start(),start()]);
  const success=results.filter(item=>item.status==='fulfilled');
  assert.equal(success.length,1,results.map(item=>item.reason?.stderr).join(' '));
  assert.equal(JSON.parse(results.find(item=>item.status==='rejected').reason.stderr).error,'database_already_exists');
  assert.deepEqual(fs.readdirSync(directory),['controller.sqlite']);
  const created=JSON.parse(success[0].value.stdout);
  const read=JSON.parse((await run('storage-status')).stdout);
  assert.deepEqual(read,{event:'storage_status',authority:'controller',service_id:created.service_id,
    database_instance_id:created.database_instance_id,schema_revision:String(currentStorageRevision),maintenance_state:'protected',ready:false});
  const db=new DatabaseSync(path.join(directory,'controller.sqlite'),{readOnly:true});
  try{
    assert.equal(db.prepare('SELECT count(*) AS n FROM service_boot').get().n,0);
    assert.equal(db.prepare('SELECT count(*) AS n FROM schema_migration').get().n,currentStorageRevision);
  }finally{db.close();}
});
