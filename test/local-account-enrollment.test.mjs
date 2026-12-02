import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {initializeStorage, migrateStorage, openStorage} from '../dist/storage.mjs';

test('升级人员建账布局保留原管理员及既有外键和授权触发器', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'leafseamer-enrollment-'));
  t.after(() => fs.rmSync(dir, {recursive:true, force:true}));
  initializeStorage(dir);
  await migrateStorage(dir, 116);
  const before = openStorage(dir);
  try {
    const capability = before.enrollment.begin();
    await before.enrollment.complete({token_id:capability.token_id, secret:capability.secret, mode:'standalone',
      login:'original-admin', password:'synthetic-original-admin-password'});
  } finally { before.close(); }
  function inspect(fn) {
    const db = new DatabaseSync(path.join(dir, 'controller.sqlite'), {readOnly:true});
    try { return fn(db); } finally { db.close(); }
  }
  function original(db) {
    const account = db.prepare('SELECT principal_id,login,password_phc,password_profile,state,revision,initialization_tx_id FROM local_principal').get();
    const triggers = db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='trigger' AND (tbl_name='local_principal' OR name='extension_approval_operation_actor') ORDER BY name").all();
    return {account,triggers,permissions:db.prepare('SELECT * FROM local_permission_revision').all(),
      receipt:db.prepare('SELECT * FROM identity_receipt').get()};
  }
  const snapshot = inspect(original);
  assert.equal((await migrateStorage(dir, 117)).schema_revision, '117');
  inspect(db => {
    assert.deepEqual(original(db), snapshot);
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
    assert.equal(db.prepare('SELECT enrollment_id FROM local_principal').get().enrollment_id, null);
    assert.equal(db.prepare('SELECT count(*) AS count FROM local_account_enrollment').get().count, 0);
  });
  assert.equal((await migrateStorage(dir, 117)).changed, false);
});
