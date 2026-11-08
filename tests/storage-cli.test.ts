import 'fake-indexeddb/auto';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {readStore, writeStore, clearDemo} from '../cli/core/storage';
import {createIdentity, createStatusList, issueCredential} from '../cli/core/credentials';
const exec = promisify(execFile);
const root = fileURLToPath(new URL('../', import.meta.url));
test('RF-01: IndexedDB conserva la cartera y separa las claves del emisor', async () => {
  await clearDemo();
  const issuer = await createIdentity(), holder = await createIdentity();
  const statusList = await createStatusList(issuer, 'https://example.test/demo-status/test');
  const credential = await issueCredential({issuer, holderDid: holder.did, statusList, index: 0, template: 'cultural'});
  await writeStore('issuer', {identity: issuer, statusList});
  await writeStore('wallet', {credentials: [credential]});
  const recovered = await readStore<{credentials: unknown[]}>('wallet');
  assert.deepEqual(recovered?.credentials[0], credential);
  assert.ok(!/secretKey|privateKey/.test(JSON.stringify(recovered)));
  assert.ok(JSON.stringify(await readStore('issuer')).includes('secretKeyMultibase'));
  await clearDemo(); assert.equal(await readStore('issuer'), undefined); assert.equal(await readStore('wallet'), undefined);
});
test('CLI: genera evidencias, verifica un archivo y rechaza revocación con exit code 1', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mywallet-e3-'));
  try {
    const call = (...args: string[]) => exec(process.execPath, ['--import', 'tsx', 'cli/index.ts', ...args], {cwd: root});
    const result = await call('demo', '--dir', dir);
    assert.equal(JSON.parse(result.stdout).failed, 0);
    const report = JSON.parse(await readFile(join(dir, 'report.json'), 'utf8'));
    assert.equal(report.summary.total, 11); assert.equal(report.summary.failed, 0);
    const valid = await call('verify', '--file', join(dir, 'evidence-before-revocation.json'), '--trust-file', join(dir, 'trust.json'));
    assert.equal(JSON.parse(valid.stdout).outcome, 'valida');
    await assert.rejects(call('verify', '--file', join(dir, 'evidence-revoked.json'), '--trust-file', join(dir, 'trust.json')), (err: any) => err.code === 1 && JSON.parse(err.stdout).outcome === 'revocada');
    await assert.rejects(call('verify', '--file', join(dir, 'evidence-before-revocation.json'), '--trust', 'did:key:unknown'), (err: any) => err.code === 1 && JSON.parse(err.stdout).outcome === 'emisor_no_confiable');
    await call('issue', '--dir', join(dir, 'commands'), '--template', 'cultural');
    await call('receive', '--dir', join(dir, 'commands'), '--status', join(dir, 'commands/status.json'));
    await call('revoke', '--dir', join(dir, 'commands'));
    await assert.rejects(call('verify', '--dir', join(dir, 'commands'), '--status', join(dir, 'commands/status.json')), (err: any) => err.code === 1 && JSON.parse(err.stdout).outcome === 'revocada');
  } finally {await rm(dir, {recursive: true, force: true});}
});
