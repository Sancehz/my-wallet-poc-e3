import {test} from 'node:test';
import assert from 'node:assert/strict';
import {alteredCopy, clone, createIdentity, createStatusList, exportEvidence, issueCredential, parseImport, revokeCredential, sign, verifyCredential} from '../cli/core/credentials';

async function fixture() {
  const issuer = await createIdentity(); const holder = await createIdentity();
  const statusList = await createStatusList(issuer, `http://localhost:4318/status/${crypto.randomUUID()}`);
  const credential = await issueCredential({issuer, holderDid: holder.did, statusList, index: 0, template: 'tecnica'});
  return {issuer, holder, statusList, credential, options: {trustedIssuers: [issuer.did], statusList}};
}
test('RF-05/RNF-01/RNF-04: emite con DID y ECDSA y acepta credencial válida', async () => {
  const f = await fixture();
  assert.equal(f.credential.proof.cryptosuite, 'ecdsa-rdfc-2019');
  const r = await verifyCredential(f.credential, f.options);
  assert.equal(r.outcome, 'valida', JSON.stringify(r));
  assert.ok(r.checks.every(c => c.state === 'pass'));
});
test('RF-06: detecta alteración de datos firmados', async () => {
  const f = await fixture(); assert.equal((await verifyCredential(alteredCopy(f.credential), f.options)).outcome, 'alterada');
});
test('RF-06: revoca sin modificar la credencial y persiste el bit', async () => {
  const f = await fixture(); const before = JSON.stringify(f.credential);
  const statusList = await revokeCredential(f.credential, f.statusList, f.issuer);
  assert.equal((await verifyCredential(f.credential, {...f.options, statusList})).outcome, 'revocada');
  assert.equal(JSON.stringify(f.credential), before);
});
test('rechaza listas manipuladas y firmadas por otro emisor', async () => {
  const f = await fixture(); const modified = clone(f.statusList); modified.credentialSubject.encodedList += 'x';
  assert.equal((await verifyCredential(f.credential, {...f.options, statusList: modified})).outcome, 'no_verificable');
  const other = await createIdentity(); const foreign = await createStatusList(other, f.statusList.id);
  assert.equal((await verifyCredential(f.credential, {...f.options, statusList: foreign})).outcome, 'no_verificable');
  const forged = clone(f.statusList); delete forged.proof;
  const signedByOther = await sign({...forged, issuer: other.did}, other);
  assert.equal((await verifyCredential(f.credential, {...f.options, statusList: signedByOther})).accepted, false);
});
test('estado ausente se distingue de revocación', async () => {
  const f = await fixture(); assert.equal((await verifyCredential(f.credential, {...f.options, statusList: null})).outcome, 'no_verificable');
});
test('detecta expiración y fecha futura después de validar firma', async () => {
  const f = await fixture();
  const expired = await issueCredential({...f, holderDid: f.holder.did, index: 1, template: 'cultural', validFrom: '2020-01-01T00:00:00Z', validUntil: '2021-01-01T00:00:00Z'});
  assert.equal((await verifyCredential(expired, f.options)).outcome, 'expirada');
  const future = await issueCredential({...f, holderDid: f.holder.did, index: 2, template: 'cultural', validFrom: '2098-01-01T00:00:00Z', validUntil: '2099-01-01T00:00:00Z'});
  assert.equal((await verifyCredential(future, f.options)).outcome, 'no_verificable');
});
test('la importación no puede conceder confianza a un emisor', async () => {
  const f = await fixture();
  const parsed = parseImport(JSON.stringify({...exportEvidence(f.credential, f.statusList), trustedIssuers: [f.issuer.did], key: f.issuer.key}));
  assert.equal((await verifyCredential(parsed.credential, {trustedIssuers: [], statusList: parsed.statusList})).outcome, 'emisor_no_confiable');
});
test('rechaza formato, contextos y prueba no admitidos', async () => {
  const f = await fixture();
  for(const bad of [null, [], {}, 'x', {...f.credential, validUntil: 'ayer'}, {...f.credential, '@context': ['https://untrusted.example/context']}, {...f.credential, credentialStatus: {...f.credential.credentialStatus, statusListIndex: '-1'}}]) {
    assert.equal((await verifyCredential(bad, f.options)).outcome, 'formato_invalido');
  }
  assert.throws(() => parseImport('{mal JSON}'));
});
test('RF-01: exporta y recupera sin claves; verifica solo con datos públicos', async () => {
  const f = await fixture(); const text = JSON.stringify(exportEvidence(f.credential, f.statusList));
  assert.ok(!/secretKey|privateKey|secretKeyMultibase/.test(text));
  const recovered = parseImport(text);
  assert.deepEqual(recovered.credential, f.credential);
  assert.equal((await verifyCredential(recovered.credential, {trustedIssuers: [f.issuer.did], statusList: recovered.statusList})).outcome, 'valida');
});
test('la clave del poseedor no puede emitir a nombre del emisor', async () => {
  const f = await fixture(); const unsigned = clone(f.credential); delete unsigned.proof;
  const forged = await sign(unsigned, f.holder);
  assert.equal((await verifyCredential(forged, f.options)).outcome, 'alterada');
});
