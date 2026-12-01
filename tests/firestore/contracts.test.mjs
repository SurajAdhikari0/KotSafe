import {before, after, beforeEach, test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import vm from 'node:vm';
import {initializeTestEnvironment, assertFails, assertSucceeds} from '@firebase/rules-unit-testing';
import {doc, setDoc, updateDoc, getDoc, deleteDoc, serverTimestamp, Timestamp} from 'firebase/firestore';
const here = dirname(fileURLToPath(import.meta.url));
const site = process.env.KOTSAFE_SITE || resolve(here, '../../../kotsafe-website/kotsafe-site');
const context = vm.createContext({});
vm.runInContext(readFileSync(resolve(site,'assets/device-commands.js'),'utf8'), context);
// Re-home the VM object while preserving the real SDK timestamp/sentinel values.
const scan = () => ({...context.KotSafeDeviceCommands.scan({FieldValue:{serverTimestamp},Timestamp})});
let env;
before(async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^(127\.0\.0\.1|localhost):\d+$/);
  env = await initializeTestEnvironment({projectId:'demo-kotsafe-contracts',firestore:{rules:readFileSync(resolve(here,'../../firestore.rules'),'utf8')}});
});
after(async () => { await env?.cleanup(); });
beforeEach(async () => { await env.clearFirestore(); });
const db = uid => uid ? env.authenticatedContext(uid).firestore() : env.unauthenticatedContext().firestore();
async function seed() {
  await env.withSecurityRulesDisabled(async ctx => {
    await setDoc(doc(ctx.firestore(),'devices/alice-phone'),{ownerUid:'alice',name:'Phone'});
  });
}
test('owner can register, update, read and delete their own global device', async () => {
  const ref = doc(db('alice'),'devices/new-phone');
  await assertSucceeds(setDoc(ref,{ownerUid:'alice',name:'Phone'}));
  await assertSucceeds(updateDoc(ref,{name:'Renamed phone'}));
  await assertSucceeds(getDoc(ref));
  await assertSucceeds(deleteDoc(ref));
});
test('another user cannot take over a known device by replacing ownerUid', async () => {
  await seed();
  await assertFails(setDoc(doc(db('bob'),'devices/alice-phone'),{ownerUid:'bob',name:'Taken over'}));
  await assertFails(updateDoc(doc(db('bob'),'devices/alice-phone'),{ownerUid:'bob'}));
  await assertFails(getDoc(doc(db('bob'),'devices/alice-phone')));
  await assertFails(deleteDoc(doc(db('bob'),'devices/alice-phone')));
  assert.equal((await getDoc(doc(db('alice'),'devices/alice-phone'))).data().ownerUid,'alice');
});
test('owner cannot transfer ownership and anonymous clients cannot register', async () => {
  await seed();
  await assertFails(updateDoc(doc(db('alice'),'devices/alice-phone'),{ownerUid:'bob'}));
  await assertFails(setDoc(doc(db(null),'devices/new-phone'),{ownerUid:'alice'}));
  await assertFails(setDoc(doc(db('bob'),'devices/new-phone'),{ownerUid:'alice'}));
});
test('actual dashboard producer creates an accepted expiring scan command', async () => {
  const ref = doc(db('alice'),'users/alice/devices/phone/commands/scan-1');
  await assertSucceeds(setDoc(ref,scan()));
  const stored = (await getDoc(ref)).data();
  assert.equal(stored.command,'REMOTE_SCAN');
  assert.equal(stored.status,'PENDING');
  assert.ok(stored.expiresAt.toMillis() > stored.issuedAt.toMillis());
  assert.ok(stored.expiresAt.toMillis() - stored.issuedAt.toMillis() <= 600000);
});
test('old dashboard payload and expired or overlong commands are rejected', async () => {
  const ref = doc(db('alice'),'users/alice/devices/phone/commands/invalid');
  await assertFails(setDoc(ref,{command:'REMOTE_SCAN',status:'PENDING',timestamp:serverTimestamp()}));
  await assertFails(setDoc(ref,{...scan(),expiresAt:Timestamp.fromMillis(Date.now()-60000)}));
  await assertFails(setDoc(ref,{...scan(),expiresAt:Timestamp.fromMillis(Date.now()+3600000)}));
  await assertFails(setDoc(ref,{...scan(),issuedAt:Timestamp.fromMillis(0)}));
});
test('cross-account, anonymous, fabricated completed and unknown commands are rejected', async () => {
  const path = 'users/alice/devices/phone/commands/denied';
  await assertFails(setDoc(doc(db('bob'),path),scan()));
  await assertFails(setDoc(doc(db(null),path),scan()));
  await assertFails(setDoc(doc(db('alice'),path),{...scan(),status:'EXECUTED'}));
  await assertFails(setDoc(doc(db('alice'),path),{...scan(),command:'RUN_SCRIPT'}));
});

test('node discovery is owner-scoped and node ownership cannot change', async () => {
  const owner=doc(db('alice'),'p2p_nodes/private-node');
  await assertSucceeds(setDoc(owner,{ownerUid:'alice',publicIp:'192.0.2.1'}));
  await assertSucceeds(getDoc(owner));
  await assertFails(getDoc(doc(db('bob'),'p2p_nodes/private-node')));
  await assertFails(updateDoc(owner,{ownerUid:'bob'}));
  await assertSucceeds(updateDoc(owner,{publicIp:'192.0.2.2'}));
});
test('legacy first-party pairing collection is closed', async () => {
  await assertFails(setDoc(doc(db('alice'),'pairings/known-token'),{ownerDeviceId:'phone'}));
  await assertFails(getDoc(doc(db('bob'),'pairings/known-token')));
});
test('session participants cannot be reassigned', async () => {
  const owner=doc(db('alice'),'p2p_sessions/session');
  await assertSucceeds(setDoc(owner,{clientUid:'alice',hostUid:'bob',status:'ACTIVE'}));
  await assertSucceeds(updateDoc(owner,{status:'CLOSED'}));
  await assertFails(updateDoc(owner,{clientUid:'mallory'}));
  await assertFails(updateDoc(doc(db('bob'),'p2p_sessions/session'),{hostUid:'mallory'}));
});
test('all remote defense commands from device-commands.js are accepted and owner-scoped', async () => {
  for (const cmd of ['REMOTE_ARM','REMOTE_DISARM','REMOTE_KILL_SWITCH','ISOLATE_WORKSTATION','RESTORE_WORKSTATION']) {
    const ref = doc(db('alice'), `users/alice/devices/phone/commands/${cmd}`);
    const payload = {...context.KotSafeDeviceCommands.create(cmd, {FieldValue:{serverTimestamp},Timestamp})};
    await assertSucceeds(setDoc(ref, payload));
    await assertFails(setDoc(doc(db('bob'), `users/alice/devices/phone/commands/${cmd}-2`), payload));
  }
  assert.throws(() => context.KotSafeDeviceCommands.create('INVALID_CMD', {FieldValue:{serverTimestamp},Timestamp}));
});
test('securityLogs and security_events are strictly owner-readable', async () => {
  await assertSucceeds(setDoc(doc(db('alice'),'users/alice/securityLogs/log1'),{event:'2FA_ENABLED'}));
  await assertSucceeds(getDoc(doc(db('alice'),'users/alice/securityLogs/log1')));
  await assertFails(getDoc(doc(db('bob'),'users/alice/securityLogs/log1')));
  await assertSucceeds(setDoc(doc(db('alice'),'security_events/evt1'),{userId:'alice',threatType:'DGA'}));
  await assertSucceeds(getDoc(doc(db('alice'),'security_events/evt1')));
  await assertFails(getDoc(doc(db('bob'),'security_events/evt1')));
});

test('incident review labels are owner-only, validated and separate from immutable evidence', async () => {
  const path='users/alice/incidentReviews/threat%3Aone';
  const value={eventKey:'threat:one',status:'acknowledged',updatedAt:serverTimestamp()};
  await assertSucceeds(setDoc(doc(db('alice'),path),value));
  await assertFails(getDoc(doc(db('bob'),path)));
  await assertFails(setDoc(doc(db('bob'),path),value));
  await assertFails(setDoc(doc(db('alice'),path),{...value,status:'blocked'}));
  await assertFails(setDoc(doc(db('alice'),path),{...value,rawEvidence:'modified'}));
  await assertSucceeds(setDoc(doc(db('alice'),'security_events/detection'),{userId:'alice',timestamp:serverTimestamp()}));
  await assertFails(updateDoc(doc(db('alice'),'security_events/detection'),{status:'resolved'}));
  await assertSucceeds(deleteDoc(doc(db('alice'),path)));
});
test('legacy desktop evidence remains owner-readable and immutable',async()=>{
  const path='users/alice/security_events/old';
  await assertSucceeds(setDoc(doc(db('alice'),path),{title:'Observed',timestamp:serverTimestamp()}));
  await assertSucceeds(getDoc(doc(db('alice'),path)));
  await assertFails(getDoc(doc(db('bob'),path)));
  await assertFails(setDoc(doc(db('bob'),path),{title:'Injected'}));
  await assertFails(updateDoc(doc(db('alice'),path),{title:'Edited'}));
});
