import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { digest } from '../config/values.js';
import { signObservation } from '../observe/wire.js';
import { boundaryService } from '../release/service.js';
import { boundedScope, verifyBoundedPacket } from '../release/bounded.js';

const SLOT = 1_800_000_000_000;
const WINDOW = { from: SLOT, through: SLOT + 60_000 };
const NOW = SLOT + 120_000;
const SITE = 'campus-heat';
const SCOPE = { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4000, 4500] };
const UPLINK_A = { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4000, 4100] };
const UPLINK_B = { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4200, 4300] };

function flow(overrides = {}) {
  return {
    source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4090,
    result: 'passed', count: 5, ...overrides,
  };
}

function setup(t, { status = 'complete', flows = [flow()], cleanCandidate = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'heat-bounded-'));
  const database = join(root, 'bounded.sqlite');
  const relayKey = generateKeyPairSync('ed25519');
  const network = {
    version: 1, site: SITE,
    zones: [
      { id: 'relay', networks: ['192.0.2.0/28'] },
      { id: 'desk', networks: ['198.51.100.0/28'] },
      { id: 'admin', networks: ['203.0.113.0/28'] },
    ],
    collectors: [
      { id: 'relay-observer', zone: 'relay',
        publicKey: relayKey.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') },
    ],
    contracts: [
      { id: 'uplink-a', kind: 'required', path: UPLINK_A, minimum: 3 },
      { id: 'uplink-b', kind: 'required', path: UPLINK_B, minimum: 1 },
      { id: 'no-admin-ingress', kind: 'forbidden',
        path: { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1000, 9999] }, minimum: 0 },
    ],
  };
  const policy = (id, rules) => ({ version: 1, site: SITE, id, rules });
  const baseline = policy('baseline', [
    { id: 'uplink-b-allow', action: 'allow', path: UPLINK_B },
    { id: 'uplink-a-allow', action: 'allow', path: UPLINK_A },
    { id: 'admin-lock', action: 'deny',
      path: { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1000, 9999] } },
  ]);
  const restricted = policy('candidate', [
    { id: 'early-deny', action: 'deny', path: { ...SCOPE, ports: [4080, 4250] } },
    { id: 'uplink-b-allow', action: 'allow', path: UPLINK_B },
    { id: 'uplink-a-allow', action: 'allow', path: UPLINK_A },
    { id: 'admin-lock', action: 'deny',
      path: { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1000, 9999] } },
  ]);
  const cleanNext = policy('candidate', [
    { id: 'uplink-b-allow', action: 'allow', path: UPLINK_B },
    { id: 'uplink-a-allow', action: 'allow', path: UPLINK_A },
    { id: 'admin-lock', action: 'deny',
      path: { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1000, 9999] } },
  ]);
  let reading = NOW;
  let service = boundaryService({ database, clock: () => reading });
  const registered = service.install(network, baseline);
  service.stage(cleanCandidate ? cleanNext : restricted);
  const document = { version: 1, site: SITE, slot: SLOT, collector: 'relay-observer', status, flows };
  service.submit(signObservation(document, relayKey.privateKey));
  const review = service.review(WINDOW);
  t.after(() => {
    service.close();
    rmSync(root, { recursive: true, force: true });
  });
  return {
    root, database, network, baseline, candidate: cleanCandidate ? cleanNext : restricted,
    registered, review, relayKey,
    get service() { return service; },
    setTime(time) { reading = time; },
    reopen() {
      service.close();
      service = boundaryService({ database, clock: () => reading });
      return service;
    },
  };
}

function anchors(y, packet) {
  return { networkDigest: y.registered.networkDigest, scopeDigest: packet.scopeDigest };
}

test('a bounded packet seals scope parties, full port range, rule order and scope verdict without raw addresses', (t) => {
  const y = setup(t);
  const packet = y.service.bound(y.review.digest, SCOPE);
  const result = verifyBoundedPacket(packet, anchors(y, packet));

  assert.equal(packet.version, 1);
  assert.equal(packet.scopeDigest, digest(JSON.stringify(packet.body)));
  assert.deepEqual(result.scope, { ...SCOPE, window: WINDOW });
  assert.deepEqual(result.policies, { active: 'baseline', candidate: 'candidate' });
  assert.equal(result.coverageComplete, true);
  assert.equal(result.sourceObserved, true);
  assert.equal(result.minuteCount, 1);

  // The first-match deny spans both required contract intervals and changes the conclusion.
  const denySpan = result.segments.find(({ ports }) => ports[0] <= 4080 && 4080 <= ports[1]);
  assert.equal(denySpan.after.action, 'deny');
  assert.equal(denySpan.after.rule, 'early-deny');
  assert.equal(denySpan.before.action, 'allow');
  const violationContracts = result.contracts.filter((entry) => entry.violationPorts.length)
    .map((entry) => entry.contract).sort();
  assert.deepEqual(violationContracts, ['uplink-a', 'uplink-b']);
  assert.ok(result.blockers.includes('contract-violations-within-scope'));

  // Observed allow at 4090 regresses into a deny through the earlier first-match rule.
  assert.equal(result.observed.regressions.length, 1);
  assert.equal(result.observed.regressions[0].port, 4090);
  assert.equal(result.observed.regressions[0].after.rule, 'early-deny');

  // Raw addresses, signatures and other zones never leave the local store.
  const serialized = JSON.stringify(packet);
  for (const secret of ['192.0.2.1', '198.51.100.2', '203.0.113', 'admin', 'signature', 'publicKey']) {
    assert.equal(serialized.includes(secret), false, `bounded packet leaks ${secret}`);
  }
  assert.deepEqual(packet.body.network.zones.map(({ id }) => id).sort(), ['desk', 'relay']);
  assert.deepEqual(packet.body.network.collectors.map(({ id }) => id), ['relay-observer']);
  assert.equal(JSON.stringify(packet.body.network.collectors[0]).includes('publicKey'), false);
});

test('the full visible rule order is carried so later rules stay distinguishable from opaque outsiders', (t) => {
  const y = setup(t);
  const packet = y.service.bound(y.review.digest, SCOPE);
  const visible = packet.body.policies.candidate.doc.rules
    .filter((rule) => Object.hasOwn(rule, 'id'))
    .map((rule) => rule.id);
  assert.deepEqual(visible, ['early-deny', 'uplink-b-allow', 'uplink-a-allow']);
  // The outside-scope admin rule is reduced to an opaque digest, preserving only its position.
  const placeholders = packet.body.policies.candidate.doc.rules
    .filter((rule) => Object.hasOwn(rule, 'digest'));
  assert.equal(placeholders.length, 1);
  assert.equal(packet.body.policies.candidate.doc.rules.at(-1), placeholders[0]);
  assert.equal(packet.body.policies.active.doc.rules.filter((rule) => Object.hasOwn(rule, 'digest')).length, 1);
});

test('omitting a rule that changes an in-scope decision is detected rather than silently accepted', (t) => {
  const y = setup(t);
  const packet = y.service.bound(y.review.digest, SCOPE);

  const truncated = structuredClone(packet);
  truncated.body.policies.candidate.doc.rules =
    truncated.body.policies.candidate.doc.rules.filter((rule) => rule.id !== 'early-deny');
  // A forger can recompute the outer digest, but the visible rule order no longer reproduces the decisions.
  truncated.scopeDigest = digest(JSON.stringify(truncated.body));
  assert.throws(() => verifyBoundedPacket(truncated, anchors(y, truncated)), { code: 'bounded_segment' });

  // Removing a later rule that does not win any in-scope port leaves decisions reproducible,
  // but still invalidates the trusted scope anchor.
  const shadowed = structuredClone(packet);
  shadowed.body.policies.candidate.doc.rules =
    shadowed.body.policies.candidate.doc.rules.filter((rule) => rule.id !== 'uplink-a-allow');
  assert.throws(() => verifyBoundedPacket(shadowed, anchors(y, packet)), { code: 'bounded_anchor' });
});

test('the scope verifier finds a coverage hole inside its own window', (t) => {
  const y = setup(t, { status: 'partial', flows: [flow()] });
  const packet = y.service.bound(y.review.digest, SCOPE);
  assert.equal(packet.body.observations.coverageComplete, false);
  assert.deepEqual(packet.body.observations.relevantCollectors[0].partialSlots, [SLOT]);
  const result = verifyBoundedPacket(packet, anchors(y, packet));
  assert.equal(result.coverageComplete, false);
  assert.ok(result.blockers.includes('coverage-incomplete-for-scoped-collectors'));

  // A forged completeness flag cannot turn a partial minute into a pass.
  const forged = structuredClone(packet);
  forged.body.observations.coverageComplete = true;
  assert.throws(() => verifyBoundedPacket(forged, anchors(y, packet)), { code: 'bounded_anchor' });
});

test('adjacent-zone activity is absent, and one scope packet cannot answer the neighboring region', (t) => {
  const y = setup(t, {
    flows: [
      flow(),
      flow({ target: '192.0.2.3', count: 7 }),
      flow({ port: 4400, result: 'dropped', count: 9 }),
    ],
  });
  const packet = y.service.bound(y.review.digest, SCOPE);
  const serialized = JSON.stringify(packet);
  assert.equal(serialized.includes('192.0.2.3'), false);
  assert.equal(packet.body.observations.totals.length, 2);
  assert.deepEqual(packet.body.observations.totals[0], { port: 4090, result: 'passed', count: 5 });

  // The neighbor's verifier receives its own packet, whose content cannot reveal this scope.
  const neighbor = y.service.bound(y.review.digest,
    { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1000, 9999] });
  const neighborText = JSON.stringify(neighbor);
  assert.equal(neighborText.includes('desk'), false);
  assert.equal(neighborText.includes('uplink-a'), false);
  assert.equal(neighbor.body.scope.source, 'admin');

  // Re-sealing under a different scope yields a distinct anchor; the old packet fails the new anchor.
  const narrower = y.service.bound(y.review.digest,
    { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4000, 4100] });
  assert.notEqual(narrower.scopeDigest, packet.scopeDigest);
  assert.throws(() => verifyBoundedPacket(packet,
    { networkDigest: y.registered.networkDigest, scopeDigest: narrower.scopeDigest }),
  { code: 'bounded_anchor' });
});

test('a bounded packet stays self-proving after the local baseline later changes', (t) => {
  const y = setup(t, {
    cleanCandidate: true,
    flows: [flow(), flow({ port: 4250, count: 2 }), flow({ port: 4090, result: 'dropped', count: 1 })],
  });
  const packet = y.service.bound(y.review.digest, SCOPE);
  const sealedAnchor = anchors(y, packet);
  const sealed = structuredClone(packet);
  assert.deepEqual(packet.body.verdict.blockers, []);

  // A later cycle activates a new baseline after this review was sealed.
  y.setTime(SLOT + 180_000);
  const nextWindow = { from: SLOT + 60_000, through: SLOT + 120_000 };
  y.service.submit(signObservation({
    version: 1, site: SITE, slot: nextWindow.from, collector: 'relay-observer',
    status: 'complete',
    flows: [flow(), flow({ port: 4250, count: 2 })],
  }, y.relayKey.privateKey));
  const laterReview = y.service.review(nextWindow);
  const activated = y.service.approve({
    digest: laterReview.digest, expectedActive: 'baseline', operator: 'shift', allowExpansion: false,
  });
  assert.equal(activated.policy, 'candidate');
  assert.equal(y.service.status().active.id, 'candidate');

  // The old bounded packet still proves the location and conclusion it covered at sealing time.
  const result = verifyBoundedPacket(sealed, sealedAnchor);
  assert.equal(result.reviewDigest, y.review.digest);
  assert.deepEqual(result.scope, { ...SCOPE, window: WINDOW });
  assert.deepEqual(result.blockers, []);
  assert.deepEqual(result.policies, { active: 'baseline', candidate: 'candidate' });
});

test('a tampered hidden-rule placeholder or wrong network anchor is rejected', (t) => {
  const y = setup(t);
  const packet = y.service.bound(y.review.digest, SCOPE);
  const tampered = structuredClone(packet);
  tampered.body.policies.active.doc.rules[0] = { digest: 'a'.repeat(64) };
  assert.throws(() => verifyBoundedPacket(tampered, anchors(y, packet)), { code: 'bounded_anchor' });

  assert.throws(() => verifyBoundedPacket(packet,
    { networkDigest: 'b'.repeat(64), scopeDigest: packet.scopeDigest }), { code: 'bounded_network' });
});

test('bounded scope inputs are validated before sealing', (t) => {
  const y = setup(t);
  const zoneMap = new Map(y.network.zones.map((zone) => [zone.id, zone]));
  assert.throws(() => boundedScope({ source: 'relay', target: 'relay', protocol: 'tcp', ports: [1, 2] },
    zoneMap), { code: 'path_zones' });
  assert.throws(() => boundedScope({ source: 'relay', target: 'desk', protocol: 'icmp', ports: [1, 2] },
    zoneMap), { code: 'choice' });
  assert.throws(() => boundedScope({ source: 'relay', target: 'desk', protocol: 'tcp', ports: [5000, 4000] },
    zoneMap), { code: 'integer' });
  assert.throws(() => y.service.bound(y.review.digest,
    { source: 'relay', target: 'unknown', protocol: 'tcp', ports: [1, 2] }), { code: 'path_zones' });
});
