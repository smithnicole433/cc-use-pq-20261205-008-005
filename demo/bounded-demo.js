import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const repo = dirname(dirname(fileURLToPath(import.meta.url)));
const cli = join(repo, 'cmd', 'main.js');

// Scenario: two required contract intervals (4000-4100 and 4200-4300) on relay -> desk tcp.
// The candidate adds an earlier first-match deny (4080-4250) that crosses both intervals and
// changes the conclusion on observed port 4090. A third zone (admin) has its own rules that
// the relay/desk verifier must never learn.
const root = mkdtempSync(join(tmpdir(), 'heat-bounded-demo-'));
const internal = join(root, 'internal');
const external = join(root, 'external');
mkdirSync(internal);
mkdirSync(external);
const database = join(internal, 'approval.sqlite');
const keyFile = join(internal, 'collector.pem');
const keys = generateKeyPairSync('ed25519');
writeFileSync(keyFile, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const slot = Math.floor(Date.now() / 60_000) * 60_000 - 120_000;
const site = 'river-cluster';
const path = (source, target, ports, protocol = 'tcp') => ({ source, target, protocol, ports });

const network = {
  site, version: 1,
  zones: [
    { id: 'relay', networks: ['192.0.2.0/28'] },
    { id: 'desk', networks: ['198.51.100.0/28'] },
    { id: 'admin', networks: ['203.0.113.0/28'] },
  ],
  collectors: [{ id: 'relay-observer', zone: 'relay',
    publicKey: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
  contracts: [
    { id: 'uplink-a', kind: 'required', path: path('relay', 'desk', [4000, 4100]), minimum: 3 },
    { id: 'uplink-b', kind: 'required', path: path('relay', 'desk', [4200, 4300]), minimum: 1 },
    { id: 'no-admin-ingress', kind: 'forbidden', path: path('admin', 'relay', [1000, 9999]), minimum: 0 },
  ],
};
const policy = (id, rules) => ({ site, version: 1, id, rules });
const baseline = policy('baseline', [
  { id: 'uplink-b-allow', action: 'allow', path: path('relay', 'desk', [4200, 4300]) },
  { id: 'uplink-a-allow', action: 'allow', path: path('relay', 'desk', [4000, 4100]) },
  { id: 'admin-lock', action: 'deny', path: path('admin', 'relay', [1000, 9999]) },
]);
const candidate = policy('candidate', [
  { id: 'early-deny', action: 'deny', path: path('relay', 'desk', [4080, 4250]) },
  ...baseline.rules.map((rule) => ({ ...rule })),
]);

function material(dir, name, doc) {
  const file = join(dir, name + '.json');
  writeFileSync(file, JSON.stringify(doc));
  return file;
}

function run(args, { cwd = internal, expectFailure = null } = {}) {
  const child = spawnSync(process.execPath, [cli, ...args], {
    cwd, encoding: 'utf8', timeout: 10_000,
  });
  if (expectFailure) {
    assert.equal(child.status, 1, child.stderr);
    assert.ok(child.stderr.includes(expectFailure), child.stderr);
    return null;
  }
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}
const action = (command, args = [], options) => run([command, '--database', database, ...args], options);

try {
  const registered = action('init', ['--network', material(internal, 'network', network),
    '--baseline', material(internal, 'baseline', baseline)]);
  action('stage', ['--input', material(internal, 'candidate', candidate)]);

  // One complete minute: an in-scope regression at 4090, a dropped flow, and same-zone activity
  // that must never appear in the bounded material.
  const unsigned = material(internal, 'minute', {
    site, version: 1, slot, collector: 'relay-observer', status: 'complete',
    flows: [
      { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4090, result: 'passed', count: 5 },
      { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4220, result: 'dropped', count: 4 },
      { source: '192.0.2.1', target: '192.0.2.2', protocol: 'tcp', port: 22, result: 'passed', count: 7 },
    ],
  });
  const signed = run(['sign', '--input', unsigned, '--private-key', keyFile]);
  action('submit', ['--input', material(internal, 'minute-signed', signed)]);
  const review = action('review', ['--from', String(slot), '--through', String(slot + 60_000)]);
  assert.ok(review.report.blockers.includes('contract-violations'));
  assert.ok(review.report.blockers.includes('observed-regressions'));

  // 1. Issue a bounded packet for exactly the outsourced verification scope.
  const bounded = action('bound', [
    '--digest', review.digest,
    '--source', 'relay', '--target', 'desk', '--protocol', 'tcp',
    '--port-from', '4000', '--port-through', '4500',
  ]);
  const packetFile = join(external, 'relay-desk-tcp-4000-4500.json');
  writeFileSync(packetFile, JSON.stringify(bounded, null, 2));
  // The trusted anchor is delivered out of band; the external directory holds only packet + anchor.
  const anchorFile = join(external, 'trusted-anchors.json');
  writeFileSync(anchorFile, JSON.stringify({
    networkDigest: registered.networkDigest, scopeDigest: bounded.scopeDigest,
  }, null, 2));

  const rawPacket = readFileSync(packetFile, 'utf8');
  for (const secret of ['192.0.2.1', '192.0.2.2', '198.51.100.2', '203.0.113', 'signature', 'publicKey']) {
    assert.equal(rawPacket.includes(secret), false, `packet leaks ${secret}`);
  }

  // 2. Independent verifier: only the external directory, no database, keys or full packet.
  const anchors = JSON.parse(readFileSync(anchorFile, 'utf8'));
  const verdict = run(['check-bounded', '--input', packetFile,
    '--network-digest', anchors.networkDigest, '--scope-digest', anchors.scopeDigest], { cwd: external });
  assert.equal(verdict.coverageComplete, true);
  assert.deepEqual(verdict.scope.ports, [4000, 4500]);
  const deny = verdict.segments.find((segment) => segment.ports[0] <= 4080 && 4080 <= segment.ports[1]);
  assert.equal(deny.after.rule, 'early-deny');
  assert.equal(deny.before.rule, 'uplink-a-allow');
  assert.deepEqual(verdict.contracts.filter((entry) => entry.violationPorts.length)
    .map((entry) => entry.contract).sort(), ['uplink-a', 'uplink-b']);
  assert.equal(verdict.observed.regressions[0].port, 4090);
  assert.ok(verdict.blockers.includes('contract-violations-within-scope'));

  // 3. A hand-filled "pass" is not trusted: forging the completeness flag breaks the seal.
  const forged = structuredClone(bounded);
  forged.body.observations.coverageComplete = false;
  run(['check-bounded', '--input', material(external, 'forged', forged),
    '--network-digest', anchors.networkDigest, '--scope-digest', anchors.scopeDigest],
  { cwd: external, expectFailure: 'bounded_anchor' });

  // 4. Omitting the conclusion-changing first-match rule is caught even if the seal is recomputed.
  const truncated = structuredClone(bounded);
  truncated.body.policies.candidate.doc.rules =
    truncated.body.policies.candidate.doc.rules.filter((rule) => rule.id !== 'early-deny');
  truncated.scopeDigest = createHash('sha256').update(JSON.stringify(truncated.body)).digest('hex');
  run(['check-bounded', '--input', material(external, 'truncated', truncated),
    '--network-digest', anchors.networkDigest, '--scope-digest', truncated.scopeDigest],
  { cwd: external, expectFailure: 'bounded_segment' });

  // 5. The neighboring maintenance group gets its own packet and cannot query this scope.
  const neighbor = action('bound', [
    '--digest', review.digest,
    '--source', 'admin', '--target', 'relay', '--protocol', 'tcp',
    '--port-from', '1000', '--port-through', '9999',
  ]);
  const neighborText = JSON.stringify(neighbor);
  assert.equal(neighborText.includes('desk'), false);
  assert.equal(neighborText.includes('uplink-a'), false);
  writeFileSync(join(external, 'admin-relay.json'), JSON.stringify(neighbor, null, 2));
  run(['check-bounded', '--input', join(external, 'admin-relay.json'),
    '--network-digest', anchors.networkDigest, '--scope-digest', anchors.scopeDigest],
  { cwd: external, expectFailure: 'bounded_anchor' });

  // 6. After the baseline later moves, the old sealed packet still proves its own location and result.
  const successor = policy('baseline-two', baseline.rules.map((rule) => ({ ...rule })));
  action('stage', ['--input', material(internal, 'successor', successor)]);
  const nextSigned = run(['sign', '--input', material(internal, 'minute-two', {
    site, version: 1, slot: slot + 60_000, collector: 'relay-observer', status: 'complete',
    flows: [
      { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4090, result: 'passed', count: 5 },
      { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4250, result: 'passed', count: 2 },
    ],
  }), '--private-key', keyFile]);
  action('submit', ['--input', material(internal, 'minute-two-signed', nextSigned)]);
  const later = action('review', ['--from', String(slot + 60_000), '--through', String(slot + 120_000)]);
  assert.deepEqual(later.report.blockers, []);
  const approval = action('approval', ['--digest', later.digest, '--expects', 'baseline',
    '--operator', 'shift-lead']);
  assert.equal(approval.policy, 'baseline-two');

  const historical = run(['check-bounded', '--input', packetFile,
    '--network-digest', anchors.networkDigest, '--scope-digest', anchors.scopeDigest], { cwd: external });
  assert.equal(historical.reviewDigest, review.digest);
  assert.deepEqual(historical.scope.window, { from: slot, through: slot + 60_000 });
  assert.deepEqual(historical.policies, { active: 'baseline', candidate: 'candidate' });
  assert.ok(historical.blockers.includes('observed-regressions-within-scope'));

  console.log(JSON.stringify({
    externalDirectory: external,
    scope: historical.scope,
    decisionSegments: historical.segments.length,
    contractsViolated: historical.contracts.filter((entry) => entry.violationPorts.length)
      .map((entry) => entry.contract),
    regressionPorts: historical.observed.regressions.map((row) => row.port),
    coverageComplete: historical.coverageComplete,
    tamperingRejected: true,
    neighborScopeIsolated: true,
    stillSelfProvingAfterBaseline: historical.policies.candidate === 'candidate',
  }, null, 2));
} finally {
  if (!process.env.KEEP_DEMO) {
    rmSync(root, { recursive: true, force: true });
  } else {
    console.error('KEPT_DIR=' + root);
  }
}
