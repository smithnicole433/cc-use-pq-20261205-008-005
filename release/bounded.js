import { cidr, PROTOCOLS } from '../config/network.js';
import {
  array, boundedWindow, digest, ensure, hex, integer, object, oneOf, span, token, SLOT_MS,
} from '../config/values.js';
import { pinnedObservations } from '../observe/inventory.js';
import { installation } from '../persistence/database.js';
import { ranges } from '../policy/intervals.js';
import { reconstruct } from './audit.js';
import { activeNetwork, readPolicy, savedReview } from './workflow.js';

export const BOUNDED_FORMAT = 1;
const MAX_REDUCED_RULES = 256;
const MAX_SCOPED_MINUTES = 120;
const MAX_SCOPED_GROUPS = 18_000;

export function boundedScope(raw, zones) {
  object(raw, ['source', 'target', 'protocol', 'ports'], 'bounded scope');
  const source = token(raw.source, 'source zone');
  const target = token(raw.target, 'target zone');
  ensure(zones.has(source) && zones.has(target) && source !== target,
    'path_zones', 'Scope requires two known different zones');
  return { source, target, protocol: oneOf(raw.protocol, PROTOCOLS, 'protocol'), ports: span(raw.ports) };
}

function inChain(rulePath, scope) {
  return rulePath.source === scope.source && rulePath.target === scope.target
    && rulePath.protocol === scope.protocol
    && rulePath.ports[0] <= scope.ports[1] && rulePath.ports[1] >= scope.ports[0];
}

function reducedPolicy(policy, scope) {
  const visibleIds = new Set(policy.doc.rules
    .filter((rule) => inChain(rule.path, scope))
    .map((rule) => rule.id));
  const rules = policy.doc.rules.map((rule) => (visibleIds.has(rule.id)
    ? { id: rule.id, action: rule.action, path: rule.path }
    : { digest: digest(JSON.stringify(rule)) }));
  return {
    id: policy.doc.id, digest: policy.digest,
    doc: { version: 1, site: policy.doc.site, id: policy.doc.id, rules },
  };
}

function networkView(network, scope) {
  return {
    version: 1, site: network.document.site, digest: network.digest,
    zones: network.document.zones
      .filter((zone) => zone.id === scope.source || zone.id === scope.target)
      .map((zone) => ({ id: zone.id, networks: zone.networks })),
    collectors: network.document.collectors
      .filter((entry) => entry.zone === scope.source || entry.zone === scope.target)
      .map((entry) => ({ id: entry.id, zone: entry.zone })),
    contracts: network.document.contracts
      .filter((contract) => inChain(contract.path, scope))
      .map((contract) => ({ id: contract.id, kind: contract.kind, minimum: contract.minimum, path: contract.path })),
  };
}

function scopedMinutes(inputs, scope, relevantCollectors) {
  const wanted = new Set(relevantCollectors.map((entry) => entry.id));
  const minutes = [];
  for (const item of inputs) {
    if (!wanted.has(item.collector)) {
      continue;
    }
    const flows = item.flows
      .filter((flow) => flow.sourceZone === scope.source && flow.targetZone === scope.target
        && flow.protocol === scope.protocol
        && flow.port >= scope.ports[0] && flow.port <= scope.ports[1])
      .map((flow) => ({ port: flow.port, result: flow.result, count: flow.count }))
      .sort((left, right) => left.port - right.port
        || (left.result < right.result ? -1 : left.result > right.result ? 1 : 0));
    minutes.push({
      collector: item.collector, slot: item.slot, status: item.status,
      observationDigest: item.digest, flows,
    });
  }
  ensure(minutes.length <= MAX_SCOPED_MINUTES, 'bounded_volume', 'Bounded scope exceeds its minute limit');
  return minutes.sort((left, right) => left.slot - right.slot
    || (left.collector < right.collector ? -1 : left.collector > right.collector ? 1 : 0));
}

function coverageStatement(window, relevantCollectors, minutes) {
  const present = new Map(minutes.map((minute) => [`${minute.collector}/${minute.slot}`, minute]));
  const collectors = relevantCollectors.map((entry) => {
    const partialSlots = [];
    const missingSlots = [];
    let complete = 0;
    for (let slot = window.from; slot < window.through; slot += SLOT_MS) {
      const minute = present.get(`${entry.id}/${slot}`);
      if (!minute) {
        missingSlots.push(slot);
      } else if (minute.status === 'partial') {
        partialSlots.push(slot);
      } else {
        complete++;
      }
    }
    return { id: entry.id, zone: entry.zone, complete, partialSlots, missingSlots };
  });
  return {
    sourceObserved: relevantCollectors.length > 0,
    coverageComplete: relevantCollectors.length > 0
      && collectors.every((entry) => !entry.partialSlots.length && !entry.missingSlots.length),
    relevantCollectors: collectors,
  };
}

function sumMinutes(minutes) {
  const groups = new Map();
  for (const minute of minutes) {
    for (const flow of minute.flows) {
      const key = `${flow.port}|${flow.result}`;
      let row = groups.get(key);
      if (!row) {
        row = { port: flow.port, result: flow.result, count: 0 };
        groups.set(key, row);
      }
      row.count += flow.count;
    }
  }
  return [...groups.values()].sort((left, right) => left.port - right.port
    || (left.result < right.result ? -1 : left.result > right.result ? 1 : 0));
}

function engineSegments(scope, active, candidate) {
  return ranges(scope, [active.engine, candidate.engine], scope.ports[0], scope.ports[1])
    .map(({ ports, decisions: [before, after] }) => ({ ports, before, after }));
}

function decisionFor(segments, port, side) {
  const found = segments.find((segment) => segment.ports[0] <= port && port <= segment.ports[1]);
  ensure(found, 'bounded_segment', 'Declared segments do not cover a scoped port');
  return found[side];
}

function buildVerdict(scope, contracts, segments, totals, coverage) {
  const contractChecks = contracts.map((contract) => {
    const lower = Math.max(contract.path.ports[0], scope.ports[0]);
    const upper = Math.min(contract.path.ports[1], scope.ports[1]);
    const violationPorts = [];
    for (const segment of segments) {
      const start = Math.max(segment.ports[0], lower);
      const end = Math.min(segment.ports[1], upper);
      const violates = (contract.kind === 'forbidden' && segment.after.action === 'allow')
        || (contract.kind === 'required' && segment.after.action === 'deny');
      if (start <= end && violates) {
        violationPorts.push([start, end]);
      }
    }
    return {
      contract: contract.id, kind: contract.kind, minimum: contract.minimum,
      contractPorts: contract.path.ports, assessedPorts: [lower, upper], violationPorts,
    };
  });
  const regressions = [];
  const activeDrift = [];
  const newlyAllowedPreviouslyDropped = [];
  for (const row of totals) {
    const before = decisionFor(segments, row.port, 'before');
    const after = decisionFor(segments, row.port, 'after');
    if (row.result === 'passed') {
      if (before.action === 'allow' && after.action === 'deny') {
        regressions.push({ ...row, before, after });
      }
      if (before.action === 'deny') {
        activeDrift.push({ ...row, before, after });
      }
    } else if (before.action === 'deny' && after.action === 'allow') {
      newlyAllowedPreviouslyDropped.push({ ...row, before, after });
    }
  }
  const requiredPresence = contracts
    .filter((contract) => contract.kind === 'required')
    .map((contract) => {
      const seen = totals
        .filter((row) => row.result === 'passed' && row.port >= contract.path.ports[0]
          && row.port <= contract.path.ports[1])
        .reduce((sum, row) => sum + row.count, 0);
      const fullyAssessable = contract.path.ports[0] >= scope.ports[0]
        && contract.path.ports[1] <= scope.ports[1];
      return {
        contract: contract.id, minimum: contract.minimum, seenWithinScope: seen,
        fullyAssessable, sufficient: fullyAssessable ? seen >= contract.minimum : null,
      };
    });
  const blockers = [];
  if (contractChecks.some((entry) => entry.violationPorts.length)) {
    blockers.push('contract-violations-within-scope');
  }
  if (regressions.length) {
    blockers.push('observed-regressions-within-scope');
  }
  if (activeDrift.length) {
    blockers.push('active-policy-drift-within-scope');
  }
  if (!coverage.coverageComplete) {
    blockers.push('coverage-incomplete-for-scoped-collectors');
  }
  if (requiredPresence.some((entry) => entry.fullyAssessable && entry.sufficient === false)) {
    blockers.push('mandatory-observation-missing-within-scope');
  }
  const warnings = newlyAllowedPreviouslyDropped.length ? ['observed-drop-would-be-allowed'] : [];
  return {
    contractChecks,
    observed: { regressions, activeDrift, newlyAllowedPreviouslyDropped, requiredPresence },
    blockers, warnings,
  };
}

export function buildBoundedPacket(q, reviewHash, rawScope) {
  return q.read(() => {
    reconstruct(q, reviewHash);
    const { report } = savedReview(q, reviewHash);
    const state = installation(q);
    const network = activeNetwork(state);
    const scope = boundedScope(rawScope, network.zones);
    const window = boundedWindow(report.window);
    const active = readPolicy(q, network, report.active.id);
    const candidate = readPolicy(q, network, report.candidate.id);
    const inputs = pinnedObservations(q, network, report.inputs, window);
    const relevantCollectors = network.document.collectors.filter((entry) => entry.zone === scope.source);
    const minutes = scopedMinutes(inputs, scope, relevantCollectors);
    const coverage = coverageStatement(window, relevantCollectors, minutes);
    const totals = sumMinutes(minutes);
    const body = {
      format: BOUNDED_FORMAT,
      site: network.document.site,
      anchors: {
        networkDigest: network.digest,
        reviewDigest: reviewHash,
        active: { id: active.doc.id, digest: active.digest },
        candidate: { id: candidate.doc.id, digest: candidate.digest },
      },
      scope: { ...scope, window },
      network: networkView(network, scope),
      policies: {
        active: reducedPolicy(active, scope),
        candidate: reducedPolicy(candidate, scope),
      },
      segments: engineSegments(scope, active, candidate),
      observations: { ...coverage, minutes, totals },
    };
    body.verdict = buildVerdict(scope, body.network.contracts, body.segments, totals, coverage);
    return { version: BOUNDED_FORMAT, scopeDigest: digest(JSON.stringify(body)), body };
  });
}

function checkView(view, networkDigest, scope) {
  object(view, ['version', 'site', 'digest', 'zones', 'collectors', 'contracts'], 'network view');
  ensure(view.version === 1 && view.digest === networkDigest, 'bounded_network',
    'Network view does not match the trusted network digest');
  const zones = array(view.zones, 2, 2, 'network view zones');
  const ids = new Set();
  for (const zone of zones) {
    object(zone, ['id', 'networks'], 'network view zone');
    const id = token(zone.id, 'zone id');
    ensure(!ids.has(id), 'duplicate', 'Network view repeats a zone');
    ids.add(id);
    array(zone.networks, 1, 16, 'zone networks').forEach((notation) => cidr(notation));
  }
  ensure(ids.has(scope.source) && ids.has(scope.target), 'bounded_scope',
    'Network view must contain exactly the two scope parties');
  for (const entry of view.collectors) {
    object(entry, ['id', 'zone'], 'network view collector');
    token(entry.id, 'collector id');
    ensure(ids.has(entry.zone), 'bounded_scope', 'Collector belongs to a hidden zone');
  }
  for (const contract of view.contracts) {
    object(contract, ['id', 'kind', 'minimum', 'path'], 'network view contract');
    token(contract.id, 'contract id');
    oneOf(contract.kind, ['required', 'forbidden'], 'contract kind');
    integer(contract.minimum, 0, 999_999_999, 'contract minimum');
    const path = contract.path;
    object(path, ['source', 'target', 'protocol', 'ports'], 'contract path');
    ensure(path.source === scope.source && path.target === scope.target
      && path.protocol === scope.protocol, 'bounded_scope', 'A visible contract is outside the bounded scope');
    span(path.ports);
  }
  return view;
}

function checkReducedPolicy(policy, anchor, scope) {
  object(policy, ['id', 'digest', 'doc'], 'reduced policy');
  ensure(policy.id === anchor.id && policy.digest === anchor.digest
    && policy.doc.id === anchor.id, 'bounded_policy', 'Reduced policy does not match its anchored digest');
  object(policy.doc, ['version', 'site', 'id', 'rules'], 'reduced policy document');
  ensure(policy.doc.version === 1, 'version', 'Unknown policy document version');
  const chain = [];
  const rules = array(policy.doc.rules, 0, MAX_REDUCED_RULES, 'reduced rules');
  for (const entry of rules) {
    const keys = Object.keys(entry).sort();
    if (keys.length === 1 && keys[0] === 'digest') {
      hex(entry.digest, 'hidden rule digest');
      continue;
    }
    object(entry, ['id', 'action', 'path'], 'visible rule');
    const id = token(entry.id, 'rule id');
    const action = oneOf(entry.action, ['allow', 'deny'], 'rule action');
    object(entry.path, ['source', 'target', 'protocol', 'ports'], 'rule path');
    const ruleScope = {
      source: token(entry.path.source, 'rule source'),
      target: token(entry.path.target, 'rule target'),
      protocol: oneOf(entry.path.protocol, PROTOCOLS, 'rule protocol'),
      ports: span(entry.path.ports),
    };
    ensure(inChain(ruleScope, scope), 'bounded_scope', 'A visible rule is outside the bounded scope');
    chain.push({ id, action, ports: ruleScope.ports });
  }
  return chain;
}

function simulate(chain, port) {
  for (const rule of chain) {
    if (rule.ports[0] <= port && port <= rule.ports[1]) {
      return { action: rule.action, rule: rule.id, reason: 'matched' };
    }
  }
  return { action: 'deny', rule: null, reason: 'default-deny' };
}

function simulatedSegments(scope, activeChain, candidateChain) {
  const pivots = new Set([scope.ports[0], scope.ports[1] + 1]);
  for (const chain of [activeChain, candidateChain]) {
    for (const rule of chain) {
      pivots.add(Math.max(scope.ports[0], rule.ports[0]));
      pivots.add(Math.min(scope.ports[1] + 1, rule.ports[1] + 1));
    }
  }
  const points = [...pivots].sort((left, right) => left - right);
  return points.slice(0, -1).map((start, index) => ({
    ports: [start, points[index + 1] - 1],
    before: simulate(activeChain, start),
    after: simulate(candidateChain, start),
  }));
}

function checkObservations(body, scope, window, view) {
  const observations = body.observations;
  object(observations, ['sourceObserved', 'coverageComplete', 'relevantCollectors', 'minutes', 'totals'],
    'bounded observations');
  const knownCollectors = new Set(view.collectors.map((entry) => entry.id));
  for (const entry of observations.relevantCollectors) {
    object(entry, ['id', 'zone', 'complete', 'partialSlots', 'missingSlots'], 'scoped collector coverage');
    ensure(knownCollectors.has(entry.id) && entry.zone === scope.source, 'bounded_scope',
      'Coverage claims a collector outside the scope source zone');
  }
  const listedMinutes = array(observations.minutes, 0, MAX_SCOPED_MINUTES, 'scoped minutes');
  const seen = new Set();
  for (const minute of listedMinutes) {
    object(minute, ['collector', 'slot', 'status', 'observationDigest', 'flows'], 'scoped minute');
    ensure(knownCollectors.has(minute.collector), 'bounded_scope', 'Minute belongs to a hidden collector');
    ensure(minute.slot >= window.from && minute.slot + SLOT_MS <= window.through, 'bounded_scope',
      'Scoped minute is outside the anchored window');
    const identity = `${minute.collector}/${minute.slot}`;
    ensure(!seen.has(identity), 'duplicate', 'Scoped minutes repeat a collector slot');
    seen.add(identity);
    oneOf(minute.status, ['complete', 'partial'], 'minute status');
    hex(minute.observationDigest, 'observation digest');
    array(minute.flows, 0, MAX_SCOPED_GROUPS, 'scoped flows');
    for (const flow of minute.flows) {
      object(flow, ['port', 'result', 'count'], 'scoped flow');
      integer(flow.port, scope.ports[0], scope.ports[1], 'scoped flow port');
      oneOf(flow.result, ['passed', 'dropped'], 'flow result');
      integer(flow.count, 1, 1_000_000, 'flow count');
    }
  }
  array(observations.totals, 0, MAX_SCOPED_GROUPS, 'scoped totals');
  const rebuiltCoverage = coverageStatement(window,
    observations.relevantCollectors.map(({ id, zone }) => ({ id, zone })), observations.minutes);
  ensure(JSON.stringify({
    sourceObserved: rebuiltCoverage.sourceObserved,
    coverageComplete: rebuiltCoverage.coverageComplete,
    relevantCollectors: rebuiltCoverage.relevantCollectors,
  }) === JSON.stringify({
    sourceObserved: observations.sourceObserved,
    coverageComplete: observations.coverageComplete,
    relevantCollectors: observations.relevantCollectors.map(({ id, zone, complete, partialSlots, missingSlots }) =>
      ({ id, zone, complete, partialSlots, missingSlots })),
  }), 'bounded_coverage', 'Coverage declaration does not follow from the listed minutes');
  const rebuiltTotals = sumMinutes(observations.minutes);
  ensure(JSON.stringify(rebuiltTotals) === JSON.stringify(observations.totals),
    'bounded_coverage', 'Scoped totals do not follow from the listed minutes');
  return observations;
}

export function verifyBoundedPacket(envelope, expected) {
  object(envelope, ['version', 'scopeDigest', 'body'], 'bounded packet');
  ensure(envelope.version === BOUNDED_FORMAT, 'version', 'Unknown bounded packet version');
  object(expected, ['networkDigest', 'scopeDigest'], 'bounded anchors');
  const anchors = {
    networkDigest: hex(expected.networkDigest, 'network digest'),
    scopeDigest: hex(expected.scopeDigest, 'scope digest'),
  };
  ensure(envelope.scopeDigest === anchors.scopeDigest, 'bounded_anchor',
    'Bounded packet does not match the trusted scope digest');
  const body = envelope.body;
  ensure(digest(JSON.stringify(body)) === anchors.scopeDigest, 'bounded_anchor',
    'Bounded packet content was altered after sealing');
  ensure(body.format === BOUNDED_FORMAT, 'version', 'Unknown bounded packet body format');
  object(body, ['format', 'site', 'anchors', 'scope', 'network', 'policies', 'segments', 'observations', 'verdict'],
    'bounded packet body');
  ensure(body.anchors.networkDigest === anchors.networkDigest, 'bounded_network',
    'Bounded packet does not belong to the trusted network');
  hex(body.anchors.reviewDigest, 'review digest');
  object(body.anchors.active, ['id', 'digest'], 'active policy anchor');
  object(body.anchors.candidate, ['id', 'digest'], 'candidate policy anchor');
  hex(body.anchors.active.digest, 'active policy digest');
  hex(body.anchors.candidate.digest, 'candidate policy digest');
  object(body.scope, ['source', 'target', 'protocol', 'ports', 'window'], 'bounded scope');
  const scope = boundedScope(
    { source: body.scope.source, target: body.scope.target, protocol: body.scope.protocol, ports: body.scope.ports },
    new Map(body.network.zones.map((zone) => [zone.id, zone])));
  const window = boundedWindow(body.scope.window);
  const view = checkView(body.network, anchors.networkDigest, scope);
  const activeChain = checkReducedPolicy(body.policies.active, body.anchors.active, scope);
  const candidateChain = checkReducedPolicy(body.policies.candidate, body.anchors.candidate, scope);
  const rebuiltSegments = simulatedSegments(scope, activeChain, candidateChain);
  ensure(JSON.stringify(rebuiltSegments) === JSON.stringify(body.segments), 'bounded_segment',
    'Visible rule order cannot reproduce the declared in-scope decisions; a conclusion-changing rule is missing');
  const observations = checkObservations(body, scope, window, view);
  const rebuiltVerdict = buildVerdict(scope, view.contracts, body.segments, observations.totals, {
    coverageComplete: observations.coverageComplete,
  });
  ensure(JSON.stringify(rebuiltVerdict) === JSON.stringify(body.verdict), 'bounded_verdict',
    'Declared scope verdict does not follow from the sealed evidence');
  return {
    site: body.site,
    scopeDigest: anchors.scopeDigest,
    networkDigest: anchors.networkDigest,
    reviewDigest: body.anchors.reviewDigest,
    scope: { ...scope, window },
    policies: { active: body.anchors.active.id, candidate: body.anchors.candidate.id },
    coverageComplete: observations.coverageComplete,
    sourceObserved: observations.sourceObserved,
    minuteCount: observations.minutes.length,
    scopedFlowGroups: observations.totals.length,
    segments: body.segments,
    contracts: body.verdict.contractChecks,
    observed: body.verdict.observed,
    blockers: body.verdict.blockers,
    warnings: body.verdict.warnings,
  };
}
