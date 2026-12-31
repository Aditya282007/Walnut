/**
 * CORE - to be rewritten by hand.
 *
 * Orchestrator: fingerprints the stack, runs the specialist agents, merges and
 * deduplicates their findings. Scanners find; agents reason.
 */
import { config } from '../config.js';
import { dedupeFindings, SEVERITY_RANK, sortFindings } from '../schema.js';
import * as recon from './recon.js';
import * as secrets from './secrets.js';
import * as auth from './auth.js';
import * as injection from './injection.js';
import * as dependency from './dependency.js';

export const name = 'Orchestrator';

const AGENTS = [secrets, auth, injection, dependency];

function trimToLimit(findings, limit) {
  const sorted = sortFindings(findings);
  if (sorted.length <= limit) return sorted;
  // Reserve coverage across agents instead of keeping only the loudest agent.
  const bySource = new Map();
  for (const finding of sorted) {
    const key = finding.source.split(' + ')[0];
    if (!bySource.has(key)) bySource.set(key, []);
    bySource.get(key).push(finding);
  }
  const output = [];
  let index = 0;
  while (output.length < limit) {
    let added = false;
    for (const list of bySource.values()) {
      if (index < list.length && output.length < limit) {
        output.push(list[index]);
        added = true;
      }
    }
    if (!added) break;
    index += 1;
  }
  return sortFindings(output);
}

export async function run(context) {
  context.progress({ agent: name, status: 'started', message: 'Coordinating specialist agents…' });

  // Orchestrator owns the fingerprint/attack-surface stage if recon was not run.
  if (!context.attackSurface) await recon.run(context);
  if (!context.stack) context.stack = {};

  const findings = [];
  const agentStats = {};
  for (const agent of AGENTS) {
    const started = Date.now();
    context.progress({ agent: agent.name, status: 'started', message: `Running ${agent.name} agent…` });
    try {
      const result = await agent.run(context);
      const candidates = Array.isArray(result) ? result : [];
      findings.push(...candidates);
      agentStats[agent.name] = { status: 'done', findings: candidates.length, durationMs: Date.now() - started };
    } catch (error) {
      agentStats[agent.name] = { status: 'error', findings: 0, durationMs: Date.now() - started, error: String(error.message).slice(0, 300) };
      context.progress({
        agent: agent.name,
        status: 'error',
        message: `${agent.name} agent failed: ${String(error.message).slice(0, 180)}`,
      });
    }
    if (context.signal?.aborted) throw new Error('Scan cancelled');
  }

  const scannerCount = context.scannerFindings.length;
  const merged = dedupeFindings([...context.scannerFindings, ...findings]).map((finding) => ({
    ...finding,
    status: 'candidate',
  }));
  const capped = trimToLimit(merged, config.limits.maxCandidates);

  context.candidates = capped;
  context.agentStats = agentStats;
  context.scanPatch({ agentStats, rawMergedCount: merged.length, agentCandidateCount: findings.length });
  await context.saveRaw('candidates.json', capped);

  context.progress({
    agent: name,
    status: 'done',
    message: `Merged ${scannerCount} scanner signal(s) and ${findings.length} agent finding(s) into ${capped.length} unique candidate(s)`,
    counts: capped.length,
  });
  return capped;
}
