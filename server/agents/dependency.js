/**
 * CORE - to be rewritten by hand.
 *
 * Dependency agent: normalizes osv-scanner results and checks each direct
 * dependency against the npm registry for hallucinated, very new, typosquatted
 * or install-script-bearing packages.
 */
import { finalizeFinding } from '../schema.js';
import { collectDependencies } from '../scanners/dependencies.js';
import { lookupPackage } from '../scanners/npm-registry.js';
import { safeError } from '../utils.js';

export const name = 'Dependency';

export function isEstablishedPackage(lookup) {
  if (!lookup) return false;
  const popular = lookup.downloads !== null && lookup.downloads !== undefined && lookup.downloads >= 50_000;
  const veryOld = lookup.ageDays !== null && lookup.ageDays !== undefined && lookup.ageDays > 3650;
  return popular || ((lookup.downloads === null || lookup.downloads === undefined) && veryOld);
}

async function mapLimit(items, limit, worker) {
  const results = [];
  let cursor = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(runners);
  return results;
}

export async function run(context) {
  const { index, signal } = context;
  context.progress({ agent: name, status: 'started', message: 'Checking dependencies against OSV and the npm registry…' });
  const findings = [];

  // OSV findings were normalized during the detect stage.
  for (const finding of context.scannerFindings.filter((item) => item.source === 'osv-scanner')) {
    findings.push({ ...finding });
  }

  const packages = await collectDependencies(index);
  context.dependencies = packages;
  context.progress({
    agent: name,
    status: 'progress',
    message: `${packages.length} direct dependencies found; querying npm registry…`,
    counts: packages.length,
  });

  const maxPackages = 60;
  const sample = packages.filter((pkg) => !pkg.exotic).slice(0, maxPackages);
  let networkErrors = 0;
  const results = await mapLimit(sample, 4, async (pkg) => {
    if (signal?.aborted) return { pkg, lookup: null };
    try {
      const lookup = await lookupPackage(pkg.name, { signal, runtime: pkg.runtime });
      return { pkg, lookup };
    } catch (error) {
      networkErrors += 1;
      context.progress({ agent: name, status: 'progress', message: `npm registry check failed for ${pkg.name}: ${safeError(error).slice(0, 100)}` });
      return { pkg, lookup: null };
    }
  });

  for (const { pkg, lookup } of results) {
    if (!lookup) continue;
    const evidence = pkg.lineStart ? `"${pkg.name}": "${pkg.spec}"` : `${pkg.name}@${pkg.spec}`;

    if (lookup.status === 'not_found') {
      findings.push(
        finalizeFinding(
          {
            cwe: 'CWE-829',
            owasp: 'A06:2021',
            severity: pkg.runtime ? 'high' : 'medium',
            confidence: 0.93,
            file: pkg.file,
            lineStart: pkg.lineStart,
            lineEnd: pkg.lineEnd,
            title: `Package does not exist on npm: ${pkg.name}`,
            evidence,
            explanation: `The manifest depends on "${pkg.name}", but the npm registry returns 404. This is a common AI hallucination; an attacker can register the name (slopsquatting) and execute code at install time.`,
            exploitScenario: `An attacker publishes "${pkg.name}" on npm. The next install pulls the attacker-controlled package and its install hooks run with developer/CI privileges.`,
            fix: `Remove the dependency or replace it with a real package. Verify the name on npmjs.com and pin the correct version.`,
          },
          { source: 'dependency-agent' },
        ),
      );
      continue;
    }

    if (lookup.status !== 'ok') {
      networkErrors += 1;
      continue;
    }

    if (lookup.suspiciousName) {
      // Widely used, long-lived packages can be two edits from another popular
      // name (cypress/express, jshint/eslint). Adoption is the tie-breaker:
      // only flag names that are not themselves established.
      const established = isEstablishedPackage(lookup);
      if (established) {
        context.progress({
          agent: name,
          status: 'progress',
          message: `Skipped typosquat heuristic for established package ${pkg.name} (${lookup.downloads ?? 'unknown'} weekly downloads)`,
        });
      } else {
        const intended = lookup.suspiciousName.popular ?? String(lookup.suspiciousName);
        findings.push(
          finalizeFinding(
            {
              cwe: 'CWE-829',
              owasp: 'A06:2021',
              severity: pkg.runtime ? 'high' : 'medium',
              confidence: 0.72,
              file: pkg.file,
              lineStart: pkg.lineStart,
              lineEnd: pkg.lineEnd,
              title: `Possible typosquatted package: ${pkg.name}`,
              evidence,
              explanation: `"${pkg.name}" is one or two edits away from the popular package "${intended}" and has ${lookup.downloads ?? 'unknown'} weekly downloads. Typosquat packages mimic trusted names and often run malicious install scripts.`,
              exploitScenario: `A developer fixes a typo or an AI generator chooses "${pkg.name}". The attacker-owned package exfiltrates environment variables during npm install.`,
              fix: `Confirm the intended package is "${intended}" and update the manifest.`,
            },
            { source: 'dependency-agent' },
          ),
        );
      }
      continue;
    }

    const ageDays = lookup.ageDays;
    const downloads = lookup.downloads;
    const isNew = ageDays !== null && ageDays < 45;
    const lowDownloads = downloads !== null && downloads < 250;
    if (pkg.runtime && isNew && (lowDownloads || downloads === null)) {
      findings.push(
        finalizeFinding(
          {
            cwe: 'CWE-1104',
            owasp: 'A06:2021',
            severity: 'medium',
            confidence: 0.6,
            file: pkg.file,
            lineStart: pkg.lineStart,
            lineEnd: pkg.lineEnd,
            title: `Very new, low-adoption dependency: ${pkg.name}`,
            evidence,
            explanation: `"${pkg.name}" was first published ${ageDays} day(s) ago${downloads !== null ? ` and has ${downloads} weekly downloads` : ''}. AI-suggested names that do not exist can be registered by attackers (slopsquatting).`,
            exploitScenario: `The package is not yet trusted; a compromised or re-published version could run arbitrary install-time code in this project.`,
            fix: 'Prefer a mature, widely used package, pin an exact version, and review the package contents before deploying.',
          },
          { source: 'dependency-agent' },
        ),
      );
    }

    const scripts = lookup.scripts ?? {};
    const installScripts = ['preinstall', 'install', 'postinstall'].filter((key) => scripts[key]);
    if (installScripts.length > 0 && isNew) {
      findings.push(
        finalizeFinding(
          {
            cwe: 'CWE-829',
            owasp: 'A06:2021',
            severity: 'medium',
            confidence: 0.55,
            file: pkg.file,
            lineStart: pkg.lineStart,
            lineEnd: pkg.lineEnd,
            title: `New dependency runs install scripts: ${pkg.name}`,
            evidence: `${evidence}\nscripts.${installScripts[0]}: ${String(scripts[installScripts[0]]).slice(0, 160)}`,
            explanation: `The package is recent and defines ${installScripts.join(', ')} hooks, which execute automatically during npm install.`,
            exploitScenario: 'A compromised release executes arbitrary commands with the developer or CI user’s permissions at install time.',
            fix: 'Review the install script, use npm install --ignore-scripts where feasible, or replace the package with a mature alternative.',
          },
          { source: 'dependency-agent' },
        ),
      );
    }
  }

  if (networkErrors > 0) {
    context.progress({
      agent: name,
      status: 'warning',
      message: `${networkErrors} npm registry lookup(s) failed; results are partial`,
    });
  }
  if (packages.length > maxPackages) {
    context.progress({
      agent: name,
      status: 'warning',
      message: `Registry checks capped at ${maxPackages} of ${packages.length} dependencies`,
    });
  }

  context.scanPatch({
    dependencyCount: packages.length,
    registryChecked: sample.length,
    registryErrors: networkErrors,
  });

  context.progress({
    agent: name,
    status: 'done',
    message: `${findings.length} dependency finding(s) (${findings.filter((finding) => finding.source === 'osv-scanner').length} from OSV)`,
    counts: findings.length,
  });
  return findings;
}
