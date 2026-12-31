/**
 * SARIF 2.1.0 export for Walnut audit findings.
 * See https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs02/sarif-v2.1.0-cs02.html
 */
import { formatLocation } from './schema.js';

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0-rtm.5';

const SEVERITY_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SEVERITY_TO_RULE = new Map();

function ruleIdFor(finding) {
  return finding.cwe || `walnut-${(finding.source ?? 'unknown').replace(/\s+/g, '-')}`;
}

function ruleFor(finding) {
  const id = ruleIdFor(finding);
  if (SEVERITY_TO_RULE.has(id)) return SEVERITY_TO_RULE.get(id);
  const rule = {
    id,
    name: finding.title ?? finding.cwe ?? 'Security finding',
    shortDescription: { text: finding.title ?? finding.cwe ?? 'Security finding' },
    fullDescription: { text: finding.explanation ?? 'No description available.' },
    help: {
      text: finding.exploitScenario ?? 'No exploit scenario available.',
    },
    defaultConfiguration: {
      level: SEVERITY_LEVEL[finding.severity] ?? 'warning',
    },
    properties: {
      precision: 'high',
      tags: [finding.severity, finding.owasp ?? '', finding.source ?? ''].filter(Boolean),
    },
  };
  SEVERITY_TO_RULE.set(id, rule);
  return rule;
}

function locationFor(finding) {
  if (!finding.file) return null;
  return {
    physicalLocation: {
      artifactLocation: { uri: finding.file },
      region: finding.lineStart
        ? {
            startLine: finding.lineStart,
            startColumn: 1,
            endLine: finding.lineEnd ?? finding.lineStart,
            endColumn: 1,
            snippet: {
              text: finding.evidence ?? '',
            },
          }
        : undefined,
    },
  };
}

export function generateSarif(scan, findings) {
  const rules = [];
  const ruleIndex = new Map();
  const results = [];

  for (const finding of findings) {
    const id = ruleIdFor(finding);
    if (!ruleIndex.has(id)) {
      ruleIndex.set(id, rules.length);
      rules.push(ruleFor(finding));
    }

    const location = locationFor(finding);
    const result = {
      ruleId: id,
      ruleIndex: ruleIndex.get(id),
      level: SEVERITY_LEVEL[finding.severity] ?? 'warning',
      message: {
        text: finding.title ?? finding.cwe ?? 'Security finding',
      },
      properties: {
        confidence: finding.confidence,
        source: finding.source,
        owasp: finding.owasp ?? null,
        status: finding.status,
      },
    };

    if (location) {
      result.locations = [location];
    }

    if (finding.verification?.reason) {
      result.message.text += ` — ${finding.verification.reason}`;
    }

    results.push(result);
  }

  const scannerNames = Object.entries(scan.scanners ?? {})
    .filter(([, info]) => info.status === 'ok')
    .map(([name]) => name)
    .filter(Boolean);

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Walnut',
            version: '0.1.0',
            informationUri: 'https://github.com/owasp/walnut',
            rules,
          },
        },
        automationDetails: {
          guid: scan.id,
        },
        results,
        invocations: [
          {
            executionSuccessful: scan.status === 'completed',
          },
        ],
      },
    ],
  };
}

export { ruleIdFor, locationFor };
