import path from 'node:path';
import { isTestPath } from '../utils.js';

const VALID_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;

async function locate(index, manifestPath, name) {
  const content = await index.read(manifestPath);
  if (!content) return { file: manifestPath, lineStart: null, lineEnd: null };
  const lines = content.split(/\r?\n/);
  const line = lines.findIndex((text) => text.includes(`"${name}"`)) + 1;
  return { file: manifestPath, lineStart: line || null, lineEnd: line || null };
}

/** Read dependency manifests only. Never invokes npm. */
export async function collectDependencies(index) {
  const manifests = index.files
    .filter((file) => path.basename(file.path) === 'package.json')
    .filter((file) => !isTestPath(file.path))
    .slice(0, 40);
  const packages = new Map();
  for (const manifest of manifests) {
    const pkg = await index.readJson(manifest.path);
    if (!pkg) continue;
    const sections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
    for (const section of sections) {
      for (const [name, spec] of Object.entries(pkg[section] ?? {})) {
        if (!VALID_NAME.test(name) || packages.has(name)) continue;
        const location = await locate(index, manifest.path, name);
        packages.set(name, {
          name,
          spec: String(spec ?? ''),
          version: String(spec ?? '').replace(/^[\^~>=<\s]+/, ''),
          file: location.file,
          lineStart: location.lineStart,
          lineEnd: location.lineEnd,
          runtime: section === 'dependencies' || section === 'optionalDependencies',
          section,
          exotic: /^(?:file:|link:|git\+|github:|https?:|workspace:|portal:)/i.test(String(spec)),
        });
      }
    }
  }
  return [...packages.values()].sort((a, b) => Number(b.runtime) - Number(a.runtime) || a.name.localeCompare(b.name));
}

export const dependencyInternals = { VALID_NAME };
