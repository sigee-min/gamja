import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(SCRIPT_DIR, '..');
const UI_ROOT = path.resolve(WEB_ROOT, '../ui');

const REQUIRED_FILES = ['index.html', 'assets/console.js', 'assets/console.css'];

const BUNDLE_RULES = [
  {
    name: 'user',
    dir: path.join(UI_ROOT, 'dist-user'),
    forbidden: [
      '/console/api/admin/',
      '/console/api/ops/',
      '/console/api/autopilot/',
      '/console/api/events/stream',
      '/console/api/cluster/snapshot',
      '/auth/v1/authz/roles',
      '/auth/scim/',
      '#/admin/',
      'doctor preflight diagnostics health check',
      'refresh reload state',
      'OverviewView',
      'TopologyView',
      'console-DataView',
      'AutomationView',
      'SecurityView',
      'PilotWidget',
      'GuardedAdminDialog',
      'DoctorDialog',
      'DetailSheet',
    ],
  },
  {
    name: 'admin',
    dir: path.join(UI_ROOT, 'dist-admin'),
    forbidden: [
      '/console/api/user/uploads',
      '/console/api/user/objects/',
      '/console/api/user/files/',
      '/console/api/user/sts/',
      '#/user/',
      's3 buckets tables vector rdb postgres sql kv redis',
      'nfs webdav directory mount',
      'oci docker images tags manifests',
      'csi pvc snapshots storageclass',
      'events dlq slack discord hmac',
      'sts rbac endpoints tokens account',
      'BucketsView',
      'UserTablesView',
      'DataBrowser',
      'FilesView',
      'RegistryView',
      'UserVolumesView',
      'UserWebhooksView',
      'CredentialsView',
    ],
  },
];

function walkAssets(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkAssets(full));
    } else if (/\.(html|js|css)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out.sort();
}

const failures = [];
const summary = [];

for (const rule of BUNDLE_RULES) {
  if (!fs.existsSync(rule.dir)) {
    failures.push(`[${rule.name}] missing bundle directory: ${rule.dir}`);
    continue;
  }

  for (const rel of REQUIRED_FILES) {
    const full = path.join(rule.dir, rel);
    if (!fs.existsSync(full) || fs.statSync(full).size === 0) {
      failures.push(`[${rule.name}] missing or empty required artifact: ${rel}`);
    }
  }

  const files = walkAssets(rule.dir);
  if (files.length === 0) {
    failures.push(`[${rule.name}] no .html/.js/.css files found in ${rule.dir}`);
    continue;
  }

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const rel = path.relative(rule.dir, file);
    for (const token of rule.forbidden) {
      if (content.includes(token)) {
        failures.push(`[${rule.name}] leak in ${rel}: found forbidden token "${token}"`);
      }
    }
  }

  summary.push(`${rule.name}: ${files.length} files scanned (0 leaks)`);
}

if (failures.length > 0) {
  console.error('Bundle isolation verification FAILED:');
  for (const f of failures) {
    console.error(`  - ${f}`);
  }
  process.exit(1);
}

console.log(`Bundle isolation verification PASSED (${summary.join(', ')}).`);
