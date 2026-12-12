#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ciWorkflowPath = path.resolve(__dirname, '../../.github/workflows/ci.yml');
const MARKER = '<!-- gamja-ci-metrics -->';

function extractStickyCommentScript() {
  const lines = fs.readFileSync(ciWorkflowPath, 'utf8').split(/\r?\n/);
  const stepIdx = lines.findIndex(
    (line) => line.trim() === '- name: Upsert sticky CI metrics PR comment'
  );
  assert.notEqual(stepIdx, -1, 'Upsert sticky CI metrics PR comment step not found in ci.yml');
  const stepIndent = lines[stepIdx].length - lines[stepIdx].trimStart().length;

  let scriptIdx = -1;
  let scriptIndent = 0;
  for (let i = stepIdx + 1; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    const indent = lines[i].length - lines[i].trimStart().length;
    if (trimmed.startsWith('- ') && indent <= stepIndent) {
      break;
    }
    if (trimmed === 'script: |') {
      scriptIdx = i;
      scriptIndent = indent;
      break;
    }
  }
  assert.notEqual(scriptIdx, -1, 'script: | block not found in sticky comment step');

  const bodyLines = [];
  for (let i = scriptIdx + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === '') {
      bodyLines.push('');
      continue;
    }
    const indent = line.length - line.trimStart().length;
    if (indent <= scriptIndent) {
      break;
    }
    bodyLines.push(line);
  }

  const nonEmptyIndents = bodyLines
    .filter((line) => line.trim() !== '')
    .map((line) => line.length - line.trimStart().length);
  const commonIndent = Math.min(...nonEmptyIndents);
  return bodyLines.map((line) => (line.length >= commonIndent ? line.slice(commonIndent) : '')).join('\n');
}

async function runStickyScript(comments, reportBody) {
  const scriptSrc = extractStickyCommentScript();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gamja-sticky-test-'));
  const prevRunnerTemp = process.env.RUNNER_TEMP;
  try {
    fs.writeFileSync(path.join(tmpDir, 'metrics-report.md'), reportBody, 'utf8');
    process.env.RUNNER_TEMP = tmpDir;

    const calls = { updated: [], created: [], listArgs: [] };
    const listComments = Symbol('listComments');
    const github = {
      rest: {
        issues: {
          listComments,
          updateComment: async (args) => {
            calls.updated.push(args);
          },
          createComment: async (args) => {
            calls.created.push(args);
          },
        },
      },
      paginate: async (fn, args) => {
        assert.equal(fn, listComments);
        calls.listArgs.push(args);
        return comments;
      },
    };
    const context = {
      repo: { owner: 'gldscc', repo: 'gamja' },
      issue: { number: 578 },
    };

    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    const require = createRequire(import.meta.url);
    await new AsyncFunction('github', 'context', 'require', scriptSrc)(github, context, require);
    return calls;
  } finally {
    if (prevRunnerTemp === undefined) {
      delete process.env.RUNNER_TEMP;
    } else {
      process.env.RUNNER_TEMP = prevRunnerTemp;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const nonMatchingComments = [
  {
    id: 101,
    user: { type: 'Bot', login: 'other-ci-bot[bot]' },
    body: `Quoting metrics:\n${MARKER}\n## Gamja CI Metrics Report\n`,
  },
  {
    id: 102,
    user: { type: 'Bot', login: 'other-ci-bot[bot]' },
    body: `${MARKER}\n## Gamja CI Metrics Report\n`,
  },
  {
    id: 103,
    user: { type: 'User', login: 'reviewer' },
    body: `${MARKER}\n## Gamja CI Metrics Report\n`,
  },
  {
    id: 104,
    user: { type: 'Bot', login: 'github-actions[bot]' },
    body: `Quoted report:\n${MARKER}\n## Gamja CI Metrics Report\n`,
  },
  {
    id: 105,
    user: { type: 'Bot', login: 'github-actions[bot]' },
    body: `${MARKER} trailing text\n## Gamja CI Metrics Report\n`,
  },
];

test('creates a new comment when only unrelated bot, human, or quoted-marker comments exist', async () => {
  const newReport = `${MARKER}\n## Gamja CI Metrics Report\n\nUpdated body\n`;
  const calls = await runStickyScript(nonMatchingComments, newReport);
  assert.deepEqual(calls.updated, []);
  assert.equal(calls.created.length, 1);
  assert.equal(calls.created[0].issue_number, 578);
  assert.equal(calls.created[0].body, newReport);
});

test('updates only the github-actions[bot] comment starting with the exact marker line (LF)', async () => {
  const newReport = `${MARKER}\n## Gamja CI Metrics Report\n\nUpdated body\n`;
  const realSticky = {
    id: 500,
    user: { type: 'Bot', login: 'github-actions[bot]' },
    body: `${MARKER}\n## Gamja CI Metrics Report\n\nOld body\n`,
  };
  const calls = await runStickyScript([...nonMatchingComments, realSticky], newReport);
  assert.deepEqual(calls.created, []);
  assert.equal(calls.updated.length, 1);
  assert.equal(calls.updated[0].comment_id, 500);
  assert.equal(calls.updated[0].body, newReport);
});

test('updates the github-actions[bot] comment starting with the exact marker line (CRLF)', async () => {
  const newReport = `${MARKER}\n## Gamja CI Metrics Report\n\nUpdated body\n`;
  const crlfSticky = {
    id: 501,
    user: { type: 'Bot', login: 'github-actions[bot]' },
    body: `${MARKER}\r\n## Gamja CI Metrics Report\r\n`,
  };
  const calls = await runStickyScript([...nonMatchingComments, crlfSticky], newReport);
  assert.deepEqual(calls.created, []);
  assert.equal(calls.updated.length, 1);
  assert.equal(calls.updated[0].comment_id, 501);
});
