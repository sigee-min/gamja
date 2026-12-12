#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import sticky from './sticky_comment.cjs';
import startCache from './compiler_cache.cjs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
const MARKER = '<!-- gamja-ci-metrics -->';

async function runStickyScript(comments, reportBody) {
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

    await sticky(github, context);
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

test('only trusted pushes enable cache writes and credentials stay with the daemon', async () => {
  const inputs = { ACTIONS_RUNTIME_TOKEN: 'token', ACTIONS_RESULTS_URL: 'endpoint' };
  for (const mode of ['true', 'false', undefined]) {
    const calls = [];
    const exec = (bin, args, options) => {
      calls.push(options.env);
      return '/tmp/bin/sccache';
    };
    await startCache({ addPath() {} }, exec, {...inputs, CI_CACHE_WRITE: mode});
    assert.equal(calls.length, 2);
    assert.equal(calls[0].ACTIONS_RUNTIME_TOKEN, undefined);
    assert.equal(calls[1].ACTIONS_RUNTIME_TOKEN, 'token');
    assert.equal(calls[1].SCCACHE_GHA_RW_MODE, mode === 'true' ? 'READ_WRITE' : 'READ_ONLY');
  }
  for (const env of [{}, inputs]) {
    const exports = [];
    await startCache({ addPath() {}, info() {}, exportVariable(...args) { exports.push(args); } },
      bin => { if (bin === 'python3') return '/tmp/bin/sccache'; throw Error('offline'); }, env);
    assert.deepEqual(exports, [['RUSTC_WRAPPER', '']]);
  }
});
