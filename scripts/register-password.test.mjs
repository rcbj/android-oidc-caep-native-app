// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { writeGeneratedPassword } from './register-iya-sts-client.mjs';

test('a generated password is written mode 0600 and the script does not print it', () => {
  const dir = mkdtempSync(join(tmpdir(), 'android-pw-'));
  try {
    const target = writeGeneratedPassword(dir, 'caep-demo-user', 's3cret-value');
    assert.equal(target, join(dir, 'caep-demo-user.password'));
    assert.equal(statSync(target).mode & 0o777, 0o600);
    assert.equal(readFileSync(target, 'utf8'), 's3cret-value\n');
    const source = readFileSync(new URL('./register-iya-sts-client.mjs', import.meta.url), 'utf8');
    assert.equal(source.includes('shown once'), false);
    for (const line of source.split('\n')) {
      if (!line.includes('console.')) continue;
      assert.equal(line.includes('body.password'), false, line);
      assert.equal(line.includes('.password}'), false, line);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a username that is not a file name is refused', () => {
  const dir = mkdtempSync(join(tmpdir(), 'android-pw-'));
  try {
    for (const username of ['', '.', '..', 'a/b', 'a\\b']) {
      assert.throws(() => writeGeneratedPassword(dir, username, 'x'), /not a file name/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
