const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const guard = vm.createContext({URL});
vm.runInContext(fs.readFileSync('templates/common.js', 'utf8'), guard);

test('only warning-free matches can continue immediately', () => {
  const match = {domains_match: true};
  assert.equal(guard.safeToContinue(match), true);
  assert.equal(guard.safeToContinue(match, 'phishy'), false);
  assert.equal(guard.safeToContinue({...match, block: 'blacklisted'}), false);
  assert.equal(guard.safeToContinue({domains_match: false}), false);
  for (const warning of ['ssl_certificate:error', 'connection_error:error', 'unknown']) {
    assert.equal(guard.safeToContinue({...match, warning}), false);
  }
});

test('the original destination never inherits the resolved verdict', () => {
  const result = {url: 'https://final.example', hash: 'final', domains_match: true,
    original_url: 'https://original.example', original_hash: 'original'};
  const selected = guard.selectedTarget(result, '', true);
  assert.equal(selected.url, result.original_url);
  assert.equal(selected.hash, 'original');
  assert.equal(selected.safe, false);
  const restored = guard.selectedTarget(result, '', false);
  assert.equal(restored.url, result.url);
  assert.equal(restored.hash, 'final');
  assert.equal(restored.safe, true);
});
