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
