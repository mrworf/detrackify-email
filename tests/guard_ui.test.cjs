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

test('displayed host agrees with browser URL parsing', () => {
  for (const url of ['https://Example.org?order=1', 'https://mail.example.org:443/',
                     'https://[::1]/', 'https://bücher.example/']) {
    assert.equal(guard.extractDomainFromUrl(url), new URL(url).hostname);
  }
});

test('blocked destinations use the localized address explanation', () => {
  const message = {};
  const context = vm.createContext({document: {querySelector: () => message}});
  vm.runInContext(fs.readFileSync('templates/common.js', 'utf8'), context);
  context.showState = () => {};
  context.showBlocked('blocked-state', 'invalid_address', {invalid_address: 'Non-public address'});
  assert.equal(message.textContent, 'Non-public address');
});

test('service context is bound to the selected verified host and stays unsafe', () => {
  const data = {url: 'https://buy.stripe.com/', hash: 'a', domains_match: false,
    known_service: {name: 'Stripe', category: 'payment', hostname: 'buy.stripe.com'}};
  const copy = {categories: {payment: {description: 'Pay with {service}', question: 'Expected?'}}};
  assert.match(guard.serviceContext(data, '', false, copy).description, /Stripe/);
  assert.equal(guard.safeToContinue(data), false);
  assert.equal(guard.serviceContext(data, '', true, copy), null);
  assert.equal(guard.serviceContext(data, 'phishy', false, copy), null);
  for (const change of [{domains_match: true}, {warning: 'ssl_certificate:error'},
      {url: 'https://different.example'}, {block: 'blacklisted'}]) {
    assert.equal(guard.serviceContext({...data, ...change}, '', false, copy), null);
  }
});

test('connection warnings use localized causes and tolerate old cache entries', () => {
  const defs = {connection_error: {causes: {dns: 'Address not found', unknown: 'Unavailable'}}};
  const data = {warning: 'connection_error:Connection error'};
  assert.equal(guard.connectionMessage(data, defs), 'Unavailable');
  assert.equal(guard.connectionMessage({...data, connection_reason: 'dns'}, defs), 'Address not found');
  assert.equal(guard.connectionMessage({...data, connection_reason: 'constructor'}, defs), 'Unavailable');
  assert.equal(guard.connectionMessage({warning: 'ssl_certificate:error'}, defs), null);
});
