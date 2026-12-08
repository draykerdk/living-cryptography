'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { markdown } = require('../experiment');

test('document: section 7 of docs/upow.md is the output of experiment.js', () => {
  const doc = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'docs', 'upow.md'), 'utf8');
  const start = '<!-- experiment:start -->\n';
  const end = '\n<!-- experiment:end -->';
  const a = doc.indexOf(start);
  const b = doc.indexOf(end);
  assert.ok(a >= 0 && b > a, 'markers present');
  assert.equal(doc.slice(a + start.length, b), markdown());
});
