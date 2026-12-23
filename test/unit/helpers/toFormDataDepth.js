'use strict';

var assert = require('assert');
var FormData = require('form-data');
var toFormData = require('../../../lib/helpers/toFormData');
var AxiosError = require('../../../lib/core/AxiosError');

function buildDeep(depth) {
  var head = {};
  var cur = head;

  for (var i = 0; i < depth; i++) {
    cur.x = {};
    cur = cur.x;
  }

  return head;
}

describe('helpers::toFormData depth limit', function () {
  it('should throw ERR_FORM_DATA_DEPTH_EXCEEDED for deeply nested payloads', function () {
    assert.throws(
      function () {
        toFormData(buildDeep(10000), new FormData());
      },
      function (err) {
        return err && err.code === AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED;
      }
    );
  });

  it('should depth-check objects stringified by the meta token', function () {
    assert.throws(
      function () {
        toFormData({ 'evil{}': buildDeep(10000) }, new FormData());
      },
      function (err) {
        return err && err.code === AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED;
      }
    );
  });

  it('should depth-check meta token values against a custom maxDepth', function () {
    assert.throws(
      function () {
        toFormData({ 'evil{}': buildDeep(10) }, new FormData(), { maxDepth: 5 });
      },
      function (err) {
        return err && err.code === AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED;
      }
    );
  });

  it('should still stringify shallow meta token values', function () {
    var entries = [];
    var form = {
      append: function append(key, value) {
        entries.push([key, value]);
      }
    };

    toFormData({ 'payload{}': { a: 1 } }, form);

    assert.strictEqual(entries.length, 1);
    assert.strictEqual(entries[0][0], 'payload{}');
    assert.strictEqual(entries[0][1], JSON.stringify({ a: 1 }));
  });

  it('should accept meta token objects under the depth cap', function () {
    var form = toFormData({ 'ok{}': buildDeep(50) }, new FormData());
    assert.ok(form instanceof FormData);
  });

  it('should accept payloads well under the depth cap', function () {
    var payload = { leaf: 1 };
    for (var i = 0; i < 50; i++) {
      payload = { a: payload };
    }
    var form = toFormData(payload, new FormData());
    assert.ok(form instanceof FormData);
  });
});
