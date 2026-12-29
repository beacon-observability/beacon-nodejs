/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

const assert = require('node:assert/strict');
const { AsyncLocalStorage } = require('node:async_hooks');
const { configuration, comment, annotate } = require('../src/dbm/sql');
const { mappings } = require('../src/db-service-mapping');
const { operation } = require('../src/dbm/operation');
const vectors = require('../../../beacon/dbm/trace-dbm-context-propagation.json');
const asyncCases = require('../../../beacon/dbm/trace-dbm-context-propagation-async.json');
const { context, trace, ROOT_CONTEXT } = require('@opentelemetry/api');

describe('Beacon DBM', () => {
  const storage = new AsyncLocalStorage();
  before(() => {
    assert(
      context.setGlobalContextManager({
        active: () => storage.getStore() || ROOT_CONTEXT,
        with: (active, fn, receiver, ...args) =>
          storage.run(active, () => fn.apply(receiver, args)),
        disable: () => storage.disable(),
      })
    );
  });
  after(() => context.disable());
  it('trims ASCII whitespace and retains the complete W3C trace flags byte', () => {
    const traceId = 'a'.repeat(32);
    const spanId = 'b'.repeat(16);
    for (const flags of ['00', '01', '02', '03', '0a', 'ff']) {
      const parent = ['00', traceId, spanId, flags].join('-');
      const block =
        "/*db.system.name='postgresql',traceparent='" + parent + "'*/";
      const fields = { 'db.system.name': 'postgresql' };
      assert.equal(comment(fields, ' \n' + parent + '\t\r'), block);
      const op = operation({ propagation_mode: 'full' }, fields, {
        spanContext: () => ({
          traceId,
          spanId,
          traceFlags: parseInt(flags, 16),
        }),
      });
      assert.equal(op.sql('SELECT 1'), block + ' SELECT 1');
    }
    for (const flags of ['0', '03f', 'xx', '0A']) {
      assert.equal(comment({}, ['00', traceId, spanId, flags].join('-')), '');
    }
  });
  it('recognizes only unquoted outer PostgreSQL hint blocks', () => {
    const op = operation(
      { propagation_mode: 'service' },
      { 'db.system.name': 'postgresql' }
    );
    const block = "/*db.system.name='postgresql'*/";
    for (const text of [
      "SELECT '/*+' -- tail",
      "SELECT E'it\\'s /*+'",
      'SELECT "/*+"',
      'SELECT $$/*+$$',
      'SELECT $é$/*+$é$',
      'SELECT 1 -- /*+ ignored */',
      'SELECT 1 /* ignored /*+ nested */ */',
    ]) {
      assert.equal(op.sql(text), block + ' ' + text);
    }
    const hint = "SELECT '/*+' /*+ actual */";
    assert.equal(op.sql(hint + ';'), hint + ' ' + block + ';');
    assert.equal(op.sql(hint + ' -- tail'), hint + ' -- tail');
  });
  it('never reuses an ambient no-op parent and restores the callback context', () => {
    const sc = {
      traceId: '1'.repeat(32),
      spanId: '2'.repeat(16),
      traceFlags: 1,
    };
    const parent = trace.setSpanContext(ROOT_CONTEXT, sc);
    let ends = 0;
    const op = context.with(parent, () =>
      operation(
        { propagation_mode: 'full' },
        { 'db.system.name': 'mysql' },
        {
          spanContext: () => sc,
          end() {
            ends++;
            throw new Error('processor failure');
          },
        }
      )
    );
    assert.equal(op.sql('SELECT 1'), "/*db.system.name='mysql'*/ SELECT 1");
    const failure = new Error('callback failure');
    const callback = op.callback(() => {
      assert.equal(context.active(), parent);
      throw failure;
    });
    assert.throws(
      () => callback(),
      error => error === failure
    );
    assert.equal(context.active(), ROOT_CONTEXT);
    assert.equal(op.sql('SELECT 1'), 'SELECT 1');
    assert.equal(ends, 1);
  });
  for (const system of ['postgresql', 'mysql', 'mariadb']) {
    for (const prefix of ['SELECT 1', 'CALL demo()']) {
      for (const marker of system === 'postgresql' ? ['--'] : ['--', '#']) {
        it(
          system +
            ' ' +
            prefix +
            ' ignores semicolons inside ' +
            marker +
            ' comments',
          () => {
            const config = {
              propagation_mode: 'service',
              always_append_sql_comment: prefix.startsWith('SELECT'),
            };
            const op = {
              attributes: { 'db.system.name': system },
              supported: true,
              statement_type: 'direct',
            };
            const sql = prefix + ' ' + marker + ' note;';
            const block = "/*db.system.name='" + system + "'*/";
            for (const ending of ['\n', '\r\n', '\n \t', '\r', '']) {
              const closed =
                ending.includes('\n') ||
                (system === 'postgresql' && ending === '\r');
              assert.equal(
                annotate(sql + ending, config, op),
                sql + ending + (closed ? block : '')
              );
            }
            assert.equal(
              annotate(sql + '\n;', config, op),
              sql + '\n' + block + ';'
            );
          }
        );
      }
    }
  }
  for (const test of vectors.config_cases)
    it(test.name, () => {
      const messages = [];
      const settings = configuration(test.env, test.properties, m =>
        messages.push(m)
      );
      assert.deepEqual(
        { ...settings, warn_once: messages.length === 1 },
        test.expected
      );
      assert.equal(messages.length, Number(test.expected.warn_once));
    });
  for (const test of vectors.format_cases)
    it(test.name, () => {
      assert.equal(
        comment(test.attributes, test.traceparent),
        test.expected_comment
      );
    });
  for (const test of vectors.sql_cases)
    it(test.name, () => {
      assert.equal(
        annotate(test.sql, test.config, test.context),
        test.expected_sql
      );
    });
  it('rejects zero identifiers, filters attributes and never echoes malformed settings', () => {
    const warnings = [];
    configuration({ BEACON_DBM_PROPAGATION_MODE: 'sensitive' }, {}, m =>
      warnings.push(m)
    );
    const aliases = mappings(
      'postgres=Orders,postgresql=Other,mysql=Sales,malformed=sensitive=value',
      m => warnings.push(m)
    );
    assert.equal(aliases.get('postgresql'), undefined);
    assert.equal(aliases.get('mysql'), 'Sales');
    assert.equal(warnings.length, 2);
    assert(!warnings.join('').includes('sensitive'));
    assert.equal(
      comment(
        { 'db.query.parameter.0': 'sensitive', traceparent: 'untrusted' },
        '00-' + '0'.repeat(32) + '-0123456789abcdef-01'
      ),
      ''
    );
  });
  it('fails open on formatting errors and does not retry synchronous failures', () => {
    const op = operation(
      { propagation_mode: 'full' },
      { 'db.system.name': 'mysql', 'service.name': '\ud800' }
    );
    assert.equal(op.sql('select 1'), 'select 1');
    let calls = 0;
    const error = new Error();
    assert.throws(
      () =>
        op.submit(() => {
          calls++;
          throw error;
        }),
      e => e === error
    );
    assert.equal(calls, 1);
  });

  for (const test of asyncCases.scenarios)
    it(test.name, async () => {
      const ends = [];
      const controls = new Map();
      const parent = trace.setSpanContext(ROOT_CONTEXT, {
        traceId: '1'.repeat(32),
        spanId: '2'.repeat(16),
        traceFlags: 1,
      });
      const signals = [...test.signals];
      async function deliver() {
        const [id, signal] = signals.shift();
        await controls.get(id)(signal);
      }
      await context.with(parent, async () => {
        assert.equal(context.active(), parent);
        for (const input of test.operations) {
          if (input.boundary === 'reuse') await deliver();
          let terminal;
          const span = input.client
            ? {
                spanContext() {
                  const [, traceId, spanId, flags] = input.client.split('-');
                  return { traceId, spanId, traceFlags: parseInt(flags, 16) };
                },
                setStatus() {},
                end() {
                  ends.push([input.id, terminal]);
                },
              }
            : undefined;
          const op = operation(
            { propagation_mode: test.mode, always_append_sql_comment: false },
            { 'db.system.name': test.system },
            span
          );
          const sql =
            input.boundary === 'reuse'
              ? null
              : op.sql(
                  asyncCases.sql,
                  input.boundary === 'prepare',
                  input.boundary !== 'unsafe'
                );
          assert.equal(sql, input.expected_sql);
          const failure = new Error(input.id);
          const receiver = {};
          const result = {};
          if (input.api === 'promise') {
            let resolve, reject;
            const promise = op.submit(
              () =>
                new Promise((yes, no) => {
                  resolve = yes;
                  reject = no;
                })
            );
            controls.set(input.id, async signal => {
              terminal = signal;
              if (signal === 'reject') {
                reject(failure);
                await assert.rejects(promise, e => e === failure);
              } else {
                resolve(result);
                assert.equal(await promise, result);
              }
            });
          } else {
            let calls = 0;
            const callback = op.callback(function (err, value) {
              assert.equal(this, receiver);
              assert.equal(value, result);
              assert.equal(err, terminal === 'success' ? null : failure);
              calls++;
            });
            controls.set(input.id, signal => {
              terminal = signal;
              if (signal === 'throw')
                assert.throws(
                  () =>
                    op.submit(() => {
                      throw failure;
                    }),
                  e => e === failure
                );
              else if (signal === 'cancel') op.finish(failure);
              else {
                callback.call(
                  receiver,
                  signal === 'success' ? null : failure,
                  result
                );
                assert.equal(calls, 1);
              }
            });
          }
        }
        while (signals.length) await deliver();
      });
      assert.deepEqual(ends, test.expected_ends);
    });
});
