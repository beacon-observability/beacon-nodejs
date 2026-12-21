/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

// Run only against disposable databases. No application telemetry imports.
const assert = require('node:assert/strict');
const pg = require('pg');
const mysql = require('mysql2');
const common = { host: '127.0.0.1', password: process.env.DBM_PASSWORD };
const wire = [];
const mode = process.env.BEACON_DBM_PROPAGATION_MODE;
const disabled = !mode || mode === 'disabled';
function check(sql, system, prepared = false) {
  const matches = sql.match(/\/\*db\.[^*]*\*\//g) || [];
  assert.equal(matches.length, disabled ? 0 : 1, sql);
  if (disabled) return;
  const block = matches[0];
  assert(block.includes("db.system.name='" + system + "'"), sql);
  assert(block.includes("service.name='orders'"), sql);
  assert(block.includes("db.system.alias='orders-" + system + "'"), sql);
  assert(block.includes("service.version='1.0'"), sql);
  assert(block.includes("deployment.environment.name='local'"), sql);
  if (process.env.BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT === 'true')
    assert(sql.endsWith(block), sql);
  else assert(sql.startsWith(block), sql);
  assert(!block.includes('bound-value'), sql);
  const dynamic =
    mode === 'full' && !prepared && process.env.OTEL_SDK_DISABLED !== 'true';
  assert.equal(block.includes("traceparent='"), dynamic, sql);
  if (dynamic) {
    const parent = block.match(
      /traceparent='00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})'/
    );
    assert(parent, sql);
    assert.equal(
      parseInt(parent[3], 16) & 1,
      process.env.OTEL_TRACES_SAMPLER === 'always_off' ? 0 : 1
    );
    wire.push(parent.slice(1, 3).join('-'));
  }
}
async function postgres() {
  const pool = new pg.Pool({
    ...common,
    user: 'postgres',
    port: Number(process.env.DBM_PG_PORT),
    max: 1,
  });
  const client = await pool.connect();
  const system = 'postgresql';
  const query = 'SELECT current_query() AS sql';
  check((await client.query(query + ", '/*+' AS literal")).rows[0].sql, system);
  const existing = "/*traceparent='from-upstream'*/ " + query;
  assert.equal((await client.query(existing)).rows[0].sql, existing);
  const a = new Promise((resolve, reject) => {
    const returned = client.query(
      query + ' /* pg_callback */',
      function (error, result) {
        if (error) return reject(error);
        assert.equal(arguments.length, 2);
        resolve(result.rows[0].sql);
      }
    );
    assert.equal(returned, undefined);
  });
  const b = client.query(query + ' /* pg_promise */');
  check(await a, system);
  check((await b).rows[0].sql, system);
  const input = Object.freeze({
    name: 'dbm_test',
    text: query + ', $1::text AS value',
    values: Object.freeze(['bound-value']),
  });
  for (let i = 0; i < 2; i++) {
    const result = await client.query(input);
    assert.equal(result.rows[0].value, 'bound-value');
    check(result.rows[0].sql, system, true);
  }
  assert(!input.text.includes('traceparent'));
  assert.equal(client.connection.parsedStatements.dbm_test, input.text);
  const unnamed = await client.query(query + ', $1::int AS n', [7]);
  assert.equal(unnamed.rows[0].n, 7);
  check(unnamed.rows[0].sql, system, true);
  await assert.rejects(client.query('SELECT missing_dbm_column'), {
    code: '42703',
  });
  await client.query("SET statement_timeout = '50ms'");
  await assert.rejects(client.query('SELECT pg_sleep(3)'), { code: '57014' });
  await client.query('SET statement_timeout = 0');
  client.release();
  check((await pool.query(query + ' /* pg_pool */')).rows[0].sql, system);
  await pool.end();
}
async function mysqlTest(port, system) {
  const cfg = {
    ...common,
    port: Number(port),
    user: 'root',
    database: 'dbm',
    connectionLimit: 1,
  };
  const pool = mysql.createPool(cfg);
  const promise = pool.promise();
  const db = await promise.getConnection();
  const cb = db.connection;
  const input = Object.freeze({
    sql: 'SELECT ? AS value /* mysql_callback */',
  });
  const params = Object.freeze(['bound-value']);
  const a = new Promise((resolve, reject) => {
    const command = cb.query(input, params, function (err, rows, fields) {
      if (err) return reject(err);
      assert.equal(arguments.length, 3);
      assert.equal(rows[0].value, params[0]);
      assert.equal(fields[0].name, 'value');
      resolve();
    });
    assert(!command.sql.includes('traceparent'));
  });
  const b = db.query('SELECT 42 /* mysql_promise */');
  await Promise.all([a, b]);
  await db.query("SELECT 10 /*service.name='from-upstream'*/");
  const sql = 'SELECT ? AS value /* mysql_prepare */';
  for (let i = 0; i < 2; i++) {
    const [rows] = await db.execute(sql, [i]);
    assert.equal(rows[0].value, i);
  }
  if (!disabled) {
    assert.equal(cb._statements.size, 1);
    assert.equal(cb._statements.values().next().value.query, sql);
    assert.throws(() => cb.execute(sql, [undefined], () => {}), TypeError);
  }
  const handle = await db.prepare('SELECT ? AS value /* mysql_handle */');
  assert.equal((await handle.execute([7]))[0][0].value, 7);
  await handle.close();
  await assert.rejects(db.query('SELECT missing_dbm_column'), {
    code: 'ER_BAD_FIELD_ERROR',
  });
  const killer = await mysql.createConnection(cfg).promise();
  const sleep = assert.rejects(
    db.query('SELECT 1 WHERE SLEEP(5)=0 /* dbm_cancel */'),
    { code: 'ER_QUERY_INTERRUPTED' }
  );
  await new Promise(resolve => setTimeout(resolve, 100));
  await killer.query('KILL QUERY ' + cb.threadId);
  await sleep;
  await killer.end();
  db.release();
  await promise.query('SELECT 1 /* mysql_pool */');
  const [logs] = await promise.query(
    "SELECT command_type, argument FROM mysql.general_log WHERE thread_id=connection_id() AND command_type IN ('Query','Prepare') ORDER BY event_time DESC LIMIT 25"
  );
  assert(
    logs.some(
      row =>
        row.argument.toString() === "SELECT 10 /*service.name='from-upstream'*/"
    )
  );
  for (const name of [
    'mysql_callback',
    'mysql_promise',
    'mysql_pool',
    'mysql_prepare',
    'mysql_handle',
  ]) {
    const entries = logs.filter(row => row.argument.toString().includes(name));
    assert.equal(
      new Set(entries.map(e => e.argument.toString())).size,
      1,
      name
    );
    check(
      entries[0].argument.toString(),
      system,
      entries[0].command_type === 'Prepare'
    );
  }
  await promise.end();
}
(async () => {
  await postgres();
  await mysqlTest(process.env.DBM_MYSQL_PORT, 'mysql');
  await mysqlTest(process.env.DBM_MARIA_PORT, 'mariadb');
  assert.equal(new Set(wire).size, wire.length);
  console.log(JSON.stringify(wire));
})().catch(error => {
  console.error(error);
  process.exit(1);
});
