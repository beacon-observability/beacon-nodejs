/*
 * Copyright The OpenTelemetry Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

const assert = require('node:assert/strict');

const { HttpProfilingExporter } = require('../src/exporter');

describe('HttpProfilingExporter', () => {
  it('sends multipart requests using the compatible ddtrace Node.js layout', async () => {
    let captured;
    const exporter = new HttpProfilingExporter({
      endpoint: 'http://127.0.0.1:8081/profiles',
      fetch: async (url, init) => {
        captured = { url, init };
        return new Response('', { status: 200 });
      },
    });

    await exporter.export({
      startTime: new Date('2026-04-13T07:40:02.123Z'),
      endTime: new Date('2026-04-13T07:40:04.456Z'),
      family: 'nodejs',
      format: 'pprof',
      tags: {
        'service.name': 'svc-js',
        service: 'old-service',
        'deployment.environment.name': 'dev,west',
        env: 'old-environment',
        'service.version': '1.2.3',
        version: 'old-version',
        runtime: 'Node.js',
      },
      profiles: [
        {
          type: 'wall',
          filename: 'wall.pprof',
          data: Buffer.from([1, 2, 3]),
        },
        {
          type: 'space',
          filename: 'space.pprof',
          data: Buffer.from([4, 5, 6]),
        },
      ],
    });

    assert.equal(captured.url, 'http://127.0.0.1:8081/profiles');
    assert.equal(captured.init.method, 'POST');

    const req = new Request(captured.url, captured.init);
    const form = await req.formData();

    assert.equal(form.get('wall').name, 'wall.pprof');
    assert.equal(form.get('space').name, 'space.pprof');
    assert.deepEqual(
      Buffer.from(await form.get('wall').arrayBuffer()),
      Buffer.from([1, 2, 3])
    );
    assert.deepEqual(
      Buffer.from(await form.get('space').arrayBuffer()),
      Buffer.from([4, 5, 6])
    );

    const event = JSON.parse(await form.get('event').text());
    assert.deepEqual(event, {
      version: '4',
      profiler: 'ddtrace',
      attachments: ['wall.pprof', 'space.pprof'],
      start: '2026-04-13T07:40:02Z',
      end: '2026-04-13T07:40:04Z',
      family: 'nodejs',
      format: 'pprof',
      tags_profiler:
        'deployment.environment.name:dev_west,runtime:Node.js,service.name:svc-js,service.version:1.2.3',
    });
  });

  for (const tags of [
    {},
    {
      'service.name': '',
      'deployment.environment.name': '',
      'service.version': '',
    },
    {
      service: 'legacy',
      env: 'legacy',
      version: 'legacy',
      service_version: 'legacy',
      'deployment.environment': 'legacy',
    },
  ]) {
    it(`omits unset or legacy identity from ${JSON.stringify(tags)}`, async () => {
      let event;
      const endpoint = 'http://127.0.0.1:8081/profiles';
      const exporter = new HttpProfilingExporter({
        endpoint,
        fetch: async (url, init) => {
          const form = await new Request(url, init).formData();
          event = JSON.parse(await form.get('event').text());
          return new Response('', { status: 200 });
        },
      });

      await exporter.export({
        startTime: new Date(0),
        endTime: new Date(1000),
        family: 'nodejs',
        format: 'pprof',
        tags,
        profiles: [],
      });

      assert.equal(event.version, '4');
      assert.equal(event.tags_profiler, '');
    });
  }

  it('throws for non-2xx responses', async () => {
    const exporter = new HttpProfilingExporter({
      endpoint: 'http://127.0.0.1:8081/profiles',
      fetch: async () => new Response('bad request', { status: 400 }),
    });

    await assert.rejects(
      exporter.export({
        startTime: new Date('2026-04-13T07:40:02.123Z'),
        endTime: new Date('2026-04-13T07:40:04.456Z'),
        family: 'nodejs',
        format: 'pprof',
        tags: {},
        profiles: [
          {
            type: 'wall',
            filename: 'wall.pprof',
            data: Buffer.from([1]),
          },
        ],
      }),
      /profiling export failed: 400/
    );
  });
});
