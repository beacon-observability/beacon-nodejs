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

import { diag } from '@opentelemetry/api';

import type {
  HttpProfilingExporterOptions,
  ProfileBatch,
  ProfileExporter,
} from './types';

const DEFAULT_TIMEOUT_MILLIS = 30_000;
const LEGACY_IDENTITY_TAGS = new Set([
  'service',
  'env',
  'version',
  'service_version',
  'deployment.environment',
]);

export class HttpProfilingExporter implements ProfileExporter {
  private readonly endpoint: string;
  private readonly timeoutMillis: number;
  private readonly headers: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  constructor(options: HttpProfilingExporterOptions) {
    this.endpoint = options.endpoint;
    this.timeoutMillis = options.timeoutMillis ?? DEFAULT_TIMEOUT_MILLIS;
    this.headers = options.headers ?? {};
    this.fetchImpl = options.fetch ?? globalThis.fetch;

    if (typeof this.fetchImpl !== 'function') {
      throw new Error('global fetch is not available');
    }
  }

  async export(batch: ProfileBatch): Promise<void> {
    const form = new FormData();

    for (const profile of batch.profiles) {
      form.append(
        profile.type,
        new Blob([new Uint8Array(profile.data)], {
          type: 'application/octet-stream',
        }),
        profile.filename
      );
    }

    form.append(
      'event',
      new Blob([JSON.stringify(this.serializeEvent(batch))], {
        type: 'application/json',
      }),
      'event.json'
    );

    const response = await this.fetchImpl(this.endpoint, {
      method: 'POST',
      body: form,
      headers: this.headers,
      signal: AbortSignal.timeout(this.timeoutMillis),
    });

    if (!response.ok) {
      const body = await safeReadBody(response);
      throw new Error(
        `profiling export failed: ${response.status} ${response.statusText}${body}`
      );
    }

    diag.debug(
      `Profiling export succeeded for ${batch.profiles.length} profile(s)`
    );
  }

  async shutdown(): Promise<void> {}

  private serializeEvent(batch: ProfileBatch) {
    return {
      version: '4',
      profiler: 'ddtrace',
      attachments: batch.profiles.map(profile => profile.filename),
      start: formatTimestamp(batch.startTime),
      end: formatTimestamp(batch.endTime),
      family: batch.family,
      format: batch.format,
      tags_profiler: joinTags(batch.tags),
    };
  }
}

async function safeReadBody(response: Response): Promise<string> {
  try {
    const text = await response.text();
    if (text === '') {
      return '';
    }
    return ` - ${text.slice(0, 300)}`;
  } catch {
    return '';
  }
}

function joinTags(tags: Record<string, string>): string {
  return Object.entries(tags)
    .filter(([key, value]) => value !== '' && !LEGACY_IDENTITY_TAGS.has(key))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(
      ([key, value]) =>
        `${key}:${value.replace(/[\r\n]/g, ' ').replace(/,/g, '_')}`
    )
    .join(',');
}

function formatTimestamp(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
