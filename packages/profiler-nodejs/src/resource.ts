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

import * as os from 'os';
import { randomUUID } from 'crypto';

import {
  ATTR_SERVICE_NAME,
  ATTR_SERVICE_VERSION,
  SEMRESATTRS_HOST_NAME,
} from '@opentelemetry/semantic-conventions';

import type { NodeProfilingOptions } from './types';

const DEPLOYMENT_ENVIRONMENT_NAME = 'deployment.environment.name';
const PROFILER_VERSION = '4.1.1';
const RUNTIME_ID = randomUUID().replace(/-/g, '');

export function buildProfilerTags(
  options: Pick<
    NodeProfilingOptions,
    | 'resource'
    | 'tags'
    | 'serviceName'
    | 'serviceVersion'
    | 'deploymentEnvironment'
    | 'hostName'
  >
): Record<string, string> {
  const resourceAttributes = options.resource?.attributes ?? {};
  const environmentAttributes: Record<string, string> = {};
  for (const item of (process.env.OTEL_RESOURCE_ATTRIBUTES ?? '').split(',')) {
    const index = item.indexOf('=');
    if (index < 1) continue;
    try {
      environmentAttributes[decodeURIComponent(item.slice(0, index).trim())] =
        decodeURIComponent(item.slice(index + 1).trim());
    } catch {
      /* Ignore malformed environment attributes as the SDK does. */
    }
  }
  const tags: Record<string, string> = {
    language: 'nodejs',
    runtime: 'Node.js',
    runtime_version: process.version,
    process_id: String(process.pid),
    'runtime-id': RUNTIME_ID,
    profiler_version: PROFILER_VERSION,
    host:
      firstNonEmpty(
        options.hostName,
        attributeString(resourceAttributes[SEMRESATTRS_HOST_NAME]),
        environmentAttributes[SEMRESATTRS_HOST_NAME],
        os.hostname()
      ) ?? os.hostname(),
  };

  const service = firstNonEmpty(
    options.serviceName,
    attributeString(resourceAttributes[ATTR_SERVICE_NAME]),
    process.env.OTEL_SERVICE_NAME,
    environmentAttributes[ATTR_SERVICE_NAME]
  );
  if (service !== undefined) {
    tags[ATTR_SERVICE_NAME] = service;
  }

  const version = firstNonEmpty(
    options.serviceVersion,
    attributeString(resourceAttributes[ATTR_SERVICE_VERSION]),
    environmentAttributes[ATTR_SERVICE_VERSION]
  );
  if (version !== undefined) {
    tags[ATTR_SERVICE_VERSION] = version;
  }

  const env = firstNonEmpty(
    options.deploymentEnvironment,
    attributeString(resourceAttributes[DEPLOYMENT_ENVIRONMENT_NAME]),
    environmentAttributes[DEPLOYMENT_ENVIRONMENT_NAME]
  );
  if (env !== undefined) {
    tags[DEPLOYMENT_ENVIRONMENT_NAME] = env;
  }

  for (const [key, value] of Object.entries(options.tags ?? {})) {
    tags[key] = String(value);
  }

  return tags;
}

function attributeString(value: unknown): string | undefined {
  if (typeof value === 'string' && value !== '') {
    return value;
  }
  return undefined;
}

function firstNonEmpty(
  ...values: Array<string | undefined>
): string | undefined {
  for (const value of values) {
    if (value !== undefined && value !== '') {
      return value;
    }
  }
  return undefined;
}
