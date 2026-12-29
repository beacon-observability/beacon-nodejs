/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

import { NodeSDK } from '@opentelemetry/sdk-node';
import type { NodeSDKConfiguration } from '@opentelemetry/sdk-node';
import { diag, DiagConsoleLogger, metrics } from '@opentelemetry/api';
import {
  getBooleanFromEnv,
  getStringFromEnv,
  diagLogLevelFromString,
} from '@opentelemetry/core';
// The inherited workspace may not have been compiled in a Beacon-only build.
// Resolve its public entry at runtime, as the published zero-code package does.
const {
  getNodeAutoInstrumentations,
  getResourceDetectors: getResourceDetectorsFromEnv,
} = require('@opentelemetry/auto-instrumentations-node') as {
  getNodeAutoInstrumentations(): NodeSDKConfiguration['instrumentations'];
  getResourceDetectors(): NodeSDKConfiguration['resourceDetectors'];
};

import { startProfilingFromEnv } from './profiling';
import {
  shutdownSecurity,
  publishSecurityResource,
  setSecurityShutdown,
} from './lifecycle';
import { defaultResource, detectResources } from '@opentelemetry/resources';
import { mappings } from './db-service-mapping';
import { DbComponentAliasSpanProcessor } from './db-alias-processor';
import { configuration } from './dbm/sql';
import { DbmInstrumentation } from './dbm/drivers';

const logLevel = getStringFromEnv('OTEL_LOG_LEVEL');
if (logLevel !== undefined)
  diag.setLogger(new DiagConsoleLogger(), {
    logLevel: diagLogLevelFromString(logLevel),
  });
const instrumentations = getNodeAutoInstrumentations();
const resourceDetectors = getResourceDetectorsFromEnv();
if (logLevel !== undefined) diag.disable();
// Beacon owns this SDK so shutdown of its additional producers can be ordered
// before the shared SDK closes. The upstream register has independent
// signal/beforeExit handlers and cannot provide that ordering.
// Detect once and supply the same public Resource to all SDK producers.
const resource = defaultResource().merge(
  detectResources({ detectors: resourceDetectors })
);
const aliases = mappings(process.env.BEACON_SERVICE_MAPPING);
const dbm = configuration(process.env);
if (dbm.propagation_mode !== 'disabled' && instrumentations) {
  const drivers = new Set(
    instrumentations
      .flat()
      .map(i =>
        i.instrumentationName.replace('@opentelemetry/instrumentation-', '')
      )
  );
  const identity = resource.attributes;
  instrumentations.push(
    new DbmInstrumentation(
      dbm,
      {
        'service.name': identity['service.name'],
        'service.version': identity['service.version'],
        'deployment.environment.name': identity['deployment.environment.name'],
        'deployment.environment': identity['deployment.environment'],
      },
      drivers,
      aliases
    )
  );
}
let processors: NodeSDKConfiguration['spanProcessors'];
const sdk = new NodeSDK({
  // NodeSDK 0.222.0 reads this twice during start(), after meter setup.
  // Reuse its own exporter factory, including the empty list for "none".
  get spanProcessors() {
    if (!aliases.size) return undefined;
    if (!processors) {
      try {
        const { getSpanProcessorsFromEnv } =
          require('@opentelemetry/sdk-node/build/src/utils') as typeof import('@opentelemetry/sdk-node/build/src/utils');
        processors = getSpanProcessorsFromEnv(
          getBooleanFromEnv('OTEL_NODE_EXPERIMENTAL_SDK_METRICS')
            ? metrics.getMeterProvider()
            : undefined
        );
      } catch {
        // A future SDK may move this internal helper. Let NodeSDK select its
        // default processors rather than losing all trace export.
        diag.warn('Database aliases unavailable with this SDK');
        return undefined;
      }
      if (processors.length)
        processors.unshift(new DbComponentAliasSpanProcessor(aliases));
    }
    return processors;
  },
  instrumentations,
  resource,
  autoDetectResources: false,
});
publishSecurityResource(resource);
// CJS preload can synchronously load this ESM plugin on its supported runtimes.
const [major, minor, patch] = process.versions.node.split('.').map(Number);
const securityRuntime =
  (major === 22 && (minor > 22 || (minor === 22 && patch >= 3))) ||
  (major === 24 && (minor > 11 || (minor === 11 && patch >= 1)));
if (
  securityRuntime &&
  ['true', '1', 'yes', 'on'].includes(
    (process.env.BEACON_SECURITY_ENABLED || '').toLowerCase()
  )
) {
  const security = require('@beacon-observability/security-nodejs');
  new security.SecurityInstrumentation({ resource });
  security.setSecurityResource(resource);
  setSecurityShutdown(() => security.shutdown());
}
try {
  sdk.start();
  diag.info('OpenTelemetry automatic instrumentation started successfully');
} catch (error) {
  diag.error('Unable to start Beacon Node.js tracing', error);
}

const profiler = startProfilingFromEnv();
let shutdownPromise: Promise<void> | undefined;

function shutdown(): Promise<void> {
  shutdownPromise ??= (async () => {
    try {
      await shutdownSecurity();
    } catch (error) {
      diag.error('Unable to stop Beacon Security', error);
    }
    try {
      await profiler?.shutdown();
    } catch (error) {
      diag.error('Unable to stop Beacon Node.js profiling', error);
    }
    await sdk
      .shutdown()
      .catch(error => diag.error('Unable to stop Beacon Node.js SDK', error));
  })();
  return shutdownPromise;
}

for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.once(signal, () => {
    // The once listener has already been removed. Application listeners own
    // their exit policy; only restore the default when Beacon was sole owner.
    const applicationOwnsSignal = process.listenerCount(signal) > 0;
    // Allow application-owned graceful draining to finish before shutting down
    // telemetry. Normal event-loop completion then uses the same ordered path.
    if (applicationOwnsSignal) return;
    let timer: NodeJS.Timeout;
    const deadline = new Promise<void>(resolve => {
      timer = setTimeout(resolve, 2500);
    });
    void Promise.race([shutdown(), deadline]).finally(() => {
      clearTimeout(timer);
      if (process.listenerCount(signal) === 0)
        process.kill(process.pid, signal);
    });
  });
}
process.once('beforeExit', () => {
  void shutdown();
});
