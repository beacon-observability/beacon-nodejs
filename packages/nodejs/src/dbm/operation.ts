/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

import {
  context,
  trace,
  Span,
  SpanStatusCode,
  Attributes,
  isSpanContextValid,
} from '@opentelemetry/api';
import { annotate, Config } from './sql';

// Only the CLIENT span created for this call may supply a traceparent.
// Never fall back to the active span, including when the SDK is disabled.
export function operation(config: Config, attributes: Attributes, span?: Span) {
  const caller = context.active();
  let ended = false;
  let cleanup: ((error?: unknown) => void) | undefined;
  let parent: string | undefined;
  try {
    const sc = span?.spanContext();
    const ambient = trace.getSpanContext(caller);
    // The API's no-op tracer can return the incoming parent unchanged.
    if (
      sc &&
      isSpanContextValid(sc) &&
      Number.isInteger(sc.traceFlags) &&
      sc.traceFlags >= 0 &&
      sc.traceFlags <= 0xff &&
      (sc.traceId !== ambient?.traceId || sc.spanId !== ambient.spanId)
    )
      parent =
        '00-' +
        sc.traceId +
        '-' +
        sc.spanId +
        '-' +
        sc.traceFlags.toString(16).padStart(2, '0');
  } catch {
    /* No usable span context. */
  }
  function finish(error?: unknown) {
    if (ended) return;
    ended = true;
    try {
      cleanup?.(error);
      if (error) span?.setStatus({ code: SpanStatusCode.ERROR });
    } catch {
      // A telemetry failure must not replace the driver's result or error.
    }
    try {
      span?.end();
    } catch {
      // A throwing span processor must not prevent callback delivery.
    } finally {
      span = undefined;
      cleanup = undefined;
      parent = undefined;
    }
  }
  function callback(fn: Function) {
    return function (this: unknown, ...args: unknown[]) {
      finish(args[0]);
      return context.with(caller, () => fn.apply(this, args));
    };
  }
  function submit(send: () => any) {
    try {
      const result = send();
      if (result instanceof Promise) {
        return result.then(
          value => {
            finish();
            return value;
          },
          error => {
            finish(error);
            throw error;
          }
        );
      }
      return result;
    } catch (error) {
      finish(error);
      throw error;
    }
  }
  function sql(text: string, prepared = false, supported = true) {
    if (ended) return text;
    try {
      return annotate(text, config, {
        attributes,
        supported,
        span_kind: span ? 'CLIENT' : null,
        statement_type: prepared ? 'prepared' : 'direct',
        traceparent: parent,
      });
    } catch {
      return text;
    }
  }
  return {
    callback,
    finish,
    submit,
    sql,
    onFinish(fn: (error?: unknown) => void) {
      cleanup = fn;
    },
  };
}
