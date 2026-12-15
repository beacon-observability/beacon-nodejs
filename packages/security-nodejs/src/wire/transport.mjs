import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { gzipSync, gunzipSync } from 'node:zlib';
import grpc from '@grpc/grpc-js';
import { VERSION } from '../config.mjs';
import { encode, decode } from './codec.mjs';
import { partialSuccess } from './model.mjs';

export class TransportError extends Error {
  constructor(code, retryable = false, delay = 0, tooLarge = false) {
    super(code);
    Object.assign(this, { retryable, delay, tooLarge });
  }
}
export function retryAfter(value, now = Date.now()) {
  if (!value) return 0;
  const delay = /^\d+$/.test(value)
    ? Number(value) * 1000
    : Date.parse(value) - now;
  return Number.isFinite(delay) ? Math.max(0, Math.min(delay, 2147483647)) : 0;
}
export class WireTransport {
  constructor(config, signal) {
    this.config = config;
    this.signal = signal;
    this.closed = false;
    this.controllers = new Set();
    this.requestType =
      signal === 'findings' ? 'ExportFindingsRequest' : 'PublishSbomRequest';
    this.responseType =
      signal === 'findings' ? 'ExportFindingsResponse' : 'PublishSbomResponse';
    const tls = Object.fromEntries(
      ['ca', 'cert', 'key']
        .filter(k => config[k])
        .map(k => [k, readFileSync(config[k])])
    );
    if (config.mode === 'http')
      this.agent = new (
        config.endpoint.startsWith('https:') ? https : http
      ).Agent({ keepAlive: true, maxSockets: 1, ...tls });
    else {
      const url = new URL(config.endpoint);
      const credentials =
        url.protocol === 'https:'
          ? grpc.credentials.createSsl(tls.ca, tls.key, tls.cert)
          : grpc.credentials.createInsecure();
      const port = url.port || (url.protocol === 'https:' ? '443' : '80');
      this.client = new grpc.Client(`${url.hostname}:${port}`, credentials, {
        'grpc.enable_retries': 0,
        'grpc.use_local_subchannel_pool': 1,
        'grpc.default_compression_algorithm':
          config.compression === 'gzip'
            ? grpc.compressionAlgorithms.gzip
            : grpc.compressionAlgorithms.identity,
        'grpc.max_receive_message_length': 1048576,
        'grpc.primary_user_agent': `beacon-nodejs/${VERSION}`,
      });
    }
  }
  remaining(deadline) {
    return (
      Math.min(deadline, this.shutdownDeadline?.() ?? Infinity) -
      performance.now()
    );
  }
  async send(request, timeout, signal) {
    if (this.closed || signal?.aborted || timeout <= 0)
      throw new TransportError('security_cancelled');
    const started = performance.now();
    if (this.remaining(started + timeout) <= 0)
      throw new TransportError('security_deadline', true);
    const bytes = encode(this.requestType, request);
    const deadline = Math.min(
      started + timeout,
      this.shutdownDeadline?.() ?? Infinity
    );
    if (performance.now() >= deadline)
      throw new TransportError('security_deadline', true);
    const controller = new AbortController();
    const abort = () => controller.abort();
    signal?.addEventListener('abort', abort, { once: true });
    const timer = setTimeout(abort, Math.max(1, deadline - performance.now()));
    this.controllers.add(controller);
    try {
      return this.config.mode === 'http'
        ? await this.http(bytes, controller.signal, deadline)
        : await this.grpc(bytes, deadline, controller.signal);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      this.controllers.delete(controller);
    }
  }
  http(bytes, signal, deadline) {
    const config = this.config;
    return new Promise((resolve, reject) => {
      const body = config.compression === 'gzip' ? gzipSync(bytes) : bytes;
      const headers = {
        ...config.headers,
        'content-type': 'application/x-protobuf',
        accept: 'application/x-protobuf',
        'user-agent': `beacon-nodejs/${VERSION}`,
        'content-length': body.length,
        ...(config.compression === 'gzip'
          ? { 'content-encoding': 'gzip' }
          : {}),
      };
      const module = config.endpoint.startsWith('https:') ? https : http;
      if (signal.aborted || this.remaining(deadline) <= 0) {
        reject(new TransportError('security_deadline', true));
        return;
      }
      const req = module.request(
        config.endpoint,
        { method: 'POST', headers, agent: this.agent, signal },
        res => {
          const chunks = [];
          let size = 0;
          res.on('data', chunk => {
            size += chunk.length;
            if (size > 1048576) {
              res.destroy();
              reject(new TransportError('security_response_too_large'));
            } else chunks.push(chunk);
          });
          res.on('error', () =>
            reject(new TransportError('security_response_interrupted', true))
          );
          res.on('end', () => {
            const delay = retryAfter(res.headers['retry-after']);
            const status = res.statusCode;
            if (status !== 200)
              return reject(
                new TransportError(
                  `security_http_${status}`,
                  [429, 503].includes(status),
                  delay,
                  status === 413
                )
              );
            try {
              if (
                res.headers['content-type']
                  ?.split(';')[0]
                  .trim()
                  .toLowerCase() !== 'application/x-protobuf'
              )
                throw new Error();
              const raw = Buffer.concat(chunks);
              const encoding = res.headers['content-encoding'];
              if (encoding && encoding !== 'gzip' && encoding !== 'identity')
                throw new Error();
              const data =
                encoding === 'gzip'
                  ? gunzipSync(raw, { maxOutputLength: 1048576 })
                  : raw;
              resolve({ response: decode(this.responseType, data), delay });
            } catch {
              reject(new TransportError('security_invalid_response'));
            }
          });
        }
      );
      req.on('error', () =>
        reject(
          new TransportError(
            signal.aborted ? 'security_deadline' : 'security_http_unavailable',
            !this.closed
          )
        )
      );
      // Abort may occur during DNS; Node destroys the request and prevents a late send.
      req.end(body);
    });
  }
  grpc(bytes, deadline, signal) {
    return new Promise((resolve, reject) => {
      const metadata = new grpc.Metadata();
      for (const [key, value] of Object.entries(this.config.headers))
        metadata.set(key, value);
      const method =
        this.signal === 'findings' ? 'ExportFindings' : 'PublishSbom';
      const timeout = this.remaining(deadline);
      if (signal.aborted || timeout <= 0) {
        reject(new TransportError('security_deadline', true));
        return;
      }
      const call = this.client.makeUnaryRequest(
        `/beacon.security.v1.SecurityExportService/${method}`,
        value => value,
        value => value,
        bytes,
        metadata,
        { deadline: Date.now() + timeout },
        (error, data) => {
          signal.removeEventListener('abort', abort);
          if (error) {
            // Quota exhaustion is retryable; only an explicit message-size status permits splitting.
            const details = error.details || '';
            const quota =
              /quota|rate[ -]?limit|byte[ -]?rate|per[ -]?second|throttl/i.test(
                details
              );
            const size =
              error.code === grpc.status.RESOURCE_EXHAUSTED &&
              !quota &&
              /(?:received|sent) message larger than|(?:message|payload) size (?:exceeds|exceeded|limit)|(?:message|payload) (?:larger than|exceeds (?:the )?(?:maximum|max|allowed))|max(?:imum)? (?:message|payload) size/i.test(
                details
              );
            reject(
              new TransportError(
                `security_grpc_${error.code}`,
                [4, 8, 14].includes(error.code) && !size,
                0,
                size
              )
            );
          } else
            try {
              resolve({ response: decode(this.responseType, data), delay: 0 });
            } catch {
              reject(new TransportError('security_invalid_response'));
            }
        }
      );
      const abort = () => call.cancel();
      signal.addEventListener('abort', abort, { once: true });
      if (signal.aborted) abort();
    });
  }
  close() {
    this.closed = true;
    for (const controller of this.controllers) controller.abort();
    this.agent?.destroy();
    this.client?.close();
  }
}
export async function deliver(
  transport,
  initial,
  {
    signal,
    onAccepted = () => {},
    onLost = () => {},
    onDiagnostic = () => {},
  } = {}
) {
  const config = transport.config;
  const deadline = performance.now() + config.elapsed;
  const cutoff = () =>
    Math.min(deadline, transport.shutdownDeadline?.() ?? Infinity);
  const finding = transport.signal === 'findings';
  let pending = initial;
  const ids = request =>
    finding
      ? request.findings.map(row => row.event_id)
      : [request.snapshot.event_id];
  for (
    let attempt = 1;
    pending && attempt <= config.attempts && !signal?.aborted;
    attempt++
  ) {
    let delay = 0;
    let split = false;
    const remaining = cutoff() - performance.now();
    if (remaining <= 0) break;
    try {
      onDiagnostic('attempted');
      const response = await transport.send(
        pending,
        Math.min(remaining, config.timeout),
        signal
      );
      onDiagnostic('transport_completed');
      const result = partialSuccess(response.response, ids(pending));
      onDiagnostic('rejected', result.retry.length + result.failed.length);
      onAccepted(result.accepted.length);
      onLost(result.failed.length);
      delay = Math.max(response.delay, result.delay);
      if (!result.retry.length) return;
      pending = finding
        ? {
            ...pending,
            findings: pending.findings.filter(row =>
              result.retry.includes(row.event_id)
            ),
          }
        : pending;
    } catch (error) {
      onDiagnostic(
        error.tooLarge
          ? 'size_rejected'
          : error.retryable
            ? 'retryable_failure'
            : 'terminal_failure'
      );
      split = error.tooLarge && finding && pending.findings.length > 1;
      if ((!split && !error.retryable) || signal?.aborted) break;
      delay = error.delay || 0;
    }
    if (attempt === config.attempts) break;
    delay = Math.max(
      delay,
      Math.min(config.maxBackoff, config.initialBackoff * 2 ** (attempt - 1)) *
        (0.5 + Math.random() * 0.5)
    );
    if (performance.now() + delay >= cutoff()) break;
    await new Promise(resolve => {
      const abort = () => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', abort);
        resolve();
      }, delay);
      signal?.addEventListener('abort', abort, { once: true });
      if (signal?.aborted) abort();
    });
    if (split) {
      // Recurse with the same remaining operation budget and remaining attempt cap.
      const half = Math.ceil(pending.findings.length / 2);
      for (const rows of [
        pending.findings.slice(0, half),
        pending.findings.slice(half),
      ]) {
        const child = Object.create(transport);
        child.config = {
          ...config,
          elapsed: Math.max(0, deadline - performance.now()),
          attempts: config.attempts - attempt,
        };
        await deliver(
          child,
          { ...pending, findings: rows },
          { signal, onAccepted, onLost, onDiagnostic }
        );
      }
      return;
    }
  }
  onLost(ids(pending).length);
}
