import { Worker } from 'node:worker_threads';
import { serialize } from 'node:v8';
import { exporterConfig } from './config.mjs';
import { exportContext } from './model.mjs';
import { limit } from '../config.mjs';

let resource, scope;
const channels = new Set();
/** Public DI seam. The host retains ownership of the Resource and SDK. */
export function setSecurityResource(value, instrumentationScope) {
  resource = value;
  scope = instrumentationScope;
  for (const channel of channels)
    channel.setResource(value, instrumentationScope);
}
export class RemoteChannel {
  constructor(signal, count = () => {}) {
    this.signal = signal;
    this.count = count;
    this.queue = [];
    this.bytes = 0;
    this.maximum = limit(
      `beacon.security.export.${signal === 'sbom' ? 'sbom.' : ''}queue.size`,
      signal === 'sbom' ? 256 : 1024
    );
    this.maxBytes = limit(
      'beacon.security.export.queue.max.bytes',
      16 * 1024 * 1024
    );
    this.closed = false;
    this.deadline = Infinity;
    // A worker may already be encoding a batch when shutdown starts.
    this.stopAt = new BigInt64Array(new SharedArrayBuffer(8));
    this.stopAt[0] = BigInt(Number.MAX_SAFE_INTEGER);
    this.accepting = true;
    this.failed = false;
    try {
      this.config = exporterConfig(signal);
    } catch {
      this.config = { enabled: false };
      this.invalidConfiguration = true;
      count('configuration_invalid', 1);
    }
    if (!this.config.enabled) return;
    channels.add(this);
    this.setResource(resource, scope);
    try {
      this.worker = new Worker(new URL('./worker.mjs', import.meta.url), {
        execArgv: [],
        workerData: { config: this.config, signal, stopAt: this.stopAt },
      });
      this.worker.on('message', message => this.onMessage(message));
      this.worker.on('error', () => this.fail());
      this.worker.on('exit', () => {
        if (!this.closed) this.fail();
      });
      this.worker.unref();
    } catch {
      this.fail();
    }
  }
  setResource(value, instrumentationScope) {
    const revision = (this.revision || 0) + 1;
    this.revision = revision;
    this.context = undefined;
    if (!value || !this.config.enabled || this.closed) return;
    void exportContext(value, instrumentationScope)
      .then(context => {
        if (this.revision !== revision || this.closed) return;
        if (serialize(context).length > this.maxBytes) {
          this.count('resource_invalid', 1);
          return;
        }
        this.context = context;
        this.pump();
      })
      .catch(() => {
        if (this.revision === revision) this.count('resource_invalid', 1);
      });
  }
  emit(event) {
    if (this.invalidConfiguration) {
      this.count('lost', 1);
      return false;
    }
    if (!this.config.enabled) return true;
    if (!this.accepting || this.failed) {
      this.count('lost', 1);
      return false;
    }
    let bytes;
    try {
      bytes = serialize(event).length;
    } catch {
      this.count('lost', 1);
      return false;
    }
    if (
      this.queue.length + (this.active?.count || 0) >= this.maximum ||
      this.bytes + bytes > this.maxBytes
    ) {
      // Prefer suspected attack occurrences over ordinary queued findings.
      const index =
        event.attack_evidence?.status === 'suspected'
          ? this.queue.findIndex(
              row => row.event.attack_evidence?.status !== 'suspected'
            )
          : -1;
      if (
        index < 0 ||
        this.bytes - this.queue[index].bytes + bytes > this.maxBytes
      ) {
        this.count('lost', 1);
        return false;
      }
      this.bytes -= this.queue.splice(index, 1)[0].bytes;
      this.count('lost', 1);
    }
    this.queue.push({ event, bytes, arrived: performance.now() });
    this.bytes += bytes;
    this.count('queued', 1);
    if (
      this.signal === 'sbom' ||
      this.queue.length >= this.config.maxEvents ||
      this.flushing
    )
      this.pump();
    else if (!this.timer) {
      this.timer = setTimeout(() => {
        this.timer = null;
        this.pump();
      }, this.config.flushInterval);
      this.timer.unref();
    }
    return true;
  }
  pump() {
    if (
      this.closed ||
      performance.now() >= this.deadline ||
      this.failed ||
      this.active ||
      !this.worker ||
      !this.context ||
      !this.queue.length
    )
      return;
    clearTimeout(this.timer);
    this.timer = null;
    const rows = this.queue.splice(
      0,
      this.signal === 'sbom' ? 1 : this.config.maxEvents
    );
    this.active = {
      count: rows.length,
      bytes: rows.reduce((sum, row) => sum + row.bytes, 0),
    };
    try {
      this.worker.postMessage({
        type: 'send',
        context: this.context,
        events: rows.map(row => row.event),
        arrivals: rows.map(row => row.arrived),
      });
    } catch {
      this.fail();
    }
  }
  onMessage(message) {
    if (!this.active) return;
    if (message.type === 'diagnostic')
      this.count(message.name, message.amount ?? 1);
    if (message.type === 'planned') this.active.count = message.count;
    if (message.type === 'progress') {
      const accepted = Math.min(this.active.count, message.accepted || 0);
      const lost = Math.min(this.active.count - accepted, message.lost || 0);
      this.active.count -= accepted + lost;
      this.count('accepted', accepted);
      this.count('lost', lost);
    }
    if (message.type === 'done') {
      this.count('lost', this.active.count);
      this.bytes -= this.active.bytes;
      this.active = null;
      this.pump();
    }
  }
  fail() {
    if (this.failed) return;
    this.failed = true;
    this.count('worker_failed', 1);
    this.discard();
  }
  discard() {
    this.count('lost', this.queue.length + (this.active?.count || 0));
    this.queue = [];
    this.active = null;
    this.bytes = 0;
  }
  close(timeout = 1500) {
    return (this.closing ||= this.finish(timeout));
  }
  async finish(timeout) {
    const deadline = performance.now() + Math.max(0, timeout);
    this.deadline = deadline;
    Atomics.store(this.stopAt, 0, BigInt(Math.floor(deadline)));
    this.accepting = false;
    this.flushing = true;
    channels.delete(this);
    clearTimeout(this.timer);
    this.timer = null;
    if (!this.worker) {
      this.closed = true;
      return;
    }
    this.worker.ref();
    this.pump();
    while (
      (this.active || this.queue.length) &&
      !this.failed &&
      performance.now() < deadline
    ) {
      await new Promise(resolve =>
        setTimeout(
          resolve,
          Math.min(10, Math.max(1, deadline - performance.now()))
        )
      );
      this.pump();
    }
    this.closed = true;
    this.worker.postMessage({ type: 'cancel' });
    this.discard();
    const termination = this.worker.terminate();
    this.worker.unref();
    let guard;
    await Promise.race([
      termination,
      new Promise(resolve => {
        guard = setTimeout(resolve, Math.max(1, deadline - performance.now()));
      }),
    ]);
    clearTimeout(guard);
  }
}
