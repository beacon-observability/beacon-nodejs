import type {
  Instrumentation,
  InstrumentationConfig,
} from '@opentelemetry/instrumentation';
import type { TracerProvider, MeterProvider } from '@opentelemetry/api';
import type { LoggerProvider } from '@opentelemetry/api-logs';
export interface SecurityResource {
  readonly attributes: Record<string, unknown>;
  waitForAsyncAttributes?(): Promise<void>;
}
export interface SecurityScope {
  name?: string;
  version?: string;
  attributes?: Record<string, unknown>;
}
export interface SecurityInstrumentationConfig extends InstrumentationConfig {
  resource?: SecurityResource;
  scope?: SecurityScope;
}
export declare function setSecurityResource(
  resource: SecurityResource,
  scope?: SecurityScope
): void;
export declare class SecurityInstrumentation implements Instrumentation {
  constructor(config?: SecurityInstrumentationConfig);
  readonly instrumentationName: string;
  readonly instrumentationVersion: string;
  enable(): void;
  disable(): void;
  isEnabled(): boolean;
  getConfig(): InstrumentationConfig;
  setConfig(config: InstrumentationConfig): void;
  setTracerProvider(provider: TracerProvider): void;
  setMeterProvider(provider: MeterProvider): void;
  setLoggerProvider(provider: LoggerProvider): void;
}
/** Drains only resources owned by this plugin. It does not shut down the host SDK. */
export declare function shutdown(options?: {
  timeoutMillis?: number;
}): Promise<void>;
