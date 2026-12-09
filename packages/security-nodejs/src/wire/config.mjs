const prefix = 'BEACON_SECURITY_';
const reserved = new Set([
  'content-type',
  'accept',
  'content-encoding',
  'content-length',
  'host',
  'user-agent',
  'connection',
  'transfer-encoding',
  'te',
  'grpc-timeout',
  'grpc-encoding',
  'grpc-accept-encoding',
]);
export function exporterConfig(signal, env = process.env) {
  const get = (name, fallback) => env[prefix + name] ?? fallback;
  const number = (name, fallback) => {
    const raw = get(name, String(fallback));
    const value = Number(raw);
    if (
      !/^\d+$/.test(raw) ||
      !Number.isSafeInteger(value) ||
      value < 1 ||
      value > 2147483647
    )
      throw new Error('invalid_security_exporter_configuration');
    return value;
  };
  const mode = get('EXPORTER_MODE', 'none');
  const compression = get('EXPORTER_COMPRESSION', 'gzip');
  if (
    !['none', 'http', 'grpc'].includes(mode) ||
    !['gzip', 'none'].includes(compression)
  )
    throw new Error('invalid_security_exporter_configuration');
  const enabled = get(`${signal.toUpperCase()}_EXPORTER_ENABLED`, 'true');
  if (!['true', 'false'].includes(enabled))
    throw new Error('invalid_security_exporter_configuration');
  const override = get(`${signal.toUpperCase()}_EXPORTER_ENDPOINT`, '');
  let endpoint = override || get('EXPORTER_ENDPOINT', '');
  if (mode === 'none' || enabled === 'false' || !endpoint)
    return { enabled: false, mode };
  const url = new URL(endpoint);
  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.hash ||
    url.search
  )
    throw new Error('invalid_security_exporter_endpoint');
  if (mode === 'grpc' && url.pathname !== '/')
    throw new Error('invalid_security_exporter_endpoint');
  if (mode === 'http' && !override)
    url.pathname =
      url.pathname.replace(/\/$/, '') +
      (signal === 'findings'
        ? '/v1/security/findings'
        : '/v1/security/sbom/snapshots');
  endpoint = url.toString();
  const headers = {};
  const rawHeaders = get('EXPORTER_HEADERS', '');
  if (rawHeaders)
    for (const pair of rawHeaders.split(',')) {
      const split = pair.indexOf('=');
      const name = pair.slice(0, split).trim().toLowerCase();
      const value = decodeURIComponent(pair.slice(split + 1));
      if (
        split < 1 ||
        !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name) ||
        reserved.has(name) ||
        name.endsWith('-bin') ||
        /[\x00-\x1f\x7f]/.test(value)
      )
        throw new Error('invalid_security_exporter_headers');
      headers[name] = value;
    }
  const ca = get('EXPORTER_TLS_CA_FILE', '');
  const cert = get('EXPORTER_TLS_CERT_FILE', '');
  const key = get('EXPORTER_TLS_KEY_FILE', '');
  if (
    Boolean(cert) !== Boolean(key) ||
    ((ca || cert || key) && url.protocol !== 'https:')
  )
    throw new Error('invalid_security_exporter_tls');
  return {
    enabled: true,
    mode,
    endpoint,
    headers,
    compression,
    ca,
    cert,
    key,
    timeout: number('EXPORTER_TIMEOUT_MS', 10000),
    attempts: number('EXPORTER_RETRY_MAX_ATTEMPTS', 5),
    elapsed: number('EXPORTER_RETRY_MAX_ELAPSED_MS', 30000),
    initialBackoff: number('EXPORTER_RETRY_INITIAL_BACKOFF_MS', 200),
    maxBackoff: number('EXPORTER_RETRY_MAX_BACKOFF_MS', 10000),
    maxEvents: number('EXPORTER_BATCH_MAX_EVENTS', 1000),
    maxBytes: number('EXPORTER_BATCH_MAX_BYTES', 1048576),
    flushInterval: number('EXPORTER_BATCH_FLUSH_INTERVAL_MS', 5000),
  };
}
