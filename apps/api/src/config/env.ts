import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type StorageMode = 'memory' | 'postgres';
export type TrustProxyConfig = boolean | number | string | string[];

export interface AppConfig {
  nodeEnv: string;
  port: number;
  host: string;
  demoMode: boolean;
  storageMode: StorageMode;
  databaseUrl?: string;
  jwtSecret: string;
  jwtExpiresInSeconds: number;
  ingestApiKeySha256Hex: string;
  ingestApiKeyEphemeralPlaintext?: string;
  corsOrigins: string[];
  trustProxy: TrustProxyConfig;
  rateLimitWindowMs: number;
  rateLimitMaxGeneral: number;
  rateLimitMaxIngest: number;
  rateLimitMaxAuth: number;
  rulesDir: string;
  migrationsDir: string;
  demoPasswords: {
    analyst: string;
    lead: string;
    admin: string;
  };
}

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const apiRootDir = path.resolve(currentDir, '..', '..');

const PLACEHOLDER_SECRET_PATTERN =
  /(change[_-]?me|replace[_-]?with|local[_-]?demo|changeme|example|placeholder|your[_-]?(secret|key)|default[_-]?(secret|key)|dummy)/i;

const KNOWN_PLACEHOLDER_INGEST_HASHES = new Set<string>([
  'CHANGE_ME_SENSOR_INGEST_KEY',
  'replace_with_sensor_ingest_api_key_local_demo',
].map((val) => crypto.createHash('sha256').update(val, 'utf8').digest('hex')));

const sha256Hex = (value: string): string =>
  crypto.createHash('sha256').update(value, 'utf8').digest('hex');

const parsePositiveInt = (raw: string | undefined, fallback: number): number => {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
};

export const isPlaceholderSecret = (value: string): boolean => {
  return PLACEHOLDER_SECRET_PATTERN.test(value);
};

export const parseTrustProxy = (raw: string | undefined): TrustProxyConfig => {
  const trimmed = raw?.trim();
  if (!trimmed) {
    return false;
  }

  const lower = trimmed.toLowerCase();
  if (lower === 'false' || lower === '0') {
    return false;
  }
  if (lower === 'true') {
    return true;
  }

  if (/^\d+$/.test(trimmed)) {
    const hops = Number.parseInt(trimmed, 10);
    if (Number.isSafeInteger(hops) && hops > 0 && hops <= 10) {
      return hops;
    }
    throw new Error('TRUST_PROXY hop count must be an integer between 1 and 10');
  }

  const entries = trimmed
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  if (entries.length === 0) {
    return false;
  }

  const validToken =
    /^(loopback|linklocal|uniquelocal|[0-9a-fA-F.:]+(\/\d{1,3})?)$/;
  for (const entry of entries) {
    if (!validToken.test(entry)) {
      throw new Error(`Invalid TRUST_PROXY value: "${entry}"`);
    }
  }

  return entries.length === 1 ? entries[0]! : entries;
};

const assertNotPlaceholder = (name: string, value: string): void => {
  if (isPlaceholderSecret(value)) {
    throw new Error(
      `${name} must not contain placeholder or demo patterns when DEMO_MODE is false`,
    );
  }
};

export const loadConfig = (env: NodeJS.ProcessEnv = process.env): AppConfig => {
  const nodeEnv = env['NODE_ENV'] ?? 'development';
  const demoMode =
    env['DEMO_MODE'] !== undefined
      ? env['DEMO_MODE'].toLowerCase() === 'true'
      : nodeEnv !== 'production';

  const databaseUrl = env['DATABASE_URL']?.trim() || undefined;
  const explicitStorage = env['STORAGE_MODE']?.trim().toLowerCase();
  const storageMode: StorageMode =
    explicitStorage === 'postgres' || (!explicitStorage && Boolean(databaseUrl))
      ? 'postgres'
      : 'memory';

  if (storageMode === 'postgres' && !databaseUrl) {
    throw new Error('STORAGE_MODE=postgres requires DATABASE_URL to be defined');
  }

  if (!demoMode && databaseUrl) {
    let parsedDbUrl: URL;
    try {
      parsedDbUrl = new URL(databaseUrl);
    } catch {
      throw new Error(
        'DATABASE_URL must be a valid PostgreSQL connection URL when DEMO_MODE is false',
      );
    }
    if (parsedDbUrl.protocol !== 'postgres:' && parsedDbUrl.protocol !== 'postgresql:') {
      throw new Error(
        'DATABASE_URL must use postgres:// or postgresql:// protocol when DEMO_MODE is false',
      );
    }
    if (!parsedDbUrl.hostname) {
      throw new Error('DATABASE_URL must include a hostname when DEMO_MODE is false');
    }
    if (parsedDbUrl.password) {
      assertNotPlaceholder('DATABASE_URL password', decodeURIComponent(parsedDbUrl.password));
    }
  }

  let jwtSecret = env['JWT_SECRET']?.trim();
  if (!jwtSecret) {
    if (!demoMode) {
      throw new Error('JWT_SECRET must be set when DEMO_MODE is false');
    }
    jwtSecret = crypto.randomBytes(32).toString('hex');
  }
  if (jwtSecret.length < 32) {
    throw new Error('JWT_SECRET must be at least 32 characters long');
  }
  if (!demoMode) {
    assertNotPlaceholder('JWT_SECRET', jwtSecret);
  }

  let ingestApiKeySha256Hex = env['INGEST_API_KEY_SHA256']?.trim().toLowerCase();
  let ingestApiKeyEphemeralPlaintext: string | undefined;

  if (!ingestApiKeySha256Hex) {
    const rawKey = env['INGEST_API_KEY']?.trim();
    if (rawKey) {
      if (!demoMode) {
        assertNotPlaceholder('INGEST_API_KEY', rawKey);
      }
      ingestApiKeySha256Hex = sha256Hex(rawKey);
    } else if (demoMode) {
      ingestApiKeyEphemeralPlaintext = `sops_demo_${crypto.randomBytes(16).toString('hex')}`;
      ingestApiKeySha256Hex = sha256Hex(ingestApiKeyEphemeralPlaintext);
    } else {
      throw new Error(
        'INGEST_API_KEY_SHA256 or INGEST_API_KEY must be set when DEMO_MODE is false',
      );
    }
  }

  if (!/^[a-f0-9]{64}$/.test(ingestApiKeySha256Hex)) {
    throw new Error('INGEST_API_KEY_SHA256 must be a valid 64-char hex SHA-256 digest');
  }
  if (!demoMode && KNOWN_PLACEHOLDER_INGEST_HASHES.has(ingestApiKeySha256Hex)) {
    throw new Error(
      'INGEST_API_KEY_SHA256 must not match a default placeholder key when DEMO_MODE is false',
    );
  }

  const explicitAnalystPassword = env['DEMO_ANALYST_PASSWORD']?.trim();
  const explicitLeadPassword = env['DEMO_LEAD_PASSWORD']?.trim();
  const explicitAdminPassword = env['DEMO_ADMIN_PASSWORD']?.trim();
  if (!demoMode) {
    if (explicitAnalystPassword) assertNotPlaceholder('DEMO_ANALYST_PASSWORD', explicitAnalystPassword);
    if (explicitLeadPassword) assertNotPlaceholder('DEMO_LEAD_PASSWORD', explicitLeadPassword);
    if (explicitAdminPassword) assertNotPlaceholder('DEMO_ADMIN_PASSWORD', explicitAdminPassword);
  }

  const corsRaw =
    env['CORS_ORIGINS'] ??
    'http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080';
  const corsOrigins = corsRaw
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);

  return {
    nodeEnv,
    port: parsePositiveInt(env['PORT'], 4000),
    host: env['HOST']?.trim() || '0.0.0.0',
    demoMode,
    storageMode,
    databaseUrl,
    jwtSecret,
    jwtExpiresInSeconds: parsePositiveInt(env['JWT_EXPIRES_IN_SECONDS'], 3600),
    ingestApiKeySha256Hex,
    ingestApiKeyEphemeralPlaintext,
    corsOrigins,
    trustProxy: parseTrustProxy(env['TRUST_PROXY']),
    rateLimitWindowMs: parsePositiveInt(env['RATE_LIMIT_WINDOW_MS'], 60_000),
    rateLimitMaxGeneral: parsePositiveInt(env['RATE_LIMIT_MAX_GENERAL'], 300),
    rateLimitMaxIngest: parsePositiveInt(env['RATE_LIMIT_MAX_INGEST'], 600),
    rateLimitMaxAuth: parsePositiveInt(env['RATE_LIMIT_MAX_AUTH'], 30),
    rulesDir: env['RULES_DIR']?.trim() || path.join(apiRootDir, 'rules'),
    migrationsDir: env['MIGRATIONS_DIR']?.trim() || path.join(apiRootDir, 'migrations'),
    demoPasswords: {
      analyst: explicitAnalystPassword || crypto.randomBytes(12).toString('base64url'),
      lead: explicitLeadPassword || crypto.randomBytes(12).toString('base64url'),
      admin: explicitAdminPassword || crypto.randomBytes(12).toString('base64url'),
    },
  };
};
