import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type StorageMode = 'memory' | 'postgres';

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

const sha256Hex = (value: string): string =>
  crypto.createHash('sha256').update(value, 'utf8').digest('hex');

const parsePositiveInt = (raw: string | undefined, fallback: number): number => {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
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

  let ingestApiKeySha256Hex = env['INGEST_API_KEY_SHA256']?.trim().toLowerCase();
  let ingestApiKeyEphemeralPlaintext: string | undefined;

  if (!ingestApiKeySha256Hex) {
    const rawKey = env['INGEST_API_KEY']?.trim();
    if (rawKey) {
      ingestApiKeySha256Hex = sha256Hex(rawKey);
    } else if (demoMode) {
      ingestApiKeyEphemeralPlaintext = `sops_demo_${crypto.randomBytes(16).toString('hex')}`;
      ingestApiKeySha256Hex = sha256Hex(ingestApiKeyEphemeralPlaintext);
    } else {
      throw new Error('INGEST_API_KEY_SHA256 or INGEST_API_KEY must be set when DEMO_MODE is false');
    }
  }

  if (!/^[a-f0-9]{64}$/.test(ingestApiKeySha256Hex)) {
    throw new Error('INGEST_API_KEY_SHA256 must be a valid 64-char hex SHA-256 digest');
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
    rateLimitWindowMs: parsePositiveInt(env['RATE_LIMIT_WINDOW_MS'], 60_000),
    rateLimitMaxGeneral: parsePositiveInt(env['RATE_LIMIT_MAX_GENERAL'], 300),
    rateLimitMaxIngest: parsePositiveInt(env['RATE_LIMIT_MAX_INGEST'], 600),
    rateLimitMaxAuth: parsePositiveInt(env['RATE_LIMIT_MAX_AUTH'], 30),
    rulesDir: env['RULES_DIR']?.trim() || path.join(apiRootDir, 'rules'),
    migrationsDir: env['MIGRATIONS_DIR']?.trim() || path.join(apiRootDir, 'migrations'),
    demoPasswords: {
      analyst: env['DEMO_ANALYST_PASSWORD']?.trim() || crypto.randomBytes(12).toString('base64url'),
      lead: env['DEMO_LEAD_PASSWORD']?.trim() || crypto.randomBytes(12).toString('base64url'),
      admin: env['DEMO_ADMIN_PASSWORD']?.trim() || crypto.randomBytes(12).toString('base64url'),
    },
  };
};
