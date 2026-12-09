import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import console from 'node:console';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const PROD_ENV_KEYS_TO_STRIP = new Set([
  'npm_config_production',
  'npm_config_omit',
  'pnpm_config_production',
  'pnpm_config_omit',
]);

function buildDevEnv(baseEnv) {
  const cleanEnv = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) continue;
    if (PROD_ENV_KEYS_TO_STRIP.has(key.toLowerCase())) continue;
    cleanEnv[key] = value;
  }
  cleanEnv['NODE_ENV'] = 'development';
  cleanEnv['npm_config_verify_deps_before_run'] = 'false';
  cleanEnv['pnpm_config_verify_deps_before_run'] = 'false';
  return cleanEnv;
}

function resolvePnpmInvocation(args) {
  const execPath = process.env['npm_execpath'];
  if (execPath && existsSync(execPath)) {
    if (/\.(c|m)?js$/i.test(execPath)) {
      return {
        command: process.execPath,
        args: [execPath, ...args],
        shell: false,
      };
    }
    return {
      command: execPath,
      args,
      shell: false,
    };
  }
  const isWin = process.platform === 'win32';
  return {
    command: isWin ? 'pnpm.cmd' : 'pnpm',
    args,
    shell: isWin,
  };
}

function runPnpmSync(args, env) {
  const invocation = resolvePnpmInvocation(args);
  const result = spawnSync(invocation.command, invocation.args, {
    cwd: rootDir,
    env,
    stdio: 'inherit',
    shell: invocation.shell,
  });
  if (result.error) {
    console.error(`[dev] Failed to execute pnpm ${args.join(' ')}:`, result.error.message);
    process.exit(1);
  }
  if (typeof result.status === 'number' && result.status !== 0) {
    process.exit(result.status);
  }
}

function areDevDependenciesMissing() {
  const modulesYamlPath = path.join(rootDir, 'node_modules', '.modules.yaml');
  if (!existsSync(modulesYamlPath)) {
    return true;
  }
  try {
    const modulesYaml = readFileSync(modulesYamlPath, 'utf8');
    if (/"?devDependencies"?\s*:\s*false\b/.test(modulesYaml)) {
      return true;
    }
  } catch {
    return true;
  }

  const requiredDevPackages = [
    path.join(rootDir, 'apps', 'web', 'node_modules', 'vite', 'package.json'),
    path.join(rootDir, 'apps', 'web', 'node_modules', '@vitejs', 'plugin-react', 'package.json'),
    path.join(rootDir, 'apps', 'web', 'node_modules', '@tailwindcss', 'vite', 'package.json'),
    path.join(rootDir, 'apps', 'api', 'node_modules', 'tsx', 'package.json'),
  ];

  return requiredDevPackages.some((pkgJsonPath) => !existsSync(pkgJsonPath));
}

const devEnv = buildDevEnv(process.env);

if (areDevDependenciesMissing()) {
  console.warn(
    '[dev] Workspace devDependencies are missing or were pruned. Restoring with `pnpm install --prod=false --frozen-lockfile`...',
  );
  runPnpmSync(
    ['install', '--prod=false', '--frozen-lockfile', '--config.confirm-modules-purge=false'],
    devEnv,
  );
}

runPnpmSync(['--filter', '@sentinelops/shared', 'build'], devEnv);

const devInvocation = resolvePnpmInvocation([
  '--parallel',
  '--filter',
  '@sentinelops/api',
  '--filter',
  '@sentinelops/web',
  'dev',
]);

const child = spawn(devInvocation.command, devInvocation.args, {
  cwd: rootDir,
  env: devEnv,
  stdio: 'inherit',
  shell: devInvocation.shell,
});

const forwardSignal = (signal) => {
  if (!child.killed) {
    child.kill(signal);
  }
};

process.on('SIGINT', () => forwardSignal('SIGINT'));
process.on('SIGTERM', () => forwardSignal('SIGTERM'));

child.on('error', (error) => {
  console.error('[dev] Failed to start dev servers:', error.message);
  process.exit(1);
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});
