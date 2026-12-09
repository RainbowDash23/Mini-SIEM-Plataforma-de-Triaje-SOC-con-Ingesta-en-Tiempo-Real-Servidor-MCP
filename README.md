# SentinelOps — Mini-SIEM & Plataforma de Triaje SOC en Tiempo Real + Servidor MCP

[![CI](https://github.com/RainbowDash23/Mini-SIEM-Plataforma-de-Triaje-SOC-con-Ingesta-en-Tiempo-Real-Servidor-MCP/actions/workflows/ci.yml/badge.svg)](https://github.com/RainbowDash23/Mini-SIEM-Plataforma-de-Triaje-SOC-con-Ingesta-en-Tiempo-Real-Servidor-MCP/actions/workflows/ci.yml)

**SentinelOps** es un MVP funcional de Mini-SIEM y plataforma de triaje SOC construido en un monorepo **pnpm + TypeScript estricto**, con ingesta de telemetría en tiempo real, motor declarativo de reglas tipo **Sigma (YAML)** mapeadas a **MITRE ATT&CK**, persistencia dual (**PostgreSQL** / **in-memory**), stream en vivo vía **SSE**, dashboard táctico SOC mobile-first y servidor **MCP estrictamente de solo lectura** con defensa contra prompt injection.

---

## Arquitectura del Monorepo

```text
mini-siem-soc/
├── packages/
│   └── shared/          # Esquemas Zod y contratos TypeScript estrictos (eventos, Sigma, SOC, MCP)
├── apps/
│   ├── api/             # Fastify + TypeScript: ingesta, motor Sigma YAML, RBAC/JWT, SSE, OpenAPI 3.1, simulador
│   │   ├── rules/       # 5 reglas declarativas YAML mapeadas a MITRE ATT&CK
│   │   └── migrations/  # Migración SQL normalizada de PostgreSQL con índices temporales y de IP
│   ├── web/             # Dashboard táctico SOC (React 19 + Vite + Tailwind CSS v4, WCAG 2.2 AA, 390px mobile-first)
│   └── mcp/             # Servidor MCP stdio de solo lectura (@modelcontextprotocol/sdk) con 4 tools
├── docker-compose.yml   # Orquestación portable para Docker / Kiri (PostgreSQL 16 + API + Web non-root)
├── .env.example         # Plantilla de configuración sin secretos reales
└── eslint.config.mjs    # Linter estricto para todo el monorepo (prohíbe dangerouslySetInnerHTML)
```

### Reglas Declarativas Sigma Incluidas (`apps/api/rules/*.yaml`)

| Regla | Táctica MITRE | Técnica | Severidad | Condición |
| :--- | :--- | :--- | :--- | :--- |
| `sigma-ssh-brute-force` | Credential Access | `T1110` | `high` | ≥ 5 fallos SSH desde la misma IP en 120s |
| `sigma-port-scan-discovery` | Discovery | `T1046` | `medium` | ≥ 6 puertos destino distintos bloqueados en 60s |
| `sigma-http-auth-spike` | Credential Access | `T1110.003` | `high` | ≥ 6 respuestas HTTP `401`/`403` desde la misma IP en 120s |
| `sigma-http-sqli-xss-probe` | Initial Access | `T1190` | `critical` | Patrones SQLi (`UNION SELECT`, `' OR 1=1`, `sleep(`) o XSS (`<script`, `onerror=`) |
| `sigma-privileged-account-anomaly` | Privilege Escalation | `T1078` | `critical` | Actividad anómala de cuentas privilegiadas (`root`, `admin`, `svc-backup`, `secops-admin`) |

---

## Arranque Local Rápido (Sin Base de Datos Externa)

Por defecto, sin `DATABASE_URL`, la API arranca en `STORAGE_MODE=memory` y `DEMO_MODE=true`, con datos iniciales realistas (alertas activas e histórico resuelto para MTTA/MTTR) y credenciales efímeras seguras.

```bash
# 1. Instalar dependencias
pnpm install

# 2. Compilar paquetes compartidos
pnpm --filter @sentinelops/shared build

# 3. Levantar API (puerto 4000) + Dashboard Web (puerto 5173) en paralelo
pnpm dev
```

- **Dashboard Web SOC:** `http://127.0.0.1:5173`
- **API REST / SSE:** `http://127.0.0.1:4000`
- **Healthcheck:** `http://127.0.0.1:4000/api/v1/health`
- **Especificación OpenAPI 3.1:** `http://127.0.0.1:4000/api/v1/openapi.json`

### Scripts de Verificación

```bash
pnpm typecheck         # Validación estricta TypeScript en shared, api, mcp y web
pnpm lint              # ESLint en todo el monorepo
pnpm test:run          # Suite unitaria Vitest (Sigma, correlación IP, JWT/RBAC, API Key, SQLi/XSS, SSE, MCP)
pnpm test:integration  # Suite de integración real contra PostgreSQL 16 (requiere TEST_DATABASE_URL)
pnpm test:e2e          # Suite E2E Playwright en Chromium headless (puertos aislados :4100 y :5174)
pnpm build             # Build completo de producción
pnpm audit --prod      # Auditoría de dependencias de producción (objetivo: 0 vulnerabilidades)
```

#### Pruebas de Integración Real contra PostgreSQL 16

```bash
# Levantar una instancia efímera de PostgreSQL 16 (Docker / Kiri)
docker run --rm -d --name sentinelops-pg-test -p 127.0.0.1:54329:5432 \
  -e POSTGRES_DB=sentinelops_test \
  -e POSTGRES_USER=sentinelops \
  -e POSTGRES_PASSWORD=sentinelops_test_pw \
  postgres:16-alpine

# Ejecutar la suite real (aplica 001_initial_schema.sql y aísla tablas entre tests)
TEST_DATABASE_URL=postgres://sentinelops:sentinelops_test_pw@127.0.0.1:54329/sentinelops_test pnpm test:integration

# Limpiar contenedor de prueba
docker rm -f sentinelops-pg-test
```

#### Pruebas E2E con Playwright (Chromium Headless)

```bash
# Instalar Chromium (solo la primera vez)
pnpm exec playwright install chromium

# Ejecutar los flujos completos de triaje SOC en vivo (levanta API :4100 y Web :5174 automáticamente)
pnpm test:e2e
```

---

## Pipeline de Integración Continua (GitHub Actions)

El workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) se ejecuta en cada `push` a `main` y en cada `pull_request` (con `permissions: { contents: read }` y cancelación automática de ejecuciones obsoletas solo en PRs) dividido en **4 jobs**:

1. **`quality`**: Node 22 + pnpm (`--frozen-lockfile`), build de `@sentinelops/shared`, `pnpm typecheck`, `pnpm lint`, `pnpm test:run`, `pnpm build` y `pnpm audit --prod`.
2. **`postgres-integration`**: Levanta un service container `postgres:16-alpine` con healthcheck `pg_isready` y ejecuta `pnpm test:integration` contra `TEST_DATABASE_URL`.
3. **`e2e`**: Instala Chromium (`playwright install --with-deps chromium`), ejecuta `pnpm test:e2e` y adjunta `playwright-report/` como artefacto únicamente en caso de fallo (`if: failure()`).
4. **`docker-build`**: Valida `docker compose config --quiet` y construye las imágenes multi-stage `apps/api/Dockerfile` y `apps/web/Dockerfile`.

---

## Arranque con Docker / Kiri (`docker compose`)

Los `Dockerfile` de `apps/api` y `apps/web` son **multi-stage** y se ejecutan con usuarios **non-root** (`sentinel` UID 1001 para API; `nginx-unprivileged` UID 101 para Web en puerto `8080`), sin dependencias exclusivas de Docker Desktop.

```bash
# 1. Copiar variables de entorno y ajustar secretos locales
cp .env.example .env

# 2. Construir y levantar PostgreSQL 16 + API (STORAGE_MODE=postgres) + Web (Nginx proxy /api)
docker compose up --build
```

- **Dashboard Web (Nginx non-root + proxy `/api`):** `http://localhost:8080` *(configurable vía `WEB_PORT`, p. ej. `WEB_PORT=8088` si el puerto 8080 está ocupado en el host)*
- **API directa:** `http://localhost:4000/api/v1/health`

---

## Variables de Entorno Clave (`.env.example`)

| Variable | Descripción | Valor por defecto (demo) |
| :--- | :--- | :--- |
| `PORT` / `HOST` | Puerto y host de la API | `4000` / `0.0.0.0` |
| `DEMO_MODE` | Habilita seed inicial, simulador y selector de rol demo | `true` (en dev) |
| `STORAGE_MODE` | `memory` o `postgres` (automático si `DATABASE_URL` existe) | `memory` |
| `DATABASE_URL` | Cadena de conexión PostgreSQL | *(vacío en modo memoria)* |
| `JWT_SECRET` | Secreto HMAC-SHA256 (≥ 32 chars; obligatorio si `DEMO_MODE=false`) | Generado en memoria en demo |
| `INGEST_API_KEY_SHA256` | Hash SHA-256 hex de la clave de ingesta (preferido) | — |
| `INGEST_API_KEY` | Clave en claro hasheada en arranque con SHA-256 + `timingSafeEqual` | Generada en memoria en demo |
| `CORS_ORIGINS` | Lista separada por comas de orígenes permitidos | `http://localhost:5173,...` |
| `DEMO_*_PASSWORD` | Contraseñas opcionales para `/api/v1/auth/login` en demo local | Generadas por arranque |

---

## Roles RBAC y Simulador de Ataques

En `DEMO_MODE=true`, el dashboard permite cambiar de sesión autenticada con JWT real (`HS256`) desde la barra superior (`POST /api/v1/auth/demo-session`), o mediante `POST /api/v1/auth/login` si defines `DEMO_*_PASSWORD`:

- **`analyst`**: Lectura de alertas/incidentes/métricas/correlaciones, cambio de estado SOC, notas forenses, autoasignación y disparo del simulador en modo demo.
- **`lead`**: Todo lo de `analyst` + asignar incidentes a cualquier analista + lectura de la bitácora inmutable de auditoría (`GET /api/v1/audit`).
- **`admin`**: Todo lo de `lead` + diagnóstico de seguridad del sistema (`GET /api/v1/admin/status`).

### Transiciones de Estado SOC Válidas

```text
new -> triaging -> investigating -> contained -> resolved | false_positive
                    └── also allows false_positive from triaging/investigating/contained
                    └── also allows investigating -> resolved
```

### Simulador de Escenarios (`POST /api/v1/simulator/trigger`)

Escenarios disponibles desde el botón **"Simular ataque"** en la UI o por API:
`ssh_brute_force`, `port_scan`, `http_auth_spike`, `sqli_xss_probe`, `privileged_account_anomaly`.

---

## Servidor MCP de Solo Lectura (`apps/mcp`)

Expone **4 tools estrictamente de solo lectura** por transporte `stdio` (`@modelcontextprotocol/sdk`), con validación Zod, auditoría JSON a `stderr` y mitigación contra **prompt injection** (delimitación `<<<UNTRUSTED_TELEMETRY_DATA_START>>> ... <<<UNTRUSTED_TELEMETRY_DATA_END>>>` + detección de señales de inyección en metadatos):

1. `list_open_alerts`: Lista alertas abiertas filtrables por severidad, estado y táctica MITRE.
2. `correlate_ip`: Correlaciona eventos, alertas, activos objetivo, usuarios y score de riesgo de una IP.
3. `get_incident_timeline`: Obtiene la línea de tiempo forense completa de un incidente por UUID.
4. `suggest_playbook`: Sugiere el playbook estructurado de respuesta a incidentes por `incidentId` o `techniqueId` MITRE.

### Ejecución del Servidor MCP

```bash
pnpm --filter @sentinelops/mcp build
SENTINELOPS_API_URL=http://127.0.0.1:4000 node apps/mcp/dist/index.js
```

---

## Endpoints Clave de la API (`/api/v1`)

- `GET /api/v1/health` — Salud de API, almacenamiento, motor Sigma y clientes SSE.
- `GET /api/v1/openapi.json` — Especificación OpenAPI 3.1.
- `POST /api/v1/auth/login` | `POST /api/v1/auth/demo-session` | `GET /api/v1/auth/me`
- `POST /api/v1/events/ingest` — Ingesta de eventos protegida con header `X-API-Key` (SHA-256 + `timingSafeEqual`).
- `POST /api/v1/stream/ticket` + `GET /api/v1/stream` — Stream SSE en vivo con ticket de un solo uso o Bearer JWT.
- `GET /api/v1/alerts` | `PATCH /api/v1/alerts/:id/status`
- `GET /api/v1/incidents` | `GET /api/v1/incidents/:id` | `PATCH /api/v1/incidents/:id/assign` | `POST /api/v1/incidents/:id/notes`
- `GET /api/v1/correlations/:ip` | `GET /api/v1/metrics` | `GET /api/v1/playbooks` | `GET /api/v1/rules`
- `GET /api/v1/audit` *(lead/admin)* | `GET /api/v1/admin/status` *(admin)*
- `POST /api/v1/simulator/trigger` *(solo en `DEMO_MODE=true`)*
