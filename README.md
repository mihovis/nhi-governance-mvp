# NHI Governance Platform (MVP)

Платформа инвентаризации, оценки рисков и управления жизненным циклом **нечеловеческих идентичностей (Non-Human Identities — NHI)** в DevSecOps-контуре: API-ключей, ServiceAccount, OAuth-токенов, SSH-ключей и TLS-сертификатов.

## Ключевые возможности

- **Безагентный Read-Only аудит конфигураций**:
  - Парсер Kubernetes-манифестов (`ServiceAccount`, `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `Secret`).
  - Поиск захардкоженных секретов в `.env`, CI/CD-конфигах (`.github/workflows`, `.gitlab-ci.yml`) и JSON по регулярным выражениям и энтропии Шеннона.
- **Risk & Compliance Engine**:
  - **Over-Permissioning (+40)**: права уровня `admin`, `cluster-admin`, `*`, `write:all`, `secrets:*`.
  - **Вечный секрет (+30)**: `expires_at is None` или срок жизни > 365 дней.
  - **Теневой / сиротский ключ (+30)**: `owner is None` или `last_used_at` старше 90 дней.
  - **Утечка в коде (+50)**: обнаружение хардкода секрета в репозитории/конфиге.
  - Автоматическая генерация рекомендаций по принципу наименьших привилегий (*Least Privilege*).
- **Enterprise Dark-Slate UI** (встроен в единый контейнер FastAPI):
  - Executive Summary дашборд для CISO (KPI + графики Chart.js).
  - Единый реестр NHI с фильтрацией, модальным окном Least Privilege и кнопкой ротации.
  - Интерактивный граф связей (Cytoscape.js): `Источник → NHI → Целевой ресурс` с подсветкой критических цепочек.
  - PoC Read-Only Scanner для мгновенной проверки файлов.
  - Журнал аудита и экспорт отчёта **ФСТЭК № 117 / ГОСТ Р 57580.1** (HTML / CSV / JSON).

## Архитектура

```text
┌────────────────────────────────────────────────────────────────────┐
│                    Single Docker Container                         │
│                                                                    │
│  Web UI (app/static: Tailwind + Chart.js + Cytoscape.js)           │
│         │                                                          │
│         ▼                                                          │
│  FastAPI REST API (app/main.py, app/api/routes.py)                 │
│    ├── /api/nhi           (инвентарь и фильтры)                    │
│    ├── /api/stats         (KPI и аналитика для дашборда)           │
│    ├── /api/scan/upload   (Read-Only аудит YAML / .env / JSON)     │
│    ├── /api/nhi/{id}/rotate (безопасная ротация + аудит)           │
│    ├── /api/audit-log     (журнал событий)                         │
│    └── /api/compliance/report (отчёт ФСТЭК / ГОСТ: html/csv/json) │
│         │                                                          │
│         ├──► Risk & Compliance Engine (app/engine/risk_engine.py)  │
│         ├──► Read-Only Scanners (app/scanners/)                    │
│         └──► SQLite + SQLAlchemy ORM (/app/data/nhi_governance.db) │
└────────────────────────────────────────────────────────────────────┘
```

При первом запуске с пустой БД автоматически выполняется `app/seed.py` — создаются 28 реалистичных NHI из `GitHub`, `Kubernetes`, `Vault` и `CI/CD` и первичные записи в журнале аудита.

## Запуск в Docker (рекомендуемый способ)

### Вариант 1: Docker Compose (одной командой)

```bash
docker compose up -d --build
```

Контейнер запустится от непривилегированного пользователя `appuser`, смонтирует именованный volume `nhi_data` в `/app/data` для сохранения SQLite-базы и журнала аудита, а также активирует `HEALTHCHECK` на `/api/stats`.

- Веб-интерфейс: `http://localhost:8000/`
- Swagger UI: `http://localhost:8000/docs`

Остановка:

```bash
docker compose down
```

### Вариант 2: `docker build` + `docker run`

```bash
docker build -t nhi-governance:latest .
docker run -d \
  --name nhi-governance \
  -p 8000:8000 \
  -v nhi_data:/app/data \
  nhi-governance:latest
```

## Локальная разработка и тесты

```bash
python -m venv .venv
# Windows:
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\pytest -v
.venv\Scripts\uvicorn app.main:app --reload --port 8000
```

## Примеры тестовых файлов для Экспресс-аудита (`POST /api/scan/upload`)

Вы можете сохранить любой из примеров ниже и загрузить его во вкладке **«Экспресс-аудит (PoC)»** или через `curl`:

### 1. Kubernetes манифест с избыточными правами (`k8s-rbac-test.yaml`)

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: legacy-deployer
  namespace: prod-payments
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: legacy-deployer-cluster-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: legacy-deployer
    namespace: prod-payments
---
apiVersion: v1
kind: Secret
metadata:
  name: hardcoded-db-token
  namespace: prod-payments
type: Opaque
stringData:
  DB_AUTH_TOKEN: prod_token_9f8a7b6c5d4e3f2a1b0c
```

### 2. Файл переменных окружения с утечками (`.env.test`)

```env
# Безопасный placeholder (игнорируется сканером)
APP_ENV=production
VAULT_TOKEN=${VAULT_RUNTIME_TOKEN}

# Утечки (обнаруживаются по regex и энтропии Шеннона)
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
GITHUB_DEPLOY_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx
STRIPE_API_KEY=sk-live-9876543210abcdefghijklmnop
CUSTOM_WEBHOOK_SECRET=Kx9mP2vQ8zL4nR7wT1yB6cF3hJ5dN0sA
```

Отправка через `curl`:

```bash
curl -X POST http://localhost:8000/api/scan/upload \
  -F "file=@k8s-rbac-test.yaml"
```
