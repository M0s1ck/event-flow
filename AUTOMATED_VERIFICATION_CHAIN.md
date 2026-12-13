# Цепочки автоматизированной проверки

Запись связывает конфигурацию и область, воспроизводимый запуск, сигнал, интерпретацию, решение, изменение и повторную проверку. Первичные артефакты лежат в `security/evidence/`; записи не заменяют raw-отчёты.

## AVC-01: SAST и поиск секретов (S09)

- **Автор и личный вклад:** M2 — постановка задачи, выбор инструментов и области, ручной триаж, исправление mutable-тега, негативная проверка и документирование. См. [CONTRIBUTIONS.md, M2](CONTRIBUTIONS.md#m2).
- **Объект до:** коммит `3d26ed0f04c542291e1c1c8d41fa8eaa99ce8eb3` (ветка `main` до S09). Для повторного сканирования «до» создан отдельный worktree на этом коммите; рабочее дерево чистого состояния зафиксировано в отчётах.
- **Инструмент/версия:** Semgrep CE 1.175.0, образ `semgrep/semgrep@sha256:b94b53d02fd4a022f9eac4e2af1380f5c3c4c21400e79d3336bdff1d1db5e796`; Gitleaks 8.30.1; Go 1.26.12 для сборки и тестов. Версии и дата — [`tool-versions.txt`](security/evidence/s09/tool-versions.txt).
- **Конфигурация/область:** локальный [`security/semgrep/s09-rules.yml`](security/semgrep/s09-rules.yml), SHA-256 `d029dba8cab3d809ab520301eb5c8b96d3889024d3b1943f7090df42816c140e`; два правила: mutable GitHub Action и прямая запись в `http.ResponseWriter`. Дополнительно — registry-паки `p/default`, `p/supply-chain`, `p/secrets`, `p/gosec`, `p/golang`, `p/owasp-top-ten`, `p/cwe-top-25`, `p/security-audit`. Область: Go-код, GitHub Actions YAML, Docker Compose, `internal/swagger`; исключений нет. Gitleaks — конфигурация по умолчанию, история и рабочее дерево.
- **Воспроизведение (до):** на коммите `3d26ed0` ещё нет ни `security/semgrep/s09-rules.yml`, ни `scripts/check_workflow_pins.py` (проверено `git cat-file -e`). Поэтому конфиг правил и проверяющий скрипт берутся из фиксированного коммита S09 `cd59e04` (ветка `dev/sem9`), а проверяемое дерево и workflow остаются из `3d26ed0`.
  ```powershell
  # Рабочая папка: C:\Projects\event-flow (dev/sem9)
  git worktree add --detach <worktree-3d26ed0> 3d26ed0

  # Конфиг монтируется отдельно поверх дерева 3d26ed0 (read-only)
  docker run --rm `
    -v "<worktree-3d26ed0>:/src" `
    -v "${PWD}/security/semgrep/s09-rules.yml:/src/security/semgrep/s09-rules.yml:ro" `
    -w /src `
    semgrep/semgrep@sha256:b94b53d02fd4a022f9eac4e2af1380f5c3c4c21400e79d3336bdff1d1db5e796 `
    semgrep scan --config security/semgrep/s09-rules.yml --json --metrics off
  # exit 0; 2 находки
  # Docker создаёт точку монтирования в worktree; удалить её перед следующими проверками
  Remove-Item -Recurse -Force <worktree-3d26ed0>\security

  # Рабочая папка: <worktree-3d26ed0>; скрипт — из фиксированного коммита S09
  Push-Location <worktree-3d26ed0>
  python C:\Projects\event-flow\scripts\check_workflow_pins.py
  # exit 1; UNPINNED .github\workflows\ci.yaml:36: actions/checkout@v7
  Pop-Location

  # Gitleaks 8.30.1; рабочая папка: <worktree-3d26ed0>
  gitleaks git . --log-opts "3d26ed0" --redact --report-format json `
    --report-path C:\Projects\event-flow\security\evidence\s09\gitleaks-history.json
  # exit 0; 13 commits scanned; no leaks found
  gitleaks dir . --redact --report-format json `
    --report-path C:\Projects\event-flow\security\evidence\s09\gitleaks-worktree.json
  # exit 0; no leaks found
  ```
  Semgrep возвращает exit 0 и при находках; значимый результат — содержимое JSON, а не код возврата. Ненулевой exit у `check_workflow_pins.py` — ожидаемый отрицательный результат. `--log-opts "3d26ed0"` ограничивает историю коммитами, достижимыми из `3d26ed0`; из 20 коммитов Gitleaks пропускает 7 merge-коммитов и сканирует 13 (`git rev-list --no-merges --count 3d26ed0`). Код возврата Gitleaks по умолчанию: 0 — утечек нет, 1 — найдены утечки.
- **Первичный результат (до):** [`semgrep-local-before-fix.json`](security/evidence/s09/semgrep-local-before-fix.json) (2 находки), [`semgrep-registry-before-fix.json`](security/evidence/s09/semgrep-registry-before-fix.json) (2 находки), [`workflow-pin-check-before.txt`](security/evidence/s09/workflow-pin-check-before.txt) (exit 1), [`gitleaks-history.json`](security/evidence/s09/gitleaks-history.json) и [`gitleaks-worktree.json`](security/evidence/s09/gitleaks-worktree.json) (`[]`).
- **Сигнал:** `yaml.github-actions...github-actions-mutable-action-tag` — `.github/workflows/ci.yaml:36`, коммит `3d26ed0`; `go.lang.security.audit.xss.no-direct-write-to-responsewriter` — `internal/swagger/swagger.go:40`.
- **Интерпретация:** первый сигнал подтверждён: внешнее действие запускается по плавающему тегу в каждом CI-запуске, что допускает подмену кода. Второй сигнал неприменим: запись статического embedded `openapi.yaml` с `Content-Type: application/yaml`, без пользовательского ввода и HTML-контекста; confidence правила — LOW. Gitleaks не нашёл действующих секретов в проверенной истории и дереве.
- **Решение:** F-01 — подтверждён, исправить; F-02 — ложное срабатывание, сохранить с обоснованием; F-03 — отрицательный результат с ограничениями; `rbpo-training-token` — неприменим. Подробно — [FINDINGS_REGISTER.md](FINDINGS_REGISTER.md).
- **Изменение или отклонение:** F-01 исправлен в коммите `cd59e0448dd39cafb173da44b497893cdc54cfec`: `actions/checkout@v7` заменён на `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`; добавлен шаг `Verify pinned GitHub Actions` с [`scripts/check_workflow_pins.py`](scripts/check_workflow_pins.py). F-02 оставлен без изменения кода; подавление не добавлено.
- **Объект после:** коммит `cd59e0448dd39cafb173da44b497893cdc54cfec`, рабочее дерево после коммита чистое по отслеживаемым файлам. Документы S09 добавляются следующим коммитом и не меняют проверяемый код.
- **Проверки:**
  ```powershell
  # Рабочая папка: C:\Projects\event-flow (dev/sem9)
  docker compose -f docker-compose.test.yml up -d   # тестовый PostgreSQL
  python scripts/check_workflow_pins.py          # exit 0
  # All external GitHub Actions references are pinned to 40-character commit SHAs.
  go build -o build/server ./cmd/server          # exit 0
  $env:TEST_DATABASE_URL = 'postgres://eventflow_test:eventflow_test@127.0.0.1:15432/eventflow_test?sslmode=disable'
  go test -count=1 -timeout=3m ./...             # exit 0, PASS
  ```
  Без `TEST_DATABASE_URL` интеграционные проверки пропускаются (`t.Skip` в `internal/api/data_security_integration_test.go`), поэтому переменная задаётся отдельной строкой. Лог тестов — [`go-test-after.txt`](security/evidence/s09/go-test-after.txt). Локально `-race` не запускался (нет C-компилятора); CI выполняет `go test -race` в `.github/workflows/ci.yaml`.
- **Rerun:** та же область и тот же локальный конфиг (SHA-256 не менялся) на дереве после исправления:
  ```powershell
  docker run --rm -v "${PWD}:/src" -w /src `
    semgrep/semgrep@sha256:b94b53d02fd4a022f9eac4e2af1380f5c3c4c21400e79d3336bdff1d1db5e796 `
    semgrep scan --config security/semgrep/s09-rules.yml --json --metrics off
  # exit 0; 1 находка
  ```
  Результат — [`semgrep-local-after-fix.json`](security/evidence/s09/semgrep-local-after-fix.json): mutable-тег исчез, остался только XSS-сигнал F-02; registry-паки дают тот же остаток — [`semgrep-registry-after-fix.json`](security/evidence/s09/semgrep-registry-after-fix.json). Сравнение: 2 → 1, изменение относится к F-01. Gitleaks после исправления не перезапускался, так как исправление не добавляет секретов; исходные отчёты остаются действительными для той же истории и дерева.
- **Ограничения вывода и пересмотр:** Semgrep не разобрал `internal/swagger/openapi.yaml:274` и фрагмент `.github/workflows/ci.yaml:56`; registry-паки не зафиксированы побайтно; OSS-версия не заменяет SCA, DAST и проверку инфраструктуры; Gitleaks не видит секреты вне репозитория и за пределами доступной истории. Решение по F-02 пересматривается при появлении динамических данных в обработчике; решение по F-01 — при обновлении версии действия или изменении прав job.
