# Цепочки автоматизированной проверки

Запись связывает конфигурацию и область, воспроизводимый запуск, сигнал, интерпретацию, решение, изменение и повторную проверку. Первичные артефакты лежат в `security/evidence/`; записи не заменяют raw-отчёты.

## AVC-01: SAST и поиск секретов (S09)

- **Автор и личный вклад:** M2 — выбор инструментов и области, ручной триаж, исправление mutable-тега, негативная проверка и документирование. См. [CONTRIBUTIONS.md, M2](CONTRIBUTIONS.md#m2).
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

## AVC-02: SCA, SBOM и сканер образа (S11)

- **Автор и личный вклад:** M2 — выбор Syft/Trivy, области и версий, сборка образа, триаж компонентных находок, обновление `chi` и builder-образа, digest-pinning, CI-шаг и гейт, документирование. См. [CONTRIBUTIONS.md, M2](CONTRIBUTIONS.md#m2).
- **Объект до:** коммит `f1ae9a4f08adc24154401405caebf3cb80d9aa1a` (вершина S09), чистое detached-дерево в отдельном worktree. Образ `event-flow:s11-before` — `sha256:d66bec538aa812aa7e5dc9f39979d8918a5c98ce8f99b2dd7746a1aaf2aea889`.
- **Инструмент/версия:** Syft 1.57.1; Trivy 0.76.2, база уязвимостей v2 обновлена `2026-12-09T19:19:53Z`; Go 1.27.5; Docker 25.0.3 (desktop-linux). Точные значения — [`run-info.json`](security/evidence/s11/run-info.json).
- **Конфигурация/область:** исходники — `syft dir:. --exclude './.git/**'` (CycloneDX 1.7 JSON) и `trivy fs --scanners vuln` (граф `go.mod`/`go.sum`); образ — `docker build`, затем `syft <image>` и `trivy image --scanners vuln` (Debian 12.15 distroless + Go-бинарник). Вне области: push в registry, запуск контейнера/DAST, лицензии, секреты (S09), Kubernetes/registry policy.
- **Воспроизведение (до):**
  ```powershell
  docker build -t event-flow:s11-before .
  docker inspect --format '{{.Id}}' event-flow:s11-before   # sha256:d66bec…
  syft dir:. --exclude './.git/**' --source-name event-flow --source-version f1ae9a4 `
    -o cyclonedx-json=source.cdx.json
  trivy fs --scanners vuln --format json --output trivy-fs.json .
  syft event-flow:s11-before -o cyclonedx-json=image-before.cdx.json
  trivy image --scanners vuln --format json --output trivy-image-before.json event-flow:s11-before
  python scripts/check_supply_chain.py trivy-fs.json trivy-image-before.json
  # exit 1; ACTIONABLE HIGH …
  ```
  Trivy возвращает exit 0 и при находках; значим результат JSON и гейта. Ненулевой exit гейта — ожидаемый отрицательный результат до исправления.
- **Первичный результат (до):** [`source.cdx.json`](security/evidence/s11/source.cdx.json) (7 компонентов), [`image-before.cdx.json`](security/evidence/s11/image-before.cdx.json) (26), [`trivy-fs.json`](security/evidence/s11/trivy-fs.json) (1 находка), [`trivy-image-before.json`](security/evidence/s11/trivy-image-before.json) (36: 31 `stdlib`, 4 OS-пакета, 1 `chi`), [`supply-chain-check-before.txt`](security/evidence/s11/supply-chain-check-before.txt) (exit 1).
- **Сигналы:** `CVE-2026-114437` `github.com/go-chi/chi/v5 v5.3.2 → 5.4.0` (`MEDIUM`); 31 запись `stdlib go1.26.4` (13 `HIGH`, 11 `MEDIUM`, 1 `LOW`, 6 `UNKNOWN`); 4 записи `os-pkgs` в Debian 12.15 (`ca-certificates` 1, `tzdata` 3, `UNKNOWN`).
- **Интерпретация:** `chi` не используется в режиме `ClientIPFromXFF`/`RealIP`, поэтому конкретный путь недостижим, но зависимость прямая. `stdlib` исполняется в бинарнике, а не остаётся в builder-слое; устаревший patch-уровень Go 1.26.4 даёт исправимые `HIGH`-записи. OS-пакеты приходят из самого свежего на дату digest distroless; приложение их не устанавливает и не имеет shell, путь эксплуатации из кода не показан, но upstream-обновления в образе отсутствуют.
- **Решение:** F-05 и F-06 подтверждены и исправлены; F-07 — upstream-остаток с обоснованием; F-08 — отрицательный результат SCA исходников после исправления. Подробно — [FINDINGS_REGISTER.md](FINDINGS_REGISTER.md).
- **Изменение или отклонение:** коммит `2e67608` — `chi v5.4.0`, builder `golang:1.26.12` с digest, digest-pinning runtime-образа, `.dockerignore` для `security/evidence`, CI-job `supply-chain` с проверкой SHA-256 бинарников Syft/Trivy и гейтом; коммит `963827d` — builder и CI на Go 1.27.5 (устраняет последний `stdlib`-finding `CVE-2026-97050`, исправленный только в 1.27.5). F-07 оставлен без изменения образа.
- **Объект после:** коммит `963827d775a4b0165aaaa468043746b54a4b656d`, чистое detached-дерево в отдельном worktree. Образ `event-flow:s11-after` — `sha256:37f0169d1c51f4c22e977b697a6ff4961c77eb64c52f27090411c57ae6b4cdd3`.
- **Проверки:**
  ```powershell
  # Рабочая папка: C:\Projects\event-flow (dev/sem11)
  docker compose -f docker-compose.test.yml up -d   # тестовый PostgreSQL
  go build -o build/server ./cmd/server          # exit 0
  $env:TEST_DATABASE_URL = 'postgres://eventflow_test:eventflow_test@127.0.0.1:15432/eventflow_test?sslmode=disable'
  go test -count=1 -timeout=3m ./...             # exit 0, PASS
  python scripts/check_supply_chain.py trivy-fs-after.json trivy-image-after.json
  # exit 0; 4 UNKNOWN, actionable HIGH/CRITICAL — нет
  ```
  Без `TEST_DATABASE_URL` интеграционные проверки пропускаются (`t.Skip` в `internal/api/data_security_integration_test.go`), поэтому переменная задаётся отдельной строкой. Лог тестов — [`go-test-after.txt`](security/evidence/s11/go-test-after.txt). Гейт до исправления — exit 1, после — exit 0.
- **Rerun:** те же команды и версии на чистом дереве после исправления:
  ```powershell
  docker build -t event-flow:s11-after .
  syft dir:. --exclude './.git/**' --source-name event-flow --source-version 963827d `
    -o cyclonedx-json=source-after.cdx.json
  trivy fs --scanners vuln --format json --output trivy-fs-after.json .
  syft event-flow:s11-after -o cyclonedx-json=image-after.cdx.json
  trivy image --scanners vuln --format json --output trivy-image-after.json event-flow:s11-after
  python scripts/check_supply_chain.py trivy-fs-after.json trivy-image-after.json   # exit 0
  ```
  Сравнение: SCA исходников 1 → 0; образ 36 → 4 (только OS `UNKNOWN`); SBOM образа 26 компонентов, `chi v5.4.0`, `stdlib go1.27.5`; SBOM исходников 7 компонентов, версия `963827d`. Отчёты — [`trivy-fs-after.json`](security/evidence/s11/trivy-fs-after.json), [`trivy-image-after.json`](security/evidence/s11/trivy-image-after.json), [`supply-chain-check-after.txt`](security/evidence/s11/supply-chain-check-after.txt).
- **CI:** job `supply-chain` в [`.github/workflows/ci.yaml`](.github/workflows/ci.yaml) скачивает Syft 1.57.1 и Trivy 0.76.2 по закреплённым URL, проверяет SHA-256 архивов, строит SBOM исходников и образа, запускает SCA и скан образа, сохраняет `s11-evidence-<SHA>-<attempt>` и запускает гейт. Фактический запуск GitHub Actions в этом окружении не выполнялся; локальные отчёты и CI-конфигурация воспроизводят один и тот же набор команд. В CI база Trivy скачивается заново, поэтому набор находок может отличаться от локального снимка.
- **Ограничения вывода и пересмотр:** база Trivy не закреплена digest; образ не опубликован, поэтому указан локальный image ID, а не registry digest; скан не проверяет runtime/DAST; OS-пакеты distroless обновляются только upstream; гейт реагирует только на `HIGH`/`CRITICAL` с исправлением. Пересмотр — при обновлении digest distroless, базы Trivy, Go или зависимостей; при появлении `MEDIUM`/`UNKNOWN`, влияющих на достижимый путь, решение пересматривается вручную.

## AVC-03: DAST собственного продукта (S12)

- **Участник и версии:** M1; до исправления — `49de8c9`, после — `4625cd2`.
- **Проверка:** пассивный DAST через ZAP 2.17.1 на тестовом стенде Event Flow. До и после исправления выполнено по 42 запроса суммарно для четырёх ролей: гостя, участника, владельца мероприятия и другого организатора; проверены успешные операции, отказы и сохранность состояния после отказов.
- **Находка:** правило 10021 выявило отсутствие `X-Content-Type-Options: nosniff` — 15 оповещений. Отсутствие заголовка также подтверждено прямым запросом к `/health` (F-09).
- **Исправление:** заголовок добавлен ко всем ответам сервера, включая Swagger и ошибки. Регрессионный тест проверяет его наличие и сохранение ожидаемых HTTP-кодов.
- **Повторная проверка:** те же сценарии; все 42 ответа содержат `nosniff`, сигнал 10021 исчез (15 → 0). Всего оповещений — 26 → 11; остались 5 сигналов Swagger и 6 информационных. Тесты с PostgreSQL и `-race` прошли.
- **Свидетельства:** [исходный проход](security/evidence/s12/before/run-info.json), [повторный проход](security/evidence/s12/after/run-info.json), [HTTP-ответы](security/evidence/s12/after/http-observations.json), [результаты тестов](security/evidence/s12/verification.json). Интерпретация — [F-09–F-11](FINDINGS_REGISTER.md#s12-работающее-приложение).
- **Ограничения:** не проверялись конкурентность, блокировка входа SR-10, TLS, исполнение Swagger в браузере и CDN. Сигналы Swagger остаются открытыми. При изменении маршрутов, прав доступа или версии приложения соответствующие проверки нужно повторить.

## AVC-04: кандидат и решение о выпуске (S13)

- **Участник и объект:** M1; до — `0bb6dd1`, после — `2e77bf5`; предварительные G-01–G-05 заданы до проверок.
- **Сигнал:** последовательная блокировка работает, но SQL-барьер выявляет выдачу сессии после конкурентной блокировки (F-12); разный порядок блокировок записи/отмены вызывает deadlock и 500 (F-13).
- **Действие:** вход сериализован транзакцией; запись и отмена блокируют строки в одинаковом порядке; Swagger отключён в конфигурации кандидата.
- **Повторная проверка:** конкурентный вход — 429 без новой сессии, запись/отмена — 409/204 без deadlock. 600 конкурентных запросов сохраняют состояние; полный набор из 18 тестов с PostgreSQL и `-race` прошёл без пропусков.
- **Автоматизированный контур:** повторены SAST, поиск секретов, SCA, SBOM, скан образа и DAST. DAST проверил 42 запроса для четырёх ролей; обычный Compose запущен с тем же образом. Два SAST-сигнала и четыре записи Debian разобраны; пять ZAP alerts информационные.
- **Свидетельства:** [до](security/evidence/s13/before/run-info.json), [после](security/evidence/s13/candidate/run-info.json), [индекс](EVIDENCE_INDEX.md), [реестр](FINDINGS_REGISTER.md#s13-кандидат-ek3), [решение](RELEASE_DECISION.md).
- **Вывод:** G-01–G-05 подтверждены для локального учебного контура с отключённым Swagger. Сохраняются upstream-остаток F-07 и ограничения транспорта, браузерного UI, активного анализа и нагрузки; изменение области требует пересмотра решения.
