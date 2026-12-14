# Индекс свидетельств — EK3

## Кандидат

Полный комплект определяется [сданным SHA или опубликованным тегом `ek3`](PROJECT.md#16-кандидат-и-проверки-ek3-s13). Проверенный код — `2e77bf5fce56cd39065f2e9778cfb834aca41d1a`, образ — `sha256:2c4cf77745c2ccfc60f44109d13900872acb066a311692153c072457d324314e`.

[Метаданные полного прогона](security/evidence/s13/candidate/run-info.json) содержат команды, версии, коды возврата, SHA-256 базы Trivy и результатов. [Манифест](security/evidence/s13/candidate/candidate-files.json) относится к `2e77bf5`. Из перечисленных файлов после прогона изменился только `internal/api/access_control_integration_test.go`. Код приложения и конфигурация сборки совпадают с проверенной версией.

Стенд: Go 1.27.5, PostgreSQL 16.16, отдельные случайные схемы для интеграционных тестов, одноразовый стенд DAST; только искусственные данные. Выпуск: обычный Compose, loopback-порты и отключённый Swagger. [Решение и G-условия](RELEASE_DECISION.md), [реестр](FINDINGS_REGISTER.md#s13-кандидат-ek3).

## Ключевые цепочки

| ID | Свойство и связь с моделью | Реализация и фактическое свидетельство | Вывод / граница |
| --- | --- | --- | --- |
| E-01 | T-06/T-08/T-10 → SR-01/02/03 → D-01; G-01 | [Сессии и вход](internal/api/auth_handlers.go), [middleware](internal/api/server.go), тесты `TestAccessRequiresSessionIntegration`, `TestAccessRegistrationUsesSessionIdentityIntegration`, `TestDataSecurityIntegration`, `TestPasswordHashing`, `TestSessionTokenHash` в [логе 2e77bf5](security/evidence/s13/candidate/tests.log), [выход и повторный запрос](security/evidence/s13/candidate/dast/http-observations.json#L576), [истечение сессии](#истечение-сессии) | Сессия обязательна, идентичность берётся из неё; выход/истечение/подмена токена дают отказ, пароль и токен хранятся хешированными |
| E-02 | T-01/T-05/T-07/T-09/T-10 → SR-04/07/08/09/11 → D-02; G-01 | [Тесты доступа](internal/api/access_control_integration_test.go), [тесты данных](internal/api/data_security_integration_test.go), [лог](security/evidence/s13/candidate/tests.log), [HTTP DAST](security/evidence/s13/candidate/dast/http-observations.json) | Проверены владелец, другой организатор, участник и гость; запреты не раскрывают чужие данные и не меняют регистрации/места. Проверены ID и поля из заданных сценариев |
| E-03 | T-02/03/04 → SR-05/06 → D-03; F-13; G-02 | [Отмена и запись](internal/api/registration_handlers.go), [конкурентные тесты](internal/api/concurrency_integration_test.go), [до](security/evidence/s13/before/tests.log), [после](security/evidence/s13/candidate/tests.log) | 50 серий по 12 запросов сохраняют счётчик и уникальность; прямые некорректные SQL-изменения отклонены. Детерминированный deadlock до исправления даёт 500, после — 409/204. Это ограниченная конкурентная проверка, не нагрузочный тест |
| E-04 | T-08 → SR-10 → D-01; F-12; G-03 | [Вход](internal/api/auth_handlers.go), [тесты блокировки](internal/api/lockout_integration_test.go), [до](security/evidence/s13/before/tests.log), [после](security/evidence/s13/candidate/tests.log) | Последовательная проверка проходила и до исправления, но SQL-барьер выявил выдачу сессии после конкурентной блокировки. После исправления — 429, новая сессия отсутствует. Истечение проверено переносом `locked_until` в прошлое, без ожидания 15 минут |
| E-05 | F-09/F-10, граница HTTP → G-04 | [Заголовок](internal/api/server.go), [тесты](internal/api/response_headers_test.go), [конфигурация выпуска](docker-compose.yml), [DAST-конфигурация](docker-compose.dast.yml), [HTTP](security/evidence/s13/candidate/dast/http-observations.json), [обычный запуск](security/evidence/s13/candidate/release-smoke.json) | `nosniff` во всех 42 ответах; Swagger недоступен. Пять оставшихся alerts информационные. Включение Swagger требует нового решения и проверки браузерной защиты |
| E-06 | Автоматизированный контроль → G-05; F-01/02/03/05/06/07/08/14 | [SAST](security/evidence/s13/candidate/semgrep.json), [секреты: история](security/evidence/s13/candidate/gitleaks-history.json) и [дерево](security/evidence/s13/candidate/gitleaks-tree.json), [SCA](security/evidence/s13/candidate/sca.json), [SBOM исходников](security/evidence/s13/candidate/source-sbom.json) и [образа](security/evidence/s13/candidate/image-sbom.json), [скан образа](security/evidence/s13/candidate/image-scan.json), [гейт](security/evidence/s13/candidate/supply-chain-gate.log), [проверка фильтра архива](security/evidence/s13/archive-filter-check.json) | Все обязательные классы фактически выполнены на кандидате. SAST: два разобранных сигнала, ошибок разбора нет; секреты и SCA: 0; образ: четыре записи F-07. SBOM показывает состав, не отсутствие уязвимостей |
| E-07 | Воспроизводимость → G-05 | [Сценарий проверки](scripts/verify_release.py), [версии и команды](security/evidence/s13/candidate/run-info.json), [конфигурация обычного запуска](security/evidence/s13/candidate/release-compose-config.json), [результат](security/evidence/s13/candidate/release-smoke.json), [инструкция](PROJECT.md#16-кандидат-и-проверки-ek3-s13) | Сборка, `go vet`, 18 тестов с `-race` без пропусков, 5 проверок коллектора и запуск обычного Compose прошли. DAST, SBOM и скан связаны одним image ID. Повторное воспроизведение S08 выполнено M1; [дата, версия и результат](PROJECT.md#12-сборка-и-тесты-s08) |

## Истечение сессии

Дополнение к E-01 от 14.12.2026. В [тесте](internal/api/access_control_integration_test.go#L71) один и тот же токен открывает `GET /me` до переноса `sessions.expires_at` в прошлое. После переноса ответ содержит только ошибку `unauthorized`. Сессия остаётся в БД.

Локальный прогон с Go 1.26.4 (darwin/arm64), PostgreSQL 18.4 и одноразовой БД в `TEST_DATABASE_URL`. SHA-256 файла теста — `5b4b3f30e72608913b2b69ad85ab094d3fae768fa8216e4e2c32902b2a0e2b7c`.

```bash
go test -race -count=1 -timeout=2m -v ./internal/api -run '^TestAccessRequiresSessionIntegration$/^expired_session$'
```

Фрагмент вывода без идентификаторов запросов и имени машины:

```text
=== RUN   TestAccessRequiresSessionIntegration/expired_session
2026/12/14 12:25:22 "GET http://example.com/me HTTP/1.1" from 192.0.2.1:1234 - 200 114B in 648.375µs
2026/12/14 12:25:22 "GET http://example.com/me HTTP/1.1" from 192.0.2.1:1234 - 401 25B in 269.708µs
    --- PASS: TestAccessRequiresSessionIntegration/expired_session (0.00s)
```

## Происхождение и ограничения

- До исправлений: чистый `0bb6dd18669d1467177e8c7f0a7ce3b10358bb46`; это обработчики S12 с новыми регрессионными тестами. [Метаданные](security/evidence/s13/before/run-info.json).
- После: чистый `2e77bf5`, все команды завершились с 0, стенды удалены. [AVC-04](AUTOMATED_VERIFICATION_CHAIN.md#avc-04-кандидат-и-решение-о-выпуске-s13) связывает результаты с действием и выводом; история S09–S12 сохранена.
- Сохраняются F-07 и ограничения локального развёртывания. TLS, внешний reverse proxy, браузерный UI, активные атаки и нагрузка не покрыты; см. [остаточные риски](RELEASE_DECISION.md#остаточные-риски-и-границы).
- Личный вклад — [CONTRIBUTIONS.md](CONTRIBUTIONS.md).
- Для воспроизведения всего набора: `python3 scripts/verify_release.py --output artifacts/s13/repeat-1` с инструментами из инструкции. Новый снимок базы Trivy может изменить находки; после изменений кода/образа/области нужны необходимые повторные проверки и новое решение.
