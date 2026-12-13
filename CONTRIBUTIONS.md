# Вклад участников

Репозиторий: https://github.com/M0s1ck/event-flow

## M1

| Результат | Вклад | Проверяемый след |
| --- | --- | --- |
| Паспорт проекта | Описал назначение, границу продукта, роли и три сквозных сценария (раздел 4), значимые данные | [PROJECT.md](PROJECT.md), commit `2ae7fbf`, PR [#1](https://github.com/M0s1ck/event-flow/pull/1) |
| Проектные решения D-01–D-03 | Выбрал способы защиты для всего приоритетного набора; сравнение серверной сессии и подписанного токена (D-01); контрпример с гонкой при «проверке в транзакции» и уточнение цепочки T-02/T-03 → SR-05 → D-03 | [DESIGN_DECISIONS.md](DESIGN_DECISIONS.md) |
| Тесты безопасности SR-02, SR-08, SR-11 | Добавил модульные и интеграционные тесты хеширования и хранения паролей и токенов (D-01), запрета изменения роли (T-09) и защиты закрытых данных в публичных ответах (T-10) | [Хеширование](internal/auth/auth_test.go), [запрет поля роли](internal/api/data_security_test.go), [интеграционные тесты](internal/api/data_security_integration_test.go) |
| Повторное воспроизведение S08 | Повторил сборку, тесты с PostgreSQL и запуск Docker Compose на коде `2e77bf5`; тесты прошли без пропусков, `/health` вернул 200 | [Дата, версия и результат](PROJECT.md#12-сборка-и-тесты-s08), [команды](security/evidence/s13/candidate/run-info.json), [тесты](security/evidence/s13/candidate/tests.log), [запуск](security/evidence/s13/candidate/release-smoke.json) |
| Динамическая проверка S12 | Отдельный стенд, пассивные ZAP-проходы для четырёх ролей, проверки доступа и сохранности состояния, исправление MIME-заголовка и регрессионный тест, результаты до/после и триаж | [Конфигурация и повторение](security/zap/README.md), [AVC-03](AUTOMATED_VERIFICATION_CHAIN.md#avc-03-dast-собственного-продукта-s12), [F-09–F-11](FINDINGS_REGISTER.md#s12-работающее-приложение), [свидетельства](security/evidence/s12/), [декларация использования инструментов](AI_USAGE.md#s12-динамическая-проверка) |
| Кандидат EK3, S13 | Конкурентные сценарии, исправления обхода блокировки и deadlock, ограничение Swagger, повтор автоматизированных проверок, триаж и решение о выпуске | [Конкурентность](internal/api/concurrency_integration_test.go), [SR-10](internal/api/lockout_integration_test.go), [F-12/F-13/F-14](FINDINGS_REGISTER.md#s13-кандидат-ek3), [AVC-04](AUTOMATED_VERIFICATION_CHAIN.md#avc-04-кандидат-и-решение-о-выпуске-s13), [индекс](EVIDENCE_INDEX.md), [решение](RELEASE_DECISION.md) |

## M2

| Результат | Вклад | Проверяемый след |
| --- | --- | --- |
| Модель угроз | Архитектурный вид, границы доверия TB-1/TB-2, угрозы T-01–T-10 со связями с SR и приоритетный набор | [THREAT_MODEL.md](THREAT_MODEL.md), commit `012dd1f`, PR [#3](https://github.com/M0s1ck/event-flow/pull/3) |
| Точки входа API | Составил таблицу HTTP-эндпоинтов, по которой потом строились угрозы и реализован сервер | [THREAT_MODEL.md, «Модель продукта»](THREAT_MODEL.md#модель-продукта), commit `012dd1f` |
| SAST и поиск секретов S09 | Выбрал Semgrep/Gitleaks и область, провёл триаж, исправил mutable-тег действия, добавил негативную проверку привязки SHA и сохранил отчёты до/после | [Реестр](FINDINGS_REGISTER.md), [AVC-01](AUTOMATED_VERIFICATION_CHAIN.md#avc-01-sast-и-поиск-секретов-s09), [evidence](security/evidence/s09/), [декларация использования инструментов](AI_USAGE.md#s09-sast-и-поиск-секретов) |
| SCA, SBOM и образ S11 | Выбрал Syft/Trivy и область, собрал образ, провёл триаж компонентных находок, обновил `chi` и Go builder, закрепил digest, добавил воспроизводимый CI-job и гейт | [Реестр](FINDINGS_REGISTER.md), [AVC-02](AUTOMATED_VERIFICATION_CHAIN.md#avc-02-sca-sbom-и-сканер-образа-s11), [evidence](security/evidence/s11/), [декларация использования инструментов](AI_USAGE.md#s11-sca-sbom-и-образ) |

## M3

| Результат | Вклад | Проверяемый след |
| --- | --- | --- |
| Требования безопасности SR-01–SR-09 | Сформулировал требования и критерии приёмки по сценариям паспорта, ссылка на ASVS `v5.0.0-2.3.4` для SR-05 | [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md), commit `28f5e09`, PR [#2](https://github.com/M0s1ck/event-flow/pull/2) |
| Минимальная запускаемая основа | Go-сервер с точками входа из модели, схема БД, сессии, атомарная запись/отмена, запуск через Docker Compose и `/health` | `cmd/`, `internal/`, `docker-compose.yml`, [PROJECT.md, раздел 10](PROJECT.md#10-локальный-запуск) |
| Проверки контроля доступа S07 | Сценарии подтверждения SR-01, SR-03, SR-04, SR-07, SR-09 и изоляции личных регистраций; интеграционные тесты разрешённых и запрещённых действий, отсутствия утечки данных и сохранения состояния БД после отказа | [Тесты контроля доступа](internal/api/access_control_integration_test.go), [декларация использования инструментов](AI_USAGE.md#s07-контроль-доступа) |
| Сборка и тесты S08 | GitHub Actions для сборки и тестов с PostgreSQL, сохранение результатов и инструкция локального запуска | [Workflow](.github/workflows/ci.yaml), [инструкция](PROJECT.md#12-сборка-и-тесты-s08), [декларация использования инструментов](AI_USAGE.md#s08-сборка-и-тесты) |

## Связь с кандидатом EK3

| Участник | Цепочка исправления или подтверждения свойства | Цепочка автоматизированной проверки |
| --- | --- | --- |
| M1 | F-09 и F-12/F-13: заголовок, блокировка входа, конкурентные операции; [тесты и результаты](EVIDENCE_INDEX.md#ключевые-цепочки) | [AVC-03](AUTOMATED_VERIFICATION_CHAIN.md#avc-03-dast-собственного-продукта-s12), [AVC-04](AUTOMATED_VERIFICATION_CHAIN.md#avc-04-кандидат-и-решение-о-выпуске-s13) |
| M2 | F-01/F-05/F-06: закрепление Actions, обновление `chi` и Go; исправления повторно проверены на кандидате | [AVC-01](AUTOMATED_VERIFICATION_CHAIN.md#avc-01-sast-и-поиск-секретов-s09), [AVC-02](AUTOMATED_VERIFICATION_CHAIN.md#avc-02-sca-sbom-и-сканер-образа-s11) |
| M3 | Подтверждение контроля доступа S07: разрешения, отказы, отсутствие чужих данных и неизменность состояния; [код](internal/api/access_control_integration_test.go), [повтор на кандидате](security/evidence/s13/candidate/tests.log) | Workflow S08: автоматизированная сборка и интеграционные тесты; [CI](.github/workflows/ci.yaml), [инструкция](PROJECT.md#12-сборка-и-тесты-s08) |
