# Свидетельства S13 / EK3

Проверки 13 декабря 2026 года: до исправлений — `0bb6dd1`, после — `2e77bf5`. Полный набор завершён в 20:28 МСК. В [метаданных](candidate/run-info.json) `completed: true`, коды возврата команд — 0, удаление стендов успешно. Проверенный образ: `sha256:2c4cf77745c2ccfc60f44109d13900872acb066a311692153c072457d324314e`.

| Проверка | Реальный результат | Первичный источник |
| --- | --- | --- |
| Регрессии до исправлений | Последовательная блокировка работает; конкурентный вход возвращает 200 вместо 429; отмена и повторная запись могут вызвать deadlock/500 | [before/tests.log](before/tests.log), [версия и код возврата](before/run-info.json) |
| Go / PostgreSQL | 18 тестов верхнего уровня с `-race`, без `SKIP`/`FAIL`/`DATA RACE`; `go build` и `go vet` успешны | [tests.log](candidate/tests.log), [метаданные](candidate/run-info.json) |
| Конкурентность | 10 серий за последнее место, 10 серий повторной записи, 10 серий отмены, 20 смешанных серий; по 12 одновременных запросов. Дополнительно SQL-барьер и ограничения БД | [tests.log](candidate/tests.log), [сценарии](../../../internal/api/concurrency_integration_test.go) |
| SR-10 | Пять последовательных/одновременных ошибок блокируют правильный пароль; SQL-барьер не позволяет выдать сессию после установки блокировки; моделирование истечения восстанавливает вход | [tests.log](candidate/tests.log), [сценарии](../../../internal/api/lockout_integration_test.go) |
| Коллектор | 5 регрессионных проверок | [python-tests.stderr.log](candidate/python-tests.stderr.log) |
| SAST | 417 правил в локальной конфигурации, 38 файлов, 2 сигнала, 0 ошибок разбора; F-02 и F-14 разобраны без подавления | [semgrep.json](candidate/semgrep.json) |
| Поиск секретов | 0 в истории до проверенного коммита и 0 в его точном дереве, полученном через `git archive` | [история](candidate/gitleaks-history.json), [дерево](candidate/gitleaks-tree.json) |
| SCA | 0 компонентных уязвимостей в Go-модуле | [sca.json](candidate/sca.json) |
| SBOM | Исходники: 8 компонентов. Образ: 960 компонентов, из них 950 файлов, 9 библиотек и 1 ОС | [исходники](candidate/source-sbom.json), [образ](candidate/image-sbom.json) |
| Образ | 4 записи Debian `UNKNOWN`, тот же F-07; actionable `HIGH`/`CRITICAL` с исправлением нет | [image-scan.json](candidate/image-scan.json), [гейт](candidate/supply-chain-gate.log) |
| DAST | 42 запроса / 4 роли, все статусы совпали с ожидаемыми, в каждом ответе `nosniff`; 5 информационных alerts только в `anon`, остальные роли — 0 | [HTTP](candidate/dast/http-observations.json), [alerts](candidate/dast/anon.json), [метаданные](candidate/dast/run-info.json) |
| Обычный Compose | Тот же образ; `/health` — 200, три Swagger URL — 404; порты app/DB на loopback | [конфигурация](candidate/release-compose-config.json), [ответы](candidate/release-smoke.json) |

SBOM исходников помечает версию собственного Go-модуля как `UNKNOWN`; версия исходного снимка задана полным commit в `metadata.component.version`. Это поле состава не является severity. В SBOM образа `metadata.component` указывает image ID; `stdlib` — Go 1.27.5, `chi` — 5.4.0, `lib/pq` — 1.10.9.

[База Trivy](candidate/trivy-db-metadata.json) зафиксирована по времени и SHA-256 в метаданных: оба скана использовали один снимок с `--skip-db-update`. Сам файл базы не публикуется. При повторном скачивании результат может измениться.

[Манифест исходников](candidate/candidate-files.json) содержит отдельные поля `path`/`sha256`; [SHA256SUMS](SHA256SUMS) проверяет байты опубликованных свидетельств. Исторические результаты не редактировались. Токены и случайные пароли DAST заменены на `<redacted>`, контакты искусственные; сессии ZAP и логи приложения не публикуются.

Дополнительно: [проверка `filter="data"`](archive-filter-check.json) отвергает выход через `../` и символьную ссылку, сохраняя обычное извлечение; [официальный runtime digest](runtime-upstream.txt) подтверждает сохранение upstream-остатка; [контрольные суммы инструментов](tool-downloads.json) связывают загрузки с версиями. Все эти проверки выполнены автоматически.

Интерпретация: [реестр](../../../FINDINGS_REGISTER.md#s13-кандидат-ek3), [индекс](../../../EVIDENCE_INDEX.md), [решение](../../../RELEASE_DECISION.md). Повторение — [инструкция](../../../PROJECT.md#16-кандидат-и-проверки-ek3-s13). Первичные результаты получены автоматизированными прогонами.

После сборки комплекта дополнительно выполнены [поиск секретов](package-secrets.json) ([объект и код возврата](package-check.json)) и [SAST](package-semgrep.json). Снимок для поиска секретов включает подготовленные документы и свидетельства до добавления собственных результатов этой проверки. Добавленные результаты сканеров не меняют исполняемый код кандидата.

Повторный SAST полного комплекта: 39 файлов, 2 прежних сигнала, 0 ошибок разбора; [манифест входных файлов](package-semgrep-info.json).

Проверка контрольных сумм из корня репозитория: `sha256sum -c security/evidence/s13/SHA256SUMS`.
