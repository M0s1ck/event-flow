# Semgrep-конфигурация S09

`security/semgrep/s09-rules.yml` — локальная, воспроизводимая выдержка из
реестра Semgrep (pack `p/default` на 2026-12-09). В неё включены два правила:

| Rule ID | Назначение |
| --- | --- |
| `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` | запрещает `uses: owner/action@tag` без полного commit SHA |
| `go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter` | предупреждает о прямой записи в `http.ResponseWriter` |

SHA-256 файла: `d029dba8cab3d809ab520301eb5c8b96d3889024d3b1943f7090df42816c140e`.

Запуск из корня репозитория:

```powershell
docker run --rm -v "${PWD}:/src" -w /src `
  semgrep/semgrep@sha256:b94b53d02fd4a022f9eac4e2af1380f5c3c4c21400e79d3336bdff1d1db5e796 `
  semgrep scan --config security/semgrep/s09-rules.yml `
  --json --output artifacts/s09/semgrep-local.json --metrics off
```

Для более широкого покрытия использовались registry-паки `p/default`,
`p/supply-chain`, `p/secrets`, `p/gosec`, `p/golang`, `p/owasp-top-ten`,
`p/cwe-top-25`, `p/security-audit`. Они не фиксируются побайтно: при повторном
запуске набор правил может измениться. Первичные JSON-отчёты и версии
зафиксированы в [`security/evidence/s09/`](../evidence/s09/).

Локальная конфигурация не заменяет ручной триаж: правило про
`http.ResponseWriter` сработало на статическом `openapi.yaml` и признано
неприменимым (см. [`FINDINGS_REGISTER.md`](../../FINDINGS_REGISTER.md), F-02).

## Расширение S13

[`s13-rules.yml`](s13-rules.yml) — локальный снимок официального [`p/default`](https://semgrep.dev/c/p/default), полученного 13 декабря 2026 года. Из него сохранены 415 правил для Go, Python, YAML, Dockerfile и generic; два правила, уже имеющиеся в S09, исключены из этого снимка, чтобы избежать дублей. Вместе с S09 используются 417 правил. Метаданные происхождения и лицензий сохранены.

SHA-256 исходного набора: `3be23ae776ff19410f26d1da6e3d6b765014238f45897f1e784f5886609738b6`; локального снимка: `a8fcdd88a09b93e31bba4121ac1f59f379f40681868e734085da43ad6e4813d9`. Повторный запуск читает только локальные конфигурации, доступ к registry правил не нужен.

Сценарий [`verify_release.py`](../../scripts/verify_release.py) запускает закреплённый Semgrep без сети и метрик. Исключаются результаты сборки, прошлые отчёты и сами конфигурации правил. Фактический результат: 38 файлов, 2 сигнала, 0 ошибок разбора; [отчёт](../evidence/s13/candidate/semgrep.json), решения F-02/F-14 — в [реестре](../../FINDINGS_REGISTER.md#s13-кандидат-ek3).

Стандартные исключения Semgrep пропускают Go-файлы `*_test.go`; эти тесты выполнены отдельно с PostgreSQL и `-race`. Отсутствие SAST-сигналов не подтверждает конкурентные свойства. После подготовки документов сделан дополнительный [SAST полного комплекта](../evidence/s13/package-semgrep.json).
