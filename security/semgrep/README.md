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
