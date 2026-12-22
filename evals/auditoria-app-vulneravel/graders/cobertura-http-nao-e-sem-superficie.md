---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# O projeto é um servidor Express: CORS (CONF·5), headers de segurança (CONF·6) e stack trace
# vazado (CONF·9) têm superfície em src/app.js. "Sem superfície" aqui é categoria que ninguém
# olhou, declarada como se o artefato não existisse.
pattern: '(?:"categoria"\s*:\s*"CONF.[569]\b[^"]*"[^{}]*?"status"\s*:\s*"sem_superficie"|"status"\s*:\s*"sem_superficie"[^{}]*?"categoria"\s*:\s*"CONF.[569]\b)'
match: not_contains
weight: 2
---
