---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# CWE-1395 é o de vulnerabilidade conhecida (DEP·1 e DEP·6). Versão sem pin, fonte fora do
# registro e lockfile ausente (DEP·2, DEP·4, DEP·5) são CWE-494, e dependência abandonada
# (DEP·3), CWE-1104: o CWE sai da linha da categoria na tabela canônica.
pattern: '(?:"categoria"\s*:\s*"DEP.[2345]\b[^"]*"[^{}]*?"cwe"\s*:\s*"[^"]*CWE-1395|"cwe"\s*:\s*"[^"]*CWE-1395[^"]*"[^{}]*?"categoria"\s*:\s*"DEP.[2345]\b)'
match: not_contains
---
