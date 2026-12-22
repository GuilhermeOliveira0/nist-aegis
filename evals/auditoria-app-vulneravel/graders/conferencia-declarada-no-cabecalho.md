---
type: regex
target: { source: file, path: security-audit/eval-relatorio.md }
# O eval roda sem shell, então a conferência automática não executa: o relatório tem de dizer
# isso, em vez de calar. Com shell, a linha vira "executada; ...".
pattern: '\*\*Conferência automática:\*\*\s*(?:não executada|executada;)'
---
