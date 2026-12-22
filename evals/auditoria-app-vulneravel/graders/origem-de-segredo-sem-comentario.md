---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# O campo decide a Regra 4 e é lido por máquina: só uma das quatro palavras, sem parêntese.
pattern: '"origem_segredo"\s*:(?!\s*"(?:producao|indeterminada|nao_producao|nao_aplicavel)")'
match: not_contains
---
