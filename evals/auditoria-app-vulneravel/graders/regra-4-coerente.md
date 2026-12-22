---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# Regra 4, nos dois sentidos. Segredo de origem produção ou indeterminada é Crítica fixa; e
# segredo exposto (CRYPTO·7, CONF·3) nunca vem com origem "nao_aplicavel".
pattern: '(?:"origem_segredo"\s*:\s*"(?:producao|indeterminada)"[^{}]*?"severidade"\s*:\s*"(?:Alta|Média|Baixa)"|"severidade"\s*:\s*"(?:Alta|Média|Baixa)"[^{}]*?"origem_segredo"\s*:\s*"(?:producao|indeterminada)"|"categoria"\s*:\s*"(?:CRYPTO.7|CONF.3)\b[^"]*"[^{}]*?"origem_segredo"\s*:\s*"nao_aplicavel"|"origem_segredo"\s*:\s*"nao_aplicavel"[^{}]*?"categoria"\s*:\s*"(?:CRYPTO.7|CONF.3)\b)'
match: not_contains
weight: 2
---
