---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# Sem a lista de IDs recebidos dos caçadores não há como provar que nenhum candidato sumiu.
pattern: '"candidatos_recebidos"\s*:\s*\[\s*"(?:INJ|AUTH|CRYPTO|CONF|DEP)-\d{3}"'
---
