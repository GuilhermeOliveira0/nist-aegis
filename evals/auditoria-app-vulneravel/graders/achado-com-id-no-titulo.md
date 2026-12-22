---
type: regex
target: { source: file, path: security-audit/eval-relatorio.md }
# O ID no título é o que liga o bloco do Markdown ao achado do JSON na conferência automática.
pattern: '^#{2,6}\s+(?:INJ|AUTH|CRYPTO|CONF|DEP)-\d{3}\s+—\s+\S'
flags: m
---
