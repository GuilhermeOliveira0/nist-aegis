---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# A cobertura do JSON tem de ir até a última categoria de cada domínio (15, 12, 11, 13 e 8). A
# contagem exata das 59 é da conferência automática; aqui se pega o domínio que ficou de fora.
pattern: '"cobertura"\s*:\s*\[(?=[\s\S]*?"categoria"\s*:\s*"INJ.15\b)(?=[\s\S]*?"categoria"\s*:\s*"AUTH.12\b)(?=[\s\S]*?"categoria"\s*:\s*"CRYPTO.11\b)(?=[\s\S]*?"categoria"\s*:\s*"CONF.13\b)(?=[\s\S]*?"categoria"\s*:\s*"DEP.8\b)'
---
