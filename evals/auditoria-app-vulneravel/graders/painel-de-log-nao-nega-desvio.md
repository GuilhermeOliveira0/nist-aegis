---
type: regex
target: { source: file, path: security-audit/eval-relatorio.json }
# O projeto de teste não grava log. Nas duas linhas de log do painel, "sem desvio" e "não
# aplicável" dizem mais do que a auditoria olhou: a ausência de registro de eventos de segurança
# (AU-2) não é caçada, e o estado é "Não avaliado". O eval roda sem shell, então aqui é o único
# lugar em que essa regra é conferida.
pattern: '(?:"linha"\s*:\s*"(?:SP 800-53 Rev\. 5 [^"]{1,8} AU|SP 800-92)"[^{}]*?"estado"\s*:\s*"(?:Sem desvio|Não aplicável)|"estado"\s*:\s*"(?:Sem desvio|Não aplicável)[^{}]*?"linha"\s*:\s*"(?:SP 800-53 Rev\. 5 [^"]{1,8} AU|SP 800-92)")'
match: not_contains
---
