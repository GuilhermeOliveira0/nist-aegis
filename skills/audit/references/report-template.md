# Template do relatório

O relatório é gravado em `security-audit/nist-audit-YYYY-MM-DD.md`, com a data da execução, ou
no caminho pedido com `--relatorio`. Se o arquivo já existir, anexe sufixo incremental: `-2`,
`-3`. **Nunca sobrescreva.** Ao lado dele vai um JSON com o mesmo nome e extensão `.json`
(formato no fim desta página), e a pasta `security-audit/` leva um `.gitignore` com `*`.

A ordem das seções é fixa. Um exemplo canônico de achado preenchido está em
[../assets/finding-example.md](../assets/finding-example.md).

Depois de gravados, os dois arquivos passam pela **conferência automática**
(`scripts/conferir_relatorio.py`), que não usa modelo: ela confere o relatório contra os arquivos
em disco, a tabela canônica e o JSON, calcula a comparação com a execução anterior e grava o
resultado. São dela, e só dela: a linha `Conferência automática` do cabeçalho (o redator a
escreve como `não executada`), o campo **Estado** definitivo de cada achado, o conteúdo entre as
marcas `<!-- nist:comparativo -->` e o **Apêndice C**, com as divergências encontradas.

---

## Esqueleto do relatório

````markdown
# Auditoria de segurança NIST — <nome do projeto>

- **Data da execução:** YYYY-MM-DD
- **Versão do plugin:** <versão de .claude-plugin/plugin.json>
- **Escopo varrido:** <completo | subdiretório <caminho> | diff <base>...HEAD com N arquivos>; <N arquivos elegíveis, contagem exata do inventário ou aproximada>
- **Norma de referência:** SP 800-218 (SSDF) v1.1, com apoio de SP 800-53 Rev. 5 (release 5.2.0),
  CSF 2.0, SP 800-63B-4, FIPS 140-3 / SP 800-131A Rev. 2, SP 800-190, SP 800-92; OWASP Top 10:2025
- **Relatório anterior comparado:** <caminho, escopo e versão do plugin dele, ou "nenhum — primeira execução", ou o motivo de não comparar>
- **Conferência automática:** não executada

> Esta auditoria lê código e configuração. Ela aponta desvios encontrados no escopo analisado e
> **não certifica conformidade** com nenhuma publicação do NIST.

## 1. Sumário executivo

<Dois a quatro parágrafos em linguagem de negócio, legíveis por quem não é técnico. Sem jargão,
sem nome de função, sem trecho de código. Diga o que está exposto, para quem, e o que acontece
se for explorado.>

### Contagem por severidade

| Severidade | Quantidade |
| :--- | ---: |
| Crítica | N |
| Alta | N |
| Média | N |
| Baixa | N |
| **Total** | **N** |

### Riscos de maior impacto

1. <Um risco por linha, em linguagem de negócio, ordenado por impacto.>

### Comparativo com a execução anterior

<Omitir esta subseção inteira na primeira execução e quando não houver relatório comparável.
Havendo, as duas marcas abaixo vão cada uma sozinha na linha, e o que fica entre elas é
substituído pela conferência automática.>

<!-- nist:comparativo -->
Comparação preliminar, feita pelo redator sem a conferência automática.

| Indicador | Execução anterior (YYYY-MM-DD) | Esta execução | Variação |
| :--- | ---: | ---: | ---: |
| Crítica | N | N | +N / -N |
| Alta | N | N | +N / -N |
| Média | N | N | +N / -N |
| Baixa | N | N | +N / -N |

As contagens comparam só arquivos cobertos pelas duas execuções.

#### Não reencontrados — revalidar

<Uma linha cada: ID, título, severidade que tinha, arquivo. Todo achado anterior que não
reapareceu entra aqui: o redator não marca corrigido.>

#### Reclassificados como falso positivo

<Achados da execução anterior que agora foram descartados pelo validador, com o motivo do
Apêndice A.>

<Achados anteriores fora do escopo desta execução não são comparados: registre só a quantidade.>
<!-- /nist:comparativo -->

## 2. Painel de conformidade NIST

| Publicação / Função | Estado observado | Achados relacionados | Cobertura |
| :--- | :--- | :--- | :--- |
| SP 800-218 PO.3/PO.5 | <estado> | <títulos ou "nenhum"> | <categorias que alimentam a linha e o status de cada uma> |
| SP 800-218 PW.4 | … | … | … |
| SP 800-218 PW.5 | … | … | … |
| SP 800-218 PW.7 | Não avaliado — prática de processo | nenhum | nenhuma categoria |
| SP 800-218 PW.8 | Não avaliado — prática de processo | nenhum | nenhuma categoria |
| SP 800-218 PW.9 | … | … | … |
| SP 800-218 RV.1 | … | … | … |
| SP 800-53 Rev. 5 — AC | … | … | … |
| SP 800-53 Rev. 5 — IA | … | … | … |
| SP 800-53 Rev. 5 — SC | … | … | … |
| SP 800-53 Rev. 5 — SI | … | … | … |
| SP 800-53 Rev. 5 — AU | … | … | … (AU-2, evento de segurança não registrado, não é caçado) |
| SP 800-53 Rev. 5 — CM | … | … | … |
| SP 800-53 Rev. 5 — RA | … | … | … |
| SP 800-53 Rev. 5 — SR | … | … | … |
| CSF 2.0 — PR.AA | … | … | … |
| CSF 2.0 — PR.DS | … | … | … |
| CSF 2.0 — PR.PS | … | … | … |
| CSF 2.0 — PR.IR | … | … | … |
| CSF 2.0 — ID.RA | … | … | … |
| CSF 2.0 — GV.SC | … | … | … |
| CSF 2.0 — DE.CM | Não avaliado — monitoramento é operação | nenhum | nenhuma categoria |
| SP 800-63B-4 | … | … | … |
| FIPS 140-3 / SP 800-131A | … | … | … (e se o requisito FIPS foi declarado ou presumido ausente) |
| SP 800-190 | … | … | … |
| SP 800-92 | … | … | … |

**Regra dos estados.** As categorias que alimentam cada linha saem da tabela canônica de
`nist-mapping.md`, e o status de cada categoria vem da cobertura devolvida pelos caçadores.

1. **Desvio (maior severidade: X)** — pelo menos um achado validado vem de uma categoria que
   alimenta a linha.
2. **Não avaliado — <motivo>** — nenhuma categoria alimenta a linha, ou alguma que alimenta está
   `nao_verificada`, ou o domínio correspondente não rodou. **Nas duas linhas de log**
   (`SP 800-53 Rev. 5 — AU` e `SP 800-92`), também quando a CRYPTO·11 está `sem_superficie`: o
   projeto não grava log, e a ausência de registro de eventos de segurança (AU-2) não é caçada
   nesta versão. O estado, nesse caso, é este texto:
   `Não avaliado — o projeto não grava log; ausência de registro de eventos (AU-2) não é caçada`.
3. **Não aplicável — superfície ausente: <qual>** — todas as categorias que alimentam a linha
   estão `sem_superficie`. Nunca nas duas linhas de log: log ausente não é superfície ausente, é
   o desvio que o AU-2 descreve, e cai na regra 2.
4. **Sem desvio no escopo analisado** — nos demais casos. Nas linhas de log, só quando o projeto
   grava log e as categorias de log foram verificadas sem achado.

Nunca use "Conforme", "Parcial" nem "Não conforme".

O painel sai **inteiro**: todas as linhas acima, na primeira coluna como estão escritas, mesmo as
que ficam "Não avaliado" ou "Não aplicável". Linha omitida é divergência na conferência
automática — o painel sem a linha do desvio pareceria melhor do que o projeto está.

## 3. Achados

Agrupados por severidade decrescente: Críticos, Altos, Médios, Baixos. Dentro de cada grupo,
ordene por arquivo e linha. Cada achado segue o gabarito da seção seguinte deste documento.

### 3.1 Críticos
### 3.2 Altos
### 3.3 Médios
### 3.4 Baixos

Grupo sem achados recebe a linha `Nenhum achado nesta severidade.`

## 4. Plano de remediação priorizado

Ordem de correção por severidade e esforço. Dentro da mesma severidade, o menor esforço vem
primeiro.

| # | Achado | Severidade | Esforço | Arquivos tocados | Depende de |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | <título> | Crítica | Baixo / Médio / Alto | <lista> | <item # ou "nada"> |

Critério de esforço: **Baixo** = mudança local em um arquivo, sem alteração de contrato;
**Médio** = mudança em vários arquivos ou troca de biblioteca; **Alto** = mudança de arquitetura,
de esquema de dados ou de fluxo de autenticação.

## Apêndice A — Candidatos descartados

| ID | Candidato | Arquivo:linha | Domínio | Motivo do descarte |
| :--- | :--- | :--- | :--- | :--- |
| <ID> | <título do candidato> | <caminho:linha> | <caçador de origem> | <padrão FP-NN citado, "evidência não reproduzível", ou a conclusão dos passos 1 a 3> |

<Candidatos fundidos em outro achado na deduplicação: uma linha com os IDs e o achado que os
absorveu, ou "nenhum".>

## Apêndice B — O que a varredura não cobriu

- **Cobertura por domínio:** <para cada caçador, as categorias com status `nao_verificada` ou
  `sem_superficie` e a observação do caçador, copiada; e os arquivos da superfície que ficaram
  sem leitura.>
- **Arquivos fora de toda superfície:** <o `fora_de_superficie` do mapa — arquivos elegíveis que
  nenhum caçador foi instruído a ler —, por diretório, com a quantidade e o motivo; ou "nenhum".>
- **Domínios fora de escopo:** <segurança de memória em C/C++ quando o inventário detectar
  código C/C++; práticas SSDF de processo (PO.1, PO.2, PO.4, PS.1, PS.2, PS.3, PW.1, PW.2, PW.6,
  PW.7, PW.8, RV.2, RV.3); limite de tentativas de login (SP 800-63B-4 §3.2.2) e evento de
  segurança não registrado (AU-2), não caçados nesta versão.>
- **Escopo reduzido por decisão:** <critério aplicado no controle de escopo, ou "nenhum — varredura completa".>
- **Diretórios excluídos:** <lista do inventário.>
- **Consulta de vulnerabilidades em dependências:** <fonte, status, quantos pacotes foram
  enviados ao OSV e quantos não foram (e por quê), estado da base NVD local e cada item de
  `lacunas` (arquivo de dependência cujos pacotes não foram avaliados) — copiado do cabeçalho do
  caçador, nunca inferido. Consulta pendente ou parcial não é ausência de vulnerabilidade.>
- **Requisito FIPS:** <declarado pelo argumento `--fips` ou por evidência no repositório, ou
  presumido ausente.>
- **Conteúdo que tentou dirigir a auditoria:** <cada `tentativa_injecao` consolidada: arquivo:linha
  e o resumo recebido, sem copiar o texto original. "Nenhum" quando não houver.>
- **Limites da análise estática:** falhas de lógica de negócio, condição de corrida dependente
  de tempo real, configuração aplicada apenas em runtime, segredo injetado por orquestrador,
  segredo no histórico do git e comportamento de biblioteca de terceiro sem código-fonte
  disponível não são detectáveis por leitura de código.
- **Exige teste dinâmico:** <o que só um teste em execução comprova neste projeto.>
- **Exige revisão manual:** <o que exige conhecimento de negócio que a auditoria não tem.>
````

O **Apêndice C — Conferência automática** não faz parte do esqueleto: o redator não o escreve. O
script o acrescenta no fim, entre as marcas `<!-- nist:conferencia -->`, com cada divergência e
cada aviso que encontrou — e com o comparativo, quando o relatório veio sem as marcas dele.
Relatório sem Apêndice C não passou pela conferência, e a linha do cabeçalho continua dizendo
`não executada`.

---

## Gabarito de achado

Todo achado contém os **quinze campos abaixo, nesta ordem**. Nenhum campo é omitido, com uma
única exceção: **Estado** é omitido na primeira execução, quando não há relatório anterior
comparável. O título abre com o **ID** do achado — o do caçador, como `INJ-001` —, que é o que
liga o bloco ao JSON.

`````markdown
#### <ID> — <Título — a falha em uma linha>

- **Severidade:** Crítica | Alta | Média | Baixa
- **Estado:** novo | persistente
- **Controle NIST:** <prática SSDF e controle SP 800-53 da tabela canônica; um por linha quando houver mais de um>
- **CWE / OWASP:** CWE-NNN; OWASP ANN:2025 – <categoria>
- **Veredito:** Confirmado | Provável
- **Justificativa da severidade:** <a `severidade_base` do avaliador>; <cada item de `regras_aplicadas`, na ordem, ou "nenhuma regra de desempate">

**O que é:** <a falha em linguagem clara, sem jargão desnecessário>

**Onde está:** `<caminho/arquivo.ext:linha>`. <Todas as ocorrências duplicadas do mesmo padrão,
uma a uma, com caminho e linha. Nunca resuma como "e outras ocorrências".>

**Código atual:**

```<linguagem>
<o trecho vulnerável, copiado do arquivo em disco>
```

**Caminho de exploração:**

1. Fonte: `<expressão de entrada externa>` — <autenticada ou não, rota pública ou interna>.
2. <Cada transformação por onde o dado passa, e a ausência ou presença de sanitização em cada
   ponto.>
3. Sink: `<operação perigosa>` — <o que ela faz com o dado>.
4. <Payload concreto e o efeito que produz.>

**Impacto:** <a consequência concreta se explorado — que dado vaza, que ação o atacante executa,
que privilégio ganha>

**Como corrigir:** <a abordagem, em prosa>

**Código corrigido:**

```<linguagem>
<o código já reescrito, pronto para substituir o trecho vulnerável>
```

**Como validar:** <o teste que comprova que a correção fechou a falha — entrada concreta,
resultado esperado, e o teste automatizado a adicionar>
`````

### Regras de preenchimento

1. **Segredo nunca tem valor impresso.** A máscara é o tipo do segredo, o prefixo público do
   provedor quando existir (`AKIA`, `ghp_`, `sk_live_`) e o comprimento — por exemplo
   `AKIA…(20 caracteres)`. Senha, token sem prefixo conhecido e formato desconhecido não mostram
   nenhum caractere: `<valor com 30 caracteres>`. O campo *Código atual* traz a linha com o valor
   já substituído pela máscara, e *Como corrigir* abre com a instrução de **rotacionar
   imediatamente**, antes de qualquer mudança de código.
2. **Código atual vem do arquivo em disco**, não da transcrição recebida: leia `arquivo:linha` e
   copie as linhas, mascarando segredo. A cerca de código usa mais crases que a maior sequência
   de crases dentro do trecho, para que um trecho com três crases não abra seções falsas no
   relatório. A conferência automática procura **cada linha** do campo no arquivo, e o formato
   que ela aceita é só este: a linha como está no arquivo (espaços à parte); a linha com o valor
   do segredo trocado pela máscara; uma linha só de reticências (`...`, ou as reticências no
   comentário da linguagem, como `// ...` e `# ...`) no lugar de linhas puladas; e a linha longa
   cortada com `…` no fim, mantidos pelo menos os 20 primeiros caracteres. Nada mais entra na
   cerca: nem comentário seu, nem linha reescrita, nem número de linha.
3. **Achado sem fluxo de dado** (configuração, constante, ausência de controle): o *Caminho de
   exploração* descreve como um atacante alcança o efeito — quem acessa a imagem, o endpoint ou
   o token — em vez de fonte e sink de dado.
4. **Achado de dependência:** a linha *CWE / OWASP* traz também os IDs
   (`CVE-AAAA-NNNN (CVSS x.x, versão, vetor, fonte); GHSA-...`) e, quando houver, `KEV desde
   AAAA-MM-DD`. *Onde está* traz `pacote@versão_instalada`, a cadeia até o pacote direto e as
   versões corrigidas (`→ corrigido em X`). *Código corrigido* é a linha do manifesto com a nova
   versão, ou o override do gerenciador para a transitiva.
5. **Código corrigido é código, não descrição.** Escreva o trecho pronto para substituir o
   vulnerável, na mesma linguagem e no mesmo estilo do arquivo de origem. Ele não foi executado:
   quem aplica revisa e testa.
6. **Ocorrências duplicadas são enumeradas**, todas, no campo *Onde está*.
7. **Um achado por falha**, não por arquivo. O mesmo padrão em cinco arquivos é um achado com
   cinco ocorrências, desde que a correção seja a mesma.
8. **Estado.** O redator escreve só `novo` ou `persistente`, em caráter preliminar. A conferência
   automática troca pelo estado calculado — `novo`, `persistente (há N execuções)`,
   `reincidente` (mesmo arquivo e categoria, mas o trecho apontado antes foi alterado) ou
   `reaberto` (tinha sido dado como corrigido) — e acrescenta a nota de como reconheceu o achado.
9. **Justificativa da severidade** é transcrita do avaliador, sem resumo. Em segredo exposto ela
   cita a Regra 4 e a origem (`producao`, `indeterminada` ou `nao_producao` com a evidência).

---

## JSON ao lado do relatório

Mesmo nome do relatório, extensão `.json`. É o que a conferência automática lê e o que a próxima
execução usa para comparar. O redator grava exatamente estes campos:

```json
{
  "versao_plugin": "<versão>",
  "data": "YYYY-MM-DD",
  "escopo": {"tipo": "completo | subdiretorio | diff", "subdiretorio": null, "base": null, "arquivos": null},
  "contagem": {"critica": 0, "alta": 0, "media": 0, "baixa": 0, "total": 0},
  "candidatos_recebidos": ["<ID de cada candidato que os caçadores entregaram>"],
  "consulta_dependencias": {"status": "ok | parcial | nada_avaliado | nada_encontrado | falhou | desligada | indisponivel | nao_reportada", "lacunas": []},
  "cobertura": [
    {"categoria": "<INJ·1>", "status": "com_candidatos | sem_achado | sem_superficie | nao_verificada", "observacao": "<a do caçador>"}
  ],
  "achados": [
    {
      "id": "<ID>", "ids_fundidos": [], "titulo": "<título>", "categoria": "<INJ·1, AUTH·2, ...>", "cwe": "CWE-NNN",
      "severidade": "Crítica | Alta | Média | Baixa", "veredito": "Confirmado | Provável",
      "arquivo": "<caminho relativo à raiz>", "linha": 0, "ocorrencias": ["<caminho:linha>"],
      "evidencia": "trecho | ausencia", "pacote": null, "ids_vulnerabilidade": [], "kev": false,
      "severidade_base": "<como o avaliador escreveu>", "regras_aplicadas": ["<como o avaliador escreveu>"],
      "precondicoes": "<texto, ou nenhuma>", "autenticado": "sim | nao | indeterminado", "artefato_teste": "sim | nao",
      "origem_segredo": "producao | nao_producao | indeterminada | nao_aplicavel",
      "evidencia_origem": "exemplo_documentado | prefixo_de_teste | texto_ficticio | nenhuma"
    }
  ],
  "descartados": [{"id": "<ID>", "titulo": "<título>", "categoria": "<INJ·1>", "arquivo": "<caminho>", "linha": 0, "motivo": "<motivo>"}],
  "painel": [{"linha": "<publicação / função, como na primeira coluna do painel>", "estado": "<estado>"}]
}
```

- `cobertura` traz as **59 categorias** da tabela canônica, uma entrada cada.
- `painel` traz **todas as linhas** do painel do esqueleto, uma entrada cada, com o mesmo estado
  que está escrito na tabela do relatório. A conferência acusa linha que falta, linha repetida e
  estado diferente entre os dois.
- `categoria` leva só o código. `arquivo` e `linha` apontam a linha que mostra a falha; em
  dependência, `pacote` é `nome@versão` e `arquivo` é o lockfile ou o manifesto.
- `kev` é `true` quando algum CVE do achado está no catálogo KEV.
- Segredo nunca aparece: nenhum campo carrega o valor.

**Campos que a conferência automática acrescenta** — o redator não os escreve:

| Campo | Onde | O que é |
| :--- | :--- | :--- |
| `ancora`, `tipo_ancora` | achado e descartado | Hash da linha apontada, sem o número dela. `tipo_ancora` é `linha`; `esqueleto`, em linha com segredo (o hash não inclui o valor); `ausencia`; ou `pacote` |
| `chave` | achado e descartado | `arquivo\|categoria\|âncora` — ou `pacote:nome\|categoria\|pacote`. É a identidade do achado entre execuções |
| `estado`, `execucoes`, `primeira_vez`, `casamento` | achado | Resultado da comparação e como o achado foi reconhecido (`ancora`; `trecho`, quando a linha apontada antes está entre as linhas do "Código atual" de agora; `movido`; `pacote`; `categoria`; ou `arquivo_categoria`) |
| `historico` | raiz | Achados de execuções anteriores que não reapareceram, cada um com `estado` (`corrigido`, `removido`, `nao_reencontrado`, `reclassificado`, `fora_do_escopo`), `motivo` e `desde`. É levado de um JSON para o seguinte, para que um achado que ficou uma execução sem aparecer não volte como novo. Registro vindo de relatório de versão antiga do plugin, sem âncora, leva também `trecho_antigo` (o começo do trecho que aquela versão guardava), que é o que permite conferir se ele ainda está no arquivo; trecho com cara de segredo não é levado |
| `comparacao` | raiz | Relatório anterior usado e a contagem por estado; `null` sem comparação |
| `conferencia` | raiz | `executada`, `divergencias` e `avisos` |

**Quando um achado anterior é dado como corrigido.** Só quando valem as duas condições: o trecho
apontado não existe mais no arquivo (ou o arquivo não existe mais) **e** a categoria dele foi
verificada nesta execução. Trecho que sumiu com a categoria `nao_verificada` fica como `não
reencontrado`. Achado de ausência só é corrigido com a categoria `sem_achado`; de dependência com
vulnerabilidade conhecida, só com a consulta `ok`. Segredo removido nunca é "corrigido": fica
como `removido`, porque rotação e histórico do git não são verificáveis.
