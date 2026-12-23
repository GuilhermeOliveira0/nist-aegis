# Changelog

## 1.3.1 — 2026-12-23

Quatro ajustes que saíram da primeira auditoria completa com a 1.3.0, no projeto de teste do
eval.

### Listas entre etapas passam por arquivo

- O validador e o avaliador gravam a própria lista em `security-audit/.trabalho/exec-<N>/`
  (`validados.yaml`, `descartados.yaml`, `severizados.yaml`) e devolvem um recibo: arquivos
  gravados, contagem e o destino ou a severidade de cada ID. A etapa seguinte lê o arquivo.
  Antes, o orquestrador recebia a lista na conversa e tinha de copiá-la inteira para a etapa
  seguinte: no teste foram 84 KB e 103 KB para 24 achados, tamanho em que um campo se altera ou
  a lista é cortada sem aviso.
- O orquestrador fecha a conta por ID no recibo e confere o recibo contra os arquivos. Cada
  execução usa uma pasta `exec-<N>` nova; arquivo de execução anterior não é lido.
- Para isso os dois agentes passam a ter `Write`, limitado por instrução aos arquivos da própria
  saída. O mapeador e os caçadores continuam só com leitura, e nenhum subagente tem `Bash` nem
  `Edit` — agora conferido por teste de contrato. Agente que não consegue gravar devolve a lista
  na mensagem, como antes, e diz o motivo.
- Como as listas agora ficam em disco, o conferidor também procura valor com formato de
  credencial sem máscara nos arquivos de `.trabalho/exec-<N>/`, e a skill manda mascará-lo ali.
- Não muda: a lista dos caçadores para o validador segue pela conversa. Ali o validador
  reconfere cada trecho no disco, e dar escrita aos cinco caçadores não compensa.

### Regra de pré-condições sem margem

- A rubrica dizia por onde uma pré-condição podia descer a severidade, sem dizer quando descia
  nem se valia para CVE em dependência; o conferidor aceitava dois resultados para o mesmo
  achado. Agora: achado **confirmado**, com pré-condição que não é login e severidade acima de
  Média, desce **um nível**, sempre; fora disso, não desce. Vale para toda categoria, inclusive
  CVE em dependência. Achado provável já desceu pela Regra 1 e não desce de novo.
- A base é enquadrada pelo impacto, sem contar a pré-condição.
- **Muda resultado:** falha de base Crítica com pré-condição termina em Alta; a 1.3.0 aceitava
  Média. O conferidor passou a acusar os dois níveis de uma vez, a pré-condição somada à Regra 1
  e a descida abaixo de Média.
- O avaliador registra sempre um item `Pré-condição:` na justificativa, com o efeito ou o
  motivo de não ter descido. O conferidor lê esse item: acusa a pré-condição sem ele e o achado
  confirmado, de base acima de Média, que não desceu sem que o motivo seja `é login` (ou o piso
  do KEV).
- `precondicoes` que começa por `nenhuma`, mesmo com ressalva (`nenhuma (salvo controle de rede
  fora do repositório)`), conta como `nenhuma`. Na auditoria de teste o validador escreveu assim
  em quatro achados, e a regra ao pé da letra os faria descer.

### Painel: linha de log em projeto que não grava log

- Nas linhas `SP 800-53 Rev. 5 — AU` e `SP 800-92`, projeto que não grava log (CRYPTO·11 em
  `sem_superficie`) sai como `Não avaliado`, com o motivo: a ausência de registro de eventos de
  segurança (AU-2) não é caçada. Antes a linha podia sair `Sem desvio no escopo analisado`, com
  a ressalva só na coluna de cobertura. O conferidor acusa `Sem desvio` e `Não aplicável` nesse
  caso.
- O gabarito deixou de dizer que a ausência de log "é o que a linha de AU avalia": nenhuma
  categoria avalia isso.

### Redator não consulta o conferidor

- O redator é instruído a não abrir `conferir_relatorio.py` nem outro script do plugin: quem
  escreve não consulta quem confere. No teste ele leu o script para acertar o formato.
- O que ele foi buscar lá está agora no gabarito: o formato que a conferência aceita no campo
  "Código atual" (linha do arquivo, máscara, reticências para linhas puladas, linha cortada).

## 1.3.0 — 2026-12-22

Revisão do que podia passar despercebido ou sair inventado numa auditoria. O que era conferível
por máquina deixou de depender de instrução a modelo.

### Conferência automática do relatório

- Novo `conferir_relatorio.py`, que o orquestrador roda depois do redator (Etapa 7). Sem modelo,
  relê o relatório e o JSON contra os arquivos em disco e a tabela canônica e aponta como
  divergência: candidato de caçador que não virou achado, não foi fundido nem descartado;
  categoria das 59 sem status de cobertura; CWE ou categoria OWASP diferente da tabela; linha do
  "Código atual" que não existe no arquivo; campo do gabarito omitido; contagem que não bate;
  severidade fora do intervalo que a rubrica permite; linha do painel que contradiz os achados
  ou a cobertura; valor com formato de credencial sem máscara.
- Também aponta o que contradiz as outras etapas: `sem_achado` em vulnerabilidade de
  dependência (DEP·1, DEP·6, DEP·8) quando a consulta não ficou `ok`; `sem_superficie` em
  categoria de container, pipeline ou dependência quando o inventário lista Dockerfile, CI ou
  lockfile no escopo; desconto de superfície autenticada em IDOR, escalonamento de privilégio,
  CSRF e fixação de sessão, onde a Regra 3 não se aplica.
- O painel de conformidade tem de sair inteiro: linha do gabarito que falta ou se repete, no
  relatório ou no JSON, e estado diferente entre os dois são divergência. Antes, omitir a linha
  do desvio — ou gravar o painel vazio — passava em branco.
- Códigos de saída: 0 sem divergência, 1 com divergência, 2 argumento inválido ou arquivo
  ilegível, 3 erro do próprio script. No 3 a skill diz ao usuário que o relatório não foi
  conferido; um defeito do conferidor não passa por "nenhuma divergência".
- O resultado vai para o cabeçalho do relatório (`Conferência automática: executada; …`), para o
  novo Apêndice C e para a resposta ao usuário. O redator escreve `não executada`; se o script
  não rodar, a linha continua dizendo a verdade.
- A skill proíbe corrigir o conteúdo de um achado para a conferência passar.

### Comparação entre execuções

- Quem decide o estado de cada achado passou a ser o script. A identidade é arquivo + categoria
  + âncora, e a âncora é o hash da linha apontada, sem o número dela. Antes era "arquivo +
  categoria + trecho similar", julgado pelo redator, com os primeiros 60 caracteres do trecho.
- Linha com segredo é ancorada pelo esqueleto, sem o valor: trocar a chave por outra não faz o
  achado virar "corrigido" e "novo".
- Se desta vez o caçador apontou outra linha do mesmo trecho, o achado continua o mesmo: a
  linha apontada antes é procurada entre as linhas do "Código atual" de agora.
- Achado que ficou sem âncora (o arquivo não pôde ser lido) nunca vira "corrigido" sozinho na
  execução seguinte: sem trecho para conferir, fica "não reencontrado — revalidar".
- Estados novos: `reincidente` (mesmo arquivo e categoria, linha alterada sem resolver) e
  `reaberto` (tinha sido dado como corrigido).
- `corrigido` exige que a linha tenha sumido do arquivo **e** que a categoria tenha sido
  verificada nesta execução. Achado de ausência exige `sem_achado`; dependência com
  vulnerabilidade conhecida exige consulta `ok`. O resto fica "não reencontrado — revalidar".
- O JSON ganhou `historico`: achado que não reapareceu é levado de um relatório para o
  seguinte, e não volta como "novo" duas execuções depois.
- Relatório de versão anterior do plugin continua comparável (casa por arquivo e categoria, e
  confere o trecho guardado na chave antiga).

### Cobertura

- `sem_superficie` só vale quando o tipo de artefato não existe no escopo, confirmado por Glob
  ou Grep citado na observação. "Fora da minha superfície" deixou de ser motivo: num eval real,
  `cacador-config-infra` declarou CORS, headers e stack trace "sem superfície" num servidor
  Express sem ter lido o arquivo do servidor.
- A superfície do mapa virou ponto de partida, não cerca: os caçadores procuram no escopo
  inteiro o que pode morar fora dela. `cacador-config-infra` lê os arquivos da aplicação que
  configuram o servidor.
- O mapa ganhou `fora_de_superficie`: arquivo elegível que nenhum caçador foi instruído a ler
  aparece no Apêndice B.
- O orquestrador confere a cobertura de cada caçador antes de consolidar e o aciona uma vez
  mais se faltar categoria.

### Severidade

- A Regra 4 (segredo exposto) ficou mecânica: vale se e somente se a categoria é CRYPTO·7 ou
  CONF·3, e decide pelo valor exato de `origem_segredo`. Campo com comentário, vazio ou
  `nao_producao` sem `evidencia_origem` é tratado como origem indeterminada. No mesmo eval, o
  campo chegou ao avaliador reescrito com um parêntese, e a Regra 4 foi aplicada a um achado
  que não era de segredo.
- O relatório ganhou o campo **Justificativa da severidade** (o gabarito passa a ter quinze
  campos), e o JSON guarda a base e as regras aplicadas. Antes a justificativa do avaliador se
  perdia.
- O orquestrador repassa a lista do validador ao avaliador sem reescrever campo.

### Dependências

- `sca_scan.py`: `consulta.status` só é `ok` quando todo pacote declarado foi avaliado. Formato
  sem leitor (`pom.xml`, `build.gradle` sem `gradle.lockfile`, `mix.lock`, `pubspec.lock`),
  manifesto sem lockfile (inclusive `pyproject.toml` e `.csproj`), lockfile ilegível e requisito
  sem versão exata entram em `consulta.lacunas`, e o status vira `parcial` ou, quando nenhum
  pacote foi avaliado, `nada_avaliado`. Antes um projeto Maven saía com `ok` e zero pacote.
  Manifestos de ecossistema sem leitor (`mix.exs`, `pubspec.yaml`, `Package.swift`, `Podfile`,
  `deno.json`, `conanfile.txt`, `conanfile.py`) também viram lacuna, mesmo sem lockfile ao lado,
  assim como os arquivos de Erlang (rebar3), Perl (CPAN), R (renv), Crystal, Carthage, Haskell
  (Stack e Cabal), Julia, Zig, Clojure, Conda e Paket.
- Status novo `nada_encontrado`: quando o script não reconhece nenhum arquivo de dependência,
  ele não diz mais `ok`. `ok` com zero pacote se lia como "nenhuma vulnerabilidade" num projeto
  cujo gerenciador o script nem conhece. O `cacador-dependencias` procura por Glob e decide
  entre `sem_superficie` e `nao_verificada`; a conferência acusa `sem_achado` com esse status e
  `sem_superficie` quando a consulta leu arquivo de dependência.
- `sca_scan.py` e `inventario.py` apagam a saída anterior antes de rodar: uma falha não deixa
  mais o resultado de outra execução no lugar.
- `cacador-dependencias` passou a ler a tabela canônica: o CWE de versão sem pin, fonte fora do
  registro e lockfile ausente é CWE-494, não o CWE-1395 de vulnerabilidade conhecida.

### Prestação de contas

- A conta dos candidatos se fecha por ID, não pela soma: o JSON guarda `candidatos_recebidos`,
  e cada ID tem de estar em um achado, em `ids_fundidos` ou em um descartado.
- O título de cada achado abre com o ID (`#### INJ-001 — …`).

### Evals e testes

- 12 graders novos, todos determinísticos: CWE de dependência pela tabela, cobertura HTTP que
  não pode ser "sem superfície", cobertura de todos os domínios, candidatos recebidos, origem
  de segredo sem comentário, Regra 4 coerente, justificativa de severidade no Markdown e no
  JSON, ID no título, conferência declarada no cabeçalho, JSON gravado e segredo fora do JSON.
- 121 testes novos (234 no total): 81 do `conferir_relatorio.py`, 19 das lacunas do
  `sca_scan.py`, 11 de contrato, 9 dos graders e 1 do inventário.
- Novo `tests/test_contrato.py`: lê a tabela canônica, o gabarito, o exemplo de achado e os
  agentes de verdade e quebra quando eles se afastam do que os scripts esperam.
- O eval roda sem shell no Windows nativo, então a conferência não executa nele: a lógica dela é
  coberta pelos testes de unidade.

### Para quem atualiza

- Acrescente a regra `allow` de `conferir_relatorio.py` (bloco novo em `PERMISSIONS.md`).
- O JSON mudou de formato; relatórios antigos seguem comparáveis.

## 1.2.3 — 2026-10-23

- `download_db.py --update` relê só as posições onde a lista da NVD mudou durante a paginação,
  em vez da janela inteira. Cada resposta traz o total atual; a queda dele entre duas páginas
  limita quanto um CVE pode ter escorregado para trás, e só essa faixa é relida. Numa janela de
  29 mil CVEs, a segunda passada de 29 mil vira algumas dezenas de posições.
- `--update` interrompido retoma de onde parou: janela, índice, fim e marcas de cada página
  ficam em `meta.inc_*`. A queda do total durante a pausa (inclusive computador em suspensão)
  entra na releitura como qualquer outra.
- `--pagina N` (padrão e máximo 2000): requisições menores para quando a NVD está instável.
- 4 testes novos (113 no total).

## 1.2.2 — 2026-10-14

- `download_db.py --update` completa mesmo quando a NVD encurta a paginação. A API pagina sobre
  dados vivos: CVE alterado durante o download sai da janela, desloca os índices e deixa a última
  página curta, e o sync parava com erro sem avançar. Agora a janela encurtada é relida até três
  vezes, o que pega os registros que escorregaram de página; os que saíram da janela foram
  alterados depois do início e entram no próximo `--update`. O download completo continua estrito.
- Resposta cortada no meio (`IncompleteRead`) e erro de SSL viram nova tentativa em vez de
  traceback, na NVD, no `download_osv.py` e no `sca_scan.py`.
- 4 testes novos (109 no total).

## 1.2.1 — 2026-09-29

- Base OSV local: aviso com ecossistema `Packagist:<repositório>` entra como Packagist. O OSV
  anota assim os avisos de módulo do Drupal (`Packagist:https://packages.drupal.org/8`, 610
  registros), que ficavam fora da base.
- A contagem de registros por ecossistema é a mesma no download completo e no `--update`: só
  conta registro com entrada daquele ecossistema.

## 1.2.0 — 2026-09-29

### Base OSV local: nada sai da máquina

- Novo `download_osv.py`: baixa o arquivo público de cada ecossistema (npm, PyPI, Go, Maven,
  crates.io, Packagist, RubyGems, NuGet; cerca de 300 MB compactados), confere o MD5 publicado
  pelo Google Cloud Storage, importa numa transação por ecossistema e apaga o arquivo. `--update`
  baixa só os registros alterados (pela `modified_id.csv` pública); com mais de 2000, baixa o
  arquivo do ecossistema de novo. Falha num registro não avança o corte: o próximo `--update`
  tenta de novo.
- Novo `osv_versions.py`: comparação de versão pela regra de cada ecossistema — SemVer 2.0 (npm,
  Go, crates.io), PEP 440 (PyPI), ComparableVersion (Maven), Gem::Version (RubyGems),
  NuGetVersion e version_compare (Composer) — e o algoritmo de faixas da especificação do OSV.
  Versão ou faixa que o comparador não reconhece sai como "não avaliada", nunca como segura.
- Novo `osv_local.py`: espelho SQLite e consulta por pacote, com o mesmo formato de registro da
  API.
- `sca_scan.py --osv-local`: consulta na base local, sem rede. O JSON ganhou `consulta.modo`,
  `consulta.nao_avaliados` e `base_osv` (data e idade de cada ecossistema); base com mais de 7
  dias ou ecossistema ausente gera aviso em `limites` com o comando para resolver.
- `/nist:audit` usa a base local por padrão. `--online` volta à API; `--offline` desliga a
  consulta. Sem a base, a auditoria segue sem consulta de vulnerabilidade e mostra o comando de
  download — nunca o roda.

### Bases numa pasta só

- `~/.nist-aegis/bases/` guarda `osv.sqlite` e `nvd.sqlite`; `~/.nist-aegis/downloads/`, os
  arquivos em trânsito. `NIST_AEGIS_HOME` troca a pasta.
- `--db` ficou opcional em `download_db.py`, `local_lookup.py` e `sca_scan.py`. A NVD em
  `~/.nvd/nvd.sqlite` continua sendo encontrada enquanto não houver uma em `bases/`.

### Testes

- 41 testes novos (104 no total): as sequências de ordem das especificações de cada
  ecossistema, a avaliação de faixa, importação e reimportação, zip corrompido, MD5 errado ou
  ausente, atualização incremental com e sem falha, e o `sca_scan` no modo local com a rede
  proibida.

## 1.1.1 — 2026-09-29

### Segurança da própria ferramenta

- `inventario.py`: o git não faz mais o fetch preguiçoso de partial clone (`GIT_NO_LAZY_FETCH`,
  `protocol.allow=never`). Um repositório com objeto ausente e `core.sshCommand` próprio fazia o
  `--diff` executar esse comando.
- `inventario.py`: o executável do git é resolvido pelo PATH, recusando entrada relativa e
  qualquer caminho dentro da raiz auditada (um `git.exe` plantado no repositório).
- Os dois scripts não seguem link simbólico e só leem arquivo comum; o `sca_scan.py` ganhou teto
  de 64 MB por arquivo. Os links aparecem em `links_simbolicos` no inventário.
- `--subdiretorio` conferido por caminho real: `../repo2` não passa mais quando a raiz é `repo`.

### Privacidade

- Usuário, senha e token de URL de origem (npm, yarn, pnpm, Cargo, Composer, Gemfile) são
  removidos antes de gravar o `sca.json`, que os agentes leem.
- O que não vai ao OSV vale para todos os ecossistemas: pacote declarado com fonte fora do
  registro público, escopo npm com registro próprio no `.npmrc` ou no `.yarnrc.yml` (lido agora),
  pacote de yarn e pnpm vindo de registro privado (a origem passou a ser lida), membro de
  workspace npm, pacote de pasta local do Poetry, módulo Go coberto por
  `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB`, versão que é URL ou caminho e nome fora do formato.
- `/nist:audit` aceita `--nao-enviar <regex>`.

### Correções

- Lockfile malformado ou hostil (tipo inesperado, aninhamento que estoura a recursão) vira erro
  registrado em `erros` e o scan segue; antes, derrubava o `sca_scan.py` sem gravar o JSON.
- Segredo sem aspas em arquivo de configuração (`.env`, YAML, INI, properties, TOML) passa a ser
  detectado, mascarado como os demais; referência (`$VAR`, `${VAR}`, `ENC[...]`) e número não.
- Número de linha dos segredos e do Unicode oculto conta só `\n`, como o Read.

### Testes

- 11 testes novos (63 no total), entre eles o ataque de partial clone reproduzido contra um
  repositório real, a captura do corpo exato enviado ao OSV e lockfiles malformados de sete
  formatos.

## 1.1.0 — 2026-09-28

### Segurança da própria ferramenta

- Os scripts de CVE só rodam de dentro do plugin (`${CLAUDE_PLUGIN_ROOT}`); saíram os caminhos
  alternativos que executariam um script trazido pelo repositório auditado (CWE-426), e as
  regras `allow` relativas ao projeto, de PowerShell com `~` e de `download_db.py`.
- `/nist:cve` usa `${CLAUDE_SKILL_DIR}` em vez de `scripts/` relativo ao projeto aberto.
- Os subagentes são invocados sempre como `nist:<nome>`: um agente do projeto com o mesmo nome
  curto tinha prioridade e podia suprimir todos os achados.
- Regra anti-injeção e `omitClaudeMd` nos nove agentes; o conteúdo que tenta dirigir a auditoria
  é registrado no Apêndice B.
- Nenhum subagente executa comando: o `cacador-dependencias` perdeu o `Bash` e o redator perdeu o
  `Edit`. O git roda endurecido para repositório não confiável.

### Dependências

- Novo `sca_scan.py`: lê lockfiles de npm, PyPI, Go, crates.io, Packagist, RubyGems, NuGet e
  Maven e casa pacote e versão exata no OSV, com nota, CWE e KEV da base NVD local, cadeia até o
  pacote direto, versões corrigidas e pacote malicioso conhecido (`MAL-*`).
- Scripts da NVD: saída em UTF-8, códigos de saída distintos, faixas de versão por
  `matchCriteriaId`, campo `vulnerable`, CVSS 4.0, rejeitados fora, CVE sem nota nunca filtrado,
  busca por palavra inteira com aviso de truncamento, paginação completa na API, download que não
  se marca completo em erro, esquema 2 com migração e `--reindex`.

### Auditoria

- Novo `inventario.py`: contagem exata de arquivos elegíveis, arquivos versionados, escopo por
  diff, varredura de segredos mascarada em todos os arquivos de texto, configuração de agente de
  IA e Unicode oculto no repositório.
- Validador com conferência de evidência, trilha para achado sem fluxo de dado (constante,
  configuração, ausência de controle, segredo, dependência) e contagem de conservação.
- Tabela canônica categoria → CWE / OWASP 2025 / SSDF / SP 800-53 / CSF 2.0 / linha do painel.
- Painel sem "Conforme": estados "desvio", "sem desvio no escopo analisado", "não avaliado" e
  "não aplicável", com regra explícita.
- Comparação entre execuções só na interseção dos escopos; "corrigido" só quando o trecho sumiu;
  JSON ao lado do relatório.
- Normas: SP 800-63B-4 (senha de 15 caracteres como fator único, composição proibida), Argon2id,
  scrypt e bcrypt como não FIPS, OWASP Top 10:2025, controles SP 800-53 mais precisos.
- Severidade: a Regra 3 não rebaixa IDOR, escalonamento, CSRF nem fixação de sessão; base de CVE
  em dependência pela nota publicada, piso de Alta para CVE no KEV, pacote malicioso Crítica.
- Categorias novas: CSRF, injeção de código no servidor, pipeline de CI/CD, segredo ou dado
  sensível em log, pacote malicioso. C/C++ declarado fora de escopo.
- A auditoria não para mais para perguntar sobre dependências não instaladas.

### Testes

- `tests/`: 52 testes unitários dos scripts, só biblioteca padrão.
- `evals/`: suíte de regressão para `claude plugin eval`, com um app vulnerável e três
  armadilhas de injeção.

## 1.0.0 — 2026-09-28

Versão inicial publicada.
