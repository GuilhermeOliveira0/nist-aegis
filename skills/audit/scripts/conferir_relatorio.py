#!/usr/bin/env python3
"""Conferência determinística do relatório da auditoria NIST.

Uso:
    python conferir_relatorio.py --raiz <projeto> --relatorio <projeto>/security-audit/<nome>.md
        [--anterior <projeto>/security-audit/<anterior>.json]
        [--inventario <projeto>/security-audit/.trabalho/inventario.json]

Roda depois que o redator gravou o relatório e o JSON ao lado. Sem modelo nenhum, confere:

- prestação de contas: todo ID de candidato recebido dos caçadores virou achado, foi fundido em
  outro ou foi descartado, e nenhum aparece em dois lugares;
- cobertura: toda categoria da tabela canônica tem um status, e o status bate com os achados, com
  a consulta de dependências e com os artefatos que o inventário lista;
- tabela canônica: o CWE e a categoria OWASP de cada achado são os da categoria dele;
- gabarito: nenhum campo do achado foi omitido;
- evidência: cada linha do campo "Código atual" existe no arquivo em disco;
- contagem: Markdown, JSON e a tabela de contagem dizem o mesmo;
- severidade: a justificativa foi gravada e a severidade final cabe no que a rubrica permite;
- painel: todas as linhas do gabarito estão no relatório e no JSON, com o mesmo estado nos dois,
  e o estado de cada uma é compatível com os achados e a cobertura;
- segredo: nenhum valor com formato de credencial ficou sem máscara nos dois arquivos nem nas
  listas de trabalho que os agentes gravaram em security-audit/.trabalho/exec-<N>/.

E calcula a comparação com a execução anterior. A identidade de um achado é o arquivo, a categoria
e a âncora — o hash da linha apontada, sem número de linha, de modo que código deslocado continua
sendo o mesmo achado. Linha com segredo é ancorada pelo esqueleto, sem o valor. Achado de ausência
e de dependência não têm linha a conferir e dependem da cobertura da categoria nesta execução.

O script grava no JSON a âncora, a chave, o estado e o histórico (corrigido, não reencontrado,
reclassificado, fora do escopo), e no Markdown o campo Estado de cada achado, o comparativo, o
resultado da conferência no cabeçalho e o Apêndice C com as divergências. Só altera os dois
arquivos do relatório, dentro de security-audit/. Nunca imprime linha de código nem valor.

Só biblioteca padrão. Códigos de saída: 0 sem divergência, 1 com divergência (listada na saída e
no Apêndice C), 2 argumento inválido ou arquivo ilegível (nada é alterado), 3 erro do próprio
script (a conferência não chegou ao fim).
"""

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventario  # noqa: E402

TABELA_PADRAO = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "references", "nist-mapping.md")

SEVERIDADES = ("Baixa", "Média", "Alta", "Crítica")  # da menor para a maior
NIVEL = {nome: nivel for nivel, nome in enumerate(SEVERIDADES, 1)}
CAMPO_CONTAGEM = {"Crítica": "critica", "Alta": "alta", "Média": "media", "Baixa": "baixa"}
STATUS_COBERTURA = ("com_candidatos", "sem_achado", "sem_superficie", "nao_verificada")
STATUS_CONSULTA = ("ok", "parcial", "nada_avaliado", "nada_encontrado", "falhou", "desligada", "indisponivel",
                   "nao_reportada")
# Com estes o sca_scan leu ao menos um arquivo de dependência: o projeto declara dependência.
CONSULTA_QUE_ACHOU_ARQUIVO = ("ok", "parcial", "nada_avaliado")
ESTADOS_DO_PAINEL = ("Desvio", "Não avaliado", "Não aplicável", "Sem desvio")
PUBLICACOES_DO_PAINEL = ("SP 800-63B", "FIPS", "SP 800-190", "SP 800-92")
# Linhas do painel em que a superfície ausente é o projeto não gravar log: a ausência de registro
# de eventos de segurança (AU-2) não é caçada, então o estado não pode negar desvio.
LINHAS_DE_LOG = (("sp80053", "AU"), ("outras", "SP 800-92"))
# As linhas do painel, como na primeira coluna do gabarito (o teste de contrato compara as duas).
# Linha que falta é linha que ninguém lê: o painel só vale inteiro.
LINHAS_DO_PAINEL = tuple(
    ["SP 800-218 %s" % pratica for pratica in ("PO.3/PO.5", "PW.4", "PW.5", "PW.7", "PW.8", "PW.9", "RV.1")]
    + ["SP 800-53 Rev. 5 — %s" % familia for familia in ("AC", "IA", "SC", "SI", "AU", "CM", "RA", "SR")]
    + ["CSF 2.0 — %s" % categoria for categoria in ("PR.AA", "PR.DS", "PR.PS", "PR.IR", "ID.RA", "GV.SC", "DE.CM")]
    + ["SP 800-63B-4", "FIPS 140-3 / SP 800-131A", "SP 800-190", "SP 800-92"])
CAMPOS_DO_ACHADO = ("Severidade", "Controle NIST", "CWE / OWASP", "Veredito", "Justificativa da severidade",
                    "O que é", "Onde está", "Código atual", "Caminho de exploração", "Impacto", "Como corrigir",
                    "Código corrigido", "Como validar")

# Rubrica de severidade
JUSTIFICATIVA = ("severidade_base", "regras_aplicadas", "precondicoes", "autenticado", "artefato_teste",
                 "origem_segredo")
SEVERIDADE_POR_ORIGEM = {"producao": "Crítica", "indeterminada": "Crítica", "nao_producao": "Baixa"}
ORIGENS_DE_SEGREDO = tuple(SEVERIDADE_POR_ORIGEM) + ("nao_aplicavel",)
EVIDENCIAS_DE_NAO_PRODUCAO = ("exemplo_documentado", "prefixo_de_teste", "texto_ficticio")
CATEGORIAS_DE_SEGREDO = ("CRYPTO·7", "CONF·3")  # as que a Regra 4 resolve
SEGREDO_NA_LINHA = CATEGORIAS_DE_SEGREDO + ("AUTH·8",)  # a linha apontada traz o valor
# A Regra 3 não se aplica a IDOR, escalonamento de privilégio, CSRF e fixação de sessão.
SEM_DESCONTO_DE_LOGIN = ("AUTH·2", "AUTH·3", "AUTH·11", "AUTH·12")
PACOTE_MALICIOSO = "DEP·8"
VULNERABILIDADE_CONHECIDA = {"DEP·1", "DEP·6"}  # o CWE do próprio CVE pode acompanhar o da tabela
DEPENDEM_DA_CONSULTA = VULNERABILIDADE_CONHECIDA | {PACOTE_MALICIOSO}

# A lista do inventário que prova que a categoria tem superfície. As de dependência usam `lockfiles`.
ARTEFATO_DA_CATEGORIA = {"CONF·1": "dockerfiles", "CONF·2": "dockerfiles", "CONF·13": "ci"}
ROTULO_DO_ARTEFATO = {"dockerfiles": "Dockerfile", "ci": "pipeline de CI", "lockfiles": "lockfile"}

# Estados de um achado anterior que não reapareceu. Os abertos são reavaliados a cada execução.
ABERTOS = ("nao_reencontrado", "fora_do_escopo")
FECHADOS = ("corrigido", "removido", "reclassificado")
ROTULO = {
    "novo": "novo", "persistente": "persistente", "reincidente": "reincidente",
    "reaberto": "reaberto", "corrigido": "corrigido", "removido": "segredo removido do código",
    "nao_reencontrado": "não reencontrado — revalidar", "reclassificado": "reclassificado como falso positivo",
    "fora_do_escopo": "fora do escopo desta execução",
}
SECOES_DO_COMPARATIVO = (
    ("Corrigidos desde a execução anterior", ("corrigido", "removido")),
    ("Não reencontrados — revalidar", ("nao_reencontrado",)),
    ("Reclassificados como falso positivo", ("reclassificado",)),
    ("Fora do escopo desta execução", ("fora_do_escopo",)),
)
CAMPOS_DO_HISTORICO = ("id", "titulo", "arquivo", "linha", "severidade", "pacote", "ids_vulnerabilidade",
                       "evidencia", "ancora", "tipo_ancora", "execucoes", "primeira_vez")
COM_LINHA = ("linha", "esqueleto")
TIPOS_DE_ANCORA = COM_LINHA + ("pacote", "ausencia")
SEM_ANCORA = "sem-ancora"  # no lugar da âncora, na chave de quem não tem uma
CAMPOS_INTERNOS = ("codigo", "nota_comparacao")

DOMINIOS = "INJ|AUTH|CRYPTO|CONF|DEP"
_CODIGO = re.compile(r"^\s*(%s)\s*[·.]\s*(\d{1,2})\b" % DOMINIOS)
_ID = re.compile(r"^(?:%s)-\d{3}$" % DOMINIOS)
_ID_NO_TITULO = re.compile(r"^\W*((?:%s)-\d{3})\b" % DOMINIOS)
_TITULO = re.compile(r"^(#{1,6})\s+(.*)$")
_CERCA = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_TITULO_DO_PAINEL = re.compile(r"#{2,3}\s*(?:\d+\.\s*)?Painel de conformidade", re.IGNORECASE)
_CAMPO = r"^- \*\*%s:\*\*\s*(.*)$"
_SEVERIDADE = re.compile(_CAMPO % "Severidade")
_ESTADO = re.compile(_CAMPO % "Estado")
_CWE_OWASP = re.compile(_CAMPO % "CWE / OWASP")
_CONFERENCIA = re.compile(_CAMPO % "Conferência automática")
_CWE = re.compile(r"CWE-\d+")
_LINHA_DA_CONTAGEM = re.compile(r"^\|\s*(%s)\s*\|\s*(\d+)\s*\|" % "|".join(SEVERIDADES))
_MASCARA = re.compile(r"…\(|<valor com|<linha com|<credencial|<senha com|caracteres>")
_VALOR_MASCARADO = re.compile(r"<valor com \d+ caracteres>|\S*…\(\d+ caracteres\)")  # as duas de inventario.mask
_RETICENCIAS = re.compile(r"^(?:#|//|/\*|<!--|--|;)?\s*(?:\.{3}|…)\s*(?:\*/|-->)?$")
_CORTADA = re.compile(r"\s*(?:\.{3}|…)$")
_LITERAL = re.compile(r"(['\"`])(?:\\.|(?!\1).)*\1")
_ENV_DE_DOCKERFILE = re.compile(r"^((?:ENV|ARG)\s+[^\s=]+)\s")
_CHAVE_COM_CONTEUDO = re.compile(r"PRIVATE KEY-----(?:\\r|\\n|\s)*[A-Za-z0-9+/=]{40,}")
_SO_CONTEUDO_DE_CHAVE = re.compile(r"^\s*[A-Za-z0-9+/=]{40,}\s*$")
_DATA = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ITEM_DE_PRECONDICAO = re.compile(r"^pré-condição\s*:\s*(.*)$", re.IGNORECASE)
_SEM_PRECONDICAO = re.compile(r"^nenhuma?\b", re.IGNORECASE)  # também "nenhuma (salvo ...)": a ressalva não é condição
_E_LOGIN = re.compile(r"^é login\b", re.IGNORECASE)

MARCA_COMPARATIVO = "nist:comparativo"
MARCA_CONFERENCIA = "nist:conferencia"


class Erro(Exception):
    """Argumento inválido ou arquivo que não dá para ler."""


class Resultado:
    def __init__(self):
        self.divergencias = []
        self.avisos = []

    def divergencia(self, onde, texto):
        self.divergencias.append("%s: %s" % (onde, texto))

    def aviso(self, onde, texto):
        self.avisos.append("%s: %s" % (onde, texto))


def codigo_de(categoria):
    """`INJ·1` a partir de "INJ·1", "INJ·1 SQL injection" ou "INJ.1"; None quando não é categoria."""
    m = _CODIGO.match(categoria) if isinstance(categoria, str) else None
    return "%s·%d" % (m.group(1), int(m.group(2))) if m else None


def uma_linha(texto, limite=160):
    """Texto vindo de JSON, que pode ser de outra execução ou de quem controla o repositório,
    antes de entrar no Markdown: uma linha, sem marcação HTML e com tamanho limitado."""
    limpo = normalizar("" if texto is None else str(texto)).replace("<", "&lt;").replace(">", "&gt;")
    return limpo if len(limpo) <= limite else limpo[:limite - 1] + "…"


def barras(caminho):
    """O caminho com barra normal; None quando o JSON trouxe outra coisa no lugar do texto."""
    return caminho.replace("\\", "/") if isinstance(caminho, str) else None


def lista(valor):
    """O valor, se for lista; senão, lista vazia: o JSON pode trazer qualquer tipo."""
    return valor if isinstance(valor, list) else []


def ler_texto(caminho, o_que):
    try:
        with open(caminho, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, ValueError) as exc:
        raise Erro("%s ilegível em %s: %s" % (o_que, caminho, type(exc).__name__))


# ---------------------------------------------------------------- tabela canônica

def _itens(celula):
    """[(item, condicional)] de uma célula da tabela. A parte com "em <contexto>" ou "quando
    <condição>" só vale naquele contexto: `SI-10; AU-9 em log`."""
    itens = []
    for parte in celula.split(";"):
        base = re.split(r"\s(?:em|quando)\s", parte, maxsplit=1)
        itens += [(item.strip(), len(base) > 1) for item in base[0].split(",") if item.strip() not in ("", "—")]
    return itens


def ler_tabela(caminho):
    """{código: linha da tabela canônica}, com o CWE como conjunto e as demais colunas em itens."""
    tabela = {}
    for linha in ler_texto(caminho, "tabela canônica").split("\n"):
        celulas = [c.strip() for c in linha.strip().strip("|").split("|")]
        codigo = codigo_de(celulas[0]) if len(celulas) == 8 else None
        if codigo:
            tabela[codigo] = {"cwe": set(_CWE.findall(celulas[2])), "owasp": celulas[3],
                              "ssdf": _itens(celulas[4]), "sp80053": _itens(celulas[5]),
                              "csf": _itens(celulas[6]), "outras": _itens(celulas[7])}
    if not tabela:
        raise Erro("nenhuma categoria encontrada na tabela canônica de %s" % caminho)
    return tabela


def identidade_da_linha(linha):
    """(coluna da tabela, o que a linha seleciona nela) para uma linha do painel, ou None se ela é
    desconhecida. Duas linhas escritas de formas diferentes são a mesma quando dão o mesmo par."""
    m = re.match(r"SP 800-218 (\S+)", linha)
    if m:
        return "ssdf", m.group(1)
    for coluna, padrao in (("sp80053", r"SP 800-53 Rev\. 5 [—–-] ([A-Z]{2})\b"),
                           ("csf", r"CSF 2\.0 [—–-] ([A-Z]{2}\.[A-Z]{2})\b")):
        m = re.match(padrao, linha)
        if m:
            return coluna, m.group(1)
    for publicacao in PUBLICACOES_DO_PAINEL:
        if publicacao in linha:
            return "outras", publicacao
    return None


def _alimenta(coluna, selecao):
    """O teste que diz se um item daquela coluna da tabela alimenta a linha do painel."""
    if coluna == "ssdf":
        return set(selecao.split("/")).__contains__
    if coluna == "outras":
        return lambda item: selecao in item
    return lambda item: item.startswith(selecao + "-")


def categorias_da_linha(linha, tabela):
    """(reconhecida, sempre, condicionais): os códigos das categorias que alimentam a linha do
    painel, separando as que só alimentam em certo contexto (`AU-9 em log`)."""
    identidade = identidade_da_linha(linha)
    sempre, condicionais = set(), set()
    if identidade is None:
        return False, sempre, condicionais
    coluna, pertence = identidade[0], _alimenta(*identidade)
    for codigo, categoria in tabela.items():
        casados = [condicional for item, condicional in categoria[coluna] if pertence(item)]
        if casados:
            (condicionais if all(casados) else sempre).add(codigo)
    return True, sempre, condicionais


# ---------------------------------------------------------------- disco e âncoras

def normalizar(linha):
    return " ".join(linha.split())


def esqueleto(linha):
    """O que sobra de uma linha com segredo quando se tira tudo que pode ser o valor: os literais
    entre aspas e o que vem depois do primeiro `=` ou `:`. Sem separador, fica só a primeira
    palavra — e nada, se a linha for uma palavra só, que pode ser o próprio segredo. O hash da
    âncora sai daqui, para o JSON nunca guardar um derivado do valor."""
    texto = _LITERAL.sub(r"\1\1", normalizar(linha))
    docker = _ENV_DE_DOCKERFILE.match(texto)
    if docker:
        return docker.group(1)
    separador = re.search(r"[=:]", texto)
    if separador:
        return texto[:separador.end()]
    palavras = re.split(r"[\s(]", texto, maxsplit=1)
    return palavras[0] if len(palavras) > 1 else ""


FORMA_DA_ANCORA = {"linha": normalizar, "esqueleto": esqueleto}


def resumo_hash(texto):
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()[:16]


def linha_com_segredo(linha):
    achados = []
    inventario.scan_secrets(linha, "", generic=True, hits=achados, generic_count=[0], config=True)
    return bool(achados)


class Disco:
    """Arquivos do projeto auditado, lidos uma vez cada, só dentro da raiz e sem seguir link."""

    def __init__(self, raiz):
        self.raiz = os.path.abspath(raiz)
        self._linhas = {}
        self._ancoras = {}

    def _caminho(self, arquivo):
        if not isinstance(arquivo, str) or not arquivo or os.path.isabs(arquivo):
            return None
        caminho = os.path.join(self.raiz, arquivo)
        return caminho if inventario._inside(caminho, self.raiz) else None

    def existe(self, arquivo):
        caminho = self._caminho(arquivo)
        return bool(caminho) and os.path.isfile(caminho) and not os.path.islink(caminho)

    def linhas(self, arquivo):
        """As linhas do arquivo, ou None quando ele não existe, está fora da raiz, é link, é
        grande demais ou não é texto."""
        if arquivo not in self._linhas:
            caminho = self._caminho(arquivo)
            texto = inventario.read_text(caminho) if caminho else None
            self._linhas[arquivo] = None if texto is None else texto.split("\n")
        return self._linhas[arquivo]

    def falta(self, arquivo):
        """Por que o arquivo não pôde ser lido."""
        return "existe, mas é grande demais ou não é texto" if self.existe(arquivo) \
            else "não existe dentro da raiz auditada"

    def tem_ancora(self, arquivo, ancora, tipo):
        chave = (arquivo, tipo)
        if chave not in self._ancoras:
            forma = FORMA_DA_ANCORA[tipo]
            self._ancoras[chave] = {resumo_hash(forma(linha)) for linha in self.linhas(arquivo) or []}
        return ancora in self._ancoras[chave]

    def tem_trecho(self, arquivo, trecho):
        """Para registro de versão antiga, que guardava o começo do trecho em vez de âncora: as
        partes do trecho, separadas pela máscara de segredo, ainda aparecem no arquivo, nessa
        ordem? None quando não há como saber."""
        linhas = self.linhas(arquivo)
        if linhas is None or not trecho.strip():
            return None
        texto, posicao = normalizar(" ".join(linhas)), 0
        for parte in _VALOR_MASCARADO.split(normalizar(trecho)):
            posicao = texto.find(parte, posicao)
            if posicao < 0:
                return False
            posicao += len(parte)
        return True


def nome_do_pacote(pacote):
    """`express` de "express@4.17.1"; `@scope/x` de "@scope/x@1.0.0"."""
    if not isinstance(pacote, str) or not pacote:
        return None
    return pacote.rsplit("@", 1)[0] if "@" in pacote[1:] else pacote


def grupo(registro):
    """Onde o achado mora: o pacote, em dependência, ou o arquivo; mais a categoria."""
    pacote = nome_do_pacote(registro.get("pacote"))
    return ("pacote:" + pacote if pacote else registro.get("arquivo") or "", registro["codigo"])


def ancorar(registro, disco, linhas_de_segredo):
    """Preenche `ancora` e `tipo_ancora`. Quando a linha informada não pôde ser lida, o registro
    fica sem âncora e a função devolve (motivo, o relatório aponta para algo que não existe)."""
    registro["ancora"], registro["tipo_ancora"] = None, None
    if nome_do_pacote(registro.get("pacote")):
        registro["ancora"] = registro["tipo_ancora"] = "pacote"
        return None
    if registro.get("evidencia") == "ausencia":
        registro["ancora"] = registro["tipo_ancora"] = "ausencia"
        return None
    arquivo, numero = registro.get("arquivo"), registro.get("linha")
    linhas = disco.linhas(arquivo)
    if linhas is None:
        return "o arquivo %s %s" % (uma_linha(arquivo), disco.falta(arquivo)), not disco.existe(arquivo)
    if not isinstance(numero, int) or isinstance(numero, bool) or not 1 <= numero <= len(linhas) \
            or not linhas[numero - 1].strip():
        return "a linha %s de %s não existe ou está vazia" % (uma_linha(numero), uma_linha(arquivo)), True
    texto = linhas[numero - 1]
    tipo = "esqueleto" if (arquivo, numero) in linhas_de_segredo or linha_com_segredo(texto) else "linha"
    registro["ancora"], registro["tipo_ancora"] = resumo_hash(FORMA_DA_ANCORA[tipo](texto)), tipo
    return None


def dar_chaves(registros):
    """`chave` única por registro: registros com a mesma identidade ganham sufixo pela ordem de
    linha, para que dois achados em linhas iguais do mesmo arquivo não se confundam."""
    vistos = Counter()
    for r in sorted(registros, key=lambda r: (r.get("linha") if isinstance(r.get("linha"), int) else 0,
                                              str(r.get("id") or ""))):
        base = "%s|%s|%s" % (grupo(r) + (r.get("ancora") or SEM_ANCORA,))
        vistos[base] += 1
        r["chave"] = base if vistos[base] == 1 else "%s#%d" % (base, vistos[base])


def no_escopo(escopo, arquivo):
    """O arquivo foi coberto por uma execução com este escopo?"""
    escopo = escopo if isinstance(escopo, dict) else {}
    subdiretorio = barras(escopo.get("subdiretorio"))
    if escopo.get("tipo") == "subdiretorio" and subdiretorio:
        return str(arquivo or "").startswith(subdiretorio.rstrip("/") + "/")
    if escopo.get("tipo") == "diff":
        return arquivo in [barras(a) for a in lista(escopo.get("arquivos"))]
    return True


# ---------------------------------------------------------------- Markdown

def _fecha(linha, marca, aberta):
    return marca[0] == aberta[0] and len(marca) >= len(aberta) and not linha.strip()[len(marca):].strip()


def fora_de_cerca(linhas, inicio=0, fim=None):
    """(índice, linha) das linhas que não estão dentro de cerca de código nem são a própria cerca:
    título, campo e marca dentro de um trecho copiado do projeto não contam como do relatório."""
    aberta = None
    for i in range(inicio, len(linhas) if fim is None else fim):
        m = _CERCA.match(linhas[i])
        if aberta is None and m:
            aberta = m.group(1)
        elif aberta is None:
            yield i, linhas[i]
        elif m and _fecha(linhas[i], m.group(1), aberta):
            aberta = None


def localizar_achados(linhas):
    """({id: (início, fim)}, ids repetidos) dos blocos de achado. Um bloco vai do título que
    começa pelo ID até o próximo título do mesmo nível ou acima."""
    titulos = [(i, len(m.group(1)), _ID_NO_TITULO.match(m.group(2)))
               for i, m in ((i, _TITULO.match(linha)) for i, linha in fora_de_cerca(linhas)) if m]
    blocos, repetidos = {}, []
    for n, (inicio, nivel, com_id) in enumerate(titulos):
        if not com_id:
            continue
        fim = next((i for i, outro, _ in titulos[n + 1:] if outro <= nivel), len(linhas))
        if com_id.group(1) in blocos:
            repetidos.append(com_id.group(1))
        else:
            blocos[com_id.group(1)] = (inicio, fim)
    return blocos, repetidos


def campo(linhas, bloco, padrao):
    """(índice, valor) da primeira linha do bloco que casa o campo, fora de cerca; (None, None)."""
    for i, linha in fora_de_cerca(linhas, *bloco):
        m = padrao.match(linha)
        if m:
            return i, m.group(1).strip()
    return None, None


def codigo_atual(linhas, bloco):
    """As linhas da cerca que segue "**Código atual:**" no bloco; None se o campo ou a cerca não
    existem."""
    rotulo = next((i for i, linha in fora_de_cerca(linhas, *bloco) if "**Código atual:**" in linha), None)
    abertura = None if rotulo is None else next(
        (i for i in range(rotulo + 1, bloco[1]) if linhas[i].strip()), None)
    if abertura is None or not _CERCA.match(linhas[abertura]):
        return None
    aberta = _CERCA.match(linhas[abertura]).group(1)
    trecho = []
    for linha in linhas[abertura + 1:bloco[1]]:
        m = _CERCA.match(linha)
        if m and _fecha(linha, m.group(1), aberta):
            break
        trecho.append(linha)
    return trecho


def trocar_bloco(linhas, marca, conteudo):
    """Troca o que está entre `<!-- marca -->` e `<!-- /marca -->`. False se as marcas não existem."""
    abertura, fechamento = "<!-- %s -->" % marca, "<!-- /%s -->" % marca
    inicio = next((i for i, linha in fora_de_cerca(linhas) if linha.strip() == abertura), None)
    fim = None if inicio is None else next(
        (i for i, linha in fora_de_cerca(linhas, inicio + 1) if linha.strip() == fechamento), None)
    if fim is None:
        return False
    linhas[inicio + 1:fim] = conteudo
    return True


# ---------------------------------------------------------------- conferências

def conferir_estrutura(dados, tabela, r):
    """Os achados e os descartados do JSON que têm ID e categoria da tabela, já com o código da
    categoria resolvido. O que não tem é reportado e fica fora das demais conferências, mas
    continua no JSON como veio."""
    listas = {}
    for nome in ("achados", "descartados"):
        validos, vistos = [], set()
        if not isinstance(dados.get(nome), list):
            r.divergencia("JSON", "`%s` não é uma lista" % nome)
            dados[nome] = []
        for posicao, item in enumerate(dados[nome], 1):
            ident = item.get("id") if isinstance(item, dict) else None
            if not isinstance(ident, str) or not _ID.match(ident):
                r.divergencia("%s[%d]" % (nome, posicao), "sem `id` no formato do caçador (INJ-001)")
            elif ident in vistos:
                r.divergencia(ident, "aparece mais de uma vez em `%s`" % nome)
            elif codigo_de(item.get("categoria")) not in tabela:
                r.divergencia(ident, "categoria fora da tabela canônica")
            else:
                vistos.add(ident)
                item["codigo"] = codigo_de(item["categoria"])
                item["arquivo"] = barras(item.get("arquivo"))
                validos.append(item)
        listas[nome] = validos
    for a in listas["achados"]:
        if a.get("severidade") not in NIVEL:
            r.divergencia(a["id"], "severidade fora da escala (%s)" % ", ".join(reversed(SEVERIDADES)))
        if a.get("evidencia") not in ("trecho", "ausencia") and not nome_do_pacote(a.get("pacote")):
            r.divergencia(a["id"], "campo `evidencia` ausente: tem de ser `trecho` ou `ausencia`")
    return listas["achados"], listas["descartados"]


def fundidos(achados):
    """Os IDs de candidato que foram fundidos em algum achado."""
    return [f for a in achados for f in lista(a.get("ids_fundidos")) if isinstance(f, str)]


def conferir_prestacao_de_contas(dados, achados, descartados, r):
    if not isinstance(dados.get("candidatos_recebidos"), list):
        r.divergencia("prestação de contas", "o JSON não traz `candidatos_recebidos`: não deu para conferir "
                                             "se algum candidato dos caçadores sumiu")
        return
    recebidos = set(map(str, dados["candidatos_recebidos"]))
    destino = Counter(x["id"] for x in achados + descartados)
    destino.update(fundidos(achados))
    for ident in sorted(recebidos - set(destino)):
        r.divergencia(ident, "candidato recebido dos caçadores que não virou achado, não foi fundido nem descartado")
    for ident, vezes in sorted(destino.items()):
        if vezes > 1:
            r.divergencia(ident, "aparece em %d destinos (achado, fundido, descartado): tem de ser um só" % vezes)
        if ident not in recebidos:
            r.divergencia(ident, "está no relatório, mas não está em `candidatos_recebidos`")


def conferir_cobertura(dados, achados, descartados, tabela, r):
    """{código: {"status", "observacao"}}, conferido contra a tabela e contra os achados."""
    cobertura = {}
    if not isinstance(dados.get("cobertura"), list):
        r.divergencia("cobertura", "o JSON não traz `cobertura`: não deu para conferir se toda categoria foi verificada")
        return cobertura
    for item in dados["cobertura"]:
        codigo = codigo_de(item.get("categoria")) if isinstance(item, dict) else None
        if codigo not in tabela:
            r.divergencia("cobertura", "entrada com categoria fora da tabela canônica")
        elif codigo in cobertura:
            r.divergencia(codigo, "aparece mais de uma vez na cobertura")
        else:
            cobertura[codigo] = {"status": item.get("status"), "observacao": str(item.get("observacao") or "").strip()}
    dominios_com_fusao = {f.split("-")[0] for f in fundidos(achados)}
    com_candidato = {x["codigo"] for x in achados + descartados}
    for codigo in tabela:
        if codigo not in cobertura:
            r.divergencia(codigo, "categoria sem status na cobertura: não há registro de que foi verificada")
            continue
        status, observacao = cobertura[codigo]["status"], cobertura[codigo]["observacao"]
        if status not in STATUS_COBERTURA:
            r.divergencia(codigo, "status de cobertura inválido")
        elif status != "com_candidatos" and not observacao:
            r.divergencia(codigo, "status `%s` sem dizer o que foi verificado ou por que não foi" % status)
        elif status == "sem_superficie" and re.search(r"(?i)fora d[ae] (?:minha |sua |própria )?superf", observacao):
            r.divergencia(codigo, "`sem_superficie` justificado por arquivo fora da superfície do caçador: isso é "
                                  "categoria não verificada, não ausência do artefato")
        if codigo in com_candidato and status != "com_candidatos":
            r.divergencia(codigo, "tem achado ou descartado, mas a cobertura diz `%s`" % uma_linha(status, 30))
        if status == "com_candidatos" and codigo not in com_candidato \
                and codigo.split("·")[0] not in dominios_com_fusao:
            r.aviso(codigo, "a cobertura diz `com_candidatos`, mas não há achado nem descartado da categoria")
    return cobertura


def conferir_superficie(cobertura, inventariado, escopo, r):
    """`sem_superficie` afirma que o tipo de artefato não existe; o inventário lista os que
    existem. Dockerfile, pipeline ou lockfile inventariado no escopo desmente o status."""
    infra = (inventariado or {}).get("infra")
    listas = dict(infra if isinstance(infra, dict) else {}, lockfiles=(inventariado or {}).get("lockfiles"))
    for codigo, item in cobertura.items():
        artefato = "lockfiles" if codigo.startswith("DEP·") else ARTEFATO_DA_CATEGORIA.get(codigo)
        presentes = [a for a in lista(listas.get(artefato)) if isinstance(a, str) and no_escopo(escopo, a)]
        if item["status"] == "sem_superficie" and presentes:
            r.divergencia(codigo, "`sem_superficie`, mas o inventário lista %d %s no escopo: a categoria tem "
                                  "superfície e ficou sem verificação" % (len(presentes), ROTULO_DO_ARTEFATO[artefato]))


def conferir_consulta(dados, cobertura, r):
    """O status da consulta de dependências desta execução, ou None quando o JSON não o traz.
    Sem a consulta completa, categoria que depende dela não pode sair como `sem_achado`; e, se a
    consulta leu arquivo de dependência, nenhuma categoria do domínio está `sem_superficie`."""
    consulta = dados.get("consulta_dependencias")
    status = consulta.get("status") if isinstance(consulta, dict) else None
    if status not in STATUS_CONSULTA:
        r.divergencia("consulta de dependências", "o JSON não traz `consulta_dependencias.status` válido (%s)"
                      % ", ".join(STATUS_CONSULTA))
        return None
    if status != "ok":
        o_que_houve = "nenhum arquivo de dependência foi reconhecido e nada foi consultado" \
            if status == "nada_encontrado" else "nem todo pacote foi avaliado"
        r.aviso("consulta de dependências", "status `%s`: %s, e ausência de achado em dependência não é "
                                            "ausência de vulnerabilidade" % (status, o_que_houve))
        for codigo in sorted(DEPENDEM_DA_CONSULTA):
            if (cobertura.get(codigo) or {}).get("status") == "sem_achado":
                r.divergencia(codigo, "a cobertura diz `sem_achado`, mas a consulta de dependências ficou `%s`: "
                                      "sem a consulta completa a categoria não foi verificada" % status)
    # A consulta roda na raiz inteira: em escopo reduzido o arquivo que ela leu pode estar fora dele.
    escopo = dados.get("escopo")
    if status in CONSULTA_QUE_ACHOU_ARQUIVO and isinstance(escopo, dict) and escopo.get("tipo") == "completo":
        for codigo, item in sorted(cobertura.items()):
            if codigo.startswith("DEP·") and item["status"] == "sem_superficie":
                r.divergencia(codigo, "`sem_superficie`, mas a consulta de dependências ficou `%s`: ela leu "
                                      "arquivo de dependência, e o projeto declara dependência" % status)
    return status


def conferir_tabela(achados, tabela, linhas, blocos, r):
    for a in achados:
        categoria = tabela[a["codigo"]]
        declarados = set(_CWE.findall(str(a.get("cwe") or "")))
        extras = declarados - categoria["cwe"]
        if a["codigo"] in VULNERABILIDADE_CONHECIDA:
            extras = set()
        if extras or (categoria["cwe"] and not declarados & categoria["cwe"]):
            esperado = " ou ".join(sorted(categoria["cwe"])) or "nenhum (a categoria não tem CWE aplicável)"
            r.divergencia(a["id"], "CWE do JSON difere da tabela canônica para %s: esperado %s" % (a["codigo"], esperado))
        if a["id"] not in blocos:
            continue
        indice, texto = campo(linhas, blocos[a["id"]], _CWE_OWASP)
        if indice is None:
            continue  # campo ausente: conferir_campos já reporta
        for seguinte in linhas[indice + 1:blocos[a["id"]][1]]:  # o campo pode continuar na linha de baixo
            if not seguinte.strip() or seguinte.startswith(("- **", "**", "#")):
                break
            texto += " " + seguinte.strip()
        if categoria["cwe"] and not categoria["cwe"] & set(_CWE.findall(texto)):
            r.divergencia(a["id"], "o campo CWE / OWASP do Markdown não traz o CWE da tabela para %s" % a["codigo"])
        if categoria["owasp"] + ":2025" not in texto:
            r.divergencia(a["id"], "o campo CWE / OWASP do Markdown não traz %s:2025, a categoria OWASP da tabela"
                          % categoria["owasp"])


def conferir_campos(achados, linhas, blocos, r):
    for a in achados:
        if a["id"] in blocos:
            texto = "\n".join(linha for _, linha in fora_de_cerca(linhas, *blocos[a["id"]]))
            faltando = [c for c in CAMPOS_DO_ACHADO if "**%s:**" % c not in texto]
            if faltando:
                r.divergencia(a["id"], "campo(s) do gabarito ausente(s) no Markdown: %s" % ", ".join(faltando))


def _contagem_do_markdown(linhas):
    inicio = next((i for i, l in fora_de_cerca(linhas) if _TITULO.match(l) and "Contagem por severidade" in l), None)
    if inicio is None:
        return None
    tabela = {}
    for _, linha in fora_de_cerca(linhas, inicio + 1):
        if _TITULO.match(linha):
            break
        m = _LINHA_DA_CONTAGEM.match(linha)
        if m:
            tabela[m.group(1)] = int(m.group(2))
    return tabela


def conferir_contagem(dados, achados, linhas, blocos, repetidos, r):
    real = Counter(a.get("severidade") for a in achados)
    contagem = dados.get("contagem") if isinstance(dados.get("contagem"), dict) else {}
    for severidade, chave in CAMPO_CONTAGEM.items():
        if contagem.get(chave) != real[severidade]:
            r.divergencia("contagem", "o JSON declara %s %s e traz %d achado(s) com essa severidade"
                          % (uma_linha(contagem.get(chave), 12), severidade, real[severidade]))
    if contagem.get("total") != len(achados):
        r.divergencia("contagem", "o JSON declara total %s e traz %d achado(s)"
                      % (uma_linha(contagem.get("total"), 12), len(achados)))
    for ident in repetidos:
        r.divergencia(ident, "tem mais de um bloco no Markdown")
    ids = {a["id"] for a in achados}
    if achados and not blocos:
        r.divergencia("Markdown", "nenhum achado tem o ID no título: o Markdown não pôde ser conferido")
        return
    for ident in sorted(ids - set(blocos)):
        r.divergencia(ident, "está no JSON e não tem bloco no Markdown")
    for ident in sorted(set(blocos) - ids):
        r.divergencia(ident, "tem bloco no Markdown e não está nos achados do JSON")
    for a in achados:
        if a["id"] in blocos:
            _, severidade = campo(linhas, blocos[a["id"]], _SEVERIDADE)
            if severidade is not None and not severidade.startswith(str(a.get("severidade"))):
                r.divergencia(a["id"], "severidade do Markdown difere da do JSON")
    tabela_md = _contagem_do_markdown(linhas)
    if tabela_md is None:
        r.divergencia("contagem", "a tabela de contagem por severidade não foi encontrada no Markdown")
        return
    for severidade in CAMPO_CONTAGEM:
        if tabela_md.get(severidade) != real[severidade]:
            r.divergencia("contagem", "a tabela do Markdown declara %s %s e há %d achado(s)"
                          % (tabela_md.get(severidade), severidade, real[severidade]))


def conferir_evidencia(achados, linhas, blocos, disco, r):
    """Cada linha do "Código atual" tem de existir, igual, num dos arquivos do achado. Linha com
    máscara de segredo e linha só de reticências não são conferíveis e ficam de fora; linha
    cortada com reticências no fim é conferida pelo começo."""
    for a in achados:
        trecho = codigo_atual(linhas, blocos[a["id"]]) if a["id"] in blocos else None
        if trecho is None:
            continue  # campo ausente: conferir_campos já reporta
        if disco.linhas(a.get("arquivo")) is None:
            texto = "o arquivo %s %s: a evidência não foi conferida" % (uma_linha(a.get("arquivo")),
                                                                         disco.falta(a.get("arquivo")))
            (r.aviso if disco.existe(a.get("arquivo")) else r.divergencia)(a["id"], texto)
            continue
        arquivos = [a["arquivo"]] + [barras(o).rsplit(":", 1)[0] for o in lista(a.get("ocorrencias"))
                                     if isinstance(o, str)]
        existentes = {normalizar(l) for arquivo in dict.fromkeys(arquivos) for l in disco.linhas(arquivo) or []}
        conferiveis = [normalizar(l) for l in trecho
                       if l.strip() and not _MASCARA.search(l) and not _RETICENCIAS.match(l.strip())]
        ausentes = []
        for posicao, linha in enumerate(conferiveis, 1):
            comeco = _CORTADA.sub("", linha)
            cortada = comeco != linha and len(comeco) >= 20
            if linha not in existentes and not (cortada and any(e.startswith(comeco) for e in existentes)):
                ausentes.append(posicao)
        if ausentes:
            r.divergencia(a["id"], "%d de %d linha(s) do Código atual não existem em %s (posições %s)" % (
                len(ausentes), len(conferiveis), uma_linha(a["arquivo"]), ", ".join(map(str, ausentes[:10]))))
        elif not trecho:
            r.divergencia(a["id"], "o campo Código atual está vazio")


def _conferir_origem(a, r):
    """Regra 4: `origem_segredo` só tem valor em categoria de segredo exposto, e ali decide a
    severidade."""
    origem = a["origem_segredo"]
    if origem not in ORIGENS_DE_SEGREDO:
        r.divergencia(a["id"], "`origem_segredo` fora do formato: tem de ser um de %s, sem comentário"
                      % ", ".join(ORIGENS_DE_SEGREDO))
    elif a["codigo"] not in CATEGORIAS_DE_SEGREDO:
        if origem != "nao_aplicavel":
            r.divergencia(a["id"], "`origem_segredo: %s` em categoria que não é de segredo exposto (%s)"
                          % (origem, " e ".join(CATEGORIAS_DE_SEGREDO)))
    elif origem == "nao_aplicavel":
        r.divergencia(a["id"], "segredo exposto com `origem_segredo: nao_aplicavel`: a Regra 4 não tem como decidir")
    elif origem == "nao_producao" and a.get("evidencia_origem") not in EVIDENCIAS_DE_NAO_PRODUCAO:
        r.divergencia(a["id"], "`origem_segredo: nao_producao` sem `evidencia_origem` aceita (%s): sem evidência "
                               "no valor, a origem é indeterminada" % ", ".join(EVIDENCIAS_DE_NAO_PRODUCAO))
    elif a["severidade"] != SEVERIDADE_POR_ORIGEM[origem]:
        r.divergencia(a["id"], "pela Regra 4, segredo com origem `%s` é %s, e o relatório traz %s"
                      % (origem, SEVERIDADE_POR_ORIGEM[origem], a["severidade"]))


def _motivo_da_precondicao(a):
    """O que vem depois de `Pré-condição:` em `regras_aplicadas`; None quando o item não existe."""
    itens = (_ITEM_DE_PRECONDICAO.match(normalizar(str(regra))) for regra in lista(a["regras_aplicadas"]))
    return next((item.group(1) for item in itens if item), None)


def conferir_severidade(achados, r):
    """A justificativa do avaliador tem de estar gravada, e a severidade final tem de caber no
    intervalo que a rubrica permite a partir da base e dos campos de desempate. O teto é a base,
    menos um nível se provável; o piso desconta tudo o que poderia descer — o login só nas
    categorias em que a Regra 3 se aplica. A pré-condição desce um nível, só em achado confirmado e
    sem passar de Média para baixo; como descer é obrigatório, ela baixa também o teto. Só não
    desce a que é login, e o campo é texto livre: quem diz isso é o item `Pré-condição:`."""
    for a in achados:
        final = NIVEL.get(a.get("severidade"))
        if final is None:
            continue
        faltando = [c for c in JUSTIFICATIVA if a.get(c) in (None, "", [])]
        if faltando:
            r.divergencia(a["id"], "justificativa de severidade incompleta no JSON: falta %s" % ", ".join(faltando))
            continue
        _conferir_origem(a, r)
        if a["codigo"] in CATEGORIAS_DE_SEGREDO:
            continue  # segredo exposto não passa pelas regras 1 a 3
        if a["codigo"] == PACOTE_MALICIOSO:
            if a["severidade"] != "Crítica":
                r.divergencia(a["id"], "pacote malicioso conhecido é Crítica fixa, e o relatório traz %s" % a["severidade"])
            continue
        base = next((NIVEL[s] for s in SEVERIDADES if str(a["severidade_base"]).lstrip().startswith(s)), None)
        if base is None:
            r.divergencia(a["id"], "`severidade_base` não começa por uma severidade da escala")
            continue
        provavel = 1 if str(a.get("veredito", "")).lower().startswith("prov") else 0
        login = 1 if a["autenticado"] == "sim" and a["codigo"] not in SEM_DESCONTO_DE_LOGIN else 0
        piso, teto = base - provavel - (2 if a["artefato_teste"] == "sim" else 0) - login, base - provavel
        tem_precondicao = not _SEM_PRECONDICAO.match(str(a["precondicoes"]).strip())
        motivo = _motivo_da_precondicao(a) if tem_precondicao else None
        if tem_precondicao and motivo is None:
            r.divergencia(a["id"], "há pré-condição, mas `regras_aplicadas` não traz o item `Pré-condição:` com o "
                                   "efeito ou o motivo de não descer")
        desce = tem_precondicao and not provavel and not _E_LOGIN.match(motivo or "")
        if desce and piso > NIVEL["Média"]:
            piso -= 1  # a incerteza do provável já desceu pela Regra 1: não conta duas vezes
        if desce and motivo is not None and teto > NIVEL["Média"]:
            teto -= 1  # sem o item não dá para saber se era login: a falta dele já foi acusada
        minimo_kev = NIVEL["Alta"] if a.get("kev") else NIVEL["Baixa"]
        piso, teto = max(piso, minimo_kev), max(teto, minimo_kev)
        if not piso <= final <= teto:
            r.divergencia(a["id"], "severidade %s fora do intervalo que a rubrica permite (de %s a %s) para base %s, "
                                   "veredito %s, artefato_teste %s, autenticado %s%s%s" % (
                                       a["severidade"], SEVERIDADES[piso - 1], SEVERIDADES[teto - 1],
                                       SEVERIDADES[base - 1], uma_linha(a.get("veredito"), 20),
                                       uma_linha(a["artefato_teste"], 20), uma_linha(a["autenticado"], 20),
                                       ", com pré-condição que não é login" if desce else "",
                                       " e CVE no KEV" if a.get("kev") else ""))


def _celula(texto):
    """O texto de uma célula do painel sem o negrito e a crase que o Markdown pode pôr em volta."""
    return normalizar(str(texto or "").replace("*", "").replace("`", ""))


def _resumo_do_estado(estado):
    """(tipo, maior severidade declarada) de um estado do painel; o tipo é None fora dos quatro."""
    tipo = next((e for e in ESTADOS_DO_PAINEL if estado.startswith(e)), None)
    m = re.search(r"maior severidade: (\w+)", estado) if tipo == "Desvio" else None
    return tipo, m.group(1) if m else None


def _estado_curto(estado):
    """O estado como vai para a divergência: só o tipo e a severidade, nunca o texto livre."""
    tipo, severidade = _resumo_do_estado(estado)
    return "%s (%s)" % (tipo, severidade) if severidade else tipo or "estado fora dos quatro permitidos"


def painel_do_markdown(linhas):
    """({identidade da linha: estado}, linhas repetidas) da tabela do painel no relatório;
    (None, []) quando ele não tem a seção."""
    estados, repetidas, dentro = None, [], False
    for _, linha in fora_de_cerca(linhas):
        if linha.startswith("#"):
            if dentro:
                break
            dentro = bool(_TITULO_DO_PAINEL.match(linha))
            estados = {} if dentro else estados
            continue
        celulas = [_celula(c) for c in linha.strip().strip("|").split("|")]
        if not dentro or not linha.lstrip().startswith("|") or len(celulas) < 2:
            continue
        identidade = identidade_da_linha(celulas[0])
        if identidade in estados:
            repetidas.append(celulas[0])
        elif identidade is not None:
            estados[identidade] = celulas[1]
    return estados, repetidas


def conferir_linhas_do_painel(do_json, do_markdown, r):
    """Toda linha do gabarito está no painel do relatório e no do JSON, com o mesmo estado nos
    dois. Sem isso, omitir a linha do desvio — ou gravar o painel vazio — passaria em branco."""
    if do_markdown is None:
        r.divergencia("painel", "o relatório não tem a tabela do painel de conformidade")
    for esperada in LINHAS_DO_PAINEL:
        identidade, onde = identidade_da_linha(esperada), "painel %s" % esperada
        falta_em = [nome for nome, painel in (("JSON", do_json), ("relatório", do_markdown))
                    if painel is not None and identidade not in painel]
        if falta_em:
            r.divergencia(onde, "linha ausente do painel do %s" % " e do ".join(falta_em))
        elif do_markdown is not None \
                and _resumo_do_estado(do_markdown[identidade]) != _resumo_do_estado(do_json[identidade]):
            r.divergencia(onde, "o relatório diz `%s` e o JSON diz `%s`"
                          % (_estado_curto(do_markdown[identidade]), _estado_curto(do_json[identidade])))


def conferir_painel(dados, achados, cobertura, tabela, linhas, r):
    """O painel inteiro, nos dois arquivos, e de cada estado só o que dá para afirmar sem
    interpretar: linha que nega desvio havendo achado, desvio sem achado ou com a severidade
    errada, "sem desvio" ou "não aplicável" sobre categoria que não foi verificada, e linha de log
    que nega desvio num projeto que não grava log."""
    if not isinstance(dados.get("painel"), list):
        r.divergencia("painel", "o JSON não traz `painel`")
        return
    niveis = {}  # código da categoria -> níveis dos achados dela
    for a in achados:
        if a.get("severidade") in NIVEL:
            niveis.setdefault(a["codigo"], []).append(NIVEL[a["severidade"]])
    do_json = {}
    for item in dados["painel"]:
        item = item if isinstance(item, dict) else {}
        linha, estado = _celula(item.get("linha")), _celula(item.get("estado"))
        onde = "painel %s" % uma_linha(linha, 60)
        identidade = identidade_da_linha(linha)
        if identidade in do_json:
            r.divergencia(onde, "linha repetida no painel do JSON")
        elif identidade is not None:
            do_json[identidade] = estado
        tipo = _resumo_do_estado(estado)[0]
        reconhecida, sempre, condicionais = categorias_da_linha(linha, tabela)
        if tipo is None:
            r.divergencia(onde, "estado fora dos quatro permitidos")
            continue
        if not reconhecida:
            r.aviso(onde, "linha desconhecida: o estado não foi conferido")
            continue
        certos = [n for codigo in sempre for n in niveis.get(codigo, ())]
        possiveis = certos + [n for codigo in condicionais for n in niveis.get(codigo, ())]
        status = [cobertura[c]["status"] for c in sempre if c in cobertura]
        if tipo == "Desvio":
            aceitas = sorted({SEVERIDADES[n - 1] for n in possiveis if n >= max(certos, default=0)})
            if not aceitas:
                r.divergencia(onde, "declara desvio, mas nenhum achado vem de categoria que alimenta a linha")
            elif not any("maior severidade: %s" % s in estado for s in aceitas):
                r.divergencia(onde, "a maior severidade declarada não é a dos achados da linha (%s)" % " ou ".join(aceitas))
        elif certos:
            r.divergencia(onde, "declara `%s`, mas há achado em categoria que alimenta a linha" % tipo)
        elif tipo != "Não avaliado" and not sempre | condicionais:
            r.divergencia(onde, "declara `%s`, mas nenhuma categoria alimenta a linha" % tipo)
        elif tipo != "Não avaliado" and identidade in LINHAS_DE_LOG and status \
                and all(s == "sem_superficie" for s in status):
            r.divergencia(onde, "declara `%s`, mas o projeto não grava log e a ausência de registro de eventos de "
                                "segurança (AU-2) não é caçada: o estado é `Não avaliado`" % tipo)
        elif tipo == "Sem desvio" and "nao_verificada" in status:
            r.divergencia(onde, "declara `Sem desvio`, mas há categoria da linha não verificada")
        elif tipo == "Não aplicável" and any(s != "sem_superficie" for s in status):
            r.divergencia(onde, "declara `Não aplicável`, mas nem toda categoria da linha está sem superfície")
    do_markdown, repetidas = painel_do_markdown(linhas)
    for linha in repetidas:
        r.divergencia("painel %s" % uma_linha(linha, 60), "linha repetida no painel do relatório")
    conferir_linhas_do_painel(do_json, do_markdown, r)


def conferir_segredos(nome, linhas, com_linha, r):
    """Valor com formato de credencial de provedor num arquivo do relatório. Reporta o tipo e,
    no Markdown, a linha; nunca o valor."""
    achados = []
    inventario.scan_secrets("\n".join(linhas), nome, generic=False, hits=achados, generic_count=[0])
    for achado in achados:
        numero = achado["linha"]
        if achado["tipo"] == "chave privada" and not _CHAVE_COM_CONTEUDO.search(linhas[numero - 1]) \
                and not (numero < len(linhas) and _SO_CONTEUDO_DE_CHAVE.match(linhas[numero])):
            continue  # só o cabeçalho, que é a própria máscara da chave privada
        onde = "%s linha %d" % (nome, numero) if com_linha else nome
        if achado["exemplo"]:
            r.aviso(onde, "%s sem máscara (%s)" % (achado["tipo"], achado["exemplo"]))
        else:
            r.divergencia(onde, "%s sem máscara: troque pelo tipo e pelo comprimento" % achado["tipo"])


def conferir_segredos_do_trabalho(pasta_do_relatorio, r):
    """As listas que o validador e o avaliador gravam em .trabalho/exec-<N>/ ficam em disco depois
    da auditoria: valor sem máscara ali é o mesmo vazamento que no relatório. Só lê."""
    trabalho = os.path.join(pasta_do_relatorio, ".trabalho")
    if not os.path.isdir(trabalho):
        return
    for execucao in sorted(nome for nome in os.listdir(trabalho) if nome.startswith("exec-")):
        pasta = os.path.join(trabalho, execucao)
        if not os.path.isdir(pasta):
            continue
        for nome in sorted(os.listdir(pasta)):
            caminho = os.path.join(pasta, nome)
            if not os.path.isfile(caminho):
                continue
            onde = ".trabalho/%s/%s" % (execucao, nome)
            try:
                with open(caminho, encoding="utf-8", errors="replace") as fh:
                    linhas = fh.read().split("\n")
            except OSError as erro:
                r.aviso(onde, "arquivo de trabalho não pôde ser lido (%s): não foi conferido quanto a segredo"
                        % type(erro).__name__)
                continue
            conferir_segredos(onde, linhas, True, r)


# ---------------------------------------------------------------- comparação entre execuções

def _trecho_antigo(item):
    """O começo do trecho que a versão antiga do plugin guardava na chave, no lugar da âncora.
    Depois da primeira conferência ele segue em campo próprio, porque a chave é regravada sem
    ele. Registro que nunca teve trecho — a linha apontada não existia — fica sem nada: não há
    o que conferir, e ele nunca vira corrigido por isso."""
    if isinstance(item.get("trecho_antigo"), str):
        return item["trecho_antigo"]
    partes = str(item.get("chave") or "").split("|", 2)
    return partes[2] if len(partes) == 3 and not partes[2].startswith(SEM_ANCORA) else ""


def registros_anteriores(anterior):
    """Achados e histórico do JSON anterior, com código, chave e o estado de onde partem. Registro
    sem âncora — relatório de versão antiga, ou gravado sem esta conferência — é identificado só
    pelo arquivo e pela categoria, e guarda o trecho antigo para a conferência de presença."""
    registros = []
    for estado_fixo, lista in (("aberto", anterior.get("achados")), (None, anterior.get("historico"))):
        for item in lista if isinstance(lista, list) else []:
            codigo = codigo_de(item.get("categoria")) if isinstance(item, dict) else None
            partiu = (estado_fixo or item.get("estado")) if codigo else None
            if partiu not in ("aberto",) + ABERTOS + FECHADOS:
                continue
            registro = dict(item, codigo=codigo, partiu=partiu, arquivo=barras(item.get("arquivo")))
            if registro.get("tipo_ancora") not in TIPOS_DE_ANCORA or not isinstance(registro.get("ancora"), str):
                de_pacote = "pacote" if nome_do_pacote(registro.get("pacote")) else None
                registro["ancora"] = registro["tipo_ancora"] = de_pacote
            registro["trecho_antigo"] = _trecho_antigo(item) if registro["ancora"] is None else ""
            if not isinstance(registro.get("execucoes"), int):
                registro["execucoes"] = 1
            registro.setdefault("primeira_vez", anterior.get("data"))
            registros.append(registro)
    dar_chaves(registros)
    return registros


def casar(achados, trechos, anteriores, disco):
    """{id do achado atual: (registro anterior que é a mesma falha, como foi casado)}. O casamento
    exato vem primeiro, para que o aproximado não o roube. `trechos` traz as linhas do "Código
    atual" de cada achado."""
    pares, usados = {}, set()

    def distancia(a, p):
        ambos = isinstance(a.get("linha"), int) and isinstance(p.get("linha"), int)
        return abs(a["linha"] - p["linha"]) if ambos else 0

    def tentar(casamento, candidatos, serve):
        for a in achados:
            if a["id"] in pares:
                continue
            aptos = [p for p in candidatos if id(p) not in usados and serve(a, p)]
            if aptos:
                escolhido = min(aptos, key=lambda p: distancia(a, p))
                pares[a["id"]] = (escolhido, casamento)
                usados.add(id(escolhido))

    def trecho_intacto(p):
        return p["tipo_ancora"] in COM_LINHA and disco.tem_ancora(p.get("arquivo"), p["ancora"], p["tipo_ancora"])

    def mesma_ancora(a, p):
        return a["ancora"] and a["chave"] == p["chave"]

    def no_trecho(a, p):
        """A linha apontada na anterior é uma das linhas do Código atual deste achado. Linha cuja
        forma de âncora fica vazia (só o segredo, ou uma palavra só) não identifica nada."""
        forma = FORMA_DA_ANCORA[p["tipo_ancora"]]
        return p["ancora"] in {resumo_hash(f) for f in map(forma, trechos.get(a["id"], ())) if f}

    abertos = [p for p in anteriores if p["partiu"] not in FECHADOS]
    fechados = [p for p in anteriores if p["partiu"] in FECHADOS]
    tentar("ancora", abertos, mesma_ancora)
    # A mesma falha com outra linha apontada: a linha da anterior está no trecho mostrado agora.
    tentar("trecho", abertos, lambda a, p: (
        p["tipo_ancora"] in COM_LINHA and grupo(a) == grupo(p) and no_trecho(a, p)))
    # A mesma linha, agora em outro arquivo: o de antes não a tem mais (foi movida ou renomeado).
    tentar("movido", abertos, lambda a, p: (
        a["tipo_ancora"] in COM_LINHA and p.get("arquivo") != a.get("arquivo") and not trecho_intacto(p)
        and (p["codigo"], p["ancora"], p["tipo_ancora"]) == (a["codigo"], a["ancora"], a["tipo_ancora"])))
    tentar("pacote", abertos, lambda a, p: (
        a["tipo_ancora"] == p["tipo_ancora"] == "pacote" and grupo(a)[0] == grupo(p)[0]
        and {a["codigo"], p["codigo"]} <= VULNERABILIDADE_CONHECIDA))
    tentar("categoria", abertos, lambda a, p: (
        a["tipo_ancora"] == p["tipo_ancora"] == "ausencia" and a["codigo"] == p["codigo"]))
    tentar("ancora", fechados, mesma_ancora)
    # Mesmo arquivo e categoria, mas o trecho anterior não está mais lá (foi editado) ou não tinha
    # âncora. Trecho anterior que continua intacto não é este achado: fica para "não reencontrado".
    tentar("arquivo_categoria", abertos, lambda a, p: (
        grupo(a) == grupo(p) and p["tipo_ancora"] != "pacote" and not trecho_intacto(p)))
    return pares


def _nota_de_ids(achado, registro):
    """Em dependência, o pacote persiste mas os IDs de vulnerabilidade podem ter mudado."""
    antes, agora = registro.get("ids_vulnerabilidade"), achado.get("ids_vulnerabilidade")
    if not isinstance(antes, list) or not isinstance(agora, list):
        return []
    antes, agora = set(map(str, antes)), set(map(str, agora))
    return (["%d ID(s) de vulnerabilidade novo(s) neste pacote" % len(agora - antes)] if agora - antes else []) + \
        (["%d ID(s) deixaram de ser reportados" % len(antes - agora)] if antes - agora else [])


def estado_do_achado(achado, par, anterior):
    """(estado, execuções, primeira vez, nota) do achado atual a partir do par casado."""
    if par is None:
        fora = not no_escopo(anterior.get("escopo"), achado.get("arquivo"))
        return "novo", 1, None, "arquivo fora do escopo da execução anterior" if fora else ""
    registro, casamento = par
    execucoes, primeira = registro["execucoes"] + 1, registro.get("primeira_vez")
    desde = uma_linha(registro.get("desde") or "execução anterior", 20)
    if registro["partiu"] in FECHADOS:
        return "reaberto", execucoes, primeira, "dado como %s em %s" % (ROTULO[registro["partiu"]], desde)
    if casamento == "arquivo_categoria" and registro["tipo_ancora"] in COM_LINHA:
        return "reincidente", execucoes, primeira, "o trecho apontado na anterior foi alterado"
    notas = _nota_de_ids(achado, registro)
    if casamento == "arquivo_categoria":
        notas.append("casado por arquivo e categoria, sem âncora de linha")
    elif casamento == "trecho":
        notas.append("a linha apontada mudou dentro do mesmo trecho")
    elif casamento in ("movido", "categoria"):
        notas.append("mudou de arquivo: era %s" % uma_linha(registro.get("arquivo")))
    elif casamento == "pacote" and registro["codigo"] != achado["codigo"]:
        notas.append("categoria mudou: era %s" % registro["codigo"])
    if registro["partiu"] == "nao_reencontrado":
        notas.append("não tinha sido reencontrado em %s" % desde)
    return "persistente", execucoes, primeira, "; ".join(notas)


def destino_do_ausente(registro, descartado, escopo, cobertura, consulta, disco):
    """(estado, motivo) do achado anterior que não reapareceu. Só vira corrigido com evidência de
    que mudou E com a categoria verificada nesta execução: trecho que sumiu sem a categoria ter
    sido verificada pode ser falha que ninguém olhou."""
    if descartado is not None:
        return "reclassificado", "descartado nesta execução: %s" % uma_linha(descartado.get("motivo"), 200)
    arquivo, tipo, codigo = registro.get("arquivo"), registro["tipo_ancora"], registro["codigo"]
    if not no_escopo(escopo, arquivo):
        return "fora_do_escopo", "o arquivo não está no escopo desta execução"
    status = (cobertura.get(codigo) or {}).get("status")
    verificada = status in ("com_candidatos", "sem_achado")
    if tipo == "pacote":
        mudou = "o pacote não foi reportado nesta categoria"
        if codigo in DEPENDEM_DA_CONSULTA and consulta != "ok":
            return "nao_reencontrado", "%s, mas a consulta de dependências ficou `%s`" % (mudou, consulta or "sem status")
    elif not disco.existe(arquivo):
        mudou, verificada = "o arquivo não existe mais", verificada or status == "sem_superficie"
    elif tipo == "ausencia":
        mudou, verificada = "a ausência não foi reportada", status == "sem_achado"
    else:  # âncora de linha ou de esqueleto, ou registro sem âncora
        presente = disco.tem_trecho(arquivo, registro["trecho_antigo"]) if tipo is None \
            else disco.tem_ancora(arquivo, registro["ancora"], tipo)
        if presente is None:
            return "nao_reencontrado", "registro anterior sem âncora: não há como conferir o trecho"
        if presente:
            return "nao_reencontrado", "o trecho apontado continua no arquivo"
        mudou = "o trecho apontado não existe mais no arquivo"
    if not verificada:
        return "nao_reencontrado", "%s, mas a categoria ficou `%s` nesta execução" % (
            mudou, uma_linha(status or "sem cobertura registrada", 40))
    if codigo in CATEGORIAS_DE_SEGREDO:
        return "removido", "%s — rotação e histórico do git não verificáveis" % mudou
    return "corrigido", "%s, e a categoria foi verificada nesta execução" % mudou


def comparar(achados, trechos, descartados, anterior, dados, cobertura, consulta, disco, hoje):
    """Grava o estado em cada achado e devolve (histórico, reavaliados). O histórico são os
    achados anteriores que não reapareceram, cada um com o estado e o motivo, mais os já fechados
    em execuções passadas; os reavaliados são os do histórico que estavam abertos e tiveram o
    destino decidido nesta execução. Sem relatório anterior (`anterior` vazio), todo achado é novo."""
    anteriores = registros_anteriores(anterior)
    pares = casar(achados, trechos, anteriores, disco)
    usados = {id(registro) for registro, _ in pares.values()}
    for a in achados:
        par = pares.get(a["id"])
        estado, execucoes, primeira, nota = estado_do_achado(a, par, anterior)
        a.update(estado=estado, execucoes=execucoes, primeira_vez=primeira or hoje,
                 casamento=par[1] if par else None, nota_comparacao=nota)
    livres = list(descartados)
    historico, reavaliados = [], []
    for p in anteriores:
        if id(p) in usados:
            continue
        estado, motivo, desde = p["partiu"], p.get("motivo"), p.get("desde")
        aberto = estado not in FECHADOS
        if aberto:
            descartado = next((d for d in livres if d["chave"] == p["chave"]), None) \
                or next((d for d in livres if grupo(d) == grupo(p)), None)
            if descartado is not None:
                livres.remove(descartado)
            estado, motivo = destino_do_ausente(p, descartado, dados.get("escopo"), cobertura, consulta, disco)
            desde = desde if estado == p["partiu"] and desde else hoje
        entrada = {c: p.get(c) for c in CAMPOS_DO_HISTORICO}
        entrada.update(categoria=p["codigo"], chave=p["chave"], estado=estado, motivo=motivo, desde=desde)
        # O trecho antigo segue adiante para a próxima conferência — menos quando parece trazer um
        # segredo: aí o registro fica sem ele, e sem como virar corrigido.
        if p["trecho_antigo"] and not linha_com_segredo(p["trecho_antigo"]):
            entrada["trecho_antigo"] = p["trecho_antigo"]
        historico.append(entrada)
        if aberto:
            reavaliados.append(entrada)
    return historico, reavaliados


def texto_do_estado(achado):
    detalhes = ["há %d execuções" % achado["execucoes"]] if achado["estado"] != "novo" else []
    if achado["nota_comparacao"]:
        detalhes.append(achado["nota_comparacao"])
    return ROTULO[achado["estado"]] + (" (%s)" % "; ".join(detalhes) if detalhes else "")


def bloco_comparativo(achados, reavaliados, estados, anterior, nome_anterior, dados):
    """O comparativo em Markdown. As contagens por severidade usam só os arquivos cobertos pelas
    duas execuções."""
    antes = Counter(a.get("severidade") for a in anterior.get("achados") or []
                    if isinstance(a, dict) and no_escopo(dados.get("escopo"), barras(a.get("arquivo"))))
    agora = Counter(a.get("severidade") for a in achados if no_escopo(anterior.get("escopo"), a.get("arquivo")))
    linhas = [
        "Calculado por `conferir_relatorio.py` contra `%s` (execução de %s, plugin %s). A identidade de um achado é "
        "o arquivo, a categoria e o conteúdo da linha apontada; o número da linha não entra." % (
            uma_linha(nome_anterior).replace("`", "'"), uma_linha(anterior.get("data") or "data não registrada", 20),
            uma_linha(anterior.get("versao_plugin") or "não registrado", 20)),
        "",
    ]
    if anterior.get("versao_plugin") != dados.get("versao_plugin"):
        linhas += ["O relatório anterior foi gerado por outra versão do plugin: mudança de regra pode explicar parte "
                   "das diferenças.", ""]
    linhas += ["| Indicador | Execução anterior | Esta execução | Variação |", "| :--- | ---: | ---: | ---: |"]
    linhas += ["| %s | %d | %d | %+d |" % (s, antes[s], agora[s], agora[s] - antes[s]) for s in reversed(SEVERIDADES)]
    linhas += ["", "As contagens comparam só arquivos cobertos pelas duas execuções.", "",
               "| Estado | Quantidade |", "| :--- | ---: |"]
    linhas += ["| %s | %d |" % (rotulo, estados[estado]) for estado, rotulo in ROTULO.items()]
    for titulo, estados_da_secao in SECOES_DO_COMPARATIVO:
        itens = ["- %s — %s (%s), `%s` — %s." % (
            uma_linha(h["id"], 12), uma_linha(h["titulo"]), uma_linha(h["severidade"], 10),
            uma_linha(h["pacote"] or h["arquivo"]).replace("`", "'"), uma_linha(h["motivo"], 300))
                 for h in reavaliados if h["estado"] in estados_da_secao]
        linhas += ["", "#### %s" % titulo, ""] + (itens or ["Nenhum."])
    return linhas


# ---------------------------------------------------------------- gravação

def gravar_estados(linhas, achados, blocos, comparado):
    """O campo Estado de cada achado: o calculado, havendo comparação; nenhum, sem ela."""
    for a in sorted((a for a in achados if a["id"] in blocos), key=lambda a: -blocos[a["id"]][0]):
        bloco = blocos[a["id"]]
        nova = ["- **Estado:** %s" % texto_do_estado(a)] if comparado else []
        indice, _ = campo(linhas, bloco, _ESTADO)
        if indice is not None:
            linhas[indice:indice + 1] = nova
            continue
        severidade, _ = campo(linhas, bloco, _SEVERIDADE)
        if severidade is not None:
            linhas[severidade + 1:severidade + 1] = nova


def linha_do_cabecalho(linhas):
    """Índice da linha "Conferência automática" do cabeçalho, criada no fim da primeira lista se
    o redator não a escreveu."""
    indice = next((i for i, linha in fora_de_cerca(linhas) if _CONFERENCIA.match(linha)), None)
    if indice is None:
        primeiro = next((i for i, linha in enumerate(linhas) if linha.startswith("- **")), 0)
        indice = next((i for i in range(primeiro, len(linhas)) if not linhas[i].strip()), len(linhas))
        linhas.insert(indice, "")
    return indice


def gravar_conferencia(linhas, cabecalho, comparativo_avulso, r):
    """O resultado no cabeçalho e o Apêndice C, com as divergências e os avisos."""
    resumo = "nenhuma divergência" if not r.divergencias and not r.avisos else \
        "%d divergência(s) e %d aviso(s), listados no Apêndice C" % (len(r.divergencias), len(r.avisos))
    linhas[cabecalho] = "- **Conferência automática:** executada; %s" % resumo
    apendice = comparativo_avulso + ["### Divergências", ""]
    apendice += ["- %s" % uma_linha(d, 400) for d in r.divergencias] or ["Nenhuma."]
    apendice += ["", "### Avisos", ""] + (["- %s" % uma_linha(a, 400) for a in r.avisos] or ["Nenhum."])
    if not trocar_bloco(linhas, MARCA_CONFERENCIA, apendice):
        while linhas and not linhas[-1].strip():
            linhas.pop()
        linhas += ["", "## Apêndice C — Conferência automática", "",
                   "Gerado por `conferir_relatorio.py`, sem modelo: confere o relatório contra os arquivos em "
                   "disco, a tabela canônica e o JSON.", "", "<!-- %s -->" % MARCA_CONFERENCIA]
        linhas += apendice + ["<!-- /%s -->" % MARCA_CONFERENCIA, ""]


def gravar(caminho, texto):
    """Grava por arquivo temporário e troca: uma falha no meio não deixa o relatório pela metade."""
    temporario = caminho + ".conferencia.tmp"
    with open(temporario, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(texto)
    os.replace(temporario, caminho)


def ler_json(caminho, o_que):
    try:
        with open(caminho, encoding="utf-8") as fh:
            dados = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Erro("%s ilegível em %s: %s" % (o_que, caminho, type(exc).__name__))
    if not isinstance(dados, dict):
        raise Erro("%s em %s não é um objeto JSON" % (o_que, caminho))
    return dados


def ler_inventario(caminho, raiz, r):
    """O inventário desta execução, ou None — com aviso — quando não serve."""
    if not caminho:
        return None
    try:
        inventariado = ler_json(caminho, "inventário")
    except Erro as exc:
        r.aviso("inventário", "%s: os segredos candidatos dele não foram usados" % exc)
        return None
    if os.path.normcase(os.path.abspath(str(inventariado.get("raiz")))) != os.path.normcase(raiz):
        r.aviso("inventário", "foi gerado para outra raiz: os segredos candidatos dele não foram usados")
        return None
    return inventariado


def linhas_de_segredo(registros, inventariado):
    """(arquivo, linha) que carregam segredo: os achados de segredo desta execução e os candidatos
    do inventário. Qualquer achado nessas linhas é ancorado pelo esqueleto."""
    marcadas = {(x.get("arquivo"), x.get("linha")) for x in registros
                if x["codigo"] in SEGREDO_NA_LINHA or x.get("origem_segredo") in SEVERIDADE_POR_ORIGEM}
    for candidato in (inventariado or {}).get("segredos_candidatos") or []:
        if isinstance(candidato, dict):
            marcadas.add((candidato.get("arquivo"), candidato.get("linha")))
    return marcadas


def ler_entradas(raiz, relatorio, anterior):
    """(linhas do Markdown, JSON, JSON anterior ou None, caminho do JSON). Tudo o que termina em
    Erro por causa de argumento ou de arquivo acontece aqui, antes de qualquer gravação."""
    pasta = os.path.join(raiz, "security-audit")
    caminho_json = relatorio[:-3] + ".json"
    if not relatorio.endswith(".md") or not inventario._inside(relatorio, pasta):
        raise Erro("o relatório tem de ser um arquivo .md dentro de %s" % pasta)
    if os.path.islink(relatorio) or os.path.islink(caminho_json):
        raise Erro("o relatório ou o JSON dele é um link simbólico")
    linhas = ler_texto(relatorio, "relatório").replace("\r\n", "\n").split("\n")
    dados = ler_json(caminho_json, "JSON do relatório")
    dados_anteriores = None
    if anterior:
        if os.path.normcase(anterior) == os.path.normcase(caminho_json):
            raise Erro("o relatório anterior é o próprio relatório desta execução")
        dados_anteriores = ler_json(anterior, "JSON do relatório anterior")
    return linhas, dados, dados_anteriores, caminho_json


def conferir(raiz, relatorio, anterior=None, caminho_inventario=None):
    """Confere, compara e grava. Devolve (resultado, achados, comparação, caminho do JSON)."""
    raiz, relatorio = os.path.abspath(raiz), os.path.abspath(relatorio)
    anterior = os.path.abspath(anterior) if anterior else None
    linhas, dados, dados_anteriores, caminho_json = ler_entradas(raiz, relatorio, anterior)
    tabela = ler_tabela(TABELA_PADRAO)
    disco, r = Disco(raiz), Resultado()

    achados, descartados = conferir_estrutura(dados, tabela, r)
    inventariado = ler_inventario(caminho_inventario, raiz, r)
    segredos = linhas_de_segredo(achados + descartados, inventariado)
    for a in achados:
        falha = ancorar(a, disco, segredos)
        if falha:
            (r.divergencia if falha[1] else r.aviso)(a["id"], "%s: o achado ficou sem âncora" % falha[0])
    for d in descartados:
        ancorar(d, disco, segredos)
    dar_chaves(achados)
    dar_chaves(descartados)

    blocos, repetidos = localizar_achados(linhas)
    conferir_prestacao_de_contas(dados, achados, descartados, r)
    cobertura = conferir_cobertura(dados, achados, descartados, tabela, r)
    conferir_superficie(cobertura, inventariado, dados.get("escopo"), r)
    consulta = conferir_consulta(dados, cobertura, r)
    conferir_tabela(achados, tabela, linhas, blocos, r)
    conferir_campos(achados, linhas, blocos, r)
    conferir_contagem(dados, achados, linhas, blocos, repetidos, r)
    conferir_evidencia(achados, linhas, blocos, disco, r)
    conferir_severidade(achados, r)
    conferir_painel(dados, achados, cobertura, tabela, linhas, r)

    hoje = dados["data"] if _DATA.match(str(dados.get("data"))) else date.today().isoformat()
    trechos = {a["id"]: codigo_atual(linhas, blocos[a["id"]]) or [] for a in achados if a["id"] in blocos}
    historico, reavaliados = comparar(achados, trechos, descartados, dados_anteriores or {}, dados, cobertura,
                                      consulta, disco, hoje)
    comparacao, comparativo_avulso = None, []
    if dados_anteriores is not None:
        versionados = ((inventariado or {}).get("git") or {}).get("security_audit_versionado") or []
        if inventario.rel(raiz, anterior) in versionados:
            r.aviso("comparação", "o relatório anterior está versionado no git: pode ter sido alterado por quem "
                                  "controla o repositório")
        estados = Counter(a["estado"] for a in achados) + Counter(h["estado"] for h in reavaliados)
        comparativo = bloco_comparativo(achados, reavaliados, estados, dados_anteriores, os.path.basename(anterior),
                                        dados)
        comparacao = {"anterior": os.path.basename(anterior), "data_anterior": dados_anteriores.get("data"),
                      "versao_plugin_anterior": dados_anteriores.get("versao_plugin"), "estados": dict(estados)}
        if not trocar_bloco(linhas, MARCA_COMPARATIVO, comparativo):
            r.aviso("comparativo", "o relatório não tem as marcas do comparativo: ele foi gravado no Apêndice C")
            comparativo_avulso = ["### Comparativo com a execução anterior", ""] + comparativo + [""]

    gravar_estados(linhas, achados, localizar_achados(linhas)[0], dados_anteriores is not None)
    cabecalho = linha_do_cabecalho(linhas)
    for registro in achados + descartados:
        for interno in CAMPOS_INTERNOS:
            registro.pop(interno, None)
    # O histórico entra antes da varredura de segredo: ele traz texto copiado do JSON anterior.
    dados.update(historico=historico, comparacao=comparacao)
    conferir_segredos(os.path.basename(relatorio), linhas, True, r)
    conferir_segredos(os.path.basename(caminho_json), json.dumps(dados, ensure_ascii=False, indent=1).split("\n"),
                      False, r)
    conferir_segredos_do_trabalho(os.path.dirname(relatorio), r)
    gravar_conferencia(linhas, cabecalho, comparativo_avulso, r)
    dados["conferencia"] = {"executada": True, "divergencias": r.divergencias, "avisos": r.avisos}
    gravar(relatorio, "\n".join(linhas))
    gravar(caminho_json, json.dumps(dados, ensure_ascii=False, indent=1) + "\n")
    return r, achados, comparacao, caminho_json


def build_parser():
    parser = argparse.ArgumentParser(description="Conferência determinística do relatório da auditoria.")
    parser.add_argument("--raiz", required=True, help="raiz do projeto auditado")
    parser.add_argument("--relatorio", required=True, help="o relatório em Markdown, dentro de security-audit/")
    parser.add_argument("--anterior", help="JSON do relatório anterior, para comparar as execuções")
    parser.add_argument("--inventario", help="inventario.json desta execução")
    return parser


def main(argv=None):
    inventario.configure_stdio()
    args = build_parser().parse_args(argv)
    try:
        r, achados, comparacao, caminho_json = conferir(args.raiz, args.relatorio, args.anterior, args.inventario)
    except Erro as exc:
        print("ERRO: %s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 — falha do script não pode sair como "há divergência" (código 1)
        print("ERRO INTERNO: %s. A conferência não chegou ao fim: o relatório não foi conferido."
              % type(exc).__name__, file=sys.stderr)
        return 3
    estados = "sem relatório anterior" if comparacao is None else \
        ", ".join("%d %s" % (n, ROTULO[e]) for e, n in sorted(comparacao["estados"].items())) or "nada a comparar"
    print("conferir_relatorio: %d achado(s); comparação: %s; %d divergência(s), %d aviso(s); relatório e %s atualizados"
          % (len(achados), estados, len(r.divergencias), len(r.avisos), os.path.basename(caminho_json)))
    for divergencia in r.divergencias:
        print("DIVERGÊNCIA — %s" % divergencia)
    for aviso in r.avisos:
        print("AVISO — %s" % aviso)
    return 1 if r.divergencias else 0


if __name__ == "__main__":
    sys.exit(main())
