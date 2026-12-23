"""Testes de contrato entre os scripts e os textos que o modelo lê. Só biblioteca padrão.

Os testes de unidade montam o relatório à mão. Se a tabela canônica for renumerada, um rótulo do
gabarito mudar ou um formato de dependência passar a ser conhecido por um script só, eles
continuam verdes — e a auditoria de verdade passa a acusar divergência falsa ou a deixar de
conferir. Estes testes leem os arquivos reais e quebram quando os dois lados se afastam.

Rode com:  python tests/test_contrato.py
"""

import os
import re
import sys
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "skills", "audit", "scripts"))
sys.path.insert(0, os.path.join(RAIZ, "skills", "cve", "scripts"))

import conferir_relatorio as cr  # noqa: E402
import inventario  # noqa: E402
import sca_scan  # noqa: E402

TABELA = cr.ler_tabela(cr.TABELA_PADRAO)
CACADORES = ("injecao", "login-permissao", "cripto-segredos", "config-infra", "dependencias")
# O CWE que a tabela dá a cada categoria que o conferidor cita pelo código.
CWE_DAS_CATEGORIAS_CITADAS = {
    "AUTH·2": "CWE-639", "AUTH·3": "CWE-269", "AUTH·11": "CWE-352", "AUTH·12": "CWE-384",  # Regra 3
    "AUTH·8": "CWE-1391",  # segredo de assinatura: a linha apontada traz o valor
    "CONF·1": "CWE-250", "CONF·2": "CWE-1357", "CONF·13": "CWE-829",  # artefato no inventário
}
# Arquivos que o inventário lista e que não declaram pacote a consultar.
SEM_PACOTE_A_CONSULTAR = {
    "CMakeLists.txt", "Makefile", "meson.build",  # arquivos de build, sem gerenciador de pacote
    "go.sum",  # o sca_scan lê as versões do go.mod
}


def ler(*partes):
    with open(os.path.join(RAIZ, *partes), encoding="utf-8") as fh:
        return fh.read()


def corrido(*partes):
    """O texto do arquivo sem negrito e sem quebra de linha, para procurar uma frase nele."""
    return " ".join(ler(*partes).replace("*", "").split())


def enumeracoes(texto, campo):
    """Os conjuntos de valores de cada linha `campo: a | b | c` do texto."""
    linhas = re.findall(r"(?m)^\s*%s: (\w+(?: \| \w+)+)\s*$" % campo, texto)
    return [{valor.strip() for valor in linha.split("|")} for linha in linhas]


def esqueleto_do_relatorio():
    """As linhas do esqueleto que o redator copia, tiradas da cerca do gabarito."""
    return re.search(r"(?s)````markdown\n(.*?)\n````", ler("skills", "audit", "references", "report-template.md")) \
        .group(1).split("\n")


class TestTabelaCanonica(unittest.TestCase):
    def com_cwe(self, cwe):
        return {codigo for codigo, linha in TABELA.items() if cwe in linha["cwe"]}

    def test_categorias_que_o_conferidor_cita_sao_as_da_tabela(self):
        self.assertEqual(self.com_cwe("CWE-798"), set(cr.CATEGORIAS_DE_SEGREDO))
        self.assertEqual(self.com_cwe("CWE-506"), {cr.PACOTE_MALICIOSO})
        self.assertEqual(self.com_cwe("CWE-1395"), cr.VULNERABILIDADE_CONHECIDA)
        citadas = set(cr.SEM_DESCONTO_DE_LOGIN) | set(cr.SEGREDO_NA_LINHA) - set(cr.CATEGORIAS_DE_SEGREDO) \
            | set(cr.ARTEFATO_DA_CATEGORIA)
        self.assertEqual(citadas, set(CWE_DAS_CATEGORIAS_CITADAS))
        for codigo, cwe in CWE_DAS_CATEGORIAS_CITADAS.items():
            self.assertIn(cwe, TABELA[codigo]["cwe"], codigo)

    def test_numeros_escritos_nos_textos_sao_os_da_tabela(self):
        por_dominio = {}
        for codigo in TABELA:
            dominio, numero = codigo.split("·")
            por_dominio[dominio] = max(por_dominio.get(dominio, 0), int(numero))
        self.assertEqual(sum(por_dominio.values()), len(TABELA), "a numeração de um domínio tem buraco")
        skill = corrido("skills", "audit", "SKILL.md")
        grader = ler("evals", "auditoria-app-vulneravel", "graders", "cobertura-de-todos-os-dominios-no-json.md")
        for dominio, total in por_dominio.items():
            self.assertTrue("%d de `%s`" % (total, dominio) in skill, "SKILL.md: total de %s" % dominio)
            self.assertTrue('"%s.%d\\b' % (dominio, total) in grader, "grader: última categoria de %s" % dominio)
        for partes in (("skills", "audit", "SKILL.md"), ("skills", "audit", "references", "report-template.md"),
                       ("agents", "redator-relatorio.md")):
            self.assertTrue("%d categorias" % len(TABELA) in corrido(*partes), "%s: total de categorias" % partes[-1])


class TestModelosDoRelatorio(unittest.TestCase):
    def test_exemplo_de_achado_passa_pelo_leitor_do_conferidor(self):
        linhas = ler("skills", "audit", "assets", "finding-example.md").split("\n")
        blocos, repetidos = cr.localizar_achados(linhas)
        self.assertEqual((list(blocos), repetidos), (["INJ-001"], []))
        bloco = blocos["INJ-001"]
        texto = "\n".join(linha for _, linha in cr.fora_de_cerca(linhas, *bloco))
        for campo in cr.CAMPOS_DO_ACHADO:
            self.assertIn("**%s:**" % campo, texto)
        self.assertEqual(cr.campo(linhas, bloco, cr._SEVERIDADE)[1], "Crítica")
        self.assertEqual(cr.campo(linhas, bloco, cr._ESTADO)[1], "novo")
        self.assertEqual(len(cr.codigo_atual(linhas, bloco)), 5)

    def test_esqueleto_do_relatorio_tem_o_que_o_conferidor_procura(self):
        esqueleto = esqueleto_do_relatorio()
        self.assertTrue(any(cr._CONFERENCIA.match(linha) for linha in esqueleto), "linha do cabeçalho")
        self.assertTrue(cr.trocar_bloco(list(esqueleto), cr.MARCA_COMPARATIVO, []), "marcas do comparativo")
        preenchido = [linha.replace("| N |", "| 0 |") for linha in esqueleto]
        self.assertEqual(set(cr._contagem_do_markdown(preenchido)), set(cr.SEVERIDADES))
        gabarito = ler("skills", "audit", "references", "report-template.md")
        for campo in cr.CAMPOS_DO_ACHADO + ("Estado",):
            self.assertTrue("**%s:**" % campo in gabarito, "gabarito sem o campo %s" % campo)

    def test_linhas_do_painel_do_esqueleto_sao_as_que_o_conferidor_exige(self):
        esqueleto = esqueleto_do_relatorio()
        inicio = next(i for i, linha in enumerate(esqueleto) if linha.startswith("## 2. Painel"))
        fim = next(i for i in range(inicio + 1, len(esqueleto)) if esqueleto[i].startswith("## "))
        rotulos = [linha.split("|")[1].strip() for linha in esqueleto[inicio:fim] if linha.startswith("| ")][2:]
        self.assertEqual(rotulos, list(cr.LINHAS_DO_PAINEL))
        identidades = {cr.identidade_da_linha(rotulo) for rotulo in rotulos}
        self.assertNotIn(None, identidades)
        self.assertEqual(len(identidades), len(rotulos), "duas linhas do painel com a mesma identidade")
        do_esqueleto, repetidas = cr.painel_do_markdown(esqueleto)
        self.assertEqual((set(do_esqueleto), repetidas), (identidades, []))


class TestLinhasDeLog(unittest.TestCase):
    def test_gabarito_e_conferidor_decidem_pela_mesma_categoria(self):
        """O gabarito manda o redator olhar a CRYPTO·11; o conferidor olha as categorias que
        alimentam a linha sem condição. Se a tabela mudar, os dois passam a discordar."""
        de_log = [linha for linha in cr.LINHAS_DO_PAINEL if cr.identidade_da_linha(linha) in cr.LINHAS_DE_LOG]
        self.assertEqual(de_log, ["SP 800-53 Rev. 5 — AU", "SP 800-92"])
        for linha in de_log:
            self.assertEqual(cr.categorias_da_linha(linha, TABELA)[1], {"CRYPTO·11"}, linha)
        gabarito = corrido("skills", "audit", "references", "report-template.md")
        self.assertIn("(`SP 800-53 Rev. 5 — AU` e `SP 800-92`), também quando a CRYPTO·11 está `sem_superficie`", gabarito)
        self.assertIn("CRYPTO·11 `sem_superficie`", corrido("agents", "redator-relatorio.md"))


class TestFerramentasDosAgentes(unittest.TestCase):
    """O campo `tools` é a única restrição de verdade sobre um subagente. Quem lê o código
    auditado em busca de falha não grava; ninguém roda comando nem edita arquivo."""
    GRAVAM = {"validador-falsos-positivos", "avaliador-severidade", "redator-relatorio"}

    def test_ninguem_roda_comando_e_so_tres_gravam(self):
        agentes = sorted(nome[:-3] for nome in os.listdir(os.path.join(RAIZ, "agents")) if nome.endswith(".md"))
        self.assertEqual(len(agentes), 9)
        for nome in agentes:
            declaradas = re.findall(r"(?m)^tools: (.+)$", ler("agents", nome + ".md"))
            self.assertEqual(len(declaradas), 1, nome)
            ferramentas = {f.strip() for f in declaradas[0].split(",")}
            esperadas = {"Read", "Grep", "Glob"} | ({"Write"} if nome in self.GRAVAM else set())
            self.assertEqual(ferramentas, esperadas, nome)

    def test_documentos_dizem_quem_grava(self):
        for partes in (("PERMISSIONS.md",), ("skills", "audit", "SKILL.md")):
            texto = corrido(*partes)
            for nome in self.GRAVAM:
                self.assertIn("`%s`" % nome, texto, "%s não cita %s" % (partes[-1], nome))


class TestPassagemPorArquivo(unittest.TestCase):
    def test_quem_grava_e_quem_le_usam_os_mesmos_nomes(self):
        """A lista só chega à etapa seguinte se o nome que um agente grava for o que o outro lê."""
        skill = corrido("skills", "audit", "SKILL.md")
        validador, avaliador, redator = (corrido("agents", nome + ".md") for nome in (
            "validador-falsos-positivos", "avaliador-severidade", "redator-relatorio"))
        for nome, textos in (("`validados.yaml`", (skill, validador, avaliador)),
                             ("`descartados.yaml`", (skill, validador, redator)),
                             ("`severizados.yaml`", (skill, avaliador, redator)),
                             ("security-audit/.trabalho/exec-<N>/", (skill, validador, avaliador, redator))):
            for texto in textos:
                self.assertIn(nome, texto)
        for texto in (validador, avaliador):
            self.assertIn("gravado: sim | nao", texto)
            self.assertIn("só se ela estiver dentro de `security-audit/.trabalho/`", texto)
        self.assertIn("`gravado: nao`", skill)

    def test_redator_nao_consulta_o_conferidor(self):
        self.assertIn("Não abra `conferir_relatorio.py` nem nenhum outro script do plugin", corrido("agents", "redator-relatorio.md"))


class TestRubrica(unittest.TestCase):
    def test_regra_de_pre_condicoes_e_a_que_o_conferidor_calcula(self):
        """Um nível, só em confirmado, nunca abaixo de Média: a rubrica e o avaliador dizem o
        que `conferir_severidade` cobra."""
        rubrica = corrido("skills", "audit", "references", "severity-rubric.md")
        for frase in ("desce um nível, uma única vez", "o veredito é confirmado", "está acima de Média",
                      "inclusive CVE em dependência", "descer é obrigatório"):
            self.assertIn(frase, rubrica)
        avaliador = corrido("agents", "avaliador-severidade.md")
        self.assertIn("desce um nível se, e só se, o veredito é confirmado", avaliador)
        for texto in (rubrica, avaliador):  # o texto que o conferidor reconhece como motivo
            self.assertIn("exatamente", texto)
            self.assertIn("`Pré-condição: é login`", texto)
            self.assertIn("alor que começa por `nenhuma`, mesmo seguido de ressalva", texto)
        motivo = cr._motivo_da_precondicao({"regras_aplicadas": ["Regra 3: não se aplica", "Pré-condição: é login"]})
        self.assertTrue(cr._E_LOGIN.match(motivo))


class TestEnumeracoes(unittest.TestCase):
    def test_status_de_cobertura_dos_cacadores(self):
        for nome in CACADORES:
            self.assertIn(set(cr.STATUS_COBERTURA), enumeracoes(ler("agents", "cacador-%s.md" % nome), "status"), nome)

    def test_status_da_consulta_de_dependencias(self):
        do_sca_scan = set(cr.STATUS_CONSULTA) - {"nao_reportada"}  # este é do redator, quando não recebeu nada
        self.assertIn(do_sca_scan, enumeracoes(ler("agents", "cacador-dependencias.md"), "status"))
        codigo = ler("skills", "cve", "scripts", "sca_scan.py")
        for status in do_sca_scan:
            self.assertTrue('"%s"' % status in codigo, "o sca_scan.py não produz o status %s" % status)

    def test_origem_de_segredo_do_validador(self):
        validador = ler("agents", "validador-falsos-positivos.md")
        self.assertEqual(enumeracoes(validador, "origem_segredo"), [set(cr.ORIGENS_DE_SEGREDO)])
        self.assertEqual(enumeracoes(validador, "evidencia_origem"), [set(cr.EVIDENCIAS_DE_NAO_PRODUCAO) | {"nenhuma"}])


class TestEntreOsScripts(unittest.TestCase):
    def test_arquivo_de_dependencia_do_inventario_nao_passa_calado_pelo_sca_scan(self):
        """Nome que o inventário trata como manifesto ou lockfile e o sca_scan não conhece sairia
        da consulta com `ok`, zero pacote e nenhuma lacuna."""
        conhecidos = set(sca_scan.LOCKFILES) | set(sca_scan.MANIFESTS) | set(sca_scan.UNSUPPORTED) \
            | set(sca_scan.PY_MANIFESTS)
        do_inventario = inventario.MANIFEST_NAMES | inventario.LOCK_NAMES
        calados = {nome for nome in do_inventario - conhecidos - SEM_PACOTE_A_CONSULTAR
                   if not sca_scan._REQ_FILE.match(nome)}
        self.assertEqual(calados, set())

    def test_manifesto_so_se_cala_diante_de_lockfile_que_o_sca_scan_conhece(self):
        for manifesto, locks in sca_scan.UNSUPPORTED_SEM_LOCK.items():
            self.assertIn(manifesto, sca_scan.UNSUPPORTED)
            for lock in locks:
                self.assertTrue(lock in sca_scan.LOCKFILES or lock in sca_scan.UNSUPPORTED, lock)

    def test_mascara_do_inventario_e_reconhecida_pelo_conferidor(self):
        valor = "x" * 30
        for mascara in (inventario.mask(valor, 8), inventario.mask(valor, 0)):
            self.assertTrue(cr._MASCARA.search(mascara), mascara)
            antes, depois = cr._VALOR_MASCARADO.split("chave = %s # fim" % mascara)
            self.assertEqual((antes, depois), ("chave = ", " # fim"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
