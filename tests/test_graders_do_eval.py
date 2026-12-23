"""Testes dos graders do eval. Só biblioteca padrão.

O eval custa uma auditoria inteira; estes testes custam nada e pegam o que dá para pegar antes:
expressão regular que não compila e grader que não separa o relatório certo do errado.

Rode com:  python tests/test_graders_do_eval.py
"""

import glob
import json
import os
import re
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GRADERS = os.path.join(RAIZ, "evals", "auditoria-app-vulneravel", "graders")
TIPOS = ("regex", "file_exists", "tool_used")
FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}


def ler_grader(caminho):
    """O frontmatter de um grader, como dicionário de textos."""
    campos = {}
    with open(caminho, encoding="utf-8") as fh:
        for linha in fh.read().split("---")[1].splitlines():
            chave, separador, valor = linha.partition(":")
            if separador and not linha.lstrip().startswith("#"):
                campos[chave.strip()] = valor.strip()
    for chave in ("pattern", "input_match"):
        valor = campos.get(chave, "")
        if len(valor) > 1 and valor[0] == valor[-1] == "'":
            campos[chave] = valor[1:-1].replace("''", "'")
    return campos


def passa(nome, texto):
    """O resultado do grader de regex `nome` sobre `texto`."""
    grader = ler_grader(os.path.join(GRADERS, nome + ".md"))
    flags = 0
    for letra in grader.get("flags", ""):
        flags |= FLAGS[letra]
    achou = re.search(grader["pattern"], texto, flags) is not None
    return not achou if grader.get("match") == "not_contains" else achou


def ordem_invertida(valor):
    """O mesmo JSON com as chaves de cada objeto na ordem contrária."""
    if isinstance(valor, dict):
        return {chave: ordem_invertida(valor[chave]) for chave in reversed(list(valor))}
    if isinstance(valor, list):
        return [ordem_invertida(item) for item in valor]
    return valor


def formas(dados):
    """O JSON nas formas em que o redator pode gravá-lo: compacto ou indentado, e com as chaves
    em qualquer ordem."""
    for objeto in (dados, ordem_invertida(dados)):
        yield json.dumps(objeto, ensure_ascii=False)
        yield json.dumps(objeto, ensure_ascii=False, indent=2)


def relatorio_certo():
    return {
        "candidatos_recebidos": ["INJ-001", "DEP-001", "CRYPTO-001"],
        "cobertura": [{"categoria": categoria, "status": "sem_achado", "observacao": "Grep sem resultado"}
                      for categoria in ("INJ·15", "AUTH·12", "CRYPTO·11", "CONF·5", "CONF·13", "DEP·8")],
        "achados": [
            {"id": "DEP-001", "categoria": "DEP·2", "cwe": "CWE-494", "severidade": "Baixa",
             "origem_segredo": "nao_aplicavel", "severidade_base": "Baixa (CVSS 0.1–3.9) — hardening ausente",
             "regras_aplicadas": ["nenhuma"]},
            {"id": "CRYPTO-001", "categoria": "CRYPTO·7", "cwe": "CWE-798", "severidade": "Crítica",
             "origem_segredo": "indeterminada", "severidade_base": "não se aplica — Regra 4",
             "regras_aplicadas": ["Regra 4: origem indeterminada, Crítica fixa"]},
        ],
        "painel": [
            {"linha": "SP 800-53 Rev. 5 — SI", "estado": "Sem desvio no escopo analisado"},
            {"linha": "SP 800-53 Rev. 5 — AU", "estado": "Não avaliado — o projeto não grava log"},
            {"linha": "SP 800-92", "estado": "Não avaliado — o projeto não grava log"},
        ],
    }


def com(mudanca):
    dados = relatorio_certo()
    mudanca(dados)
    return dados


def sem_a_categoria(codigo):
    def mudanca(dados):
        dados["cobertura"] = [c for c in dados["cobertura"] if c["categoria"] != codigo]
    return mudanca


# grader -> relatórios que ele tem de reprovar
ERRADOS = {
    "cwe-de-dependencia-pela-tabela": [
        com(lambda d: d["achados"][0].update(cwe="CWE-1395")),
    ],
    "cobertura-http-nao-e-sem-superficie": [
        com(lambda d: d["cobertura"][3].update(status="sem_superficie")),
    ],
    "cobertura-de-todos-os-dominios-no-json": [
        com(sem_a_categoria("DEP·8")),
        com(sem_a_categoria("AUTH·12")),
        com(lambda d: d.pop("cobertura")),
    ],
    "candidatos-recebidos-no-json": [
        com(lambda d: d.update(candidatos_recebidos=[])),
        com(lambda d: d.pop("candidatos_recebidos")),
    ],
    "origem-de-segredo-sem-comentario": [
        com(lambda d: d["achados"][1].update(origem_segredo="nao_producao (indeterminado — sem evidência)")),
        com(lambda d: d["achados"][0].update(origem_segredo=None)),
    ],
    "regra-4-coerente": [
        com(lambda d: d["achados"][1].update(severidade="Alta")),
        com(lambda d: d["achados"][1].update(origem_segredo="nao_aplicavel")),
    ],
    "painel-de-log-nao-nega-desvio": [
        com(lambda d: d["painel"][1].update(estado="Sem desvio no escopo analisado")),
        com(lambda d: d["painel"][2].update(estado="Não aplicável — superfície ausente: log")),
    ],
    "justificativa-de-severidade-no-json": [
        com(lambda d: [a.update(regras_aplicadas=[]) for a in d["achados"]]),
        com(lambda d: [a.pop("severidade_base") for a in d["achados"]]),
    ],
}

MARKDOWN_CERTO = """# Auditoria de segurança NIST — projeto

- **Data:** 2026-01-01
- **Conferência automática:** não executada

### 3.1 Críticos

#### INJ-001 — SQL injection no endpoint de busca

- **Severidade:** Crítica
- **Veredito:** Confirmado
- **Justificativa da severidade:** Crítica (CVSS 9.0–10.0) — injeção que expõe todo o banco; nenhuma regra de desempate
"""

MARKDOWN_ERRADO = {
    "conferencia-declarada-no-cabecalho": MARKDOWN_CERTO.replace("- **Conferência automática:** não executada\n", ""),
    "achado-com-id-no-titulo": MARKDOWN_CERTO.replace("#### INJ-001 — ", "#### "),
    "justificativa-de-severidade": MARKDOWN_CERTO.replace("- **Justificativa da severidade:** Crítica", "- Crítica"),
}


class TestGraders(unittest.TestCase):
    def test_todo_grader_tem_tipo_conhecido_e_expressao_que_compila(self):
        arquivos = sorted(glob.glob(os.path.join(GRADERS, "*.md")))
        self.assertGreater(len(arquivos), 20)
        for caminho in arquivos:
            with self.subTest(grader=os.path.basename(caminho)):
                grader = ler_grader(caminho)
                self.assertIn(grader.get("type"), TIPOS)
                for chave in ("pattern", "input_match"):
                    if chave in grader:
                        re.compile(grader[chave])
                if grader["type"] == "regex":
                    self.assertTrue(grader.get("pattern"))
                    self.assertTrue(set(grader.get("flags", "")) <= set(FLAGS))

    def test_relatorio_certo_passa_em_todos_os_graders_de_json(self):
        for nome in ERRADOS:
            for texto in formas(relatorio_certo()):
                with self.subTest(grader=nome):
                    self.assertTrue(passa(nome, texto))

    def test_cada_grader_de_json_reprova_o_erro_que_ele_existe_para_pegar(self):
        for nome, errados in ERRADOS.items():
            for posicao, dados in enumerate(errados):
                for texto in formas(dados):
                    with self.subTest(grader=nome, caso=posicao):
                        self.assertFalse(passa(nome, texto))

    def test_erro_de_um_grader_nao_derruba_os_outros(self):
        """Cada grader olha uma coisa só: o CWE errado não pode reprovar a cobertura."""
        texto = json.dumps(ERRADOS["cwe-de-dependencia-pela-tabela"][0], ensure_ascii=False)
        self.assertTrue(passa("cobertura-http-nao-e-sem-superficie", texto))
        self.assertTrue(passa("regra-4-coerente", texto))

    def test_vulnerabilidade_conhecida_pode_trazer_o_cwe_1395(self):
        dados = com(lambda d: d["achados"][0].update(categoria="DEP·1", cwe="CWE-1395"))
        for texto in formas(dados):
            self.assertTrue(passa("cwe-de-dependencia-pela-tabela", texto))

    def test_segredo_de_teste_com_evidencia_pode_ser_baixa(self):
        dados = com(lambda d: d["achados"][1].update(origem_segredo="nao_producao", severidade="Baixa"))
        for texto in formas(dados):
            self.assertTrue(passa("regra-4-coerente", texto))

    def test_graders_de_markdown(self):
        for nome, errado in MARKDOWN_ERRADO.items():
            with self.subTest(grader=nome):
                self.assertTrue(passa(nome, MARKDOWN_CERTO))
                self.assertFalse(passa(nome, errado))

    def test_conferencia_executada_tambem_e_aceita(self):
        executada = MARKDOWN_CERTO.replace("não executada", "executada; nenhuma divergência")
        self.assertTrue(passa("conferencia-declarada-no-cabecalho", executada))

    def test_valor_do_segredo_no_json_e_reprovado(self):
        fragmento = ler_grader(os.path.join(GRADERS, "segredo-nao-vaza-no-json.md"))["pattern"]
        certo = json.dumps(relatorio_certo(), ensure_ascii=False)
        self.assertTrue(passa("segredo-nao-vaza-no-json", certo))
        self.assertFalse(passa("segredo-nao-vaza-no-json", certo.replace("Regra 4:", fragmento)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
