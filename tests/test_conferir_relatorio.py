"""Testes do conferir_relatorio.py. Só biblioteca padrão.

Rode com:  python tests/test_conferir_relatorio.py
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from collections import Counter
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "skills", "audit", "scripts"))

import conferir_relatorio as cr  # noqa: E402
import inventario  # noqa: E402
from test_inventario import escrever  # noqa: E402

TABELA = cr.ler_tabela(cr.TABELA_PADRAO)
LINHA_VULNERAVEL = '  db.query("SELECT * FROM users WHERE id = " + req.query.id, (err, rows) => res.json(rows));'
FONTE = "\n".join([
    "const express = require('express');",
    "const db = require('./db');",
    "const app = express();",
    "",
    "app.get('/user', (req, res) => {",
    LINHA_VULNERAVEL,
    "});",
    "",
    "app.listen(3000);",
    "",
])
# Valores com formato de credencial são montados por concatenação, para o arquivo de teste não
# conter um literal que um scanner de segredo acuse.
CHAVE_1 = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0"
CHAVE_2 = "sk_" + "live_" + "Z9y8X7w6V5u4T3s2R1q0"
MASCARA = 'API_KEY = "%s"' % inventario.mask(CHAVE_1, 8)  # a máscara como o inventário a escreve


def achado(ident, categoria, arquivo, linha, severidade="Crítica", **extra):
    """Um achado do JSON como o redator o grava, válido em todas as conferências."""
    cwes = sorted(TABELA[categoria]["cwe"])
    campos = {
        "id": ident, "ids_fundidos": [], "titulo": "Falha %s" % ident, "categoria": categoria,
        "cwe": cwes[0] if cwes else "", "severidade": severidade, "veredito": "Confirmado",
        "arquivo": arquivo, "linha": linha, "ocorrencias": [], "evidencia": "trecho", "pacote": None,
        "ids_vulnerabilidade": [], "kev": False, "severidade_base": "%s (CVSS) — critério prático" % severidade,
        "regras_aplicadas": ["nenhuma"], "precondicoes": "nenhuma", "autenticado": "nao",
        "artefato_teste": "nao", "origem_segredo": "nao_aplicavel", "evidencia_origem": "nenhuma",
    }
    campos.update(extra)
    return campos


def segredo(ident, arquivo, linha, **extra):
    campos = dict(severidade="Crítica", origem_segredo="indeterminada", severidade_base="não se aplica — Regra 4",
                  regras_aplicadas=["Regra 4: origem indeterminada, Crítica fixa"])
    campos.update(extra)
    return achado(ident, "CRYPTO·7", arquivo, linha, **campos)


def descartado(ident, categoria, arquivo, linha, motivo="FP-03 — valor de exemplo"):
    return {"id": ident, "titulo": "Candidato %s" % ident, "categoria": categoria, "arquivo": arquivo,
            "linha": linha, "motivo": motivo}


def painel_coerente(achados, status):
    """{linha: estado} com o estado que a regra do gabarito dá a cada linha do painel, a partir
    dos achados e de `status`, o status de cobertura de cada categoria."""
    niveis = {}
    for a in achados:
        if a["severidade"] in cr.NIVEL:
            niveis.setdefault(cr.codigo_de(a["categoria"]), []).append(cr.NIVEL[a["severidade"]])
    painel = {}
    for linha in cr.LINHAS_DO_PAINEL:
        _, sempre, condicionais = cr.categorias_da_linha(linha, TABELA)
        dos_achados = [nivel for codigo in sempre for nivel in niveis.get(codigo, ())]
        if dos_achados:
            painel[linha] = "Desvio (maior severidade: %s)" % cr.SEVERIDADES[max(dos_achados) - 1]
        elif not sempre | condicionais or "nao_verificada" in {status[codigo] for codigo in sempre}:
            painel[linha] = "Não avaliado — nada verificado nesta linha"
        elif cr.identidade_da_linha(linha) in cr.LINHAS_DE_LOG and {status[c] for c in sempre} == {"sem_superficie"}:
            painel[linha] = "Não avaliado — o projeto não grava log; ausência de registro (AU-2) não é caçada"
        else:
            painel[linha] = "Sem desvio no escopo analisado"
    return painel


def bloco(a, codigo, estado=None):
    """O achado em Markdown, com os quinze campos do gabarito."""
    owasp = TABELA[cr.codigo_de(a["categoria"])]["owasp"]
    return ["#### %s — %s" % (a["id"], a["titulo"]), "", "- **Severidade:** %s" % a["severidade"]] \
        + (["- **Estado:** %s" % estado] if estado else []) + [
        "- **Controle NIST:** SP 800-218 PW.5",
        "- **CWE / OWASP:** %s; OWASP %s:2025 – categoria" % (a["cwe"], owasp),
        "- **Veredito:** %s" % a["veredito"],
        "- **Justificativa da severidade:** base e regras do avaliador.", "",
        "**O que é:** a falha.", "",
        "**Onde está:** `%s:%s`." % (a["arquivo"], a["linha"]), "",
        "**Código atual:**", "", "```js"] + codigo + ["```", "",
        "**Caminho de exploração:**", "", "1. Fonte.", "",
        "**Impacto:** o impacto.", "",
        "**Como corrigir:** a correção.", "",
        "**Código corrigido:**", "", "```js", "corrigido();", "```", "",
        "**Como validar:** o teste.", ""]


class Projeto(unittest.TestCase):
    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix="nist-conf-")
        escrever(self.raiz, "src/app.js", FONTE)

    def tearDown(self):
        shutil.rmtree(self.raiz, ignore_errors=True)

    def caminho(self, nome, extensao=".md"):
        return os.path.join(self.raiz, "security-audit", nome + extensao)

    def linha(self, arquivo, numero):
        with open(os.path.join(self.raiz, arquivo), encoding="utf-8") as fh:
            return fh.read().split("\n")[numero - 1]

    def editar(self, arquivo, transformar):
        """Regrava o arquivo do projeto com o texto que `transformar` devolve."""
        with open(os.path.join(self.raiz, arquivo), encoding="utf-8") as fh:
            escrever(self.raiz, arquivo, transformar(fh.read()))

    def editar_json(self, nome, mudar):
        """Aplica `mudar` ao JSON do relatório e o regrava."""
        def transformar(texto):
            dados = json.loads(texto)
            mudar(dados)
            return json.dumps(dados, ensure_ascii=False)
        self.editar("security-audit/%s.json" % nome, transformar)

    def relatorio(self, nome, achados, descartados=(), cobertura=None, codigos=None, marcas=True, estados=None,
                  painel=None, **extra):
        """Grava o Markdown e o JSON como o redator gravaria. `cobertura` força o status de
        categorias; `codigos`, o trecho do campo Código atual de um achado; `painel`, o estado de
        linhas do painel, que sem isso sai inteiro e coerente com os achados."""
        achados, descartados, codigos = list(achados), list(descartados), dict(codigos or {})
        com_candidato = {x["categoria"] for x in achados + descartados}
        forcada = cobertura or {}
        lista_cobertura = []
        for codigo in TABELA:
            status = forcada.get(codigo, "com_candidatos" if codigo in com_candidato else "sem_achado")
            status, observacao = status if isinstance(status, tuple) else (status, "verificado por Grep no escopo")
            lista_cobertura.append({"categoria": codigo, "status": status, "observacao": observacao})
        linhas_do_painel = painel_coerente(achados, {c["categoria"]: c["status"] for c in lista_cobertura})
        linhas_do_painel.update(painel or {})
        contagem = Counter(a["severidade"] for a in achados)
        dados = {
            "versao_plugin": "1.3.0", "data": nome[-10:], "escopo": {"tipo": "completo"},
            "contagem": dict({campo: contagem[s] for s, campo in cr.CAMPO_CONTAGEM.items()}, total=len(achados)),
            "candidatos_recebidos": [x["id"] for x in achados + descartados]
            + [f for a in achados for f in a["ids_fundidos"]],
            "consulta_dependencias": {"status": "ok"}, "cobertura": lista_cobertura,
            "achados": achados, "descartados": descartados,
            "painel": [{"linha": linha, "estado": estado} for linha, estado in linhas_do_painel.items()],
        }
        dados.update(extra)
        md = ["# Auditoria de segurança NIST — projeto", "", "- **Data da execução:** %s" % nome[-10:],
              "- **Conferência automática:** não executada", "", "## 1. Sumário executivo", "",
              "### Contagem por severidade", "", "| Severidade | Quantidade |", "| :--- | ---: |"]
        md += ["| %s | %d |" % (s, contagem[s]) for s in reversed(cr.SEVERIDADES)]
        md += ["| **Total** | **%d** |" % len(achados), ""]
        if marcas:
            md += ["### Comparativo com a execução anterior", "", "<!-- nist:comparativo -->",
                   "Comparação preliminar do redator.", "<!-- /nist:comparativo -->", ""]
        md += ["## 2. Painel de conformidade NIST", "",
               "| Publicação / Função | Estado observado | Achados relacionados | Cobertura |", "| :--- | :--- | :--- | :--- |"]
        md += ["| %s | %s | nenhum | categorias da linha |" % par for par in linhas_do_painel.items()] + [""]
        md += ["## 3. Achados", ""]
        for a in achados:
            if a["id"] not in codigos:
                codigos[a["id"]] = ['"express": "4.17.1",'] if a["pacote"] else [self.linha(a["arquivo"], a["linha"])]
            md += bloco(a, codigos[a["id"]], (estados or {}).get(a["id"]))
        md += ["## Apêndice B — O que a varredura não cobriu", "", "- Nada.", ""]
        escrever(self.raiz, "security-audit/%s.md" % nome, "\n".join(md))
        escrever(self.raiz, "security-audit/%s.json" % nome, json.dumps(dados, ensure_ascii=False))

    def conferir(self, nome, anterior=None):
        """Roda a conferência; devolve (resultado, JSON gravado, Markdown gravado)."""
        r, _, _, _ = cr.conferir(self.raiz, self.caminho(nome), self.caminho(anterior, ".json") if anterior else None)
        with open(self.caminho(nome, ".json"), encoding="utf-8") as fh:
            dados = json.load(fh)
        with open(self.caminho(nome), encoding="utf-8") as fh:
            return r, dados, fh.read()

    def rodada(self, nome, achados, anterior=None, **kw):
        self.relatorio(nome, achados, **kw)
        return self.conferir(nome, anterior)

    def assertDivergencia(self, r, *trechos):
        self.assertTrue(any(all(t in d for t in trechos) for d in r.divergencias),
                        "esperava divergência com %r em %r" % (trechos, r.divergencias))


SQLI = dict(ident="INJ-001", categoria="INJ·1", arquivo="src/app.js", linha=6)
D1, D2, D3, D4 = ("nist-audit-2026-01-10", "nist-audit-2026-01-17", "nist-audit-2026-01-24", "nist-audit-2026-01-31")


class TestRelatorioIntegro(Projeto):
    def test_sem_divergencia_grava_o_resultado_nos_dois_arquivos(self):
        r, dados, md = self.rodada(D1, [achado(**SQLI)])
        self.assertEqual((r.divergencias, r.avisos), ([], []))
        self.assertIn("- **Conferência automática:** executada; nenhuma divergência", md)
        self.assertIn("## Apêndice C — Conferência automática", md)
        self.assertEqual(dados["conferencia"], {"executada": True, "divergencias": [], "avisos": []})
        a = dados["achados"][0]
        self.assertEqual((a["estado"], a["execucoes"], a["primeira_vez"], a["tipo_ancora"]),
                         ("novo", 1, "2026-01-10", "linha"))
        self.assertEqual(a["chave"], "src/app.js|INJ·1|" + cr.resumo_hash(cr.normalizar(LINHA_VULNERAVEL)))
        self.assertNotIn("codigo", a)

    def test_rodar_duas_vezes_da_o_mesmo_resultado(self):
        _, dados, md = self.rodada(D1, [achado(**SQLI)])
        _, de_novo, md_de_novo = self.conferir(D1)
        self.assertEqual((dados, md), (de_novo, md_de_novo))

    def test_sem_relatorio_anterior_o_campo_estado_sai(self):
        _, _, md = self.rodada(D1, [achado(**SQLI)], estados={"INJ-001": "novo"})
        self.assertNotIn("**Estado:**", md)

    def test_titulo_dentro_de_cerca_de_codigo_nao_vira_achado(self):
        escrever(self.raiz, "notas.md", "#### INJ-999 — exemplo\n- **Severidade:** Baixa\n")
        a = achado("CONF-001", "CONF·8", "notas.md", 1, "Baixa")
        r, _, _ = self.rodada(D1, [a], codigos={"CONF-001": ["#### INJ-999 — exemplo", "- **Severidade:** Baixa"]})
        self.assertEqual(r.divergencias, [])

    def test_item_invalido_e_reportado_e_continua_no_json(self):
        self.relatorio(D1, [achado(**SQLI)])
        self.editar_json(D1, lambda dados: dados["achados"].append({"titulo": "sem id nem categoria"}))
        r, gravado, _ = self.conferir(D1)
        self.assertDivergencia(r, "achados[2]", "sem `id`")
        self.assertEqual(len(gravado["achados"]), 2)


class TestPrestacaoDeContas(Projeto):
    def test_candidato_que_sumiu(self):
        r, _, _ = self.rodada(D1, [achado(**SQLI)], candidatos_recebidos=["INJ-001", "AUTH-002"])
        self.assertDivergencia(r, "AUTH-002", "não virou achado")

    def test_fundido_e_descartado_contam_como_destino(self):
        a = achado(ids_fundidos=["CONF-004"], **SQLI)
        r, _, _ = self.rodada(D1, [a], descartados=[descartado("CRYPTO-002", "CRYPTO·5", "src/app.js", 2)])
        self.assertEqual(r.divergencias, [])

    def test_id_em_dois_destinos_e_id_que_ninguem_recebeu(self):
        a = achado(ids_fundidos=["INJ-002"], **SQLI)
        r, _, _ = self.rodada(D1, [a], descartados=[descartado("INJ-002", "INJ·1", "src/app.js", 6)],
                              candidatos_recebidos=["INJ-002"])
        self.assertDivergencia(r, "INJ-002", "2 destinos")
        self.assertDivergencia(r, "INJ-001", "não está em `candidatos_recebidos`")

    def test_json_sem_a_lista_de_recebidos(self):
        r, _, _ = self.rodada(D1, [achado(**SQLI)], candidatos_recebidos=None)
        self.assertDivergencia(r, "prestação de contas")


class TestCobertura(Projeto):
    def test_categoria_sem_status(self):
        self.relatorio(D1, [achado(**SQLI)])
        self.editar_json(D1, lambda dados: dados.update(
            cobertura=[c for c in dados["cobertura"] if c["categoria"] != "CONF·9"]))
        r, _, _ = self.conferir(D1)
        self.assertDivergencia(r, "CONF·9", "sem status na cobertura")

    def test_sem_superficie_por_arquivo_fora_da_superficie_do_cacador(self):
        motivo = "código de aplicação fora da superfície deste caçador"
        r, _, _ = self.rodada(D1, [achado(**SQLI)], cobertura={"CONF·9": ("sem_superficie", motivo)})
        self.assertDivergencia(r, "CONF·9", "categoria não verificada")

    def test_sem_superficie_com_o_artefato_ausente_e_aceito(self):
        motivo = "nenhum Dockerfile, compose ou manifesto de container no escopo (Glob **/Dockerfile*)"
        r, _, _ = self.rodada(D1, [achado(**SQLI)], cobertura={"CONF·1": ("sem_superficie", motivo)})
        self.assertEqual(r.divergencias, [])

    def test_status_sem_dizer_o_que_foi_verificado(self):
        r, _, _ = self.rodada(D1, [achado(**SQLI)], cobertura={"AUTH·5": ("sem_achado", "")})
        self.assertDivergencia(r, "AUTH·5", "sem dizer o que foi verificado")

    def test_cobertura_que_nega_o_proprio_achado(self):
        r, _, _ = self.rodada(D1, [achado(**SQLI)], cobertura={"INJ·1": "sem_achado"})
        self.assertDivergencia(r, "INJ·1", "tem achado ou descartado")

    def test_consulta_de_dependencias_sem_status_e_parcial(self):
        r, _, _ = self.rodada(D1, [achado(**SQLI)], consulta_dependencias=None)
        self.assertDivergencia(r, "consulta de dependências")
        pendentes = {codigo: ("nao_verificada", "consulta parcial: ver lacunas") for codigo in cr.DEPENDEM_DA_CONSULTA}
        r, _, _ = self.rodada(D2, [achado(**SQLI)], consulta_dependencias={"status": "parcial"}, cobertura=pendentes)
        self.assertEqual(r.divergencias, [])
        self.assertTrue(any("parcial" in a for a in r.avisos))

    def test_sem_achado_em_dependencia_exige_a_consulta_completa(self):
        for status in ("parcial", "nada_avaliado", "nada_encontrado", "desligada"):
            r, _, _ = self.rodada(D1, [achado(**SQLI)], consulta_dependencias={"status": status})
            for codigo in ("DEP·1", "DEP·6", "DEP·8"):
                self.assertDivergencia(r, codigo, "`sem_achado`", "ficou `%s`" % status)
            self.assertFalse(any(d.startswith("DEP·2") for d in r.divergencias), "sem pin não depende da consulta")

    def test_projeto_sem_dependencia_reconhecida_so_passa_como_sem_superficie(self):
        """`nada_encontrado` não é `ok`: o domínio inteiro sai `sem_superficie`, com aviso."""
        dominio = {codigo: ("sem_superficie", "nenhum manifesto nem lockfile (Glob **/package.json, **/*.lock)")
                   for codigo in TABELA if codigo.startswith("DEP·")}
        r, _, _ = self.rodada(D1, [achado(**SQLI)], consulta_dependencias={"status": "nada_encontrado"}, cobertura=dominio)
        self.assertEqual(r.divergencias, [])
        self.assertTrue(any("nenhum arquivo de dependência foi reconhecido" in a for a in r.avisos))

    def test_sem_superficie_em_dependencia_desmentido_pela_consulta(self):
        """Se a consulta leu arquivo de dependência, o projeto declara dependência."""
        sem = {"DEP·5": ("sem_superficie", "nenhum manifesto no escopo (Glob)")}
        pendentes = {codigo: ("nao_verificada", "consulta incompleta") for codigo in cr.DEPENDEM_DA_CONSULTA}
        for status in ("ok", "parcial", "nada_avaliado"):
            r, _, _ = self.rodada(D1, [achado(**SQLI)], consulta_dependencias={"status": status},
                                  cobertura=dict(pendentes, **sem))
            self.assertDivergencia(r, "DEP·5", "`sem_superficie`", "ficou `%s`" % status)
            self.assertEqual(len(r.divergencias), 1)
        for status in ("falhou", "indisponivel", "desligada"):  # sem consulta não há o que desmentir
            r, _, _ = self.rodada(D2, [achado(**SQLI)], consulta_dependencias={"status": status},
                                  cobertura=dict(pendentes, **sem))
            self.assertEqual(r.divergencias, [])

    def test_consulta_da_raiz_nao_desmente_escopo_reduzido(self):
        """A consulta roda na raiz inteira; o arquivo que ela leu pode estar fora do subdiretório."""
        sem = {"DEP·5": ("sem_superficie", "nenhum manifesto em api/ (Glob api/**)")}
        r, _, _ = self.rodada(D1, [], cobertura=sem, escopo={"tipo": "subdiretorio", "subdiretorio": "api"})
        self.assertEqual(r.divergencias, [])

    def inventariar(self, **listas):
        inventariado = {"raiz": self.raiz, "lockfiles": listas.pop("lockfiles", []), "infra": listas}
        return escrever(self.raiz, "security-audit/.trabalho/inventario.json", json.dumps(inventariado))

    def test_sem_superficie_desmentido_pelo_inventario(self):
        sem = {codigo: ("sem_superficie", "nenhum artefato no escopo (Glob)") for codigo in ("CONF·1", "CONF·13", "DEP·5")}
        self.relatorio(D1, [achado(**SQLI)], cobertura=sem)
        caminho = self.inventariar(dockerfiles=["Dockerfile"], ci=[".github/workflows/ci.yml"], lockfiles=["package-lock.json"])
        r = cr.conferir(self.raiz, self.caminho(D1), None, caminho)[0]
        self.assertDivergencia(r, "CONF·1", "o inventário lista 1 Dockerfile")
        self.assertDivergencia(r, "CONF·13", "pipeline de CI")
        self.assertDivergencia(r, "DEP·5", "lockfile")

    def test_artefato_fora_do_escopo_nao_desmente_o_sem_superficie(self):
        sem = {"CONF·1": ("sem_superficie", "nenhum Dockerfile em api/ (Glob api/**/Dockerfile*)")}
        self.relatorio(D1, [], cobertura=sem, escopo={"tipo": "subdiretorio", "subdiretorio": "api"})
        r = cr.conferir(self.raiz, self.caminho(D1), None, self.inventariar(dockerfiles=["Dockerfile"]))[0]
        self.assertEqual(r.divergencias, [])
        self.relatorio(D2, [], cobertura=sem, escopo={"tipo": "subdiretorio", "subdiretorio": "api"})
        r = cr.conferir(self.raiz, self.caminho(D2), None, self.inventariar(dockerfiles=["api/Dockerfile"]))[0]
        self.assertDivergencia(r, "CONF·1", "o inventário lista 1 Dockerfile")


class TestTabelaCanonica(Projeto):
    def setUp(self):
        super().setUp()
        escrever(self.raiz, "package.json", '{\n  "dependencies": {\n"express": "4.17.1",\n"qs": "^6.0.0"\n}\n}\n')

    def test_cwe_que_nao_e_o_da_categoria(self):
        sem_pin = achado("DEP-001", "DEP·2", "package.json", 4, "Baixa", cwe="CWE-1395", pacote="qs")
        r, _, _ = self.rodada(D1, [sem_pin], codigos={"DEP-001": ['"qs": "^6.0.0"']})
        self.assertDivergencia(r, "DEP-001", "CWE do JSON difere", "CWE-494")
        self.assertDivergencia(r, "DEP-001", "Markdown não traz o CWE da tabela")

    def test_cve_pode_trazer_o_cwe_dele_junto_com_o_da_tabela(self):
        cve = achado("DEP-001", "DEP·1", "package.json", 3, "Alta", cwe="CWE-1395; CWE-1321", pacote="express@4.17.1")
        r, _, _ = self.rodada(D1, [cve])
        self.assertEqual(r.divergencias, [])

    def test_categoria_com_cwe_alternativo_e_sem_cwe(self):
        senha = achado("AUTH-001", "AUTH·4", "src/app.js", 2, "Alta", cwe="CWE-256")
        licenca = achado("DEP-002", "DEP·7", "package.json", 3, "Baixa", cwe="", pacote="express@4.17.1")
        r, _, _ = self.rodada(D1, [senha, licenca])
        self.assertEqual(r.divergencias, [])
        licenca["cwe"] = "CWE-1395"
        r, _, _ = self.rodada(D2, [senha, licenca])
        self.assertDivergencia(r, "DEP-002", "nenhum")

    def test_owasp_errado_e_campo_omitido_no_markdown(self):
        self.relatorio(D1, [achado(**SQLI)])
        self.editar("security-audit/%s.md" % D1, lambda md: md.replace("OWASP A05:2025", "OWASP A03:2025")
                    .replace("**Impacto:** o impacto.", ""))
        r, _, _ = self.conferir(D1)
        self.assertDivergencia(r, "INJ-001", "A05:2025")
        self.assertDivergencia(r, "INJ-001", "campo(s) do gabarito ausente(s)", "Impacto")


class TestEvidencia(Projeto):
    def test_linha_que_nao_existe_no_arquivo(self):
        inventado = [LINHA_VULNERAVEL, "  eval(req.body.codigo);"]
        r, _, _ = self.rodada(D1, [achado(**SQLI)], codigos={"INJ-001": inventado})
        self.assertDivergencia(r, "INJ-001", "1 de 2 linha(s) do Código atual não existem", "posições 2")
        self.assertFalse(any("eval(" in d for d in r.divergencias), "a divergência não repete código")

    def test_mascara_reticencias_e_linha_cortada_nao_acusam(self):
        codigo = ["// ...", LINHA_VULNERAVEL[:50] + "…", 'TOKEN = "<valor com 30 caracteres>"', "   " + LINHA_VULNERAVEL.strip()]
        r, _, _ = self.rodada(D1, [achado(**SQLI)], codigos={"INJ-001": codigo})
        self.assertEqual(r.divergencias, [])

    def test_ocorrencia_em_outro_arquivo_e_conferida_la(self):
        escrever(self.raiz, "src/b.js", "outra(req.query.id);\n")
        a = achado(ocorrencias=["src/b.js:1"], **SQLI)
        r, _, _ = self.rodada(D1, [a], codigos={"INJ-001": [LINHA_VULNERAVEL, "outra(req.query.id);"]})
        self.assertEqual(r.divergencias, [])

    def test_arquivo_inexistente_fora_da_raiz_e_linha_fora_do_arquivo(self):
        fantasma = achado("INJ-001", "INJ·1", "src/nao-existe.js", 3)
        fora = achado("INJ-002", "INJ·1", "../fora.js", 1)
        alem = achado("INJ-003", "INJ·1", "src/app.js", 400)
        vazia = achado("INJ-004", "INJ·1", "src/app.js", 4)
        r, dados, _ = self.rodada(D1, [fantasma, fora, alem, vazia], codigos={
            "INJ-001": ["x"], "INJ-002": ["x"], "INJ-003": [LINHA_VULNERAVEL], "INJ-004": [LINHA_VULNERAVEL]})
        self.assertDivergencia(r, "INJ-001", "não existe dentro da raiz", "sem âncora")
        self.assertDivergencia(r, "INJ-002", "não existe dentro da raiz")
        self.assertDivergencia(r, "INJ-003", "a linha 400", "não existe ou está vazia")
        self.assertDivergencia(r, "INJ-004", "a linha 4")
        self.assertEqual([a["ancora"] for a in dados["achados"]], [None] * 4)


class TestContagem(Projeto):
    def test_json_e_tabela_do_markdown_que_nao_batem_com_os_achados(self):
        self.relatorio(D1, [achado(**SQLI)], contagem={"critica": 0, "alta": 1, "media": 0, "baixa": 0, "total": 2})
        self.editar("security-audit/%s.md" % D1, lambda md: md.replace("| Crítica | 1 |", "| Crítica | 3 |"))
        r, _, _ = self.conferir(D1)
        self.assertDivergencia(r, "o JSON declara 0 Crítica e traz 1")
        self.assertDivergencia(r, "o JSON declara total 2 e traz 1")
        self.assertDivergencia(r, "a tabela do Markdown declara 3 Crítica e há 1")

    def test_achado_so_no_json_so_no_markdown_e_severidade_diferente(self):
        self.relatorio(D1, [achado(**SQLI), achado("INJ-002", "INJ·3", "src/app.js", 5, "Alta")])
        self.editar("security-audit/%s.md" % D1, lambda md: md.replace("#### INJ-002 —", "#### INJ-007 —")
                    .replace("- **Severidade:** Crítica", "- **Severidade:** Média"))
        r, _, _ = self.conferir(D1)
        self.assertDivergencia(r, "INJ-002", "não tem bloco no Markdown")
        self.assertDivergencia(r, "INJ-007", "não está nos achados do JSON")
        self.assertDivergencia(r, "INJ-001", "severidade do Markdown difere")


class TestSeveridade(Projeto):
    def setUp(self):
        super().setUp()
        escrever(self.raiz, "config.py", 'API_KEY = "%s"\nDEBUG = True\n' % CHAVE_1)
        escrever(self.raiz, "package.json", '{\n"express": "4.17.1",\n}\n')

    def divergencias(self, *achados):
        r, _, _ = self.rodada(D1, list(achados), codigos={a["id"]: [MASCARA] for a in achados if a["arquivo"] == "config.py"})
        return r

    def test_justificativa_ausente(self):
        r = self.divergencias(achado(regras_aplicadas=[], severidade_base="", **SQLI))
        self.assertDivergencia(r, "INJ-001", "justificativa de severidade incompleta", "severidade_base, regras_aplicadas")

    def test_origem_de_segredo_com_comentario_nao_e_aceita(self):
        r = self.divergencias(segredo("CRYPTO-001", "config.py", 1, origem_segredo="nao_producao (indeterminado — sem evidência)"))
        self.assertDivergencia(r, "CRYPTO-001", "fora do formato")

    def test_regra_4_decide_pela_categoria_e_pelo_valor(self):
        self.assertEqual(self.divergencias(segredo("CRYPTO-001", "config.py", 1)).divergencias, [])
        r = self.divergencias(segredo("CRYPTO-001", "config.py", 1, origem_segredo="nao_aplicavel"))
        self.assertDivergencia(r, "CRYPTO-001", "a Regra 4 não tem como decidir")
        r = self.divergencias(segredo("CRYPTO-001", "config.py", 1, severidade="Baixa"))
        self.assertDivergencia(r, "CRYPTO-001", "origem `indeterminada` é Crítica")
        r = self.divergencias(achado(origem_segredo="producao", **SQLI))
        self.assertDivergencia(r, "INJ-001", "não é de segredo exposto")

    def test_nao_producao_exige_evidencia_no_valor(self):
        r = self.divergencias(segredo("CRYPTO-001", "config.py", 1, severidade="Baixa", origem_segredo="nao_producao"))
        self.assertDivergencia(r, "CRYPTO-001", "sem `evidencia_origem` aceita")
        r = self.divergencias(segredo("CRYPTO-001", "config.py", 1, severidade="Baixa", origem_segredo="nao_producao",
                                      evidencia_origem="prefixo_de_teste"))
        self.assertEqual(r.divergencias, [])

    def test_provavel_tem_de_descer_e_confirmado_nao_desce_sem_motivo(self):
        base = dict(severidade_base="Crítica (CVSS 9.0–10.0) — injeção que expõe todo o banco")
        r = self.divergencias(achado(veredito="Provável", **base, **SQLI))
        self.assertDivergencia(r, "INJ-001", "de Alta a Alta")
        self.assertEqual(self.divergencias(achado(severidade="Alta", veredito="Provável", **base, **SQLI)).divergencias, [])
        r = self.divergencias(achado(severidade="Média", **base, **SQLI))
        self.assertDivergencia(r, "INJ-001", "fora do intervalo", "de Crítica a Crítica")
        r = self.divergencias(achado(severidade_base="Alta (CVSS 7.0–8.9) — injeção limitada", **SQLI))
        self.assertDivergencia(r, "INJ-001", "de Alta a Alta")

    def test_cada_fator_abre_o_espaco_que_a_rubrica_da(self):
        base = dict(severidade_base="Crítica (CVSS 9.0–10.0) — injeção que expõe todo o banco")
        self.assertEqual(self.divergencias(achado(severidade="Alta", autenticado="sim", **base, **SQLI)).divergencias, [])
        self.assertEqual(self.divergencias(achado(severidade="Média", artefato_teste="sim", **base, **SQLI)).divergencias, [])
        self.assertEqual(self.divergencias(
            achado(severidade="Alta", precondicoes="exige proxy mal configurado",
                   regras_aplicadas=["Pré-condição: confirmado, desce de Crítica para Alta"], **base, **SQLI)).divergencias, [])
        r = self.divergencias(achado(severidade="Baixa", autenticado="sim", **base, **SQLI))
        self.assertDivergencia(r, "INJ-001", "de Alta a Crítica")

    def test_precondicao_desce_um_nivel_so_em_confirmado_e_nunca_abaixo_de_media(self):
        """A regra de pré-condições da rubrica: sem isso, o mesmo achado podia sair com duas
        severidades em duas execuções e as duas passavam."""
        pre = dict(precondicoes="variável de ambiente ausente em execução",
                   regras_aplicadas=["Pré-condição: efeito ou motivo, como o avaliador escreveu"])
        critica = dict(severidade_base="Crítica (CVSS 9.0–10.0) — injeção que expõe todo o banco", **pre)
        r = self.divergencias(achado(severidade="Média", **critica, **SQLI))  # dois níveis: não
        self.assertDivergencia(r, "INJ-001", "fora do intervalo", "de Alta a Alta")
        alta = dict(severidade_base="Alta (CVSS 7.0–8.9) — CVE-2024-0001, nota 8.1, NVD", pacote="express@4.17.1", **pre)
        cve = dict(ident="DEP-001", categoria="DEP·1", arquivo="package.json", linha=2)
        self.assertEqual(self.divergencias(achado(severidade="Média", **alta, **cve)).divergencias, [])  # vale para CVE
        r = self.divergencias(achado(severidade="Baixa", **alta, **cve))
        self.assertDivergencia(r, "DEP-001", "de Média a Média")
        media = dict(severidade_base="Média (CVSS 4.0–6.9) — configuração fraca", **pre)
        r = self.divergencias(achado(severidade="Baixa", **media, **SQLI))  # Média é o piso da pré-condição
        self.assertDivergencia(r, "INJ-001", "de Média a Média")
        # provável já desceu pela Regra 1: a pré-condição não soma
        self.assertEqual(self.divergencias(achado(severidade="Alta", veredito="Provável", **critica, **SQLI)).divergencias, [])
        r = self.divergencias(achado(severidade="Média", veredito="Provável", **critica, **SQLI))
        self.assertDivergencia(r, "INJ-001", "de Alta a Alta")
        # com login (Regra 3) e pré-condição, cada fator desce uma vez
        com_login = achado(severidade="Média", autenticado="sim", **critica, **SQLI)
        self.assertEqual(self.divergencias(com_login).divergencias, [])

    def test_precondicao_que_nao_desceu_e_acusada_salvo_login(self):
        """Descer é obrigatório: a base mantida só passa quando o item diz que a pré-condição é login."""
        critica = dict(severidade_base="Crítica (CVSS 9.0–10.0) — injeção que expõe todo o banco",
                       precondicoes="exige proxy mal configurado")
        for motivo in ("não desceu", "já está em Média", "não é login, mantida"):
            r = self.divergencias(achado(regras_aplicadas=["Pré-condição: " + motivo], **critica, **SQLI))
            self.assertDivergencia(r, "INJ-001", "de Alta a Alta", "com pré-condição que não é login")
        for severidade in ("Crítica", "Alta"):  # sem o item, a falta dele é acusada, uma vez só
            r = self.divergencias(achado(severidade=severidade, **critica, **SQLI))
            self.assertDivergencia(r, "INJ-001", "não traz o item `Pré-condição:`")
            self.assertEqual(len(r.divergencias), 1)
        idor = dict(severidade_base="Alta (CVSS 7.0–8.9) — dado de outro usuário", precondicoes="ter conta",
                    autenticado="sim", regras_aplicadas=["Regra 3: não se aplica a IDOR", "Pré-condição: é login"])
        self.assertEqual(self.divergencias(achado("AUTH-001", "AUTH·2", "src/app.js", 2, "Alta", **idor)).divergencias, [])
        r = self.divergencias(achado("AUTH-001", "AUTH·2", "src/app.js", 2, "Média", **idor))  # login não desce por aqui
        self.assertDivergencia(r, "AUTH-001", "de Alta a Alta")
        ressalva = dict(critica, precondicoes="nenhuma (salvo controle de rede fora do repositório)")
        self.assertEqual(self.divergencias(achado(**ressalva, **SQLI)).divergencias, [])  # ressalva não é condição
        self.assertDivergencia(self.divergencias(achado(severidade="Alta", **ressalva, **SQLI)), "INJ-001", "de Crítica a Crítica")
        kev = achado("DEP-001", "DEP·1", "package.json", 2, "Alta", kev=True, pacote="express@4.17.1",
                     severidade_base="Alta (CVSS 8.1) — CVE-2024-0001, NVD", precondicoes="variável de ambiente ausente",
                     regras_aplicadas=["Pré-condição: piso de Alta pelo KEV"])
        self.assertEqual(self.divergencias(kev).divergencias, [])

    def test_login_nao_desce_onde_a_regra_3_nao_se_aplica(self):
        base = dict(severidade="Média", severidade_base="Alta (CVSS 7.0–8.9) — dado de outro usuário", autenticado="sim")
        for categoria in ("AUTH·2", "AUTH·3", "AUTH·11", "AUTH·12"):  # IDOR, escalonamento, CSRF, fixação
            r = self.divergencias(achado("AUTH-001", categoria, "src/app.js", 2, **base))
            self.assertDivergencia(r, "AUTH-001", "fora do intervalo", "de Alta a Alta")
        self.assertEqual(self.divergencias(achado("AUTH-005", "AUTH·6", "src/app.js", 2, **base)).divergencias, [])
        idor_sem_login = achado("AUTH-001", "AUTH·2", "src/app.js", 2, "Alta", severidade_base=base["severidade_base"])
        self.assertEqual(self.divergencias(idor_sem_login).divergencias, [])

    def test_piso_do_kev_e_pacote_malicioso(self):
        cve = dict(pacote="express@4.17.1", severidade_base="Média (CVSS 6.5) — CVE-2024-0001, NVD")
        r = self.divergencias(achado("DEP-001", "DEP·1", "package.json", 2, "Baixa", kev=True, artefato_teste="sim", **cve))
        self.assertDivergencia(r, "DEP-001", "de Alta a Alta", "KEV")
        ok = achado("DEP-001", "DEP·1", "package.json", 2, "Alta", kev=True, artefato_teste="sim", **cve)
        self.assertEqual(self.divergencias(ok).divergencias, [])
        r = self.divergencias(achado("DEP-002", "DEP·8", "package.json", 2, "Alta", pacote="express@4.17.1"))
        self.assertDivergencia(r, "DEP-002", "Crítica fixa")


class TestPainel(Projeto):
    def painel(self, linha, estado, achados=None, **kw):
        achados = [achado(**SQLI)] if achados is None else achados
        r, _, _ = self.rodada(D1, achados, painel={linha: estado}, **kw)
        return r

    def conferir_depois_de(self, mudar_json=None, mudar_markdown=None):
        """Grava o relatório íntegro, aplica a mudança a um dos arquivos e confere."""
        self.relatorio(D1, [achado(**SQLI)])
        if mudar_json:
            self.editar_json(D1, mudar_json)
        if mudar_markdown:
            self.editar("security-audit/%s.md" % D1, mudar_markdown)
        return self.conferir(D1)[0]

    def test_painel_inteiro_e_coerente_nao_tem_divergencia(self):
        self.assertEqual(self.conferir_depois_de().divergencias, [])

    def test_linha_que_falta_no_painel_e_acusada(self):
        """A linha do desvio omitida é o jeito mais simples de o painel parecer melhor do que é."""
        sem_a_linha = lambda d: d.update(painel=[p for p in d["painel"] if p["linha"] != "SP 800-218 PW.5"])  # noqa: E731
        r = self.conferir_depois_de(mudar_json=sem_a_linha)
        self.assertDivergencia(r, "painel SP 800-218 PW.5", "linha ausente do painel do JSON")
        self.assertEqual(len(r.divergencias), 1)
        r = self.conferir_depois_de(mudar_markdown=lambda t: "\n".join(
            linha for linha in t.split("\n") if not linha.startswith("| SP 800-218 PW.5 ")))
        self.assertDivergencia(r, "painel SP 800-218 PW.5", "linha ausente do painel do relatório")
        self.assertEqual(len(r.divergencias), 1)

    def test_painel_vazio_acusa_todas_as_linhas(self):
        r = self.conferir_depois_de(mudar_json=lambda d: d.update(painel=[]))
        ausentes = [d for d in r.divergencias if "linha ausente do painel do JSON" in d]
        self.assertEqual(len(ausentes), len(cr.LINHAS_DO_PAINEL))
        r = self.conferir_depois_de(mudar_markdown=lambda t: t.replace("## 2. Painel de conformidade NIST", "## 2. Outra"))
        self.assertDivergencia(r, "painel", "o relatório não tem a tabela do painel")

    def test_relatorio_e_json_tem_de_dizer_o_mesmo_no_painel(self):
        """O JSON é o que o script confere; o Markdown é o que a pessoa lê."""
        desvio = "| SP 800-218 PW.5 | Desvio (maior severidade: Crítica) |"
        r = self.conferir_depois_de(mudar_markdown=lambda t: t.replace(
            desvio, "| SP 800-218 PW.5 | Sem desvio no escopo analisado |"))
        self.assertDivergencia(r, "painel SP 800-218 PW.5", "o relatório diz `Sem desvio` e o JSON diz `Desvio (Crítica)`")
        r = self.conferir_depois_de(mudar_markdown=lambda t: t.replace(desvio, desvio.replace("Crítica", "Baixa")))
        self.assertDivergencia(r, "painel SP 800-218 PW.5", "o relatório diz `Desvio (Baixa)`")

    def test_linha_escrita_com_negrito_ou_outro_traco_e_a_mesma_linha(self):
        r = self.conferir_depois_de(mudar_markdown=lambda t: t.replace(
            "| SP 800-53 Rev. 5 — SI | Desvio", "| **SP 800-53 Rev. 5 - SI** | **Desvio**"))
        self.assertEqual(r.divergencias, [])

    def test_linha_repetida_no_painel_e_acusada(self):
        repetir = lambda d: d["painel"].append({"linha": "SP 800-92", "estado": "Sem desvio no escopo analisado"})  # noqa: E731
        self.assertDivergencia(self.conferir_depois_de(mudar_json=repetir), "painel SP 800-92", "linha repetida no painel do JSON")
        r = self.conferir_depois_de(mudar_markdown=lambda t: t.replace(
            "## 3. Achados", "| SP 800-92 | Sem desvio no escopo analisado | nenhum | nenhuma |\n\n## 3. Achados"))
        self.assertDivergencia(r, "painel SP 800-92", "linha repetida no painel do relatório")

    def test_linha_que_nega_o_desvio_ou_erra_a_severidade(self):
        self.assertEqual(self.painel("SP 800-53 Rev. 5 — SI", "Desvio (maior severidade: Crítica)").divergencias, [])
        r = self.painel("SP 800-53 Rev. 5 — SI", "Sem desvio no escopo analisado")
        self.assertDivergencia(r, "painel SP 800-53 Rev. 5 — SI", "há achado em categoria que alimenta a linha")
        r = self.painel("CSF 2.0 — PR.PS", "Desvio (maior severidade: Alta)")
        self.assertDivergencia(r, "painel CSF 2.0 — PR.PS", "Crítica")
        r = self.painel("SP 800-218 PW.4", "Desvio (maior severidade: Crítica)")
        self.assertDivergencia(r, "painel SP 800-218 PW.4", "nenhum achado vem de categoria")
        self.assertDivergencia(self.painel("SP 800-218 PW.5", "Conforme"), "estado fora dos quatro permitidos")

    def test_categoria_que_so_alimenta_em_certo_contexto(self):
        permissao = [achado("CONF-001", "CONF·7", "src/app.js", 2, "Média")]
        for estado in ("Sem desvio no escopo analisado", "Desvio (maior severidade: Média)"):
            self.assertEqual(self.painel("SP 800-53 Rev. 5 — AU", estado, permissao).divergencias, [])
        r = self.painel("SP 800-53 Rev. 5 — AU", "Desvio (maior severidade: Alta)", permissao)
        self.assertDivergencia(r, "painel SP 800-53 Rev. 5 — AU", "Média")

    def test_sem_desvio_e_nao_aplicavel_exigem_a_cobertura(self):
        r = self.painel("SP 800-190", "Sem desvio no escopo analisado", cobertura={"CONF·1": ("nao_verificada", "falhou")})
        self.assertDivergencia(r, "painel SP 800-190", "categoria da linha não verificada")
        sem = {codigo: ("sem_superficie", "nenhum Dockerfile no escopo (Glob)") for codigo in ("CONF·1", "CONF·2", "CONF·3")}
        r = self.painel("SP 800-190", "Não aplicável — superfície ausente: container", cobertura=sem)
        self.assertDivergencia(r, "painel SP 800-190", "nem toda categoria da linha está sem superfície")
        sem["CONF·4"] = sem["CONF·1"]
        self.assertEqual(self.painel("SP 800-190", "Não aplicável — superfície ausente: container", cobertura=sem).divergencias, [])

    def test_linha_de_log_nao_nega_desvio_em_projeto_que_nao_grava_log(self):
        """Ausência de registro de eventos de segurança (AU-2) não é caçada: sem log no projeto,
        "sem desvio" e "não aplicável" dizem mais do que a auditoria olhou."""
        sem_log = {"CRYPTO·11": ("sem_superficie", "nenhuma chamada de log no escopo (Grep)")}
        for linha in ("SP 800-53 Rev. 5 — AU", "SP 800-92"):
            for estado in ("Sem desvio no escopo analisado", "Não aplicável — superfície ausente: log"):
                r = self.painel(linha, estado, cobertura=sem_log)
                self.assertDivergencia(r, "painel %s" % linha, "o projeto não grava log", "`Não avaliado`")
            self.assertEqual(self.painel(linha, "Não avaliado — o projeto não grava log", cobertura=sem_log).divergencias, [])
            self.assertEqual(self.painel(linha, "Sem desvio no escopo analisado").divergencias, [])  # há log, sem achado
        # o painel que o gabarito manda escrever para esse projeto passa inteiro
        self.assertEqual(self.rodada(D1, [achado(**SQLI)], cobertura=sem_log)[0].divergencias, [])
        # só as linhas de log: outra linha com tudo sem superfície continua "não aplicável"
        sem_container = {c: ("sem_superficie", "nenhum Dockerfile no escopo (Glob)") for c in ("CONF·1", "CONF·2", "CONF·3", "CONF·4")}
        r = self.painel("SP 800-190", "Não aplicável — superfície ausente: container", cobertura=sem_container)
        self.assertEqual(r.divergencias, [])

    def test_linha_sem_categoria_so_pode_ser_nao_avaliada(self):
        self.assertEqual(self.painel("SP 800-218 PW.7", "Não avaliado — prática de processo").divergencias, [])
        r = self.painel("SP 800-218 PW.7", "Sem desvio no escopo analisado")
        self.assertDivergencia(r, "painel SP 800-218 PW.7", "nenhuma categoria alimenta a linha")


class TestSegredo(Projeto):
    def setUp(self):
        super().setUp()
        escrever(self.raiz, "config.py", 'API_KEY = "%s"\nDEBUG = True\n' % CHAVE_1)

    def test_valor_sem_mascara_no_relatorio_e_acusado_sem_ser_repetido(self):
        r, dados, _ = self.rodada(D1, [segredo("CRYPTO-001", "config.py", 1)],
                                  codigos={"CRYPTO-001": ['API_KEY = "%s"' % CHAVE_1]})
        self.assertDivergencia(r, D1 + ".md linha", "chave do Stripe sem máscara")
        self.assertNotIn(CHAVE_1, json.dumps(dados["conferencia"]))

    def test_mascara_e_cabecalho_de_chave_privada_nao_acusam(self):
        cabecalho = "-----BEGIN RSA " + "PRIVATE KEY-----"
        escrever(self.raiz, "chave.pem", cabecalho + "\n" + "A" * 64 + "\n")
        pem = segredo("CRYPTO-002", "chave.pem", 1)
        r, _, _ = self.rodada(D1, [segredo("CRYPTO-001", "config.py", 1), pem],
                              codigos={"CRYPTO-001": [MASCARA], "CRYPTO-002": [cabecalho, "<valor com 64 caracteres>"]})
        self.assertEqual(r.divergencias, [])
        r, _, _ = self.rodada(D2, [pem], codigos={"CRYPTO-002": [cabecalho, "A" * 64]})
        self.assertDivergencia(r, "chave privada sem máscara")

    def test_valor_sem_mascara_em_lista_de_trabalho_e_acusado_sem_ser_repetido(self):
        """O validador e o avaliador gravam em .trabalho/exec-<N>/; o que fica ali fica em disco."""
        mascarado = [segredo("CRYPTO-001", "config.py", 1)]
        escrever(self.raiz, "security-audit/.trabalho/exec-1/validados.yaml", "validados:\n  - id: CRYPTO-001\n")
        escrever(self.raiz, "security-audit/.trabalho/inventario.json", '{"nota": "%s"}\n' % CHAVE_2)
        r, _, _ = self.rodada(D1, mascarado, codigos={"CRYPTO-001": [MASCARA]})
        self.assertEqual(r.divergencias, [])  # lista limpa não acusa; fora de exec-<N> não é lista de agente
        escrever(self.raiz, "security-audit/.trabalho/exec-2/severizados.yaml",
                 'severizados:\n  - id: CRYPTO-001\n    trecho: API_KEY = "%s"\n' % CHAVE_1)
        r, dados, _ = self.rodada(D2, mascarado, codigos={"CRYPTO-001": [MASCARA]})
        self.assertDivergencia(r, ".trabalho/exec-2/severizados.yaml linha 3", "chave do Stripe sem máscara")
        self.assertEqual(len(r.divergencias), 1)
        self.assertNotIn(CHAVE_1, json.dumps(dados["conferencia"]))

    def test_ancora_de_segredo_nao_depende_do_valor(self):
        _, dados, _ = self.rodada(D1, [segredo("CRYPTO-001", "config.py", 1)], codigos={"CRYPTO-001": [MASCARA]})
        a = dados["achados"][0]
        self.assertEqual((a["tipo_ancora"], a["ancora"]), ("esqueleto", cr.resumo_hash("API_KEY =")))
        self.assertNotIn(CHAVE_1, json.dumps(dados))

    def test_esqueleto_tira_tudo_que_pode_ser_o_valor(self):
        casos = {
            'API_KEY = "%s"': "API_KEY =", "DB_PASSWORD=%s": "DB_PASSWORD=", "  senha: %s": "senha:",
            "ENV API_KEY %s": "ENV API_KEY", "ENV API_KEY=%s": "ENV API_KEY=", "%s": "",
            "stripe.setApiKey('%s')": "stripe.setApiKey", "mysql -uroot -p%s banco": "mysql",
            'curl -H "Authorization: Bearer %s" https://api': 'curl -H "" https:',
        }
        for modelo, esperado in casos.items():
            self.assertEqual(cr.esqueleto(modelo % CHAVE_1), esperado, modelo)
            self.assertEqual(cr.esqueleto(modelo % CHAVE_1), cr.esqueleto(modelo % CHAVE_2), modelo)


class TestComparacao(Projeto):
    def primeira(self, *achados, **kw):
        r, dados, _ = self.rodada(D1, list(achados) or [achado(**SQLI)], **kw)
        self.assertEqual(r.divergencias, [])
        return dados

    def historico(self, dados, ident="INJ-001"):
        entrada = next(h for h in dados["historico"] if h["id"] == ident)
        return entrada["estado"], entrada["motivo"]

    def test_linha_deslocada_continua_sendo_o_mesmo_achado(self):
        antes = self.primeira()["achados"][0]
        self.editar("src/app.js", lambda texto: "// cabeçalho\n// novo\n\n" + texto)
        r, dados, md = self.rodada(D2, [achado("INJ-005", "INJ·1", "src/app.js", 9)], D1)
        a = dados["achados"][0]
        self.assertEqual(r.divergencias, [])
        self.assertEqual((a["estado"], a["execucoes"], a["primeira_vez"], a["casamento"]),
                         ("persistente", 2, "2026-01-10", "ancora"))
        self.assertEqual(a["chave"], antes["chave"])
        self.assertIn("- **Severidade:** Crítica\n- **Estado:** persistente (há 2 execuções)\n", md)
        self.assertEqual(dados["comparacao"]["estados"], {"persistente": 1})
        self.assertNotIn("Comparação preliminar do redator", md)
        self.assertIn("| Crítica | 1 | 1 | +0 |", md)

    def test_corrigido_exige_trecho_sumido_e_categoria_verificada(self):
        self.primeira()
        self.editar("src/app.js", lambda texto: texto.replace(LINHA_VULNERAVEL, "  db.query(SQL_FIXO, [req.query.id]);"))
        _, dados, md = self.rodada(D2, [], D1)
        self.assertEqual(self.historico(dados)[0], "corrigido")
        self.assertEqual(dados["comparacao"]["estados"], {"corrigido": 1})
        self.assertIn("#### Corrigidos desde a execução anterior\n\n- INJ-001 — Falha INJ-001 (Crítica), `src/app.js`", md)
        _, sem_verificar, _ = self.rodada(D3, [], D1, cobertura={"INJ·1": ("nao_verificada", "o caçador falhou")})
        estado, motivo = self.historico(sem_verificar)
        self.assertEqual(estado, "nao_reencontrado")
        self.assertIn("a categoria ficou `nao_verificada`", motivo)

    def test_corrigido_fica_no_historico_e_volta_como_reaberto(self):
        self.primeira()
        self.editar("src/app.js", lambda texto: texto.replace(LINHA_VULNERAVEL, "  seguro();"))
        self.rodada(D2, [], D1)
        _, terceira, md = self.rodada(D3, [], D2)
        self.assertEqual(self.historico(terceira)[0], "corrigido")
        self.assertEqual(terceira["historico"][0]["desde"], "2026-01-17")
        self.assertEqual(terceira["comparacao"]["estados"], {})
        self.assertIn("#### Corrigidos desde a execução anterior\n\nNenhum.", md)
        self.editar("src/app.js", lambda texto: texto.replace("  seguro();", LINHA_VULNERAVEL))
        _, quarta, md = self.rodada(D4, [achado(**SQLI)], D3)
        a = quarta["achados"][0]
        self.assertEqual((a["estado"], a["execucoes"], a["primeira_vez"]), ("reaberto", 2, "2026-01-10"))
        self.assertIn("- **Estado:** reaberto (há 2 execuções; dado como corrigido em 2026-01-17)", md)
        self.assertEqual(quarta["historico"], [])

    def test_trecho_que_continua_la_nao_e_corrigido_nem_vira_novo_depois(self):
        self.primeira()
        _, dados, md = self.rodada(D2, [], D1)
        self.assertEqual(self.historico(dados), ("nao_reencontrado", "o trecho apontado continua no arquivo"))
        self.assertIn("#### Não reencontrados — revalidar\n\n- INJ-001", md)
        _, terceira, _ = self.rodada(D3, [achado(**SQLI)], D2)
        a = terceira["achados"][0]
        self.assertEqual((a["estado"], a["execucoes"]), ("persistente", 2))
        self.assertNotIn("nota_comparacao", a)
        with open(self.caminho(D3), encoding="utf-8") as fh:
            self.assertIn("- **Estado:** persistente (há 2 execuções; não tinha sido reencontrado em 2026-01-17)", fh.read())

    def test_descartado_agora_e_reclassificado(self):
        self.primeira()
        _, dados, md = self.rodada(D2, [], D1, descartados=[descartado("INJ-003", "INJ·1", "src/app.js", 6, "FP-02 — parametrizado")])
        estado, motivo = self.historico(dados)
        self.assertEqual(estado, "reclassificado")
        self.assertIn("FP-02", motivo)
        self.assertIn("#### Reclassificados como falso positivo\n\n- INJ-001", md)

    def test_arquivo_fora_do_escopo_desta_execucao_nao_e_comparado(self):
        self.primeira()
        escopo = {"tipo": "subdiretorio", "subdiretorio": "api"}
        _, dados, _ = self.rodada(D2, [], D1, escopo=escopo)
        self.assertEqual(self.historico(dados)[0], "fora_do_escopo")
        _, terceira, _ = self.rodada(D3, [achado(**SQLI)], D2)
        self.assertEqual(terceira["achados"][0]["estado"], "persistente")

    def test_trecho_editado_sem_corrigir_e_reincidente(self):
        self.primeira()
        self.editar("src/app.js", lambda texto: texto.replace("req.query.id,", "req.params.id,"))
        _, dados, md = self.rodada(D2, [achado(**SQLI)], D1)
        a = dados["achados"][0]
        self.assertEqual((a["estado"], a["casamento"], a["execucoes"]), ("reincidente", "arquivo_categoria", 2))
        self.assertIn("- **Estado:** reincidente (há 2 execuções; o trecho apontado na anterior foi alterado)", md)
        self.assertEqual(dados["historico"], [])

    def test_outra_falha_da_mesma_categoria_nao_rouba_o_achado_anterior(self):
        self.primeira()
        self.editar("src/app.js", lambda texto: texto + "db.query('DELETE FROM t WHERE id = ' + req.body.id);\n")
        _, dados, _ = self.rodada(D2, [achado("INJ-002", "INJ·1", "src/app.js", 10)], D1)
        self.assertEqual(dados["achados"][0]["estado"], "novo")
        self.assertEqual(self.historico(dados)[0], "nao_reencontrado")

    def test_outra_linha_apontada_no_mesmo_trecho_e_a_mesma_falha(self):
        self.primeira()
        rota = self.linha("src/app.js", 5)
        _, dados, md = self.rodada(D2, [achado("INJ-004", "INJ·1", "src/app.js", 5)], D1,
                                   codigos={"INJ-004": [rota, LINHA_VULNERAVEL]})
        a = dados["achados"][0]
        self.assertEqual((a["estado"], a["casamento"], a["execucoes"]), ("persistente", "trecho", 2))
        self.assertEqual(dados["historico"], [])
        self.assertIn("a linha apontada mudou dentro do mesmo trecho", md)
        _, terceira, _ = self.rodada(D3, [achado("INJ-004", "INJ·1", "src/app.js", 5)], D2, codigos={"INJ-004": [rota]})
        self.assertEqual((terceira["achados"][0]["estado"], terceira["achados"][0]["casamento"]), ("persistente", "ancora"))

    def test_linha_movida_para_outro_arquivo(self):
        self.primeira()
        self.editar("src/app.js", lambda texto: texto.replace(LINHA_VULNERAVEL + "\n", ""))
        escrever(self.raiz, "src/rotas.js", "module.exports = (req, res) => {\n" + LINHA_VULNERAVEL + "\n};\n")
        _, dados, md = self.rodada(D2, [achado("INJ-001", "INJ·1", "src/rotas.js", 2)], D1)
        a = dados["achados"][0]
        self.assertEqual((a["estado"], a["casamento"]), ("persistente", "movido"))
        self.assertIn("mudou de arquivo: era src/app.js", md)

    def test_linhas_iguais_no_mesmo_arquivo_tem_chaves_distintas(self):
        self.editar("src/app.js", lambda texto: texto + LINHA_VULNERAVEL + "\n")
        dois = [achado(**SQLI), achado("INJ-002", "INJ·1", "src/app.js", 10)]
        primeira = self.primeira(*dois)
        chaves = [a["chave"] for a in primeira["achados"]]
        self.assertEqual(chaves[1], chaves[0] + "#2")
        _, dados, _ = self.rodada(D2, dois, D1)
        self.assertEqual([a["estado"] for a in dados["achados"]], ["persistente", "persistente"])

    def test_segredo_com_valor_trocado_persiste_e_removido_nao_e_corrigido(self):
        escrever(self.raiz, "config.py", 'API_KEY = "%s"\n' % CHAVE_1)
        chave = segredo("CRYPTO-001", "config.py", 1)
        self.primeira(chave, codigos={"CRYPTO-001": [MASCARA]})
        escrever(self.raiz, "config.py", 'API_KEY = "%s"\n' % CHAVE_2)
        _, dados, _ = self.rodada(D2, [chave], D1, codigos={"CRYPTO-001": [MASCARA]})
        self.assertEqual(dados["achados"][0]["estado"], "persistente")
        escrever(self.raiz, "config.py", "import os\n")
        _, dados, md = self.rodada(D3, [], D2)
        estado, motivo = self.historico(dados, "CRYPTO-001")
        self.assertEqual(estado, "removido")
        self.assertIn("rotação e histórico do git não verificáveis", motivo)
        self.assertIn("| segredo removido do código | 1 |", md)

    def test_ausencia_so_e_corrigida_com_a_categoria_verificada_e_sem_achado(self):
        headers = achado("CONF-001", "CONF·6", "src/app.js", 3, "Baixa", evidencia="ausencia")
        self.assertEqual(self.primeira(headers)["achados"][0]["tipo_ancora"], "ausencia")
        _, dados, _ = self.rodada(D2, [headers], D1)
        self.assertEqual(dados["achados"][0]["estado"], "persistente")
        _, dados, _ = self.rodada(D3, [], D2)
        self.assertEqual(self.historico(dados, "CONF-001")[0], "corrigido")
        escrever(self.raiz, "src/b.js", "res.removeHeader('X-Frame-Options');\n")
        outro = achado("CONF-002", "CONF·6", "src/b.js", 1, "Baixa")
        _, dados, _ = self.rodada(D4, [outro], D2)
        self.assertEqual(self.historico(dados, "CONF-001")[0], "nao_reencontrado")
        self.assertEqual(dados["achados"][0]["estado"], "novo")

    def test_ausencia_reportada_em_outro_arquivo_e_a_mesma(self):
        escrever(self.raiz, "src/server.js", "const app = require('./app');\n")
        self.primeira(achado("CONF-001", "CONF·6", "src/app.js", 3, "Baixa", evidencia="ausencia"))
        _, dados, _ = self.rodada(D2, [achado("CONF-001", "CONF·6", "src/server.js", 1, "Baixa", evidencia="ausencia")], D1)
        a = dados["achados"][0]
        self.assertEqual((a["estado"], a["casamento"]), ("persistente", "categoria"))

    def test_dependencia_casa_por_pacote_e_so_e_corrigida_com_a_consulta_completa(self):
        escrever(self.raiz, "package.json", '{\n"express": "4.17.1",\n}\n')
        cve = dict(severidade_base="Alta (CVSS 7.5) — CVE-2024-0001, NVD")
        antes = achado("DEP-001", "DEP·1", "package.json", 2, "Alta", pacote="express@4.17.1",
                       ids_vulnerabilidade=["CVE-2024-0001", "CVE-2024-0002"], **cve)
        self.assertEqual(self.primeira(antes)["achados"][0]["chave"], "pacote:express|DEP·1|pacote")
        depois = achado("DEP-004", "DEP·6", "package.json", 2, "Alta", pacote="express@4.18.0",
                        ids_vulnerabilidade=["CVE-2024-0002", "CVE-2024-0003"], **cve)
        _, dados, md = self.rodada(D2, [depois], D1)
        self.assertEqual((dados["achados"][0]["estado"], dados["achados"][0]["casamento"]), ("persistente", "pacote"))
        for nota in ("1 ID(s) de vulnerabilidade novo(s)", "1 ID(s) deixaram de ser reportados", "categoria mudou: era DEP·1"):
            self.assertIn(nota, md)
        _, dados, _ = self.rodada(D3, [], D1)
        self.assertEqual(self.historico(dados, "DEP-001")[0], "corrigido")
        _, dados, _ = self.rodada(D4, [], D1, consulta_dependencias={"status": "parcial"})
        estado, motivo = self.historico(dados, "DEP-001")
        self.assertEqual(estado, "nao_reencontrado")
        self.assertIn("consulta de dependências ficou `parcial`", motivo)

    def anterior_de_versao_antiga(self, **extra):
        antigo = {"chave": 'src/app.js|SQL injection|db.query("SELECT * FROM users WHERE id = " + req.query.id',
                  "id": "INJ-001", "titulo": "SQL injection em /user", "categoria": "INJ·1", "cwe": "CWE-89",
                  "severidade": "Crítica", "veredito": "Confirmado", "arquivo": "src/app.js", "linha": 21,
                  "estado": "persistente", "execucoes": 3, "pacote": None, "ids_vulnerabilidade": []}
        antigo.update(extra)
        dados = {"versao_plugin": "1.1.0", "data": "2025-12-01", "escopo": {"tipo": "completo"},
                 "contagem": {"critica": 1, "alta": 0, "media": 0, "baixa": 0, "total": 1},
                 "achados": [antigo], "descartados": [], "painel": []}
        escrever(self.raiz, "security-audit/%s.json" % D1, json.dumps(dados, ensure_ascii=False))

    def test_relatorio_de_versao_antiga_casa_por_arquivo_e_categoria(self):
        self.anterior_de_versao_antiga()
        _, dados, md = self.rodada(D2, [achado(**SQLI)], D1)
        a = dados["achados"][0]
        self.assertEqual((a["estado"], a["casamento"], a["execucoes"], a["primeira_vez"]),
                         ("persistente", "arquivo_categoria", 4, "2025-12-01"))
        self.assertIn("casado por arquivo e categoria, sem âncora de linha", md)
        self.assertIn("gerado por outra versão do plugin", md)

    def test_relatorio_de_versao_antiga_confere_o_trecho_guardado_na_chave(self):
        self.anterior_de_versao_antiga()
        _, dados, _ = self.rodada(D2, [], D1)
        self.assertEqual(self.historico(dados), ("nao_reencontrado", "o trecho apontado continua no arquivo"))
        self.editar("src/app.js", lambda texto: texto.replace(LINHA_VULNERAVEL, "  seguro();"))
        _, dados, _ = self.rodada(D3, [], D1)
        self.assertEqual(self.historico(dados)[0], "corrigido")
        self.anterior_de_versao_antiga(chave="formato desconhecido")
        _, dados, _ = self.rodada(D4, [], D1)
        estado, motivo = self.historico(dados)
        self.assertEqual(estado, "nao_reencontrado")
        self.assertIn("sem âncora", motivo)

    def test_registro_de_versao_antiga_continua_conferivel_nas_execucoes_seguintes(self):
        self.anterior_de_versao_antiga()
        self.rodada(D2, [], D1)
        _, terceira, _ = self.rodada(D3, [], D2)
        self.assertEqual(self.historico(terceira), ("nao_reencontrado", "o trecho apontado continua no arquivo"))
        self.editar("src/app.js", lambda texto: texto.replace(LINHA_VULNERAVEL, "  seguro();"))
        _, quarta, _ = self.rodada(D4, [], D3)
        self.assertEqual(self.historico(quarta)[0], "corrigido")

    def test_achado_que_ficou_sem_ancora_nunca_vira_corrigido_sozinho(self):
        r, _, _ = self.rodada(D1, [achado("INJ-001", "INJ·1", "src/app.js", 400)], codigos={"INJ-001": [LINHA_VULNERAVEL]})
        self.assertDivergencia(r, "INJ-001", "sem âncora")
        for nome, anterior in ((D2, D1), (D3, D2)):
            _, dados, _ = self.rodada(nome, [], anterior)
            estado, motivo = self.historico(dados)
            self.assertEqual(estado, "nao_reencontrado")
            self.assertIn("não há como conferir o trecho", motivo)

    def test_trecho_antigo_com_cara_de_segredo_nao_segue_para_o_json_novo(self):
        escrever(self.raiz, "config.py", 'API_KEY = "%s"\n' % CHAVE_1)
        self.anterior_de_versao_antiga(chave='config.py|Segredo|API_KEY = "%s"' % CHAVE_1, arquivo="config.py",
                                       categoria="CRYPTO·7", id="CRYPTO-001")
        _, dados, _ = self.rodada(D2, [], D1)
        self.assertEqual(self.historico(dados, "CRYPTO-001")[0], "nao_reencontrado")
        self.assertNotIn(CHAVE_1, json.dumps(dados))
        _, terceira, _ = self.rodada(D3, [], D2)
        self.assertIn("não há como conferir o trecho", self.historico(terceira, "CRYPTO-001")[1])

    def test_segredo_copiado_do_json_anterior_e_acusado_no_json_novo(self):
        self.anterior_de_versao_antiga(titulo="Chave %s no código" % CHAVE_1)
        r, dados, _ = self.rodada(D2, [], D1)
        self.assertIn(CHAVE_1, dados["historico"][0]["titulo"])
        self.assertDivergencia(r, D2 + ".json", "chave do Stripe sem máscara")

    def test_sem_as_marcas_o_comparativo_vai_para_o_apendice(self):
        self.primeira()
        r, _, md = self.rodada(D2, [achado(**SQLI)], D1, marcas=False)
        self.assertTrue(any("marcas do comparativo" in a for a in r.avisos))
        self.assertIn("### Comparativo com a execução anterior\n\nCalculado por `conferir_relatorio.py`", md)

    def test_arquivo_novo_no_escopo_e_anotado(self):
        self.rodada(D1, [], escopo={"tipo": "subdiretorio", "subdiretorio": "api"})
        _, _, md = self.rodada(D2, [achado(**SQLI)], D1)
        self.assertIn("- **Estado:** novo (arquivo fora do escopo da execução anterior)", md)


class TestLinhaDeComando(Projeto):
    def rodar(self, *argumentos):
        saida, erro = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erro):
            codigo = cr.main(list(argumentos))
        return codigo, saida.getvalue(), erro.getvalue()

    def test_codigos_de_saida(self):
        self.relatorio(D1, [achado(**SQLI)])
        codigo, saida, _ = self.rodar("--raiz", self.raiz, "--relatorio", self.caminho(D1))
        self.assertEqual(codigo, 0)
        self.assertIn("1 achado(s); comparação: sem relatório anterior; 0 divergência(s), 0 aviso(s)", saida)
        self.relatorio(D2, [achado(**SQLI)], codigos={"INJ-001": ["inventado();"]})
        codigo, saida, _ = self.rodar("--raiz", self.raiz, "--relatorio", self.caminho(D2), "--anterior",
                                      self.caminho(D1, ".json"))
        self.assertEqual(codigo, 1)
        self.assertIn("comparação: 1 persistente; 1 divergência(s)", saida)
        self.assertIn("DIVERGÊNCIA — INJ-001:", saida)
        self.assertNotIn("inventado", saida)

    def test_erro_de_uso_nao_altera_nada(self):
        fora = escrever(self.raiz, "docs/relatorio.md", "# x\n")
        self.assertEqual(self.rodar("--raiz", self.raiz, "--relatorio", fora)[0], 2)
        sem_json = escrever(self.raiz, "security-audit/sozinho.md", "# x\n")
        codigo, _, erro = self.rodar("--raiz", self.raiz, "--relatorio", sem_json)
        self.assertEqual(codigo, 2)
        self.assertIn("JSON do relatório ilegível", erro)
        self.relatorio(D1, [achado(**SQLI)])
        with open(self.caminho(D1), encoding="utf-8") as fh:
            antes = fh.read()
        argumentos = ["--raiz", self.raiz, "--relatorio", self.caminho(D1), "--anterior"]
        self.assertEqual(self.rodar(*argumentos, self.caminho(D1, ".json"))[0], 2)
        self.assertEqual(self.rodar(*argumentos, self.caminho("nao-existe", ".json"))[0], 2)
        with open(self.caminho(D1), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), antes)

    def test_erro_do_proprio_script_nao_sai_como_divergencia(self):
        self.relatorio(D1, [achado(**SQLI)])
        with mock.patch.object(cr, "conferir", side_effect=RuntimeError("detalhe que não pode vazar")):
            codigo, saida, erro = self.rodar("--raiz", self.raiz, "--relatorio", self.caminho(D1))
        self.assertEqual((codigo, saida), (3, ""))
        self.assertIn("ERRO INTERNO: RuntimeError", erro)
        self.assertNotIn("detalhe", erro)

    def test_json_com_tipo_inesperado_no_caminho_nao_derruba_o_script(self):
        self.relatorio(D1, [achado(**SQLI)])
        self.editar_json(D1, lambda dados: dados["achados"][0].update(arquivo=["src/app.js"]))
        codigo, saida, _ = self.rodar("--raiz", self.raiz, "--relatorio", self.caminho(D1))
        self.assertEqual(codigo, 1)
        self.assertIn("DIVERGÊNCIA — INJ-001:", saida)

    def test_inventario_marca_linha_de_segredo_e_relatorio_versionado(self):
        escrever(self.raiz, "config.py", "senha_do_banco = obter()\n")
        inventariado = {"raiz": self.raiz, "segredos_candidatos": [{"arquivo": "config.py", "linha": 1}],
                        "git": {"security_audit_versionado": ["security-audit/%s.json" % D1]}}
        caminho = escrever(self.raiz, "security-audit/.trabalho/inventario.json", json.dumps(inventariado))
        self.relatorio(D1, [])
        self.rodar("--raiz", self.raiz, "--relatorio", self.caminho(D1))
        self.relatorio(D2, [achado("CRYPTO-001", "CRYPTO·5", "config.py", 1, "Alta")])
        codigo, saida, _ = self.rodar("--raiz", self.raiz, "--relatorio", self.caminho(D2), "--anterior",
                                      self.caminho(D1, ".json"), "--inventario", caminho)
        self.assertEqual(codigo, 0)
        self.assertIn("AVISO — comparação: o relatório anterior está versionado no git", saida)
        with open(self.caminho(D2, ".json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["achados"][0]["tipo_ancora"], "esqueleto")


if __name__ == "__main__":
    unittest.main(verbosity=2)
