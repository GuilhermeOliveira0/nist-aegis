#!/usr/bin/env python3
"""Inventário de dependências e consulta de vulnerabilidades por pacote e versão.

Uso:
    python sca_scan.py --raiz <projeto> --saida <projeto>/security-audit/.trabalho/sca.json --osv-local
    python sca_scan.py --raiz <projeto> --saida <arquivo.json>              (API do OSV)
    python sca_scan.py --raiz <projeto> --saida <arquivo.json> --offline    (só o inventário)

Lê os lockfiles do projeto e monta o inventário com nome, versão exata, arquivo e linha,
dependência direta ou transitiva e, no npm, a cadeia até o pacote direto. Consulta o OSV, que
casa nome e versão por ecossistema com as faixas nativas do GitHub Advisory Database, PyPA, Go,
RustSec e outras fontes — inclusive CVEs que a NVD não enriqueceu com CPE e pacotes maliciosos
conhecidos (MAL-*): com --osv-local, na base local (~/.nist-aegis/bases/osv.sqlite, criada pelo
download_osv.py), sem rede; sem ele, na API (api.osv.dev). Quando há base local da NVD
(~/.nist-aegis/bases/nvd.sqlite, ou ~/.nvd/nvd.sqlite de versões anteriores), completa cada CVE
com a nota, o CWE e a data de entrada no catálogo KEV da CISA.

Privacidade: no modo online, só nome, ecossistema e versão de cada pacote vão para api.osv.dev.
Ficam de fora, em qualquer ecossistema: pacote que o projeto declara com fonte fora do registro
público (git, URL, caminho local, índice ou registro privado), escopo npm com registro próprio
(.npmrc, .yarnrc.yml), módulo Go coberto por GOPRIVATE/GONOPROXY/GONOSUMDB, versão que é URL ou
caminho, membro de workspace e nome que case --nao-enviar. Com --offline nada sai da máquina e
só o inventário é produzido.

Só biblioteca padrão; Python 3.11 ou superior (tomllib). Nunca executa nada do projeto, não
segue link simbólico, tira usuário, senha e token das URLs de origem antes de gravar e nunca
imprime valor de token encontrado em configuração de gerenciador.

`consulta.status` só é `ok` quando tudo o que o projeto declara foi avaliado. Arquivo de
dependência cujos pacotes não chegaram à consulta (formato sem leitor, manifesto sem lockfile,
lockfile ilegível, requisito sem versão exata) entra em `consulta.lacunas` e o status vira
`parcial` ou, quando nenhum pacote foi avaliado, `nada_avaliado`. Projeto em que nenhum arquivo
de dependência foi reconhecido sai `nada_encontrado`, nunca `ok`.

Códigos de saída: 0 inventário gravado (mesmo com vulnerabilidades ou falha na consulta, que
fica registrada no JSON), 2 argumento inválido, 3 erro de execução. O arquivo de `--saida` de uma
execução anterior é apagado antes de começar: em caso de erro, não fica resultado velho no lugar.
"""

import argparse
import concurrent.futures
import fnmatch
import http.client
import json
import math
import os
import re
import sqlite3
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bases  # noqa: E402
import nvd_common as nc  # noqa: E402
import osv_local  # noqa: E402

IDADE_MAXIMA_DIAS = 7

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/%s"
BATCH_SIZE = 1000
DETAIL_WORKERS = 8
MAX_FILE_BYTES = 64 * 1024 * 1024

EXCLUDED_DIRS = {
    "node_modules", ".venv", "venv", "vendor", "dist", "build", ".git", "target", "out",
    ".next", "coverage", "bin", "obj", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
    "security-audit",
}
PUBLIC_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}
PUBLIC_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org"}

LOCKFILES = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm", "bun.lock": "npm", "bun.lockb": "npm",
    "poetry.lock": "PyPI", "uv.lock": "PyPI", "Pipfile.lock": "PyPI", "pdm.lock": "PyPI",
    "go.mod": "Go", "Cargo.lock": "crates.io", "composer.lock": "Packagist",
    "Gemfile.lock": "RubyGems", "packages.lock.json": "NuGet", "gradle.lockfile": "Maven",
}
MANIFESTS = {
    "package.json": ("npm", ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                             "pnpm-lock.yaml", "bun.lock", "bun.lockb")),
    "Pipfile": ("PyPI", ("Pipfile.lock",)),
    "composer.json": ("Packagist", ("composer.lock",)),
    "Gemfile": ("RubyGems", ("Gemfile.lock",)),
    "Cargo.toml": ("crates.io", ("Cargo.lock",)),
}
UNSUPPORTED = {
    "bun.lockb": "formato binário",
    "bun.lock": "formato do Bun ainda não suportado",
    "pdm.lock": "formato do PDM ainda não suportado",
    "pom.xml": "Maven sem lockfile: a versão transitiva só existe depois da resolução",
    "build.gradle": "Gradle sem gradle.lockfile: a versão transitiva só existe depois da resolução",
    "build.gradle.kts": "Gradle sem gradle.lockfile: a versão transitiva só existe depois da resolução",
    "build.sbt": "sbt (Scala): a versão transitiva só existe depois da resolução",
    "packages.config": "NuGet no formato antigo, sem packages.lock.json",
    "mix.exs": "Hex (Elixir): ecossistema sem leitor",
    "mix.lock": "Hex (Elixir): ecossistema sem leitor",
    "pubspec.yaml": "pub (Dart e Flutter): ecossistema sem leitor",
    "pubspec.lock": "pub (Dart e Flutter): ecossistema sem leitor",
    "Package.swift": "Swift Package Manager: ecossistema sem leitor",
    "Package.resolved": "Swift Package Manager: ecossistema sem leitor",
    "Podfile": "CocoaPods: ecossistema sem leitor",
    "Podfile.lock": "CocoaPods: ecossistema sem leitor",
    "deno.json": "Deno: ecossistema sem leitor",
    "deno.lock": "Deno: ecossistema sem leitor",
    "conanfile.txt": "Conan (C e C++): ecossistema sem leitor",
    "conanfile.py": "Conan (C e C++): ecossistema sem leitor",
    "conan.lock": "Conan (C e C++): ecossistema sem leitor",
    "vcpkg.json": "vcpkg (C e C++): ecossistema sem leitor",
    "rebar.config": "rebar3 (Erlang): ecossistema sem leitor",
    "rebar.lock": "rebar3 (Erlang): ecossistema sem leitor",
    "cpanfile": "CPAN (Perl): ecossistema sem leitor",
    "cpanfile.snapshot": "CPAN (Perl): ecossistema sem leitor",
    "renv.lock": "renv (R): ecossistema sem leitor",
    "shard.yml": "Shards (Crystal): ecossistema sem leitor",
    "shard.lock": "Shards (Crystal): ecossistema sem leitor",
    "Cartfile": "Carthage: ecossistema sem leitor",
    "Cartfile.resolved": "Carthage: ecossistema sem leitor",
    "stack.yaml": "Stack (Haskell): ecossistema sem leitor",
    "stack.yaml.lock": "Stack (Haskell): ecossistema sem leitor",
    "cabal.project": "Cabal (Haskell): ecossistema sem leitor",
    "cabal.project.freeze": "Cabal (Haskell): ecossistema sem leitor",
    "Project.toml": "Pkg (Julia): ecossistema sem leitor",
    "Manifest.toml": "Pkg (Julia): ecossistema sem leitor",
    "build.zig.zon": "Zig: ecossistema sem leitor",
    "project.clj": "Leiningen (Clojure): a versão transitiva só existe depois da resolução",
    "deps.edn": "Clojure CLI: a versão transitiva só existe depois da resolução",
    "environment.yml": "Conda: ecossistema sem leitor",
    "environment.yaml": "Conda: ecossistema sem leitor",
    "conda-lock.yml": "Conda: ecossistema sem leitor",
    "paket.dependencies": "Paket (.NET): ecossistema sem leitor",
    "paket.lock": "Paket (.NET): ecossistema sem leitor",
}
LOCK_DO_NUGET = ("packages.lock.json",)
# Só é lacuna quando falta o lockfile: com ele, ou os pacotes foram avaliados, ou — em ecossistema
# sem leitor — o próprio lockfile já é a lacuna, e o manifesto a repetiria.
UNSUPPORTED_SEM_LOCK = {
    "build.gradle": ("gradle.lockfile",),
    "build.gradle.kts": ("gradle.lockfile",),
    "packages.config": LOCK_DO_NUGET,
    "mix.exs": ("mix.lock",),
    "pubspec.yaml": ("pubspec.lock",),
    "Package.swift": ("Package.resolved",),
    "Podfile": ("Podfile.lock",),
    "deno.json": ("deno.lock",),
    "conanfile.txt": ("conan.lock",),
    "conanfile.py": ("conan.lock",),
    "rebar.config": ("rebar.lock",),
    "cpanfile": ("cpanfile.snapshot",),
    "shard.yml": ("shard.lock",),
    "Cartfile": ("Cartfile.resolved",),
    "stack.yaml": ("stack.yaml.lock",),
    "cabal.project": ("cabal.project.freeze",),
    "Project.toml": ("Manifest.toml",),
    "environment.yml": ("conda-lock.yml",),
    "environment.yaml": ("conda-lock.yml",),
    "paket.dependencies": ("paket.lock",),
}
# Manifestos que declaram dependência sem versão resolvida. Sem lockfile ao lado, nada deles é
# avaliado, e isso precisa aparecer no resultado.
PY_MANIFESTS = ("pyproject.toml", "setup.py", "setup.cfg")
PY_LOCKS = tuple(nome for nome, ecossistema in LOCKFILES.items() if ecossistema == "PyPI")
DOTNET_PROJECTS = (".csproj", ".fsproj", ".vbproj")
_REQ_FILE = re.compile(r"^requirements.*\.txt$")
# `[ \t]`, não `\s`: `\s` atravessa quebra de linha e fica quadrático num arquivo cheio de linha vazia.
_PY_DEPS = re.compile(
    r"(?m)^[ \t]*(?:(?:dependencies|install_requires)\s*=(?!\s*\[\s*\])|\[tool\.poetry\.dependencies\]|"
    r"\[project\.optional-dependencies\]|\[dependency-groups\])")


class ScanError(RuntimeError):
    pass


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rel(root, path):
    return os.path.relpath(path, root).replace("\\", "/")


def read_bytes(path):
    """Só arquivo comum e dentro do teto: link simbólico levaria a leitura para fora do
    repositório (um requirements.txt apontando para ~/.aws/credentials)."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ScanError("não foi possível abrir: %s" % type(exc).__name__)
    if stat.S_ISLNK(st.st_mode):
        raise ScanError("link simbólico não é seguido")
    if not stat.S_ISREG(st.st_mode):
        raise ScanError("não é arquivo comum")
    if st.st_size > MAX_FILE_BYTES:
        raise ScanError("arquivo acima de %d MB" % (MAX_FILE_BYTES // (1024 * 1024)))
    with open(path, "rb") as fh:
        return fh.read(MAX_FILE_BYTES + 1)[:MAX_FILE_BYTES]


def read_text(path):
    return read_bytes(path).decode("utf-8", errors="replace")


def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def host_of(url):
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


_URL_USERINFO = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s?#]*)@")


def sem_credencial(url):
    """Tira usuário e senha ou token de uma URL (https://ghp_…@github.com, https://u:s@host):
    o JSON é lido por agentes e entra no contexto do modelo. Só o usuário `git` do SSH fica."""
    if not isinstance(url, str):
        return url
    return _URL_USERINFO.sub(lambda m: m.group(0) if m.group(2) == "git" else m.group(1) + "<credencial removida>@", url)


# ---------------------------------------------------------------- descoberta

def discover(root, extra_excluded=()):
    excluded = EXCLUDED_DIRS | set(extra_excluded)
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for name in sorted(filenames):
            if name in LOCKFILES or name in MANIFESTS or name in UNSUPPORTED or name in (".npmrc", ".yarnrc.yml") \
                    or _REQ_FILE.match(name) or name in PY_MANIFESTS or name.endswith(DOTNET_PROJECTS):
                found.append(os.path.join(dirpath, name))
    return found


def _pkg(eco, name, version, arquivo, linha, direto=None, dev=None, cadeia=None, origem=None,
         licenca=None, script_instalacao=None):
    return {
        "ecossistema": eco, "nome": name, "versao": version, "arquivo": arquivo, "linha": linha,
        "direto": direto, "dev": dev, "cadeia": cadeia, "origem": sem_credencial(origem), "licenca": licenca,
        "script_instalacao": script_instalacao,
    }


# ---------------------------------------------------------------- npm

def _npm_resolve(packages, from_path, dep):
    base = from_path
    while True:
        cand = (base + "/node_modules/" + dep) if base else ("node_modules/" + dep)
        if cand in packages:
            return cand
        if not base:
            return None
        idx = base.rfind("/node_modules/")
        base = base[:idx] if idx != -1 else ""


def _npm_chains(packages, root_deps):
    chains = {}
    queue = []
    for dep in root_deps:
        path = _npm_resolve(packages, "", dep)
        if path and path not in chains:
            chains[path] = [dep]
            queue.append(path)
    while queue:
        path = queue.pop(0)
        info = packages.get(path) or {}
        deps = dict(info.get("dependencies") or {})
        deps.update(info.get("optionalDependencies") or {})
        for dep in deps:
            child = _npm_resolve(packages, path, dep)
            if child and child not in chains:
                chains[child] = chains[path] + [dep]
                queue.append(child)
    return chains


def parse_package_lock(root, path):
    text = read_text(path)
    data = json.loads(text)
    arquivo = rel(root, path)
    lines = {}
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r'^\s*"(node_modules/[^"]+)"\s*:', line)
        if m and m.group(1) not in lines:
            lines[m.group(1)] = i
    out = []
    packages = data.get("packages")
    if packages:
        root_info = packages.get("") or {}
        prod = set(root_info.get("dependencies") or {}) | set(root_info.get("optionalDependencies") or {})
        dev_direct = set(root_info.get("devDependencies") or {})
        chains = _npm_chains(packages, list(prod) + list(dev_direct))
        for key, info in packages.items():
            if not key or info.get("link") or not info.get("version"):
                continue
            if not key.startswith("node_modules/") and "/node_modules/" not in key:
                continue  # membro do workspace (packages/app): código do próprio projeto
            name = info.get("name") or key.rsplit("node_modules/", 1)[-1]
            top = key.count("node_modules/") == 1 and key.startswith("node_modules/")
            out.append(_pkg(
                "npm", name, info["version"], arquivo, lines.get(key),
                direto=bool(top and (name in prod or name in dev_direct)),
                dev=bool(info.get("dev") or info.get("devOptional")),
                cadeia=chains.get(key), origem=info.get("resolved"), licenca=info.get("license"),
                script_instalacao=bool(info.get("hasInstallScript")) or None,
            ))
        return out

    # lockfile v1: árvore aninhada em "dependencies"
    def walk(deps, chain):
        for name, info in (deps or {}).items():
            if not isinstance(info, dict) or not info.get("version"):
                continue
            version = info["version"]
            if re.match(r"^(git\+|https?:|file:|github:)", version):
                origem, version = version, None
            else:
                origem = info.get("resolved")
            if version:
                out.append(_pkg("npm", name, version, arquivo, None, direto=not chain,
                                dev=bool(info.get("dev")), cadeia=chain + [name], origem=origem))
            walk(info.get("dependencies"), chain + [name])
    walk(data.get("dependencies"), [])
    return out


def parse_yarn_lock(root, path):
    text = read_text(path)
    arquivo = rel(root, path)
    out = []
    berry = "__metadata:" in text
    header = None
    header_line = None
    atual = None
    for i, line in enumerate(text.splitlines(), 1):
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            header, header_line, atual = line.rstrip()[:-1], i, None
            continue
        r = re.match(r'^\s+resolved\s+"?([^"\s]+)"?\s*$', line)
        if r and atual is not None and not berry:
            atual["origem"] = sem_credencial(r.group(1))
            continue
        if header is None:
            continue
        if berry:
            m = re.match(r'^\s+resolution:\s+"?(.+?)@npm:([^"\s]+)"?\s*$', line)
            if m:
                out.append(_pkg("npm", m.group(1), m.group(2), arquivo, header_line))
                header = None
        else:
            m = re.match(r'^\s+version\s+"?([^"\s]+)"?\s*$', line)
            if m:
                spec = header.split(",")[0].strip().strip('"')
                name = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
                atual = _pkg("npm", name, m.group(1), arquivo, header_line)
                out.append(atual)
                header = None
    return _dedup(out)


def parse_pnpm_lock(root, path):
    text = read_text(path)
    arquivo = rel(root, path)
    out = []
    section = None
    atual = None
    for i, line in enumerate(text.splitlines(), 1):
        if re.match(r"^[a-zA-Z]", line):
            section = line.split(":", 1)[0].strip()
            atual = None
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = re.match(r"^  '?/?((?:@[^@/\s']+/)?[^@/\s']+)@([0-9][^\s:()']*)", line)
        if m:
            atual = _pkg("npm", m.group(1), m.group(2), arquivo, i)
            out.append(atual)
            continue
        # o pnpm só grava tarball quando o pacote não vem do registro padrão
        t = re.search(r"\btarball:\s*'?([^\s,}']+)", line)
        if t and atual is not None and line.startswith("    "):
            atual["origem"] = sem_credencial(t.group(1))
    return _dedup(out)


# ---------------------------------------------------------------- Python

_REQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;,#\\]+)\s*(?:;.*)?$")
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def parse_requirements(root, path, extras):
    arquivo = rel(root, path)
    out = []
    for i, raw in enumerate(read_text(path).splitlines(), 1):
        line = raw.split(" #", 1)[0].strip().rstrip("\\").strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            editavel = re.match(r"^(?:-e|--editable)[=\s]+(\S+)", line)
            if editavel:
                extras["fonte_fora_do_registro"].append({
                    "arquivo": arquivo, "linha": i, "nome": None,
                    "origem": "instalação editável ou de repositório (%s)" % (
                        host_of(editavel.group(1)) or "caminho local")})
                continue
            m = re.match(r"^--?(?:i|index-url|extra-index-url)[=\s]+(\S+)", line)
            if m and host_of(m.group(1)) not in PUBLIC_PYPI_HOSTS:
                extras["fonte_fora_do_registro"].append(
                    {"arquivo": arquivo, "linha": i, "nome": None, "origem": "índice " + host_of(m.group(1))})
            continue
        if "://" in line or line.startswith(("git+", "hg+", "svn+", "bzr+")) or " @ " in line:
            nome = _REQ_NAME.match(line)
            extras["fonte_fora_do_registro"].append({
                "arquivo": arquivo, "linha": i, "nome": nome.group(1) if nome else None,
                "origem": "URL ou repositório direto"})
            continue
        m = _REQ_PIN.match(line)
        if m:
            out.append(_pkg("PyPI", pep503(m.group(1)), m.group(3), arquivo, i))
            continue
        nome = _REQ_NAME.match(line)
        if nome:
            extras["sem_pin"].append({"arquivo": arquivo, "linha": i, "nome": pep503(nome.group(1)),
                                      "especificacao": line, "motivo": "sem versão exata (==)"})
    return out


def parse_pipfile_lock(root, path, extras):
    arquivo = rel(root, path)
    data = json.loads(read_text(path))
    for source in (data.get("_meta") or {}).get("sources") or []:
        if host_of(source.get("url", "")) not in PUBLIC_PYPI_HOSTS:
            extras["fonte_fora_do_registro"].append(
                {"arquivo": arquivo, "linha": None, "nome": None, "origem": "índice " + host_of(source.get("url", ""))})
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            version = (info.get("version") or "").lstrip("=")
            if version:
                out.append(_pkg("PyPI", pep503(name), version, arquivo, None, dev=dev))
    return out


def _toml(path):
    if tomllib is None:
        raise ScanError("Python 3.11 ou superior é necessário para ler %s" % os.path.basename(path))
    return tomllib.loads(read_text(path))


def _toml_lines(text, key="name"):
    lines = {}
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r'^%s\s*=\s*"([^"]+)"' % key, line)
        if m:
            lines.setdefault(m.group(1).lower(), i)
    return lines


def parse_poetry_or_uv(root, path, extras):
    arquivo = rel(root, path)
    text = read_text(path)
    data = _toml(path)
    lines = _toml_lines(text)
    out = []
    for pkg in data.get("package") or []:
        name, version = pkg.get("name"), pkg.get("version")
        source = pkg.get("source") or {}
        if not name or not version:
            continue
        if isinstance(source, dict) and (source.get("editable") or source.get("virtual") or source.get("directory")
                                         or source.get("type") == "directory"):
            continue  # o próprio projeto ou um caminho local (uv usa a chave, o poetry usa type)
        if isinstance(source, dict) and (source.get("git") or source.get("url") or source.get("type") in ("git", "url", "file")):
            extras["fonte_fora_do_registro"].append({
                "arquivo": arquivo, "linha": lines.get(name.lower()), "nome": pep503(name),
                "origem": "repositório ou URL direta"})
        registry = source.get("registry") or source.get("url") if isinstance(source, dict) else None
        if registry and host_of(registry) not in PUBLIC_PYPI_HOSTS | {""} and source.get("type") not in ("git",):
            extras["fonte_fora_do_registro"].append({
                "arquivo": arquivo, "linha": lines.get(name.lower()), "nome": pep503(name),
                "origem": "índice " + host_of(registry)})
        dev = pkg.get("category") == "dev" if "category" in pkg else None
        out.append(_pkg("PyPI", pep503(name), version, arquivo, lines.get(name.lower()), dev=dev))
    return out


# ---------------------------------------------------------------- Go, Rust, PHP, Ruby, .NET, Gradle

def parse_go_mod(root, path, extras):
    arquivo = rel(root, path)
    out = []
    in_block = False
    for i, raw in enumerate(read_text(path).splitlines(), 1):
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        m = None
        if in_block:
            m = re.match(r"^(\S+)\s+(v\S+)(.*)$", line)
        elif line.startswith("require "):
            m = re.match(r"^require\s+(\S+)\s+(v\S+)(.*)$", line)
        if m:
            out.append(_pkg("Go", m.group(1), m.group(2).lstrip("v"), arquivo, i,
                            direto="// indirect" not in m.group(3)))
            continue
        g = re.match(r"^go\s+(\d+\.\d+\.\d+)\s*$", line) or re.match(r"^toolchain\s+go(\d+\.\d+\.\d+)\s*$", line)
        if g:
            out.append(_pkg("Go", "stdlib", g.group(1), arquivo, i, direto=True))
        r = re.match(r"^replace\s+\S+.*=>\s+(\.{1,2}/\S*|/\S*)", line)
        if r:
            extras["fonte_fora_do_registro"].append(
                {"arquivo": arquivo, "linha": i, "nome": None, "origem": "replace para caminho local " + r.group(1)})
    return _dedup(out)


def parse_cargo_lock(root, path, extras):
    arquivo = rel(root, path)
    text = read_text(path)
    lines = _toml_lines(text)
    out = []
    for pkg in _toml(path).get("package") or []:
        source = pkg.get("source")
        if not source:
            continue  # membro do workspace
        if not source.startswith("registry+https://github.com/rust-lang/crates.io-index") \
                and not source.startswith("sparse+https://index.crates.io"):
            extras["fonte_fora_do_registro"].append({
                "arquivo": arquivo, "linha": lines.get(pkg.get("name", "").lower()),
                "nome": pkg.get("name"), "origem": sem_credencial(source.split("#")[0])})
        out.append(_pkg("crates.io", pkg["name"], pkg["version"], arquivo, lines.get(pkg["name"].lower())))
    return out


def parse_composer_lock(root, path, extras):
    arquivo = rel(root, path)
    text = read_text(path)
    data = json.loads(text)
    lines = {}
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r'^\s*"name":\s*"([^"]+)"', line)
        if m:
            lines.setdefault(m.group(1).lower(), i)
    out = []
    for section, dev in (("packages", False), ("packages-dev", True)):
        for pkg in data.get(section) or []:
            name = pkg.get("name")
            version = (pkg.get("version") or "").lstrip("v")
            if not name or not version or version.startswith("dev-"):
                continue
            origem = ((pkg.get("dist") or {}).get("url")) or ((pkg.get("source") or {}).get("url"))
            licenca = pkg.get("license")
            out.append(_pkg("Packagist", name, version, arquivo, lines.get(name.lower()), dev=dev,
                            origem=origem, licenca=", ".join(licenca) if isinstance(licenca, list) else licenca))
    return out


def parse_gemfile_lock(root, path, extras):
    arquivo = rel(root, path)
    out = []
    section = None
    direct = set()
    lines = read_text(path).splitlines()
    for raw in lines:
        if raw and not raw.startswith(" "):
            section = raw.strip()
        elif section == "DEPENDENCIES":
            m = re.match(r"^  ([A-Za-z0-9_.-]+)", raw)
            if m:
                direct.add(m.group(1))
    section = None
    for i, raw in enumerate(lines, 1):
        if raw and not raw.startswith(" "):
            section = raw.strip()
            continue
        if section in ("GIT", "PATH") and raw.strip().startswith("remote:"):
            extras["fonte_fora_do_registro"].append(
                {"arquivo": arquivo, "linha": i, "nome": None,
                 "origem": section + " " + sem_credencial(raw.split(":", 1)[1].strip())})
        m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", raw)
        if m and section == "GEM":
            version = re.split(r"-(?=(?:x86|x64|arm|aarch|java|universal|mingw|mswin))", m.group(2))[0]
            out.append(_pkg("RubyGems", m.group(1), version, arquivo, i, direto=m.group(1) in direct))
    return out


def parse_nuget_lock(root, path, extras):
    arquivo = rel(root, path)
    out = []
    for deps in (json.loads(read_text(path)).get("dependencies") or {}).values():
        for name, info in (deps or {}).items():
            if info.get("type") == "Project" or not info.get("resolved"):
                continue
            out.append(_pkg("NuGet", name, info["resolved"], arquivo, None, direto=info.get("type") == "Direct"))
    return _dedup(out)


def parse_gradle_lockfile(root, path, extras):
    arquivo = rel(root, path)
    out = []
    for i, line in enumerate(read_text(path).splitlines(), 1):
        m = re.match(r"^([^#:\s]+):([^:\s]+):([^=\s]+)=", line.strip())
        if m:
            out.append(_pkg("Maven", "%s:%s" % (m.group(1), m.group(2)), m.group(3), arquivo, i))
    return out


def _dedup(pkgs):
    seen = set()
    out = []
    for p in pkgs:
        key = (p["ecossistema"], p["nome"], p["versao"], p["arquivo"])
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


PARSERS = {
    "package-lock.json": lambda r, p, e: parse_package_lock(r, p),
    "npm-shrinkwrap.json": lambda r, p, e: parse_package_lock(r, p),
    "yarn.lock": lambda r, p, e: parse_yarn_lock(r, p),
    "pnpm-lock.yaml": lambda r, p, e: parse_pnpm_lock(r, p),
    "Pipfile.lock": parse_pipfile_lock,
    "poetry.lock": parse_poetry_or_uv,
    "uv.lock": parse_poetry_or_uv,
    "go.mod": parse_go_mod,
    "Cargo.lock": parse_cargo_lock,
    "composer.lock": parse_composer_lock,
    "Gemfile.lock": parse_gemfile_lock,
    "packages.lock.json": parse_nuget_lock,
    "gradle.lockfile": parse_gradle_lockfile,
}


# ---------------------------------------------------------------- manifestos npm e .npmrc

_NPM_OPEN = re.compile(r"^\s*(\*|x|latest|>=?\s*[\d.]+\s*|)\s*$", re.IGNORECASE)
_NPM_SOURCE = re.compile(r"^(git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:)|^[\w.-]+/[\w.-]+(#.*)?$")


def check_package_json(root, path, has_lock, extras):
    arquivo = rel(root, path)
    text = read_text(path)
    try:
        data = json.loads(text)
    except ValueError:
        return
    lines = text.splitlines()
    for section in ("dependencies", "optionalDependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            linha = next((i for i, l in enumerate(lines, 1) if re.search(r'"%s"\s*:' % re.escape(name), l)), None)
            if _NPM_SOURCE.match(spec):
                if not re.search(r"#[0-9a-f]{40}$", spec):
                    extras["fonte_fora_do_registro"].append({
                        "arquivo": arquivo, "linha": linha, "nome": name,
                        "origem": "git, URL ou caminho local sem commit fixado"})
            elif _NPM_OPEN.match(spec) or (">" in spec and "<" not in spec):
                extras["sem_pin"].append({"arquivo": arquivo, "linha": linha, "nome": name,
                                          "especificacao": spec, "motivo": "faixa aberta"})
            elif not has_lock and re.match(r"^[\^~]", spec):
                extras["sem_pin"].append({"arquivo": arquivo, "linha": linha, "nome": name,
                                          "especificacao": spec, "motivo": "faixa sem lockfile que a fixe"})


def check_npmrc(root, path, extras):
    """Registra só a URL de registro alternativo. Nunca lê nem devolve token."""
    arquivo = rel(root, path)
    for i, line in enumerate(read_text(path).splitlines(), 1):
        m = re.match(r"^\s*(@[\w.-]+:)?registry\s*=\s*(\S+)", line)
        if m and host_of(m.group(2)) not in PUBLIC_NPM_HOSTS:
            extras["fonte_fora_do_registro"].append({
                "arquivo": arquivo, "linha": i, "nome": (m.group(1) or "").rstrip(":") or None,
                "origem": "registro " + host_of(m.group(2))})


def check_yarnrc(root, path, extras):
    """Yarn Berry: npmRegistryServer global e npmScopes. Só host e nome do escopo; nunca o token
    (npmAuthToken) que o arquivo possa trazer."""
    arquivo = rel(root, path)
    in_scopes = False
    for i, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_scopes = line.startswith("npmScopes:")
            m = re.match(r'^npmRegistryServer:\s*"?([^"\s]+)"?', line)
            if m and host_of(m.group(1)) not in PUBLIC_NPM_HOSTS:
                extras["fonte_fora_do_registro"].append({
                    "arquivo": arquivo, "linha": i, "nome": None, "origem": "registro " + host_of(m.group(1))})
            continue
        s = re.match(r"^  ['\"]?@?([\w.-]+)['\"]?:\s*$", line)
        if in_scopes and s:
            extras["fonte_fora_do_registro"].append({
                "arquivo": arquivo, "linha": i, "nome": "@" + s.group(1), "origem": "escopo com registro próprio"})


def _has_lock_up(root, directory, candidates):
    current = os.path.abspath(directory)
    root = os.path.abspath(root)
    while True:
        if any(os.path.exists(os.path.join(current, c)) for c in candidates):
            return True
        if current == root or os.path.dirname(current) == current:
            return False
        current = os.path.dirname(current)


def _gerenciador_sem_versao_resolvida(root, path):
    """Para manifesto Python ou projeto .NET: o gerenciador, quando ele declara dependência e não
    há arquivo que fixe as versões; None quando não declara nada ou quando esse arquivo existe."""
    name = os.path.basename(path)
    directory = os.path.dirname(path)
    if name in PY_MANIFESTS:
        if _has_lock_up(root, directory, PY_LOCKS) or any(_REQ_FILE.match(n) for n in os.listdir(directory)):
            return None
        return "PyPI" if _PY_DEPS.search(read_text(path)) else None
    if name.endswith(DOTNET_PROJECTS) and not _has_lock_up(root, directory, LOCK_DO_NUGET):
        return "NuGet" if "<PackageReference" in read_text(path) else None
    return None


# ---------------------------------------------------------------- OSV

def http_json(url, body=None, timeout=60, retries=4):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"User-Agent": "nist-aegis/1.2", "Content-Type": "application/json"}
    delay = 2.0
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(delay)
                delay *= 2
                continue
            raise ScanError("OSV respondeu HTTP %d" % exc.code)
        except (OSError, http.client.HTTPException) as exc:  # inclui SSL e resposta cortada
            if attempt < retries:
                time.sleep(delay)
                delay *= 2
                continue
            raise ScanError("falha de rede ao consultar o OSV: %s" % type(exc).__name__)
        except ValueError:
            raise ScanError("o OSV devolveu uma resposta que não é JSON válido")
    raise ScanError("consulta ao OSV falhou após %d tentativas" % retries)


def osv_query(queries):
    """Devolve, para cada consulta, a lista de IDs de vulnerabilidade."""
    ids = [[] for _ in queries]
    for start in range(0, len(queries), BATCH_SIZE):
        chunk = queries[start:start + BATCH_SIZE]
        payload = http_json(OSV_BATCH, {"queries": chunk}) or {}
        for offset, result in enumerate(payload.get("results") or []):
            index = start + offset
            ids[index].extend(v["id"] for v in result.get("vulns") or [] if v.get("id"))
            token = result.get("next_page_token")
            while token:
                extra = http_json(OSV_BATCH, {"queries": [dict(chunk[offset], page_token=token)]}) or {}
                page = (extra.get("results") or [{}])[0]
                ids[index].extend(v["id"] for v in page.get("vulns") or [] if v.get("id"))
                token = page.get("next_page_token")
    return ids


def osv_details(vuln_ids):
    """Devolve (detalhes por ID, erros). Falha num ID não derruba os outros."""
    details = {}
    erros = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=DETAIL_WORKERS) as pool:
        futures = {pool.submit(http_json, OSV_VULN % urllib.parse.quote(v)): v for v in vuln_ids}
        for future in concurrent.futures.as_completed(futures):
            vid = futures[future]
            try:
                details[vid] = future.result()
            except ScanError as exc:
                erros.append("%s: detalhe não obtido (%s)" % (vid, exc))
    return details, erros


# ---------------------------------------------------------------- CVSS 3.x

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(value):
    inteiro = int(round(value * 100000))
    if inteiro % 10000 == 0:
        return inteiro / 100000.0
    return (math.floor(inteiro / 10000) + 1) / 10.0


def cvss3_score(vector):
    """Nota base CVSS 3.0/3.1 a partir do vetor; None se o vetor não for 3.x válido."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        exploitability = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    base = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return _roundup(min(base, 10))


def severity_name(score):
    if score is None:
        return None
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


# ---------------------------------------------------------------- enriquecimento pela base local

class NvdLocal:
    def __init__(self, path):
        self.conn = None
        self.info = None
        if not path:
            return
        try:
            self.conn = nc.connect(path, create=False, readonly=True)
        except (FileNotFoundError, sqlite3.Error):
            self.info = {"caminho": nc.db_path(path), "estado": "ausente"}
            return
        cols = nc.table_columns(self.conn, "cves")
        self.kev_col = "kev_added" if "kev_added" in cols else "json_extract(raw, '$.cisaExploitAdd')"
        self.source_col = "cvss_source" if "cvss_source" in cols else "NULL"
        self.info = {
            "caminho": nc.db_path(path),
            "estado": "disponível",
            "last_sync": nc.meta_get(self.conn, "last_sync"),
            "completa": nc.meta_get(self.conn, "complete") == "1",
            "versao_dados": int(nc.meta_get(self.conn, "data_version", "1") or 1),
        }

    def lookup(self, cve_id):
        if not self.conn:
            return None
        try:
            row = self.conn.execute(
                "SELECT base_score, base_severity, cvss_version, vector_string, cwes, severity_rank,"
                " vuln_status, %s AS fonte, %s AS kev FROM cves WHERE cve_id = ?"
                % (self.source_col, self.kev_col), (cve_id,)).fetchone()
        except sqlite3.Error:
            return None
        return dict(row) if row else None


# ---------------------------------------------------------------- montagem do resultado

def _fixed_versions(vuln, eco, name):
    fixed = []
    last = []
    alvo = pep503(name) if eco == "PyPI" else name.lower()
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        nome = pep503(pkg.get("name", "")) if eco == "PyPI" else (pkg.get("name") or "").lower()
        if pkg.get("ecosystem") != eco or nome != alvo:
            continue
        for rng in aff.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed") and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
                if event.get("last_affected") and event["last_affected"] not in last:
                    last.append(event["last_affected"])
    return fixed, last


def summarize_vuln(vuln, eco, name, nvd):
    ident = vuln.get("id")
    aliases = [a for a in vuln.get("aliases") or [] if a != ident]
    todos = [ident] + aliases
    cves = sorted({a for a in todos if a.startswith("CVE-")})
    db_spec = vuln.get("database_specific") or {}
    vector3 = next((s.get("score") for s in vuln.get("severity") or [] if s.get("type") == "CVSS_V3"), None)
    vector4 = next((s.get("score") for s in vuln.get("severity") or [] if s.get("type") == "CVSS_V4"), None)

    severidade = None
    for cve in cves:
        info = nvd.lookup(cve)
        if info and info.get("base_score") is not None:
            fonte = "NVD local" + (" (%s)" % info["fonte"] if info.get("fonte") else "")
            severidade = {"fonte": fonte, "cve": cve,
                          "versao_cvss": info["cvss_version"], "nota": info["base_score"],
                          "nivel": info["base_severity"], "vetor": info["vector_string"]}
            break
    if severidade is None and vector3:
        nota = cvss3_score(vector3)
        severidade = {"fonte": "OSV (CVSS 3.x calculado do vetor)", "versao_cvss": vector3.split("/")[0][5:],
                      "nota": nota, "nivel": severity_name(nota), "vetor": vector3}
    if severidade is None and (db_spec.get("severity") or vector4):
        nivel = (db_spec.get("severity") or "").upper().replace("MODERATE", "MEDIUM") or None
        severidade = {"fonte": "OSV (%s)" % ("nível do GHSA" if nivel else "só vetor CVSS 4.0"),
                      "versao_cvss": "4.0" if vector4 else None, "nota": None, "nivel": nivel, "vetor": vector4}

    kev = None
    cwe = list(db_spec.get("cwe_ids") or [])
    for cve in cves:
        info = nvd.lookup(cve)
        if info:
            kev = kev or info.get("kev")
            for c in (info.get("cwes") or "").split(","):
                if c and c not in cwe:
                    cwe.append(c)
    fixed, last = _fixed_versions(vuln, eco, name)
    return {
        "id": ident,
        "aliases": aliases,
        "cve": cves,
        "resumo": (vuln.get("summary") or (vuln.get("details") or "")[:200]).strip(),
        "severidade": severidade,
        "cwe": cwe,
        "kev": kev,
        "corrigido_em": fixed,
        "ultima_afetada": last,
        "malicioso": ident.startswith("MAL-"),
        "referencia": "https://osv.dev/vulnerability/%s" % ident,
    }


_VERSAO_NAO_NUMERICA = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]*:|/|\.{1,2}/|~)")
_NOME_ESTRANHO = re.compile(r"[\s\"'<>\\`]|://")


def _nome_normalizado(nome):
    return pep503(nome or "")


def go_private_patterns(environ=None):
    """GOPRIVATE, GONOPROXY e GONOSUMDB do ambiente de quem audita: o próprio Go não manda esses
    módulos ao proxy público, e a consulta ao OSV também não deve mandar."""
    environ = os.environ if environ is None else environ
    pats = []
    for var in ("GOPRIVATE", "GONOPROXY", "GONOSUMDB"):
        pats += [p.strip() for p in environ.get(var, "").split(",") if p.strip()]
    return pats


def go_is_private(module, patterns):
    parts = module.split("/")
    for pattern in patterns:
        n = pattern.count("/") + 1
        if len(parts) >= n and fnmatch.fnmatchcase("/".join(parts[:n]), pattern):
            return True
    return False


def private_context(extras, never_send=(), environ=None):
    """Tudo o que o projeto declara como fonte privada vira regra de não envio."""
    nomes, escopos = set(), set()
    for item in extras.get("fonte_fora_do_registro") or []:
        nome = item.get("nome")
        if not isinstance(nome, str) or not nome:
            continue
        if nome.startswith("@") and "/" not in nome:
            escopos.add(nome.lower())
        else:
            nomes.add(_nome_normalizado(nome))
    return {"never_send": list(never_send), "nomes": nomes, "escopos_npm": escopos,
            "go": go_private_patterns(environ)}


def private_reason(pkg, ctx):
    """Motivo para o pacote NÃO ir ao OSV, ou None. Na dúvida, não envia."""
    nome, versao, eco = pkg.get("nome"), pkg.get("versao"), pkg.get("ecossistema")
    if not isinstance(nome, str) or not isinstance(versao, str) or not nome or not versao:
        return "nome ou versão ausente ou fora do formato"
    if len(nome) > 214 or _NOME_ESTRANHO.search(nome):
        return "nome fora do formato de pacote"
    if len(versao) > 128 or _VERSAO_NAO_NUMERICA.match(versao) or _NOME_ESTRANHO.search(versao):
        return "versão não é número de versão (URL, caminho ou protocolo)"
    for pattern in ctx["never_send"]:
        if pattern.search(nome):
            return "nome casa --nao-enviar"
    if _nome_normalizado(nome) in ctx["nomes"]:
        return "declarado com fonte fora do registro público"
    if eco == "npm" and nome.startswith("@") and nome.split("/", 1)[0].lower() in ctx["escopos_npm"]:
        return "escopo npm com registro privado (%s)" % nome.split("/", 1)[0]
    if eco == "Go" and go_is_private(nome, ctx["go"]):
        return "módulo privado pelo GOPRIVATE/GONOPROXY/GONOSUMDB"
    origem = pkg.get("origem") or ""
    if eco == "npm" and origem.startswith("http") and host_of(origem) not in PUBLIC_NPM_HOSTS:
        return "resolvido fora do registro público (%s)" % host_of(origem)
    if eco == "npm" and origem and not origem.startswith("http"):
        return "origem não é o registro público"
    return None


def _selecionar(pacotes, extras, never_send, max_pacotes, consulta):
    """Aplica o filtro de privado e o teto; devolve {(eco, nome, versão): [pacotes]}. O filtro
    vale também no modo local: pacote privado com o mesmo nome de um público casaria o aviso
    do público e viraria falso positivo."""
    unicos = {}
    ctx = private_context(extras, never_send)
    for pkg in pacotes:
        motivo = private_reason(pkg, ctx)
        if motivo:
            consulta["nao_enviados"].append({"nome": pkg["nome"], "ecossistema": pkg["ecossistema"], "motivo": motivo})
            continue
        unicos.setdefault((pkg["ecossistema"], pkg["nome"], pkg["versao"]), []).append(pkg)
    if len(unicos) > max_pacotes:
        consulta["status"] = "parcial"
        consulta["erros"].append("inventário com %d pacotes; consultados só os primeiros %d (--max-pacotes)"
                                 % (len(unicos), max_pacotes))
        unicos = dict(list(unicos.items())[:max_pacotes])
    return unicos


def consultar_local(unicos, osv_db, nvd, consulta, limites):
    """Consulta na base OSV local, sem rede. Devolve (vulneraveis, estado da base)."""
    vulneraveis = []
    try:
        base = osv_local.BaseOsvLocal(osv_db)
    except (FileNotFoundError, sqlite3.Error) as exc:
        consulta["status"] = "indisponivel"
        consulta["erros"].append("%s. Para criar: python download_osv.py" % exc)
        return vulneraveis, {"caminho": bases.resolve_osv(osv_db), "estado": "ausente", "ecossistemas": {}}
    estado = {"caminho": base.path, "estado": "erro", "ecossistemas": {}}
    try:
        estado = base.estado()
        faltando = set()
        velhos = set()
        for chave, pkgs in unicos.items():
            eco, nome, versao = chave
            info_eco = estado["ecossistemas"].get(eco)
            if not info_eco:
                faltando.add(eco)
                consulta["nao_avaliados"].append({"nome": nome, "ecossistema": eco, "versao": versao,
                                                  "motivo": "ecossistema não está na base local"})
                continue
            if (info_eco.get("idade_dias") or 0) > IDADE_MAXIMA_DIAS:
                velhos.add(eco)
            registros, indeterminados = base.consultar(eco, nome, versao)
            consulta["pacotes_consultados"] += 1
            if indeterminados:
                consulta["nao_avaliados"].append({"nome": nome, "ecossistema": eco, "versao": versao,
                                                  "ids": indeterminados,
                                                  "motivo": "versão ou faixa num formato que o comparador não reconhece"})
            vulns = [summarize_vuln(r, eco, nome, nvd) for r in registros if not r.get("withdrawn")]
            if vulns:
                for pkg in pkgs:
                    vulneraveis.append(dict(pkg, vulnerabilidades=vulns))
    except sqlite3.Error as exc:
        consulta["status"] = "falhou"
        consulta["erros"].append("erro na base OSV local: %s" % exc)
        return vulneraveis, estado
    finally:
        base.close()
    if faltando:
        limites.append("Ecossistema(s) fora da base OSV local, não avaliado(s): %s. Para baixar: "
                       "python download_osv.py --ecossistemas %s" % (", ".join(sorted(faltando)), ",".join(sorted(faltando))))
    if velhos:
        limites.append("Base OSV local com mais de %d dias em %s: aviso publicado depois disso não aparece. "
                       "Para atualizar: python download_osv.py --update" % (IDADE_MAXIMA_DIAS, ", ".join(sorted(velhos))))
    return vulneraveis, estado


def _fechar_status(consulta, lacunas, achou_arquivo):
    """O único ponto que decide entre `ok`, `parcial`, `nada_avaliado` e `nada_encontrado`. `ok`
    só quando todo arquivo de dependência foi lido e todo pacote consultado foi avaliado. Consulta
    que rodou mas deixou pacote de fora é `parcial`; a que não avaliou pacote nenhum, embora haja
    o que avaliar, é `nada_avaliado`. Quando nenhum arquivo de dependência foi reconhecido é
    `nada_encontrado`: o script não sabe distinguir projeto sem dependência de projeto que as
    declara num formato que ele desconhece, e `ok` ali passaria por "nenhuma vulnerabilidade".
    `falhou`, `desligada` e `indisponivel` não mudam. Pacote privado, que não é enviado de
    propósito, fica em `nao_enviados` e não muda o status."""
    consulta["lacunas"] = lacunas
    if consulta["status"] not in ("ok", "parcial"):
        return
    if lacunas or consulta["nao_avaliados"]:
        consulta["status"] = "parcial" if consulta["pacotes_consultados"] else "nada_avaliado"
    elif not achou_arquivo:
        consulta["status"] = "nada_encontrado"


def _descartar_saida_antiga(saida):
    """Apaga o resultado de uma execução anterior antes de começar: se esta falhar, não sobra um
    JSON velho no caminho que os agentes vão ler."""
    try:
        os.remove(saida)
    except FileNotFoundError:
        pass


def scan(root, db=None, offline=False, extra_excluded=(), never_send=(), max_pacotes=20000, osv_db=None):
    if not os.path.isdir(root):
        raise ScanError("raiz não encontrada: %s" % root)
    extras = {"sem_pin": [], "fonte_fora_do_registro": []}
    arquivos = []
    nao_suportados = []
    erros = []
    lacunas = []  # arquivo de dependência cujos pacotes não chegaram à consulta, com o motivo
    pacotes = []
    lock_names = set(LOCKFILES) | {"package-lock.json"}

    def sem_lockfile(arquivo, gerenciador):
        arquivos.append({"arquivo": arquivo, "tipo": "manifesto", "gerenciador": gerenciador, "lockfile": "ausente"})
        lacunas.append("%s: sem lockfile, as dependências declaradas não têm versão resolvida e não foram avaliadas"
                       % arquivo)

    for path in discover(root, extra_excluded):
        name = os.path.basename(path)
        arquivo = rel(root, path)
        if name in UNSUPPORTED:
            locks = UNSUPPORTED_SEM_LOCK.get(name)
            if locks and _has_lock_up(root, os.path.dirname(path), locks):
                continue
            nao_suportados.append({"arquivo": arquivo, "motivo": UNSUPPORTED[name]})
            lacunas.append("%s: %s" % (arquivo, UNSUPPORTED[name]))
            continue
        de_requisitos = bool(_REQ_FILE.match(name))
        parser = parse_requirements if de_requisitos else PARSERS.get(name)
        # O repositório não é confiável: um lockfile malformado ou hostil (tipo inesperado,
        # aninhamento que estoura a recursão) vira erro registrado, nunca derruba o scan.
        try:
            if name == ".npmrc":
                check_npmrc(root, path, extras)
                continue
            if name == ".yarnrc.yml":
                check_yarnrc(root, path, extras)
                continue
            if name in MANIFESTS:
                eco, locks = MANIFESTS[name]
                has_lock = _has_lock_up(root, os.path.dirname(path), locks)
                if name == "package.json":
                    check_package_json(root, path, has_lock, extras)
                if not has_lock:
                    sem_lockfile(arquivo, eco)
                continue
            if parser is None:
                gerenciador = _gerenciador_sem_versao_resolvida(root, path)
                if gerenciador:
                    sem_lockfile(arquivo, gerenciador)
                continue
            found = parser(root, path, extras)
            if not isinstance(found, list) or not all(
                    isinstance(p.get("nome"), str) and isinstance(p.get("versao"), str) for p in found):
                raise ScanError("estrutura inesperada: nome ou versão que não é texto")
        except Exception as exc:  # noqa: BLE001 — de propósito, ver acima
            detalhe = str(exc)[:200] if isinstance(exc, (ScanError, ValueError)) else ""
            erro = "%s: não foi possível ler (%s%s)" % (arquivo, type(exc).__name__, ": " + detalhe if detalhe else "")
            erros.append(erro)
            lacunas.append(erro)
            continue
        pacotes.extend(found)
        arquivos.append({"arquivo": arquivo, "tipo": "lockfile" if name in lock_names else "requisitos",
                         "gerenciador": LOCKFILES.get(name, "PyPI"), "pacotes": len(found)})
        if name == "pnpm-lock.yaml":
            erros.append("%s: leitura simplificada das chaves de pacote, sem dependência direta nem cadeia" % arquivo)
        if de_requisitos:
            soltos = sum(1 for e in extras["sem_pin"] if e["arquivo"] == arquivo)
            if soltos:
                lacunas.append("%s: %d pacote(s) sem versão exata (==) não avaliado(s), listados em `sem_pin`"
                               % (arquivo, soltos))

    pacotes = _dedup(pacotes)
    nvd = NvdLocal(db)
    consulta = {"fonte": "api.osv.dev", "modo": "online", "status": "ok", "pacotes_enviados": 0,
                "pacotes_consultados": 0, "nao_enviados": [], "nao_avaliados": [], "erros": []}
    vulneraveis = []
    base_osv = None
    limites = [
        "Inventário só dos lockfiles e manifestos listados em `arquivos`; dependência instalada fora deles não aparece.",
        "A consulta casa nome e versão exata; alcançabilidade do código vulnerável não é avaliada aqui.",
    ]
    if osv_db:
        consulta.update(fonte="base OSV local (sem rede): nada saiu da máquina", modo="local")
        unicos = _selecionar(pacotes, extras, never_send, max_pacotes, consulta)
        vulneraveis, base_osv = consultar_local(unicos, osv_db, nvd, consulta, limites)
    elif offline:
        consulta.update(fonte="desligada (--offline): nada saiu da máquina", modo="desligada", status="desligada")
    else:
        unicos = _selecionar(pacotes, extras, never_send, max_pacotes, consulta)
        chaves = list(unicos)
        queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for (e, n, v) in chaves]
        try:
            ids = osv_query(queries) if queries else []
            consulta["pacotes_enviados"] = consulta["pacotes_consultados"] = len(queries)
            todos_ids = sorted({i for lista in ids for i in lista})
            detalhes, erros_detalhe = osv_details(todos_ids) if todos_ids else ({}, [])
            if erros_detalhe:
                consulta["status"] = "parcial"
                consulta["erros"].extend(erros_detalhe)
        except ScanError as exc:
            consulta["status"] = "falhou"
            consulta["erros"].append(str(exc))
            ids, detalhes = [], {}
        for chave, lista_ids in zip(chaves, ids):
            eco, nome, _ = chave
            vulns = []
            for vid in lista_ids:
                vuln = detalhes.get(vid)
                if not vuln or vuln.get("withdrawn"):
                    continue
                vulns.append(summarize_vuln(vuln, eco, nome, nvd))
            if vulns:
                for pkg in unicos[chave]:
                    vulneraveis.append(dict(pkg, vulnerabilidades=vulns))

    por_eco = {}
    for pkg in pacotes:
        por_eco[pkg["ecossistema"]] = por_eco.get(pkg["ecossistema"], 0) + 1
    _fechar_status(consulta, lacunas, achou_arquivo=bool(arquivos))
    if lacunas:
        limites.append("Há arquivo de dependência cujos pacotes não foram avaliados: ver `consulta.lacunas`.")
    if consulta["status"] == "nada_encontrado":
        limites.append("Nenhum arquivo de dependência reconhecido: ou o projeto não declara dependência, ou as "
                       "declara num formato que este script não conhece. Nada foi consultado.")
    return {
        "ferramenta": "sca_scan",
        "versao": 1,
        "gerado_em": now_iso(),
        "raiz": os.path.abspath(root),
        "consulta": consulta,
        "base_osv": base_osv,
        "base_nvd": nvd.info,
        "arquivos": arquivos,
        "nao_suportados": nao_suportados,
        "inventario": {"total": len(pacotes), "por_ecossistema": por_eco},
        "vulneraveis": vulneraveis,
        "maliciosos": [p for p in vulneraveis if any(v["malicioso"] for v in p["vulnerabilidades"])],
        "sem_lockfile": [a for a in arquivos if a.get("lockfile") == "ausente"],
        "sem_pin": extras["sem_pin"],
        "fonte_fora_do_registro": extras["fonte_fora_do_registro"],
        "erros": erros,
        "limites": limites,
    }


def build_parser():
    parser = argparse.ArgumentParser(description="Inventário de dependências e consulta de vulnerabilidades.")
    parser.add_argument("--raiz", required=True, help="raiz do projeto auditado")
    parser.add_argument("--saida", required=True, help="arquivo JSON de saída")
    parser.add_argument("--db", help="base local da NVD para completar nota, CWE e KEV (padrão: %s, "
                                     "ou ~/.nvd/nvd.sqlite de versões anteriores, quando existir)" % bases.nvd_default())
    parser.add_argument("--osv-local", nargs="?", const=bases.osv_default(), metavar="CAMINHO",
                        help="consulta a base OSV local em vez da API: nada sai da máquina "
                             "(padrão: %s)" % bases.osv_default())
    parser.add_argument("--offline", action="store_true", help="sem rede; sem --osv-local, só o inventário")
    parser.add_argument("--excluir", action="append", default=[], help="diretório a excluir (repetível)")
    parser.add_argument("--nao-enviar", action="append", default=[],
                        help="expressão regular de nome de pacote que nunca vai ao OSV (repetível)")
    parser.add_argument("--max-pacotes", type=nc.positive_int(200000), default=20000,
                        help="teto de pacotes únicos consultados")
    return parser


def main(argv=None):
    nc.configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        never_send = [re.compile(p) for p in args.nao_enviar]
    except re.error as exc:
        parser.error("--nao-enviar inválido: %s" % exc)
    db = args.db
    if db is None and os.path.exists(bases.resolve_nvd()):
        db = bases.resolve_nvd()
    saida = os.path.abspath(args.saida)
    try:
        _descartar_saida_antiga(saida)
        resultado = scan(args.raiz, db=db, offline=args.offline, extra_excluded=args.excluir,
                         never_send=never_send, max_pacotes=args.max_pacotes, osv_db=args.osv_local)
        os.makedirs(os.path.dirname(saida), exist_ok=True)
        with open(saida, "w", encoding="utf-8") as fh:
            json.dump(resultado, fh, ensure_ascii=False, indent=2)
    except (ScanError, OSError) as exc:
        print("ERRO: %s" % exc, file=sys.stderr)
        return nc.EXIT_ERROR
    cves = {c for p in resultado["vulneraveis"] for v in p["vulnerabilidades"] for c in v["cve"]}
    consulta = resultado["consulta"]
    print("sca_scan: %d pacote(s) em %d arquivo(s); %d vulnerável(is), %d CVE(s), %d malicioso(s); "
          "consulta: %s (%s); %d arquivo(s) de dependência com pacote não avaliado; resultado em %s" % (
              resultado["inventario"]["total"], len(resultado["arquivos"]),
              len(resultado["vulneraveis"]), len(cves), len(resultado["maliciosos"]),
              consulta["status"], consulta["modo"], len(consulta["lacunas"]), saida))
    return nc.EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
