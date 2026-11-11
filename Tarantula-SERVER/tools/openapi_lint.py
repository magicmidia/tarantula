#!/usr/bin/env python3
"""Lint do contrato administrativo do SERVER (roadmap 01R-T12).

Verifica protocol/admin.openapi.yaml contra as regras de REGRAS, abaixo. As regras saem do
próprio documento (texto de components.responses.Problem e descrições das operações) e da
base aprovada em DEC-064 (cursor, ETag/If-Match, Idempotency-Key, RFC 9457, versão principal
explícita) e de docs/arquitetura/CONTRATO-OND-01.md. Quando a abrangência ainda não foi
decidida, a regra é MÉDIA e a mensagem diz isso. O lint não corrige nada.

Uso (Windows, de qualquer pasta):
    python -X utf8 tools/openapi_lint.py               # protocol/admin.openapi.yaml
    python -X utf8 tools/openapi_lint.py CAMINHO.yaml  # outro arquivo
    python -X utf8 tools/openapi_lint.py --regras      # lista as regras
    python -X utf8 tools/openapi_lint.py --autoteste   # fixtures internas: prova que as regras disparam

Códigos de saída: 0 sem violações; 1 com violações (ALTA, MÉDIA ou BAIXA); 2 documento
inválido ou fora do subconjunto YAML suportado (nenhuma regra foi avaliada).

Severidades: ALTA = contradiz regra normativa do próprio contrato ou de DEC-064;
MÉDIA = lacuna onde a base de DEC-064 vale mas a abrangência por operação está TBD;
BAIXA = convenção de nome.

Limites: só biblioteca padrão (sem PyYAML). O leitor cobre o subconjunto usado pelo contrato:
mapas e listas em bloco, fluxos {} e [] numa linha, escalares plain, '…' e "…" e blocos > e |.
Âncoras, tags, fluxo multilinha, escalar plain multilinha, tabulação e chave duplicada saem com
código 2. Não valida JSON Schema, exemplos nem a semântica das respostas.
"""

import re
import sys
from pathlib import Path

# id: (severidade, regra). Mantida no início do arquivo por pedido do roadmap.
REGRAS = {
    "OAS-01": ("ALTA", "openapi 3.1.x; servers[0].url = /api/v1; nenhum caminho repete /api/v1; info.version com versão principal 1 (DEC-064: versão principal explícita)."),
    "YAML-01": ("ALTA", "o texto é lido com o significado do YAML padrão: em fluxo {...}, vírgula não citada dentro de um valor encerra o valor e cria chaves espúrias (o texto da descrição se perde), e ': ' (ou ':' no fim) num escalar não citado é um erro de sintaxe para um parser estrito (PyYAML). Citar o valor."),
    "ERR-01": ("ALTA", "toda resposta 4xx/5xx referencia components.responses.Problem; Problem usa application/problem+json e exige type, title, status, detail e code (RFC 9457, DEC-064)."),
    "SEC-01": ("ALTA", "operação sem security explícito é pública; a única pública é POST /auth/login (default global vazio), e GET /terminal/ws, o WebSocket do terminal, que se autentica por ticket no primeiro quadro (05-T7)."),
    "SEC-02": ("ALTA", "operação autenticada declara 401."),
    "SEC-03": ("ALTA", "operação autenticada declara 403 (password_change_required), exceto GET /auth/me, POST /auth/logout, POST /auth/password e GET/PATCH /organizations/{organizationId}/password-check (lista do texto de components.responses.Problem)."),
    "ERR-02": ("ALTA", "operação com corpo, parâmetro de consulta ou de caminho declara 400 (texto de components.responses.Problem)."),
    "ERR-03": ("ALTA", "operação com corpo declara 413 (texto de components.responses.Problem)."),
    "ID-01": ("ALTA", "operationId presente e único no documento."),
    "ID-02": ("BAIXA", "operationId em lowerCamelCase."),
    "PAR-01": ("ALTA", "todo {parâmetro} do caminho é declarado com in: path (no caminho ou na operação)."),
    "REF-01": ("ALTA", "todo $ref resolve dentro do documento; todo esquema de segurança citado existe em components.securitySchemes."),
    "RES-01": ("MÉDIA", "operação tem ao menos uma resposta 2xx."),
    "RES-02": ("MÉDIA", "resposta 200/201 declara corpo com schema application/json (ou text/csv, a exportação de ativos; 204 não tem corpo)."),
    "IDEM-01": ("MÉDIA", "mutação autenticada (POST/PUT/PATCH/DELETE) declara Idempotency-Key obrigatório. DEC-064 aprova a repetição protegida; a abrangência por operação é TBD (CONTRATO-OND-01). Isenção: x-read-only: true ou x-idempotent-by-nature com o motivo em texto não vazio."),
    "CONC-01": ("ALTA", "mutação de recurso com revisão (resposta 200/201 com campo revision, ou ETag no caminho) declara If-Match obrigatório (DEC-064: concorrência otimista)."),
    "CONC-02": ("MÉDIA", "operação com If-Match declara 412 e 428."),
    "CONC-03": ("MÉDIA", "operação com If-Match tem revisão legível no caminho: ETag em alguma resposta do caminho ou campo revision num schema de resposta."),
    "PAG-01": ("MÉDIA", "listagem (operationId list*) declara os parâmetros cursor e limit (DEC-064: paginação por cursor). Isenção: x-bounded-list com o limite e o motivo em texto não vazio (PAG-01 e PAG-02)."),
    "PAG-02": ("MÉDIA", "resposta 200 de listagem tem schema com data e next_cursor (envelope de página)."),
    "SVC-01": ("ALTA", "toda operação declara x-service-access com um dos valores role (um token de serviço a alcança e o papel, o escopo e o dono decidem), denied (fechada a token) ou self (só token); operação nova sem a classificação deixaria a camada que fecha rotas a tokens sem saber o que fazer (06-T2)."),
}
SERVICE_ACCESS = ("role", "denied", "self")

METODOS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTACOES = ("post", "put", "patch", "delete")
LOGIN = ("post", "/auth/login")
# 05-T7: the WebSocket of the terminal. It is not REST: no bearer (the ticket of the first frame is the only credential),
# and the success of the handshake is `101`, not a 2xx. It is the only one, and still declares `x-service-access`.
UPGRADE = ("get", "/terminal/ws")
EXENTAS_DO_GATE = {
    ("get", "/auth/me"),
    ("post", "/auth/logout"),
    ("post", "/auth/password"),
    ("get", "/organizations/{organizationId}/password-check"),
    ("patch", "/organizations/{organizationId}/password-check"),
}
PADRAO = Path(__file__).resolve().parent.parent / "protocol" / "admin.openapi.yaml"


# --- leitor do subconjunto YAML ---------------------------------------------------------


class ErroYAML(Exception):
    pass


# (linha, trecho, tipo) de entradas de fluxo que o YAML padrão leria de outra forma: `sem_dois_pontos` (vírgula não citada) ou
# `dois_pontos` (': ' dentro de escalar não citado). Viram o achado YAML-01 em verificar().
AVISOS = []


class Mapa(dict):
    """Mapa que guarda a linha onde começa, para apontar a operação no relatório."""

    linha = 0


def _converter(texto):
    if texto in ("", "~", "null"):
        return None
    if texto == "true":
        return True
    if texto == "false":
        return False
    if re.fullmatch(r"-?\d+", texto):
        return int(texto)
    return texto


def _aspas(s, p, n):
    """Lê '…' ou "…" a partir de s[p]. Devolve (texto, posição após a aspa de fechamento)."""
    q = s[p]
    out = []
    i = p + 1
    while i < len(s):
        c = s[i]
        if q == "'" and c == "'":
            if s[i + 1 : i + 2] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), i + 1
        if q == '"' and c == "\\" and i + 1 < len(s):
            escapes = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/"}
            out.append(escapes.get(s[i + 1], "\\" + s[i + 1]))
            i += 2
            continue
        if q == '"' and c == '"':
            return "".join(out), i + 1
        out.append(c)
        i += 1
    raise ErroYAML(f"linha {n}: aspas não fechadas")


def _pular(s, p):
    while p < len(s) and s[p] in " \t":
        p += 1
    return p


def _chave_fluxo(s, p, n):
    if s[p : p + 1] in ("'", '"'):
        return _aspas(s, p, n)
    q = p
    while q < len(s) and s[q] not in ":,}]":
        q += 1
    return s[p:q].strip(), q


def _valor_fluxo(s, p, n):
    if s[p : p + 1] in ("{", "["):
        return _fluxo(s, p, n)
    if s[p : p + 1] in ("'", '"'):
        return _aspas(s, p, n)
    q = p
    while q < len(s) and s[q] not in ",}]":
        q += 1
    if q >= len(s):
        raise ErroYAML(f"linha {n}: fluxo não fechado na mesma linha (multilinha não suportado)")
    texto = s[p:q].strip()
    if ": " in texto or texto.endswith(":"):
        AVISOS.append((n, texto, "dois_pontos"))
    return _converter(texto), q


def _fluxo(s, p, n):
    """s[p] é '{' ou '['. Devolve (valor, posição após o fechamento)."""
    mapa = s[p] == "{"
    fecha = "}" if mapa else "]"
    valor = Mapa() if mapa else []
    p = _pular(s, p + 1)
    if s[p : p + 1] == fecha:
        return valor, p + 1
    while True:
        p = _pular(s, p)
        if mapa:
            chave, p = _chave_fluxo(s, p, n)
            p = _pular(s, p)
            if chave in valor:
                raise ErroYAML(f"linha {n}: chave duplicada '{chave}' em fluxo")
            if s[p : p + 1] in (",", fecha):
                # Entrada sem ':' (típico de vírgula não citada num valor): o YAML padrão a lê como chave nula.
                valor[chave] = None
                AVISOS.append((n, chave, "sem_dois_pontos"))
            else:
                if s[p : p + 1] != ":":
                    raise ErroYAML(f"linha {n}: esperado ':' dentro de {{...}}")
                p = _pular(s, p + 1)
                item, p = _valor_fluxo(s, p, n)
                valor[chave] = item
        else:
            item, p = _valor_fluxo(s, p, n)
            valor.append(item)
        p = _pular(s, p)
        if p >= len(s):
            raise ErroYAML(f"linha {n}: fluxo não fechado na mesma linha (multilinha não suportado)")
        if s[p] == ",":
            p = _pular(s, p + 1)
            if s[p : p + 1] == fecha:
                return valor, p + 1
            continue
        if s[p] == fecha:
            return valor, p + 1
        raise ErroYAML(f"linha {n}: caractere {s[p]!r} inesperado em fluxo")


def _escalar(texto, n):
    t = texto.strip()
    if t[:1] in ("{", "["):
        valor, pos = _fluxo(t, 0, n)
        if t[pos:].strip():
            raise ErroYAML(f"linha {n}: conteúdo após o fluxo")
        return valor
    if t[:1] in ("'", '"'):
        valor, pos = _aspas(t, 0, n)
        if t[pos:].strip():
            raise ErroYAML(f"linha {n}: conteúdo após a string")
        return valor
    if t[:1] in ("&", "*", "!", "%", "@", "`", "?"):
        raise ErroYAML(f"linha {n}: âncora, alias, tag ou chave complexa não suportados")
    if ": " in t:
        raise ErroYAML(f"linha {n}: ': ' dentro de escalar plain (provável escalar multilinha)")
    return _converter(t)


def _separar(texto):
    """'chave: resto' → (chave, resto). None quando a linha não é um par de bloco."""
    if texto[:1] in ("'", '"'):
        chave, pos = _aspas(texto, 0, 0)
        if texto[pos : pos + 1] != ":":
            return None
        return chave, texto[pos + 1 :].strip()
    if texto[:1] in ("{", "["):
        return None
    for i, c in enumerate(texto):
        if c == ":" and (i + 1 == len(texto) or texto[i + 1] == " "):
            return texto[:i].strip(), texto[i + 1 :].strip()
    return None


def _sem_comentario(linha):
    aspas = None
    for i, c in enumerate(linha):
        if aspas:
            if c == aspas:
                aspas = None
        elif c in "'\"" and (i == 0 or linha[i - 1] in " [{,:"):
            aspas = c
        elif c == "#" and (i == 0 or linha[i - 1] in " \t"):
            return linha[:i]
    return linha


class _Documento:
    def __init__(self, texto):
        if "\t" in texto:
            raise ErroYAML("tabulação não suportada")
        self.brutas = texto.splitlines()
        # [número da linha, indentação, conteúdo sem comentário]
        self.linhas = []
        for num, bruta in enumerate(self.brutas, 1):
            s = _sem_comentario(bruta)
            if s.strip():
                self.linhas.append([num, len(s) - len(s.lstrip(" ")), s.strip()])
        self.k = 0

    def raiz(self):
        if not self.linhas:
            raise ErroYAML("documento vazio")
        valor = self.bloco(self.linhas[0][1])
        if self.k != len(self.linhas):
            raise ErroYAML(f"linha {self.linhas[self.k][0]}: conteúdo fora da estrutura")
        return valor

    def _proxima(self):
        return self.linhas[self.k] if self.k < len(self.linhas) else None

    def bloco(self, indent):
        atual = self._proxima()
        if atual is None or atual[1] < indent:
            return None
        s = atual[2]
        if s == "-" or s.startswith("- "):
            return self.sequencia(atual[1])
        return self.mapa(atual[1])

    def mapa(self, indent):
        m = Mapa()
        m.linha = self.linhas[self.k][0]
        while self.k < len(self.linhas):
            num, ind, s = self.linhas[self.k]
            if ind < indent:
                break
            if ind > indent:
                raise ErroYAML(f"linha {num}: indentação inesperada")
            if s == "-" or s.startswith("- "):
                break
            par = _separar(s)
            if par is None:
                raise ErroYAML(f"linha {num}: esperado 'chave: valor' (construção fora do subconjunto suportado)")
            chave, resto = par
            if chave in m:
                raise ErroYAML(f"linha {num}: chave duplicada '{chave}'")
            self.k += 1
            if resto == "":
                nxt = self._proxima()
                filho = nxt is not None and (
                    nxt[1] > indent or (nxt[1] == indent and (nxt[2] == "-" or nxt[2].startswith("- ")))
                )
                m[chave] = self.bloco(nxt[1]) if filho else None
            elif resto[0] in ">|":
                m[chave] = self.literal(num, indent)
            else:
                m[chave] = _escalar(resto, num)
        return m

    def sequencia(self, indent):
        seq = []
        while self.k < len(self.linhas):
            num, ind, s = self.linhas[self.k]
            if ind < indent:
                break
            if ind > indent:
                raise ErroYAML(f"linha {num}: indentação inesperada em sequência")
            if not (s == "-" or s.startswith("- ")):
                break
            resto = s[1:].strip()
            if resto == "":
                self.k += 1
                nxt = self._proxima()
                seq.append(self.bloco(nxt[1]) if nxt is not None and nxt[1] > indent else None)
            elif _separar(resto) is not None and resto[0] not in "{['\"":
                # `- chave: valor`: a linha passa a ser o primeiro par de um mapa com indentação +2.
                self.linhas[self.k] = [num, indent + 2, resto]
                seq.append(self.mapa(indent + 2))
            else:
                self.k += 1
                seq.append(_escalar(resto, num))
        return seq

    def literal(self, num, indent):
        partes = []
        ultimo = num
        i = num
        while i < len(self.brutas):
            bruta = self.brutas[i]
            if bruta.strip() and len(bruta) - len(bruta.lstrip(" ")) <= indent:
                break
            if bruta.strip():
                partes.append(bruta.strip())
                ultimo = i + 1
            i += 1
        while self.k < len(self.linhas) and self.linhas[self.k][0] <= ultimo:
            self.k += 1
        return " ".join(partes)


def ler_contrato(texto):
    """Devolve (documento, avisos). Avisos são entradas que o YAML padrão leria de outra forma."""
    AVISOS.clear()
    doc = _Documento(texto).raiz()
    if not isinstance(doc, dict):
        raise ErroYAML("a raiz do documento precisa ser um mapa")
    return doc, list(AVISOS)


# --- regras -----------------------------------------------------------------------------


def _operacoes(doc):
    for caminho, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for metodo, op in item.items():
            if metodo in METODOS and isinstance(op, dict):
                yield caminho, metodo, op, item


def _ponteiro(doc, ref):
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    atual = doc
    for parte in ref[2:].split("/"):
        if not isinstance(atual, dict) or parte not in atual:
            return None
        atual = atual[parte]
    return atual


def _resolver(doc, obj):
    for _ in range(20):
        if not (isinstance(obj, dict) and "$ref" in obj):
            return obj
        obj = _ponteiro(doc, obj["$ref"])
        if obj is None:
            return None
    return None


def _parametros(doc, item, op):
    """(nome, in) -> parâmetro resolvido; o parâmetro da operação prevalece sobre o do caminho."""
    res = {}
    for p in list(item.get("parameters") or []) + list(op.get("parameters") or []):
        q = _resolver(doc, p)
        if isinstance(q, dict) and "name" in q and "in" in q:
            res[(q["name"], q["in"])] = q
    return res


def _seguranca(doc, op):
    return (op["security"] if "security" in op else doc.get("security")) or []


def _autenticada(doc, op):
    return any(isinstance(req, dict) and "bearerAuth" in req for req in _seguranca(doc, op))


def _schema_json(doc, resposta):
    r = _resolver(doc, resposta)
    if not isinstance(r, dict):
        return None
    app = (r.get("content") or {}).get("application/json") or {}
    return app.get("schema")


def _schema_csv(doc, resposta):
    """Schema de um corpo text/csv (a exportação de ativos, 01R-T8) ou NDJSON (o download do log do AGENT,
    04-T11): isenta a RES-02."""
    r = _resolver(doc, resposta)
    if not isinstance(r, dict):
        return None
    conteudo = r.get("content") or {}
    return (conteudo.get("text/csv") or conteudo.get("application/x-ndjson") or {}).get("schema")


def _tem_campo(doc, schema, campo, prof=0):
    s = _resolver(doc, schema)
    if not isinstance(s, dict) or prof > 8:
        return False
    props = s.get("properties") or {}
    if campo in props:
        return True
    filhos = list(props.values())
    if isinstance(s.get("items"), dict):
        filhos.append(s["items"])
    return any(_tem_campo(doc, f, campo, prof + 1) for f in filhos)


def _tem_etag(doc, resposta):
    r = _resolver(doc, resposta)
    return isinstance(r, dict) and "ETag" in (r.get("headers") or {})


def _caminho_tem_revisao(doc, caminho):
    """Algum op do caminho devolve ETag ou um schema de resposta com revision."""
    item = (doc.get("paths") or {}).get(caminho) or {}
    for metodo, op in item.items():
        if metodo not in METODOS or not isinstance(op, dict):
            continue
        for codigo, resp in (op.get("responses") or {}).items():
            if _tem_etag(doc, resp):
                return True
            if str(codigo)[:1] == "2" and _tem_campo(doc, _schema_json(doc, resp), "revision"):
                return True
    return False


def _motivo(op, chave):
    """Isenção documentada: só vale com o motivo escrito (texto não vazio)."""
    valor = op.get(chave)
    return isinstance(valor, str) and bool(valor.strip())


def _eh_problem(resposta):
    return isinstance(resposta, dict) and resposta.get("$ref") == "#/components/responses/Problem"


def _refs(obj, trilha=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "$ref":
                yield trilha, v
            else:
                yield from _refs(v, f"{trilha}/{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _refs(v, f"{trilha}[{i}]")


def verificar(doc, avisos=()):
    """Devolve a lista de achados: (regra, alvo, mensagem, linha)."""
    achados = []

    def add(regra, alvo, msg, linha=0):
        achados.append((regra, alvo, msg, linha))

    for linha, trecho, tipo in avisos:
        if tipo == "dois_pontos":
            add("YAML-01", "(fluxo {...})", f"valor {trecho!r} não citado com ': ' dentro de fluxo: um parser YAML estrito (PyYAML) recusa o documento; citar o valor", linha)
        else:
            add("YAML-01", "(fluxo {...})", f"entrada {trecho!r} sem ':' dentro de fluxo: o YAML padrão a lê como chave nula; o texto depois da vírgula não é o valor", linha)

    # Raiz, servidores e versão.
    if not str(doc.get("openapi", "")).startswith("3.1"):
        add("OAS-01", "(raiz)", f"openapi = {doc.get('openapi')!r}; esperado 3.1.x")
    servidores = doc.get("servers") or []
    url = servidores[0].get("url") if servidores and isinstance(servidores[0], dict) else None
    if url != "/api/v1":
        add("OAS-01", "(servers)", f"servers[0].url = {url!r}; esperado '/api/v1'")
    versao = str((doc.get("info") or {}).get("version", ""))
    if not versao.startswith("1."):
        add("OAS-01", "(info)", f"info.version = {versao!r}; a versão principal 1 precisa estar explícita")
    caminhos = doc.get("paths") or {}
    for caminho in caminhos:
        if caminho.startswith("/api/v1"):
            add("OAS-01", caminho, "o caminho repete o prefixo /api/v1 que já está em servers")

    # Problem Details.
    comp = doc.get("components") or {}
    problem = (comp.get("responses") or {}).get("Problem")
    if not isinstance(problem, dict) or "application/problem+json" not in (problem.get("content") or {}):
        add("ERR-01", "components.responses.Problem", "falta content application/problem+json")
    schema_problem = _resolver(doc, (((problem or {}).get("content") or {}).get("application/problem+json") or {}).get("schema")) or {}
    faltam = [c for c in ("type", "title", "status", "detail", "code") if c not in (schema_problem.get("required") or [])]
    if faltam:
        add("ERR-01", "components.schemas.Problem", f"required não cobre {faltam}")

    esquemas = (comp.get("securitySchemes") or {})

    # Identidade das operações.
    ids = {}
    for caminho, metodo, op, _item in _operacoes(doc):
        alvo = f"{metodo.upper()} {caminho}"
        oid = op.get("operationId")
        if not oid:
            add("ID-01", alvo, "operationId ausente", getattr(op, "linha", 0))
        else:
            ids.setdefault(oid, []).append(alvo)
            if not re.fullmatch(r"[a-z][A-Za-z0-9]*", str(oid)):
                add("ID-02", alvo, f"operationId {oid!r} fora de lowerCamelCase", getattr(op, "linha", 0))
    for oid, alvos in ids.items():
        if len(alvos) > 1:
            add("ID-01", oid, f"operationId repetido em {alvos}")

    # Operações.
    for caminho, metodo, op, item in _operacoes(doc):
        alvo = f"{metodo.upper()} {caminho}"
        oid = str(op.get("operationId") or "(sem operationId)")
        rotulo = f"{alvo} ({oid})"
        linha = getattr(op, "linha", 0)
        seg = _seguranca(doc, op)
        auth = _autenticada(doc, op)
        respostas = op.get("responses") or {}
        params = _parametros(doc, item, op)
        tem_corpo = "requestBody" in op
        tem_if_match = ("If-Match", "header") in params

        if not seg and (metodo, caminho) not in (LOGIN, UPGRADE):
            add("SEC-01", rotulo, "sem autenticação: operação pública fora de POST /auth/login", linha)
        for req in seg:
            if isinstance(req, dict):
                for nome in req:
                    if nome not in esquemas:
                        add("REF-01", rotulo, f"esquema de segurança {nome!r} não definido", linha)

        if auth:
            if "401" not in respostas:
                add("SEC-02", rotulo, "autenticada e sem resposta 401", linha)
            if (metodo, caminho) not in EXENTAS_DO_GATE and "403" not in respostas:
                add("SEC-03", rotulo, "autenticada e sem resposta 403 (password_change_required)", linha)

        if (tem_corpo or any(p.get("in") in ("query", "path") for p in params.values())) and "400" not in respostas:
            add("ERR-02", rotulo, "tem corpo, consulta ou caminho e não declara 400", linha)
        if tem_corpo and "413" not in respostas:
            add("ERR-03", rotulo, "tem corpo e não declara 413", linha)

        for codigo, resp in respostas.items():
            if str(codigo)[:1] in ("4", "5") and not _eh_problem(resp):
                add("ERR-01", rotulo, f"resposta {codigo} sem $ref para components.responses.Problem", linha)

        if not any(str(c).startswith("2") for c in respostas) and not ((metodo, caminho) == UPGRADE and "101" in respostas):
            add("RES-01", rotulo, "sem resposta 2xx", linha)
        for codigo in ("200", "201"):
            if (
                codigo in respostas
                and _schema_json(doc, respostas[codigo]) is None
                and _schema_csv(doc, respostas[codigo]) is None
            ):
                add("RES-02", rotulo, f"resposta {codigo} sem schema application/json", linha)

        for nome in re.findall(r"\{([^}]+)\}", caminho):
            if (nome, "path") not in params:
                add("PAR-01", rotulo, f"parâmetro de caminho {{{nome}}} não declarado com in: path", linha)

        if auth and metodo in MUTACOES and not op.get("x-read-only") and not _motivo(op, "x-idempotent-by-nature") and not (
            ("Idempotency-Key", "header") in params and params[("Idempotency-Key", "header")].get("required") is True
        ):
            add("IDEM-01", rotulo, "mutação autenticada sem Idempotency-Key obrigatório", linha)

        if auth and metodo in ("patch", "put", "delete") and not tem_if_match and _caminho_tem_revisao(doc, caminho):
            add("CONC-01", rotulo, "mutação de recurso com revisão sem If-Match obrigatório", linha)
        if tem_if_match:
            if not ("412" in respostas and "428" in respostas):
                add("CONC-02", rotulo, "If-Match sem 412 e 428 declarados", linha)
            if not _caminho_tem_revisao(doc, caminho):
                add("CONC-03", rotulo, "If-Match sem revisão legível (ETag ou revision) no caminho", linha)

        if op.get("x-service-access") not in SERVICE_ACCESS:
            add("SVC-01", rotulo, f"x-service-access ausente ou fora de {list(SERVICE_ACCESS)}: {op.get('x-service-access')!r}", linha)

        if oid.startswith("list") and metodo == "get" and not _motivo(op, "x-bounded-list"):
            tem_cursor = ("cursor", "query") in params
            tem_limite = ("limit", "query") in params
            if not (tem_cursor and tem_limite):
                add("PAG-01", rotulo, "listagem sem parâmetros cursor e limit", linha)
            schema = _schema_json(doc, respostas.get("200")) if "200" in respostas else None
            if not (schema is not None and _tem_campo(doc, schema, "data") and _tem_campo(doc, schema, "next_cursor")):
                add("PAG-02", rotulo, "listagem sem envelope data/next_cursor no 200", linha)

    # Referências em todo o documento.
    for trilha, ref in _refs(doc):
        if _ponteiro(doc, ref) is None:
            add("REF-01", trilha or "(raiz)", f"$ref {ref!r} não resolve")
    return achados


def imprimir_regras():
    for rid, (sev, texto) in REGRAS.items():
        print(f"{rid} [{sev}] {texto}")


# --- auto-teste -------------------------------------------------------------------------

_LIMPO = """
openapi: 3.1.1
info: {title: t, version: 1.0.0}
servers:
  - url: /api/v1
security: []
paths:
  /auth/login:
    post:
      operationId: login
      x-service-access: denied
      requestBody:
        required: true
        content:
          application/json:
            schema: {type: object}
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '413': {$ref: '#/components/responses/Problem'}
  /things/{thingId}:
    parameters:
      - {name: thingId, in: path, required: true, schema: {type: string}}
    get:
      operationId: getThing
      x-service-access: role
      security: [{bearerAuth: []}]
      responses:
        '200': {description: ok, headers: {ETag: {schema: {type: string}}}, content: {application/json: {schema: {$ref: '#/components/schemas/Thing'}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
    patch:
      operationId: patchThing
      x-service-access: denied
      security: [{bearerAuth: []}]
      parameters:
        - {name: If-Match, in: header, required: true, schema: {type: string}}
        - {$ref: '#/components/parameters/IdempotencyKey'}
      requestBody:
        required: true
        content:
          application/json:
            schema: {type: object}
      responses:
        '200': {description: ok, content: {application/json: {schema: {$ref: '#/components/schemas/Thing'}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
        '412': {$ref: '#/components/responses/Problem'}
        '413': {$ref: '#/components/responses/Problem'}
        '428': {$ref: '#/components/responses/Problem'}
components:
  parameters:
    IdempotencyKey: {name: Idempotency-Key, in: header, required: true, schema: {type: string}}
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
  schemas:
    Thing: {type: object, required: [revision], properties: {revision: {type: integer}}}
  responses:
    Problem:
      description: problema
      content:
        application/problem+json:
          schema: {type: object, required: [type, title, status, detail, code]}
"""

# Cada operação quebra uma regra (ver o conjunto esperado em _autoteste).
_COM_VIOLACOES = """
openapi: 3.0.3
info: {title: t, version: 2.0.0}
servers:
  - url: /api/v1
security: []
paths:
  /api/v1/duplicado:
    get:
      operationId: Lista_Coisas
      responses:
        '200': {description: sem schema}
        '404': {description: erro sem Problem}
  /coisas:
    get:
      operationId: listCoisas
      security: [{bearerAuth: []}]
      responses:
        '200': {description: lista sem envelope}
        '400': {$ref: '#/components/responses/Problem'}
  /coisas/{id}:
    post:
      operationId: criarCoisa
      security: [{bearerAuth: []}]
      requestBody: {required: true, content: {application/json: {schema: {type: object}}}}
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
        '404': {$ref: '#/components/responses/Nao_existe'}
    patch:
      operationId: alterarCoisa
      security: [{bearerAuth: []}]
      parameters:
        - {name: If-Match, in: header, required: true, schema: {type: string}}
      requestBody: {required: true, content: {application/json: {schema: {type: object}}}}
      responses:
        '200': {description: ok, content: {application/json: {schema: {$ref: '#/components/schemas/Coisa'}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
        '413': {$ref: '#/components/responses/Problem'}
  /coisas/{id}/agenda:
    delete:
      operationId: apagarAgenda
      security: [{bearerAuth: []}]
      parameters:
        - {name: If-Match, in: header, required: true, schema: {type: string}}
        - {name: Idempotency-Key, in: header, required: true, schema: {type: string}}
      responses:
        '200': {description: apagada}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
        '412': {$ref: '#/components/responses/Problem'}
  /sem-autenticacao:
    get:
      operationId: publico
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
        '500': {$ref: '#/components/responses/Problem'}
        '503': {description: indisponivel, retry}
  /autenticado/{nome}:
    get:
      operationId: sembloqueio
      security: [{bearerAuth: []}]
      parameters:
        - {name: filtro, in: query, required: false, schema: {type: string}}
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
        '401': {$ref: '#/components/responses/Problem'}
  /com-corpo:
    post:
      operationId: sembody
      security: [{bearerAuth: []}]
      requestBody: {required: true, content: {application/json: {schema: {type: object}}}}
      responses:
        '201': {description: criado, content: {application/json: {schema: {type: object}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
  /sem-2xx:
    get:
      operationId: publico
      security: [{bearerAuth: []}]
      responses:
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
  /recurso/{id}:
    get:
      operationId: lerRecurso
      security: [{bearerAuth: []}]
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses:
        '200': {description: ok, headers: {ETag: {schema: {type: string}}}, content: {application/json: {schema: {$ref: '#/components/schemas/Coisa'}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
    put:
      operationId: trocarRecurso
      security: [{bearerAuth: []}]
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
        - {name: Idempotency-Key, in: header, required: true, schema: {type: string}}
      requestBody: {required: true, content: {application/json: {schema: {type: object}}}}
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object}}}}
        '400': {$ref: '#/components/responses/Problem'}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
        '413': {$ref: '#/components/responses/Problem'}
components:
  parameters:
    Inexistente_nao_usado: {name: x, in: header, schema: {type: string}}
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
  schemas:
    Coisa: {type: object, properties: {nome: {type: string}}}
  responses:
    Problem:
      description: problema
      content:
        application/problem+json:
          schema: {type: object, required: [type, title, status]}
"""


_ISENCAO = """
openapi: 3.1.1
info: {title: t, version: 1.0.0}
servers:
  - url: /api/v1
security: []
paths:
  /sair:
    post:
      operationId: sair
      %(idem)s
      security: [{bearerAuth: []}]
      responses:
        '204': {description: ok}
        '401': {$ref: '#/components/responses/Problem'}
  /itens:
    get:
      operationId: listItens
      %(lista)s
      security: [{bearerAuth: []}]
      responses:
        '200': {description: ok, content: {application/json: {schema: {type: object, properties: {data: {type: array}}}}}}
        '401': {$ref: '#/components/responses/Problem'}
        '403': {$ref: '#/components/responses/Problem'}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
  responses:
    Problem:
      description: problema
      content:
        application/problem+json:
          schema: {type: object, required: [type, title, status]}
"""


def _isencoes(erros):
    """Isenção só vale com motivo escrito: com texto passa; ausente, vazio ou não textual falha."""
    alvo = {"IDEM-01", "PAG-01", "PAG-02"}
    casos = [
        ("com motivo", 'x-idempotent-by-nature: "revoga a própria sessão"', 'x-bounded-list: "5 linhas fixas"', set()),
        ("sem extensão", "", "", alvo),
        ("motivo vazio", 'x-idempotent-by-nature: ""', 'x-bounded-list: ""', alvo),
        ("só espaços", 'x-idempotent-by-nature: "   "', 'x-bounded-list: "   "', alvo),
        ("booleano", "x-idempotent-by-nature: true", "x-bounded-list: true", alvo),
    ]
    for nome, idem, lista, esperado in casos:
        doc, av = ler_contrato(_ISENCAO % {"idem": idem, "lista": lista})
        obtido = {regra for regra, _a, _m, _l in verificar(doc, av)} & alvo
        if obtido != esperado:
            erros.append(f"isenção '{nome}': disparou {sorted(obtido)}, esperado {sorted(esperado)}")
    print(f"autoteste: isenções com motivo, {len(casos)} casos")


def _service_access(erros):
    """SVC-01: com a classificação válida não dispara; ausente ou com valor desconhecido dispara (controle positivo)."""
    casos = [
        ("role", "x-service-access: role", False),
        ("denied", "x-service-access: denied", False),
        ("self", "x-service-access: self", False),
        ("ausente", "", True),
        ("valor desconhecido", "x-service-access: maybe", True),
        ("booleano", "x-service-access: true", True),
    ]
    for nome, linha, dispara in casos:
        sem_linha = "      x-service-access: role" + chr(10)
        texto = _LIMPO.replace(sem_linha, f"      {linha}" + chr(10) if linha else "")
        doc, av = ler_contrato(texto)
        obtido = any(regra == "SVC-01" for regra, _a, _m, _l in verificar(doc, av))
        if obtido != dispara:
            erros.append(f"SVC-01 '{nome}': disparou={obtido}, esperado={dispara}")
    print(f"autoteste: SVC-01 (x-service-access), {len(casos)} casos")


def _autoteste():
    erros = []
    casos = [
        ("flow", "a: [1, 'x', {b: null, c: true}]\n", {"a": [1, "x", {"b": None, "c": True}]}),
        ("bloco >", "a: >-\n  um\n  dois\nb: 2\n", {"a": "um dois", "b": 2}),
        ("seq de mapas", "s:\n  - name: x\n    in: header\n  - name: y\n", {"s": [{"name": "x", "in": "header"}, {"name": "y"}]}),
        ("seq no mesmo nível", "s:\n- a\n- b\n", {"s": ["a", "b"]}),
        ("chave citada", "'200': {description: ok}\n", {"200": {"description": "ok"}}),
        ("vírgula em fluxo", "x: {description: a, b}\n", {"x": {"description": "a", "b": None}}),
    ]
    for nome, texto, esperado in casos:
        try:
            obtido = _Documento(texto).raiz()
        except ErroYAML as e:
            obtido = f"ErroYAML: {e}"
        if obtido != esperado:
            erros.append(f"parser '{nome}': obtido {obtido!r}, esperado {esperado!r}")
    for nome, texto in [
        ("escalar multilinha", "a: x\n  y: z\n"),
        ("chave duplicada", "a: 1\na: 2\n"),
        ("tabulação", "a:\n\tb: 1\n"),
        ("âncora", "a: &x 1\n"),
    ]:
        try:
            _Documento(texto).raiz()
            erros.append(f"parser '{nome}' deveria recusar o documento")
        except ErroYAML:
            pass
    print(f"autoteste: parser, {len(casos)} casos aceitos e 4 recusas")

    doc_limpo, av_limpo = ler_contrato(_LIMPO)
    limpo = verificar(doc_limpo, av_limpo)
    if limpo:
        erros.append(f"documento limpo teve violações: {limpo}")
    print(f"autoteste: documento limpo, {len(limpo)} violação(ões)")

    doc_ruim, av_ruim = ler_contrato(_COM_VIOLACOES)
    disparadas = {regra for regra, _a, _m, _l in verificar(doc_ruim, av_ruim)}
    esperadas = {
        "OAS-01", "YAML-01", "ERR-01", "SEC-01", "SEC-02", "SEC-03", "ERR-02", "ERR-03", "ID-01",
        "ID-02", "PAR-01", "REF-01", "RES-01", "RES-02", "IDEM-01", "CONC-01", "CONC-02", "CONC-03",
        "PAG-01", "PAG-02", "SVC-01",
    }
    faltam = sorted(esperadas - disparadas)
    if faltam:
        erros.append(f"regras que deveriam disparar e não dispararam: {faltam}")
    print(f"autoteste: documento com violações, {len(disparadas & esperadas)}/{len(esperadas)} regras disparadas")
    # YAML-01, ': ' em escalar não citado dentro de fluxo: dispara; o mesmo valor citado (controle) não.
    for texto, deve in (("a: { description: Always false: the person chooses. }\n", True), ("a: { description: 'Always false: the person chooses.' }\n", False)):
        _doc, avisos = ler_contrato(texto)
        if bool([a for a in avisos if a[2] == "dois_pontos"]) != deve:
            erros.append(f"YAML-01 (': ' em fluxo) com deve={deve} falhou para {texto!r}")
    print("autoteste: YAML-01, ': ' em escalar de fluxo")
    _isencoes(erros)
    _service_access(erros)
    for e in erros:
        print("FALHA:", e)
    print("autoteste:", "OK" if not erros else f"{len(erros)} falha(s)")
    return 0 if not erros else 1


# --- linha de comando -------------------------------------------------------------------


def principal(argv):
    if "--regras" in argv:
        imprimir_regras()
        return 0
    if "--autoteste" in argv:
        return _autoteste()
    caminho = Path(argv[0]) if argv else PADRAO
    try:
        doc, avisos = ler_contrato(caminho.read_text(encoding="utf-8"))
    except (OSError, ErroYAML) as e:
        print(f"ERRO {caminho}: {e}")
        return 2
    achados = verificar(doc, avisos)
    print(f"openapi_lint: {caminho}")
    print(f"  {len(doc.get('paths') or {})} caminhos, {sum(1 for _ in _operacoes(doc))} operações, {len(REGRAS)} regras")
    for regra, alvo, msg, linha in achados:
        loc = f", linha {linha}" if linha else ""
        print(f"VIOLAÇÃO [{REGRAS[regra][0]}] {regra} {alvo}{loc}: {msg}")
    contagem = {s: sum(1 for r, *_ in achados if REGRAS[r][0] == s) for s in ("ALTA", "MÉDIA", "BAIXA")}
    print(f"Resumo: {len(achados)} violação(ões): ALTA={contagem['ALTA']} MÉDIA={contagem['MÉDIA']} BAIXA={contagem['BAIXA']}")
    return 1 if achados else 0


if __name__ == "__main__":
    sys.exit(principal(sys.argv[1:]))
