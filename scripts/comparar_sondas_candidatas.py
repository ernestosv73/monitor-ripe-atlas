#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
comparar_sondas_candidatas.py - Paso 1 de la comparativa entre sondas de una misma medicion.

Para una medicion de RIPE Atlas y un listado de sondas:
  1. Extrae el historial de cada sonda con extract_traceroute_history.py (si no existe ya).
  2. Corre verificar_caminos.py sobre cada historial.
  3. Con los bloques de ruta que exporta verificar_caminos.py, busca TRAMOS DE AS-PATH COMPARTIDOS entre sondas
     y sugiere cuales son candidatas a compararse.

Criterio de validez de una comparativa (el acordado): las sondas deben compartir un tramo de AS-path.
Para cada par de sondas se compara cada ruta de una con cada ruta de la otra (AS-path colapsado, SIN el AS del
destino, que todas comparten por definicion) y se calcula:
  - el tramo contiguo mas largo que comparten,
  - su posicion (acceso = ambas empiezan en el mismo AS de origen; final = el tramo es el ultimo antes del destino;
    intermedio; acceso+final = rutas identicas),
  - las HORAS (e intervalos exactos) en que ambas sondas estuvieron a la vez sobre ese tramo (coocurrencia),
  - si ambas lo usan en su ruta PRINCIPAL o solo en una ruta alterna.

Categorias de un par:
  FUERTE            comparten un tramo (no solo de acceso) en la ruta principal de ambas y coocurren
                    >= --min-pct-cooc % del periodo comun.
  POR_ALTERNAS      comparten un tramo solo a traves de rutas alternas (o con poca coocurrencia en la principal),
                    pero coocurren >= --min-horas-cooc horas. Comparables solo en esas ventanas.
  SIN_COOCURRENCIA  comparten un tramo, pero nunca estuvieron a la vez sobre el.
  ACCESO            solo comparten el AS de origen (misma red de acceso): sirve para descartar causas locales,
                    no para comparar el camino hacia el destino.
  NO                no comparten ningun AS (salvo el del destino).

Ademas, a nivel de AS-path (con lo que exporta verificar_caminos.py; no usa RTT, IP ni routers):
  5  Eventos compartidos: la misma ventana en >= 2 sondas de destino no alcanzado o de ruta alterna. Deduce que AS
     dejaron de usar, el elemento candidato comun y que sondas sobre ese AS NO se vieron afectadas. Los transitorios
     se enmascaran; los persistentes se informan como cambio de ruta.
  6  Linea de tiempo: que sondas estan a la vez sobre el tramo (ventanas para recortar las salidas del HDP-HMM).
  7  Recomendacion final: sondas, pares, ventana, eventos a enmascarar, sondas con reserva por calidad y parametros
     del HDP-HMM equivalentes segun la cadencia de la medicion.
La deteccion de degradacion sostenida y todo lo que usa RTT queda para los pasos con el HDP-HMM, que no se ejecuta aqui.
No distingue por punto de entrada ni por router: un AS compartido no implica un elemento fisico compartido.

Uso:
  python3 comparar_sondas_candidatas.py --measurement-id 223088561 \\
      --sondas 1015745 64447 30192 60598 65724 \\
      --start-time "2026-10-14 00:00" --stop-time "2026-12-19 23:59"

Solo re-analizar con archivos ya generados (no ejecuta ningun script):
  python3 comparar_sondas_candidatas.py --measurement-id 223088561 --sondas 64447 65724 --solo-analisis
"""
from __future__ import print_function, division
import argparse
import csv
import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from itertools import combinations

FMT = "%Y-%m-%d %H:%M:%S"
EXTRACTORES = ("extract_traceroute_history.py", "extract_traceroute_v2_sin_redondeo.py", "extract_traceroute_v2.py")
MAX_HOPS_SUGERIDO = 30      # el default del extractor (15) trunca rutas largas
PERSISTENCIA_SUGERIDA = 4   # mismo default que verificar_caminos.py
ORDEN_CAT = ["FUERTE", "POR_ALTERNAS", "SIN_COOCURRENCIA", "ACCESO", "NO"]


# ----------------------------------------------------------------------------------------------------------
# Argumentos
# ----------------------------------------------------------------------------------------------------------
def parse_args():
    p = argparse.ArgumentParser(
        description="Sugiere sondas candidatas a compararse (que comparten un tramo de AS-path) dentro de una medicion.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--measurement-id", "-m", type=int, default=None,
                   help="ID de la medicion de RIPE Atlas (si falta, se pregunta)")
    p.add_argument("--sondas", "-p", nargs="+", default=None,
                   help="IDs de sonda (separados por espacio o por coma). Minimo 2 (si faltan, se preguntan)")
    p.add_argument("--max-hops", type=int, default=None,
                   help="Se pasa al extractor Y a verificar_caminos.py (deben coincidir: el verificador avisa si "
                        "alguna ruta llego al tope y pudo truncarse). Default: {0}".format(MAX_HOPS_SUGERIDO))
    p.add_argument("--persistencia", type=int, default=None,
                   help="Ciclos minimos para que un tramo de igual longitud sea sostenido (se pasa a "
                        "verificar_caminos.py; duracion = ciclos x cadencia). Default: {0}".format(PERSISTENCIA_SUGERIDA))
    p.add_argument("--start-time", default=None, help="Inicio, se pasa al extractor (ej. '2026-10-14 00:00')")
    p.add_argument("--stop-time", default=None, help="Fin, se pasa al extractor (ej. '2026-12-19 23:59')")
    p.add_argument("--extractor", default=None,
                   help="Nombre o ruta del extractor (default: el primero que exista de {0})".format(" / ".join(EXTRACTORES)))
    p.add_argument("--sin-eventos", action="store_true",
                   help="No pasar --ground-truth-output al extractor (no se genera el archivo de eventos)")
    p.add_argument("--verificador", default="verificar_caminos.py", help="Ruta a verificar_caminos.py (default: %(default)s)")
    p.add_argument("--directorio", default=".",
                   help="Directorio de trabajo: ahi se buscan/crean los historial_traceroute_*.csv (default: .)")
    p.add_argument("--salida", default=None,
                   help="Directorio de salida (default: <directorio>/comparativa_measurement<M>)")
    p.add_argument("--reextraer", action="store_true", help="Volver a extraer aunque el historial ya exista")
    p.add_argument("--solo-analisis", action="store_true",
                   help="No ejecutar extractor ni verificador: usar los archivos ya generados en --salida")
    p.add_argument("--args-extractor", default="",
                   help="Argumentos extra para el extractor, entre comillas (ej. '--max-hops 15')")
    p.add_argument("--args-verificador", default="",
                   help="Argumentos extra para verificar_caminos.py, entre comillas "
                        "(ej. '--fusionar-longitudes-equivalentes --persistencia 4')")
    p.add_argument("--con-html", action="store_true", help="Generar tambien el visor HTML de verificar_caminos.py")
    p.add_argument("--min-ciclos-ruta", type=int, default=None,
                   help="Ciclos minimos para considerar una ruta (las menores se descartan salvo la principal; "
                        "default: el valor de --persistencia)")
    p.add_argument("--min-horas-cooc", type=float, default=1.0,
                   help="Horas minimas de coocurrencia para la categoria POR_ALTERNAS (default %(default)s)")
    p.add_argument("--min-pct-cooc", type=float, default=5.0,
                   help="%% minimo del periodo comun con ambas sondas sobre el tramo, para FUERTE (default %(default)s)")
    p.add_argument("--min-pct-as", type=float, default=1.0,
                   help="%% minimo de ciclos de una sonda para que un AS entre en la matriz (default %(default)s)")
    g = p.add_argument_group("eventos compartidos y calidad")
    g.add_argument("--min-horas-evento", type=float, default=2.0,
                   help="Duracion minima (h) de una ruta alterna para contarla como evento (default %(default)s)")
    g.add_argument("--tol-eventos-h", type=float, default=2.0,
                   help="Tolerancia (h) para decir que eventos de distintas sondas son el mismo (default %(default)s)")
    g.add_argument("--max-pct-sin-destino", type=float, default=1.0,
                   help="%% de ciclos sin_destino fuera de eventos compartidos que marca una sonda 'con reserva' (default %(default)s)")
    g.add_argument("--max-pct-parpadeo", type=float, default=2.0,
                   help="%% de ciclos con parpadeo que marca una sonda 'con reserva' (default %(default)s)")
    return p.parse_args()


def preguntar(texto, validar, defecto=None):
    while True:
        suf = " [{0}]".format(defecto) if defecto is not None else ""
        try:
            r = input("{0}{1}: ".format(texto, suf)).strip()
        except EOFError:
            sys.exit("No hay entrada disponible: indicar el dato por linea de comandos.")
        if not r and defecto is not None:
            r = str(defecto)
        try:
            return validar(r)
        except ValueError as e:
            print("  [!] {0}".format(e))


def v_entero(txt):
    try:
        v = int(str(txt).strip())
    except ValueError:
        raise ValueError("debe ser un numero entero")
    if v <= 0:
        raise ValueError("debe ser mayor que 0")
    return v


def v_fecha(txt):
    txt = str(txt).strip()
    for f in (FMT, "%Y-%m-%d %H:%M"):
        try:
            datetime.strptime(txt, f)
            return txt
        except ValueError:
            pass
    raise ValueError("usar 'YYYY-MM-DD HH:MM[:SS]' (UTC)")


def v_sondas(txt):
    out = []
    for x in str(txt).replace(";", ",").replace(" ", ",").split(","):
        x = x.strip()
        if not x:
            continue
        if not x.isdigit():
            raise ValueError("ID de sonda no valido: '{0}'".format(x))
        if x not in out:
            out.append(x)
    if len(out) < 2:
        raise ValueError("se necesitan al menos 2 sondas distintas")
    return out


def lista_sondas(vals):
    out = []
    for v in vals:
        for x in str(v).replace(";", ",").split(","):
            x = x.strip()
            if not x:
                continue
            if not x.isdigit():
                sys.exit("ID de sonda no valido: '{0}'".format(x))
            if x not in out:
                out.append(x)
    if len(out) < 2:
        sys.exit("Se necesitan al menos 2 sondas distintas.")
    return out


# ----------------------------------------------------------------------------------------------------------
# Ejecucion de los scripts
# ----------------------------------------------------------------------------------------------------------
def ejecutar(cmd, log, cwd):
    """Corre cmd, guarda stdout+stderr en log. Devuelve el codigo de salida."""
    with open(log, "w") as f:
        f.write("$ " + " ".join(shlex.quote(c) for c in cmd) + "\n\n")
        f.flush()
        try:
            return subprocess.call(cmd, stdout=f, stderr=subprocess.STDOUT, cwd=cwd)
        except OSError as e:
            f.write("\nNo se pudo ejecutar: {0}\n".format(e))
            return 127


def buscar_historial(dirs, mid, pid):
    nombre = "historial_traceroute_measurement{0}_probe{1}.csv".format(mid, pid)
    for d in dirs:
        r = os.path.join(d, nombre)
        if os.path.isfile(r):
            return r
    return None


def resolver_script(nombres, base):
    """Busca el script (nombre o ruta; o el primero de una lista) en la ruta dada, junto a este script y en la carpeta actual."""
    if isinstance(nombres, str):
        nombres = (nombres,)
    for n in nombres:
        if os.path.isfile(n):
            return os.path.abspath(n)
        for d in (base, os.getcwd()):
            alt = os.path.join(d, os.path.basename(n))
            if os.path.isfile(alt):
                return os.path.abspath(alt)
    return None


def params_verificacion(logdir, pid):
    """(max_hops, persistencia) con que se corrio verificar_caminos.py la ultima vez, leidos de la linea de comando
    que quedo en su log. None si no se pueden leer."""
    try:
        with open(os.path.join(logdir, "verificar_probe{0}.log".format(pid)), errors="replace") as f:
            cab = f.readline()
    except (IOError, OSError):
        return None
    m, q = re.search(r"--max-hops (\d+)", cab), re.search(r"--persistencia (\d+)", cab)
    return (int(m.group(1)) if m else None, int(q.group(1)) if q else None)


def avisos_truncado(logdir, pid):
    """Lineas de aviso de ruta truncada (--max-hops) que dejo verificar_caminos.py en su log."""
    try:
        with open(os.path.join(logdir, "verificar_probe{0}.log".format(pid)), errors="replace") as f:
            txt = f.read()
    except (IOError, OSError):
        return False
    return "truncadas" in txt or "pueden estar truncadas" in txt


def paso_extraer(a, pid, workdir, logdir, extractor):
    """Devuelve (ruta_historial|None, mensaje)."""
    hist = buscar_historial([workdir], a.measurement_id, pid)
    if hist and not a.reextraer:
        return hist, "historial existente, no se vuelve a extraer"
    if extractor is None:
        return None, "no se encontro el extractor ({0}); usar --extractor".format(a.extractor or " / ".join(EXTRACTORES))
    print("[{0}] extrayendo historial (puede tardar)...".format(pid))
    cmd = [sys.executable, extractor, "--measurement-id", str(a.measurement_id), "--probe-id", pid]
    if a.start_time:
        cmd += ["--start-time", a.start_time]
    if a.stop_time:
        cmd += ["--stop-time", a.stop_time]
    cmd += ["--resolve-asn", "--max-hops", str(a.max_hops)]
    if not a.sin_eventos:
        cmd += ["--ground-truth-output"]
    cmd += shlex.split(a.args_extractor)
    rc = ejecutar(cmd, os.path.join(logdir, "extraer_probe{0}.log".format(pid)), workdir)
    hist = buscar_historial([workdir], a.measurement_id, pid)
    if rc != 0 or not hist:
        return None, "el extractor fallo (codigo {0}) o no genero historial_traceroute_measurement{1}_probe{2}.csv " \
                     "en {3}; ver logs/extraer_probe{2}.log".format(rc, a.measurement_id, pid, workdir)
    return hist, "extraido"


def paso_verificar(a, pid, hist, outdir, logdir, verificador, workdir):
    if verificador is None:
        return False, "no se encontro verificar_caminos.py (usar --verificador)"
    print("[{0}] verificando caminos...".format(pid))
    cmd = [sys.executable, verificador, "--historial", os.path.abspath(hist), "--output-dir", outdir,
           "--max-hops", str(a.max_hops), "--persistencia", str(a.persistencia)]
    ev = hist.replace("historial_traceroute_", "eventos_")
    if os.path.isfile(ev):
        cmd += ["--eventos", os.path.abspath(ev)]
    if not a.con_html:
        cmd += ["--sin-html"]
    cmd += shlex.split(a.args_verificador)
    rc = ejecutar(cmd, os.path.join(logdir, "verificar_probe{0}.log".format(pid)), workdir)
    if rc != 0:
        return False, "verificar_caminos.py fallo (codigo {0}); ver logs/verificar_probe{1}.log".format(rc, pid)
    return True, "verificado"


# ----------------------------------------------------------------------------------------------------------
# Lectura de lo que exporta verificar_caminos.py
# ----------------------------------------------------------------------------------------------------------
def t(s):
    return datetime.strptime(s.strip(), FMT)


def ruta_de(s):
    return tuple(x for x in (s or "").split(">") if x)


def leer_bloques(path):
    bl = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            ruta = ruta_de(r.get("ruta"))
            if not ruta:
                continue
            n = int(r["ciclos"])
            fuera = int(r.get("fuera") or 0)
            bl.append({"id": int(r["bloque_id"]), "ini": t(r["inicio"]), "fin": t(r["fin"]), "ciclos": n,
                       "propios": max(n - fuera, 0), "ruta": ruta})
    return bl


def leer_principal(path):
    try:
        with open(path) as f:
            j = json.load(f)
        el = j.get("elegido") or {}
        sg = j.get("segundo") or {}
        return {"ruta": ruta_de(el.get("ruta")), "segunda_ruta": ruta_de(sg.get("ruta")),
                "ajustada": bool(j.get("eleccion_ajustada")), "cobertura": el.get("cobertura"),
                "cadencia_s": j.get("cadencia_s")}
    except (IOError, OSError, ValueError):
        return {"ruta": (), "segunda_ruta": (), "ajustada": False, "cobertura": None, "cadencia_s": None}


def leer_excluidos(path):
    """{motivo: [instantes de los ciclos]} de ciclos_excluidos_*.csv."""
    c = defaultdict(set)
    try:
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                try:
                    c[r.get("motivo", "")].add(t(r.get("ciclo", "")))
                except ValueError:
                    pass
    except (IOError, OSError):
        return {}
    return {k: sorted(v) for k, v in c.items()}


def perfil(pid, bloques, principal, min_ciclos):
    """Resume una sonda: rutas con sus intervalos y ciclos."""
    rutas = {}
    for b in bloques:
        r = rutas.setdefault(b["ruta"], {"ciclos": 0, "iv": []})
        r["ciclos"] += b["propios"]
        r["iv"].append((b["ini"], b["fin"]))
    total = sum(r["ciclos"] for r in rutas.values())
    if not rutas:
        return None
    pr = principal["ruta"] if principal["ruta"] in rutas else max(rutas, key=lambda k: rutas[k]["ciclos"])
    descartadas = [k for k in rutas if rutas[k]["ciclos"] < min_ciclos and k != pr]
    for k in descartadas:
        del rutas[k]
    for r in rutas.values():
        r["iv"] = unir(r["iv"])
        r["horas"] = sum((e - s).total_seconds() for s, e in r["iv"]) / 3600.0
    ini = min(b["ini"] for b in bloques)
    fin = max(b["fin"] for b in bloques)
    return {"pid": pid, "rutas": rutas, "principal": pr, "total_ciclos": total, "ini": ini, "fin": fin,
            "bloques": bloques, "cad": principal.get("cadencia_s"),
            "n_descartadas": len(descartadas), "cobertura": principal["cobertura"],
            "ajustada": bool(principal["ajustada"] and principal["segunda_ruta"] != principal["ruta"])}


# ----------------------------------------------------------------------------------------------------------
# Intervalos y tramos
# ----------------------------------------------------------------------------------------------------------
def unir(iv):
    iv = sorted(iv)
    out = []
    for s, e in iv:
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def interseccion(a, b):
    i = j = 0
    out = []
    while i < len(a) and j < len(b):
        s, e = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if s < e:
            out.append((s, e))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def horas(iv):
    return sum((e - s).total_seconds() for s, e in iv) / 3600.0


def nucleo(ruta, dest):
    """AS-path sin el AS del destino (ultimo elemento)."""
    return ruta[:-1] if ruta and ruta[-1] == dest else ruta


def tramo_comun(a, b):
    """Subcadena contigua comun mas larga entre dos tuplas. Devuelve (tramo, i_a, i_b)."""
    mejor = ((), 0, 0)
    prev = [0] * (len(b) + 1)
    for i in range(1, len(a) + 1):
        cur = [0] * (len(b) + 1)
        for j in range(1, len(b) + 1):
            if a[i - 1] == b[j - 1]:
                cur[j] = prev[j - 1] + 1
                if cur[j] > len(mejor[0]):
                    mejor = (a[i - cur[j]:i], i - cur[j], j - cur[j])
        prev = cur
    return mejor


def contiene(ruta, tramo):
    n = len(tramo)
    return n > 0 and any(ruta[i:i + n] == tramo for i in range(len(ruta) - n + 1))


def posicion(tramo, a, ia, b, ib):
    ini = ia == 0 and ib == 0
    fin = ia + len(tramo) == len(a) and ib + len(tramo) == len(b)
    return "acceso+final" if ini and fin else "acceso" if ini else "final" if fin else "intermedio"


def fmt(tr):
    return ">".join(tr) if tr else "-"


# ----------------------------------------------------------------------------------------------------------
# Analisis entre sondas
# ----------------------------------------------------------------------------------------------------------
def analizar_par(A, B, dest, a):
    periodo = (max(A["ini"], B["ini"]), min(A["fin"], B["fin"]))
    h_comun = max((periodo[1] - periodo[0]).total_seconds() / 3600.0, 0.0)
    recs = []
    for ra in A["rutas"]:
        for rb in B["rutas"]:
            na, nb = nucleo(ra, dest), nucleo(rb, dest)
            tr, ia, ib = tramo_comun(na, nb)
            if not tr:
                continue
            cooc = interseccion(A["rutas"][ra]["iv"], B["rutas"][rb]["iv"])
            h = horas(cooc)
            recs.append({"tramo": tr, "pos": posicion(tr, na, ia, nb, ib), "ruta_a": ra, "ruta_b": rb,
                         "ppal_a": ra == A["principal"], "ppal_b": rb == B["principal"], "horas_cooc": h, "iv": cooc,
                         "pct_comun": 100.0 * h / h_comun if h_comun > 0 else 0.0})
    utiles = [r for r in recs if r["pos"] != "acceso"]
    fuertes = [r for r in utiles if r["ppal_a"] and r["ppal_b"] and r["pct_comun"] >= a.min_pct_cooc]
    alternas = [r for r in utiles if r["horas_cooc"] >= a.min_horas_cooc]
    if fuertes:
        cat, rec = "FUERTE", max(fuertes, key=lambda r: (r["horas_cooc"], len(r["tramo"])))
    elif alternas:
        cat, rec = "POR_ALTERNAS", max(alternas, key=lambda r: (r["horas_cooc"], len(r["tramo"])))
    elif utiles:
        cat, rec = "SIN_COOCURRENCIA", max(utiles, key=lambda r: (len(r["tramo"]), r["horas_cooc"]))
    elif recs:
        cat, rec = "ACCESO", max(recs, key=lambda r: len(r["tramo"]))
    else:
        cat, rec = "NO", None
    return {"a": A["pid"], "b": B["pid"], "cat": cat, "rec": rec, "h_periodo_comun": h_comun,
            "n_tramos_utiles": len(set(r["tramo"] for r in utiles))}


def grupos_por_tramo(perfiles, pares, dest):
    """Grupos de sondas que comparten el mismo tramo contiguo (en cualquiera de sus rutas)."""
    cand = set()
    for p in pares:
        if p["cat"] in ("FUERTE", "POR_ALTERNAS") and p["rec"]:
            tr = p["rec"]["tramo"]
            cand.add(tr)
            for x in tr:
                cand.add((x,))
    grupos = []
    for tr in cand:
        miembros = {}
        for P in perfiles:
            rutas_tr = [r for r in P["rutas"] if contiene(nucleo(r, dest), tr)]
            if not rutas_tr:
                continue
            ciclos = sum(P["rutas"][r]["ciclos"] for r in rutas_tr)
            iv = unir([x for r in rutas_tr for x in P["rutas"][r]["iv"]])
            miembros[P["pid"]] = {"pct_ciclos": 100.0 * ciclos / P["total_ciclos"] if P["total_ciclos"] else 0.0,
                                  "en_principal": contiene(nucleo(P["principal"], dest), tr), "iv": iv}
        if len(miembros) < 2:
            continue
        def simultaneas(pids):
            comun = None
            for q in pids:
                comun = miembros[q]["iv"] if comun is None else interseccion(comun, miembros[q]["iv"])
            return horas(comun or [])
        nucleo_ = sorted(q for q, m in miembros.items() if m["en_principal"])
        grupos.append({"tramo": tr, "sondas": miembros, "horas_todas": simultaneas(list(miembros)),
                       "nucleo": nucleo_, "horas_nucleo": simultaneas(nucleo_) if len(nucleo_) >= 2 else 0.0})
    # quitar los dominados: mismo conjunto de sondas contenido en un tramo mas largo
    out = []
    for g in grupos:
        dom = any(h is not g and set(h["sondas"]) == set(g["sondas"]) and len(h["tramo"]) > len(g["tramo"]) and
                  contiene(h["tramo"], g["tramo"]) for h in grupos)
        if not dom:
            out.append(g)
    out.sort(key=lambda g: (-len(g["nucleo"]), -len(g["sondas"]), -g["horas_nucleo"], -g["horas_todas"], -len(g["tramo"])))
    return out


def matriz_as(perfiles, dest, min_pct):
    filas = {}
    for P in perfiles:
        for r, d in P["rutas"].items():
            for asn in set(nucleo(r, dest)):
                f = filas.setdefault(asn, {})
                f.setdefault(P["pid"], {"ciclos": 0, "ppal": False})
                f[P["pid"]]["ciclos"] += d["ciclos"]
                if r == P["principal"]:
                    f[P["pid"]]["ppal"] = True
    tot = {P["pid"]: P["total_ciclos"] for P in perfiles}
    out = []
    for asn, f in filas.items():
        celdas = {pid: {"pct": 100.0 * v["ciclos"] / tot[pid] if tot[pid] else 0.0, "ppal": v["ppal"]}
                  for pid, v in f.items()}
        celdas = {pid: c for pid, c in celdas.items() if c["pct"] >= min_pct}
        if len(celdas) >= 2:
            out.append((asn, celdas))
    out.sort(key=lambda x: (-len(x[1]), -sum(c["pct"] for c in x[1].values())))
    return out


# ----------------------------------------------------------------------------------------------------------
# IP compartidas (informativo)
# ----------------------------------------------------------------------------------------------------------






# ----------------------------------------------------------------------------------------------------------
# Intervalos
# ----------------------------------------------------------------------------------------------------------








def restar(iv, mask):
    """Intervalos de iv sin lo que cubren los de mask."""
    out = []
    mask = sorted(mask)
    for s, e in iv:
        cur = s
        for ms, me in mask:
            if me <= cur or ms >= e:
                continue
            if ms > cur:
                out.append((cur, ms))
            cur = max(cur, me)
            if cur >= e:
                break
        if cur < e:
            out.append((cur, e))
    return out






def desc_evento(m):
    if m["tipo"] == "sin_destino":
        return "destino no alcanzado"
    return "ruta alterna " + fmt(m["ruta"])


def hhmm(d):
    return d.strftime("%Y-%m-%d %H:%M")


# ----------------------------------------------------------------------------------------------------------
# Eventos compartidos entre sondas (sin_destino y rutas alternas simultaneas)
# ----------------------------------------------------------------------------------------------------------
def eventos_de_sonda(P, excl, cad, a):
    """Eventos de una sonda a nivel de AS-path: rachas de ciclos sin_destino y bloques de ruta alterna
    (>= --min-horas-evento)."""
    ev, racha = [], []
    for ts in sorted(excl.get("sin_destino", [])) + [None]:
        if racha and (ts is None or (ts - racha[-1]).total_seconds() > 3 * cad):
            if len(racha) >= max(a.persistencia, 2):
                ev.append({"pid": P["pid"], "tipo": "sin_destino", "ini": racha[0], "fin": racha[-1],
                           "ciclos": len(racha), "persistente": False, "ruta": None})
            racha = []
        if ts is not None:
            racha.append(ts)
    for b in P["bloques"]:
        if b["ruta"] != P["principal"] and (b["fin"] - b["ini"]).total_seconds() >= a.min_horas_evento * 3600:
            ev.append({"pid": P["pid"], "tipo": "ruta_alterna", "ini": b["ini"], "fin": b["fin"], "ciclos": b["propios"],
                       "persistente": b["fin"] >= P["fin"] - timedelta(seconds=3 * cad), "ruta": b["ruta"]})
    return ev


def agrupar_eventos(evs, tol_s):
    """Une eventos de distintas sondas que se solapan (o distan <= tol). Los persistentes (siguen hasta el final de
    los datos) se agrupan aparte de los transitorios. Devuelve solo grupos con >= 2 sondas, y los eventos sueltos."""
    tol = timedelta(seconds=tol_s)
    cl = []
    for e in sorted(evs, key=lambda x: x["ini"]):
        tipo = "persistente" if e["persistente"] else "transitorio"
        for c in cl:
            if c["tipo"] == tipo and e["ini"] <= c["fin"] + tol and e["fin"] >= c["ini"] - tol:
                c["miembros"].append(e)
                c["ini"], c["fin"] = min(c["ini"], e["ini"]), max(c["fin"], e["fin"])
                break
        else:
            cl.append({"tipo": tipo, "ini": e["ini"], "fin": e["fin"], "miembros": [e]})
    compartidos = [c for c in cl if len({m["pid"] for m in c["miembros"]}) >= 2]
    sueltos = [m for c in cl if len({x["pid"] for x in c["miembros"]}) < 2 for m in c["miembros"]]
    return compartidos, sueltos


def horas_sobre_as(P, asns, ini, fin, dest):
    iv = [x for r, d in P["rutas"].items() if asns & set(nucleo(r, dest)) for x in d["iv"]]
    return horas(interseccion(unir(iv), [(ini, fin)])) if iv else 0.0


def analizar_cluster(c, PP, dest):
    """Que AS dejan de usar las sondas afectadas, cual es el candidato comun y quien sigue sin verse afectado."""
    alt = [m for m in c["miembros"] if m["tipo"] == "ruta_alterna"]
    sdn = [m for m in c["miembros"] if m["tipo"] == "sin_destino"]
    perd, nuevos = None, set()
    for m in alt:
        pr = set(nucleo(PP[m["pid"]]["principal"], dest))
        al = set(nucleo(m["ruta"], dest))
        perd = (pr - al) if perd is None else perd & (pr - al)
        nuevos |= al - pr
    cand = perd
    if cand is None and not sdn:
        cand = set()
    for m in sdn:
        s_ = set(nucleo(PP[m["pid"]]["principal"], dest))
        cand = s_ if cand is None else cand & s_
    cand = cand or set()
    pids = {m["pid"] for m in c["miembros"]}
    dur_h = max((c["fin"] - c["ini"]).total_seconds() / 3600.0, 1e-9)
    no_afect = []
    for pid, P in PP.items():
        if pid in pids or not cand:
            continue
        if P["ini"] <= c["ini"] and P["fin"] >= c["fin"] and horas_sobre_as(P, cand, c["ini"], c["fin"], dest) >= 0.5 * dur_h:
            no_afect.append(pid)
    c.update({"perdidos": perd or set(), "nuevos": nuevos, "candidato": cand, "no_afectadas": sorted(no_afect),
              "pids": sorted(pids), "dur_h": dur_h})
    return c


def lectura_cluster(c):
    """Interpretacion automatica del evento (texto corto)."""
    tiene_alt = any(m["tipo"] == "ruta_alterna" for m in c["miembros"])
    tiene_sdn = any(m["tipo"] == "sin_destino" for m in c["miembros"])
    cand = ", ".join("AS" + x for x in sorted(c["candidato"])) or "ninguno"
    if tiene_alt and tiene_sdn:
        txt = ("las sondas con alternativa la usaron y las que no la tenian perdieron el destino: lo que dejo de ser "
               "utilizable hacia ese destino es comun a ambos grupos (candidato: {0}).".format(cand))
    elif tiene_alt:
        txt = "todas las afectadas evitaron {0} usando otra ruta.".format(cand)
    elif tiene_sdn:
        txt = "todas perdieron el destino por un elemento comun (candidato: {0}).".format(cand)
    else:
        txt = "evento comun."
    if c["no_afectadas"]:
        txt += (" Pero {0} pasaban por {1} y NO se vieron afectadas: el cambio es selectivo: "
                "sirven de control.".format(", ".join(c["no_afectadas"]), cand))
    elif c["candidato"]:
        txt += " Ninguna otra sonda quedo sobre {0} en esa ventana: no hay control interno.".format(cand)
    return txt


# ----------------------------------------------------------------------------------------------------------
# Episodios de degradacion sostenida y localizacion del salto
# ----------------------------------------------------------------------------------------------------------








# ----------------------------------------------------------------------------------------------------------
# Efecto de una ruta alterna sobre el RTT (con sondas de control)
# ----------------------------------------------------------------------------------------------------------






# ----------------------------------------------------------------------------------------------------------
# Calidad por sonda y linea de tiempo
# ----------------------------------------------------------------------------------------------------------
def calidad_sonda(P, excl, ventanas_ev, cad, a):
    n_exc = sum(len(v) for v in excl.values())
    tot = P["total_ciclos"] + n_exc
    sd = excl.get("sin_destino", [])
    sd_fuera = [x for x in sd if not any(s - timedelta(seconds=cad) <= x <= e + timedelta(seconds=cad) for s, e in ventanas_ev)]
    p_sd = 100.0 * len(sd_fuera) / tot if tot else 0.0
    p_par = 100.0 * len(excl.get("parpadeo", [])) / tot if tot else 0.0
    motivos = []
    if p_sd > a.max_pct_sin_destino:
        motivos.append("{0} ciclos sin_destino fuera de eventos compartidos ({1:.1f}%)".format(len(sd_fuera), p_sd))
    if p_par > a.max_pct_parpadeo:
        motivos.append("{0:.1f}% de ciclos con parpadeo".format(p_par))
    return {"sd_total": len(sd), "sd_fuera": len(sd_fuera), "p_sd": p_sd, "p_par": p_par, "motivos": motivos}






def segmentos_grupo(g, mascaras, min_h):
    """Linea de tiempo del grupo: tramos de tiempo con el conjunto de sondas que estan a la vez sobre el tramo."""
    pts = sorted({x for m in g["sondas"].values() for s, e in m["iv"] for x in (s, e)})
    segs = []
    for i in range(len(pts) - 1):
        s, e = pts[i], pts[i + 1]
        mid = s + (e - s) / 2
        on = tuple(sorted(pid for pid, m in g["sondas"].items() if any(x <= mid <= y for x, y in m["iv"])))
        if len(on) < 2:
            continue
        if segs and segs[-1][2] == on and segs[-1][1] == s:
            segs[-1] = (segs[-1][0], e, on)
        else:
            segs.append((s, e, on))
    out = []
    for s, e, on in segs:
        for x, y in restar([(s, e)], mascaras):
            if (y - x).total_seconds() >= min_h * 3600:
                out.append((x, y, on))
    return out


def equivalencias_hdp(cad):
    """Equivalencia con la corrida de referencia (cadencia 900 s, --min-dwell 4 = 1 h, --gap-minutes 90 = 6 ciclos)."""
    if not cad:
        return None
    dwell = max(1, int(round(4 * 900.0 / cad)))
    gap_min = int(round(6 * cad / 60.0))
    return {"cad": cad, "min_dwell": dwell, "gap_minutes": gap_min, "persistencia_1h": max(1, int(round(3600.0 / cad)))}


# ----------------------------------------------------------------------------------------------------------
# Principal
# ----------------------------------------------------------------------------------------------------------
def main():
    a = parse_args()
    if a.measurement_id is None:
        a.measurement_id = preguntar("Measurement ID", v_entero)
    sondas = lista_sondas(a.sondas) if a.sondas else preguntar("Sondas (IDs separados por espacio o coma)", v_sondas)
    if a.max_hops is None:
        a.max_hops = MAX_HOPS_SUGERIDO
    if a.persistencia is None:
        a.persistencia = PERSISTENCIA_SUGERIDA
    if a.min_ciclos_ruta is None:
        a.min_ciclos_ruta = a.persistencia
    base = os.path.dirname(os.path.abspath(__file__))
    workdir = os.path.abspath(a.directorio)
    # start/stop solo hacen falta si hay que extraer
    if not a.solo_analisis and (a.reextraer or any(not buscar_historial([workdir], a.measurement_id, q) for q in sondas)):
        while not (a.start_time and a.stop_time):
            a.start_time = a.start_time or preguntar("Start time (YYYY-MM-DD HH:MM, UTC)", v_fecha)
            a.stop_time = a.stop_time or preguntar("Stop time  (YYYY-MM-DD HH:MM, UTC)", v_fecha)
        if datetime.strptime(v_fecha(a.stop_time)[:16], "%Y-%m-%d %H:%M") <= datetime.strptime(v_fecha(a.start_time)[:16], "%Y-%m-%d %H:%M"):
            sys.exit("stop-time debe ser posterior a start-time")
    salida = os.path.abspath(a.salida or os.path.join(workdir, "comparativa_measurement{0}".format(a.measurement_id)))
    vdir, ldir = os.path.join(salida, "verificar"), os.path.join(salida, "logs")
    for d in (workdir, vdir, ldir):
        if not os.path.isdir(d):
            os.makedirs(d)
    extractor = resolver_script(a.extractor or EXTRACTORES, base)
    verificador = resolver_script(a.verificador, base)
    out = []

    def W(s=""):
        out.append(s)
        print(s)

    W("=" * 78)
    W("COMPARATIVA ENTRE SONDAS - paso 1: candidatas por tramo de AS-path compartido")
    W("Measurement {0} | sondas: {1}".format(a.measurement_id, ", ".join(sondas)))
    W("max-hops {0} | persistencia {1} ciclos | rutas con < {2} ciclos se descartan (salvo la principal)".format(
        a.max_hops, a.persistencia, a.min_ciclos_ruta))
    W("(Los historiales ya existentes se reutilizan: deben haberse extraido con este --max-hops; usar --reextraer si no.)")
    W("=" * 78)

    # 1-2. Extraer y verificar
    estado, hist = {}, {}
    for pid in sondas:
        if a.solo_analisis:
            h = buscar_historial([workdir], a.measurement_id, pid)
            hist[pid] = h
            estado[pid] = "solo analisis" + ("" if h else "")
            continue
        h, msg = paso_extraer(a, pid, workdir, ldir, extractor)
        if not h:
            estado[pid] = "EXCLUIDA: " + msg
            print("[{0}] {1}".format(pid, estado[pid]))
            continue
        hist[pid] = h
        ok, msg2 = paso_verificar(a, pid, h, vdir, ldir, verificador, workdir)
        estado[pid] = msg + "; " + msg2 if ok else "EXCLUIDA: " + msg2
        print("[{0}] {1}".format(pid, estado[pid]))

    # 3. Leer lo exportado por verificar_caminos.py
    perfiles, excl = [], {}
    for pid in sondas:
        suf = "_measurement{0}_probe{1}".format(a.measurement_id, pid)
        fb = os.path.join(vdir, "bloques_longitud{0}.csv".format(suf))
        if estado[pid].startswith("EXCLUIDA"):
            continue
        if not os.path.isfile(fb):
            estado[pid] = "EXCLUIDA: no existe {0}".format(os.path.relpath(fb))
            continue
        bl = leer_bloques(fb)
        pr = leer_principal(os.path.join(vdir, "bloque_principal{0}.json".format(suf)))
        P = perfil(pid, bl, pr, a.min_ciclos_ruta)
        if not P:
            estado[pid] = "EXCLUIDA: sin bloques de ruta"
            continue
        perfiles.append(P)
        excl[pid] = leer_excluidos(os.path.join(vdir, "ciclos_excluidos{0}.csv".format(suf)))

    W()
    W("1. SONDAS")
    W("-" * 78)
    for pid in sondas:
        P = next((x for x in perfiles if x["pid"] == pid), None)
        if not P:
            W("  {0:<9} {1}".format(pid, estado[pid]))
            continue
        pp = P["rutas"][P["principal"]]
        e = excl.get(pid, {})
        W("  {0:<9} {1} ciclos | {2} rutas | periodo {3} -> {4}".format(
            pid, P["total_ciclos"], len(P["rutas"]), P["ini"].strftime(FMT), P["fin"].strftime(FMT)))
        W("            principal: {0}  ({1:.0f}% de los ciclos)".format(
            fmt(P["principal"]), 100.0 * pp["ciclos"] / P["total_ciclos"] if P["total_ciclos"] else 0))
        extra = []
        if e:
            extra.append("excluidos: " + ", ".join("{0} {1}".format(len(v), k) for k, v in sorted(e.items())))
        if P["n_descartadas"]:
            extra.append("{0} rutas con < {1} ciclos descartadas".format(P["n_descartadas"], a.min_ciclos_ruta))
        pv = params_verificacion(ldir, pid)
        if pv and pv != (a.max_hops, a.persistencia):
            extra.append("OJO: la verificacion usada se hizo con max-hops {0} y persistencia {1} (no los pedidos ahora)".format(*pv))
        if avisos_truncado(ldir, pid):
            extra.append("AVISO: rutas posiblemente TRUNCADAS por --max-hops {0}: re-extraer con un valor mayor".format(
                pv[0] if pv and pv[0] else a.max_hops))
        if P["ajustada"]:
            extra.append("AVISO: eleccion de la ruta principal AJUSTADA (el segundo bloque dura >= 80%)")
        if extra:
            W("            " + " | ".join(extra))
    if len(perfiles) < 2:
        W()
        W("Hay menos de 2 sondas utilizables: no se puede comparar.")
        guardar(out, salida, a.measurement_id)
        return 1

    # AS destino
    cnt_dest = Counter()
    for P in perfiles:
        for r, d in P["rutas"].items():
            cnt_dest[r[-1]] += d["ciclos"]
    dest = cnt_dest.most_common(1)[0][0]
    W()
    W("AS del destino (ultimo AS de las rutas, modal): AS{0}. Se excluye del analisis: todas las sondas lo comparten.".format(dest))
    ajenas = [P["pid"] for P in perfiles if any(r[-1] != dest for r in P["rutas"])]
    if ajenas:
        W("AVISO: las rutas de {0} terminan en otro AS; revisar que apunten al mismo destino.".format(", ".join(ajenas)))

    # 4. Matriz de AS
    mat = matriz_as(perfiles, dest, a.min_pct_as)
    W()
    W("2. AS COMPARTIDOS (en >= 2 sondas; % de ciclos de cada sonda que pasan por el AS; * = ruta principal)")
    W("-" * 78)
    pids = [P["pid"] for P in perfiles]
    if mat:
        W("  {0:<10}".format("AS") + "".join("{0:>11}".format(p) for p in pids))
        for asn, celdas in mat:
            W("  {0:<10}".format("AS" + asn) + "".join(
                "{0:>11}".format("{0:.1f}%{1}".format(celdas[p]["pct"], "*" if celdas[p]["ppal"] else "")) if p in celdas
                else "{0:>11}".format("-") for p in pids))
    else:
        W("  Ningun AS (salvo el del destino) aparece en dos sondas.")

    # 5. Pares
    pares = [analizar_par(A, B, dest, a) for A, B in combinations(perfiles, 2)]
    pares.sort(key=lambda p: (ORDEN_CAT.index(p["cat"]), -(p["rec"]["horas_cooc"] if p["rec"] else 0)))
    W()
    W("3. PARES DE SONDAS (ordenados por categoria y horas de coocurrencia)")
    W("-" * 78)
    for p in pares:
        r = p["rec"]
        if r:
            W("  {0} - {1}: {2}".format(p["a"], p["b"], p["cat"]))
            W("      tramo: {0} ({1}) | ambas sobre el tramo a la vez: {2:.1f} h = {3:.0f}% del periodo comun ({4:.0f} h)".format(
                fmt(r["tramo"]), r["pos"], r["horas_cooc"], r["pct_comun"], p["h_periodo_comun"]))
            W("      {0}: {1}{2} | {3}: {4}{5}".format(
                p["a"], fmt(r["ruta_a"]), " [principal]" if r["ppal_a"] else " [alterna]",
                p["b"], fmt(r["ruta_b"]), " [principal]" if r["ppal_b"] else " [alterna]"))
        else:
            W("  {0} - {1}: NO (no comparten ningun AS salvo el del destino)".format(p["a"], p["b"]))

    # 6. Grupos
    grupos = grupos_por_tramo(perfiles, pares, dest)
    W()
    W("4. GRUPOS CANDIDATOS (sondas que pasan por el mismo tramo; primero los de mas sondas con el tramo en su ruta principal)")
    W("-" * 78)
    if not grupos:
        W("  Ninguno: no hay un tramo compartido por dos o mas sondas.")
    for k, g in enumerate(grupos, 1):
        occ = sorted(q for q in g["sondas"] if q not in g["nucleo"])
        W("  G{0}: tramo {1}".format(k, fmt(g["tramo"])))
        W("      nucleo (tramo en su ruta principal): {0}{1}".format(
            ", ".join(g["nucleo"]) or "ninguna",
            "  -> {0:.1f} h a la vez".format(g["horas_nucleo"]) if len(g["nucleo"]) >= 2 else ""))
        if occ:
            W("      ocasionales (solo en rutas alternas): {0}  -> {1:.1f} h a la vez con todas".format(
                ", ".join(occ), g["horas_todas"]))
        for pid, m in sorted(g["sondas"].items()):
            W("        {0:<9} {1:5.1f}% de sus ciclos | {2}".format(
                pid, m["pct_ciclos"], "en su ruta principal" if m["en_principal"] else "solo en rutas alternas"))

    # ------------------------------------------------------------------------------------------------------
    # Eventos compartidos, calidad, linea de tiempo y recomendacion (todo a nivel de AS-path)
    # ------------------------------------------------------------------------------------------------------
    PP = {P["pid"]: P for P in perfiles}
    for P in perfiles:
        P["cad"] = float(P["cad"] or 900.0)
    cadmax = max(P["cad"] for P in perfiles)

    # 5. Eventos compartidos
    evs = []
    for P in perfiles:
        evs += eventos_de_sonda(P, excl.get(P["pid"], {}), P["cad"], a)
    clusters, sueltos = agrupar_eventos(evs, a.tol_eventos_h * 3600.0)
    clusters = [analizar_cluster(c, PP, dest) for c in clusters]
    cl_de = {id(m): c for c in clusters for m in c["miembros"]}
    mascaras = [(c["ini"], c["fin"]) for c in clusters if c["tipo"] == "transitorio"]
    W()
    W("5. EVENTOS COMPARTIDOS (la misma ventana en >= 2 sondas: ruta alterna o destino no alcanzado)")
    W("-" * 78)
    if not clusters:
        W("  Ninguno.")
    for k, c in enumerate(clusters, 1):
        c["id"] = "E{0}".format(k)
        W("  E{0} [{1}] {2} -> {3} ({4:.1f} h{5})".format(
            k, c["tipo"], hhmm(c["ini"]), hhmm(c["fin"]), c["dur_h"],
            "; sigue hasta el final de los datos" if c["tipo"] == "persistente" else ""))
        for m in sorted(c["miembros"], key=lambda x: (x["tipo"], x["pid"])):
            if m["tipo"] == "sin_destino":
                W("      {0:<9} destino no alcanzado: {1} ciclos ({2} -> {3})".format(
                    m["pid"], m["ciclos"], hhmm(m["ini"]), hhmm(m["fin"])))
            else:
                W("      {0:<9} ruta alterna {1}: {2} ciclos ({3} -> {4})".format(
                    m["pid"], fmt(m["ruta"]), m["ciclos"], hhmm(m["ini"]), hhmm(m["fin"])))
        if c["perdidos"] or c["nuevos"]:
            W("      dejan de usar: {0} | pasan a usar: {1}".format(
                ", ".join("AS" + x for x in sorted(c["perdidos"])) or "-", ", ".join("AS" + x for x in sorted(c["nuevos"])) or "-"))
        W("      elemento candidato comun: {0}".format(", ".join("AS" + x for x in sorted(c["candidato"])) or "ninguno"))
        W("      sondas sobre ese AS que NO se vieron afectadas: {0}".format(", ".join(c["no_afectadas"]) or "ninguna"))
        W("      lectura: " + lectura_cluster(c))
    if sueltos:
        W("  Eventos de una sola sonda (no compartidos): {0}".format(len(sueltos)))
        for m in sorted(sueltos, key=lambda x: x["ini"])[:12]:
            W("      {0:<9} {1} {2} -> {3} ({4:.1f} h){5}".format(
                m["pid"], desc_evento(m), hhmm(m["ini"]), hhmm(m["fin"]),
                (m["fin"] - m["ini"]).total_seconds() / 3600.0, " [persistente]" if m["persistente"] else ""))
        if len(sueltos) > 12:
            W("      ... ({0} mas, en eventos_compartidos_*.csv)".format(len(sueltos) - 12))

    # calidad por sonda
    cal = {P["pid"]: calidad_sonda(P, excl.get(P["pid"], {}), mascaras, P["cad"], a) for P in perfiles}

    # 6. Linea de tiempo y ventanas
    W()
    W("6. LINEA DE TIEMPO DE LOS GRUPOS (que sondas estan a la vez sobre el tramo; sin las ventanas de eventos compartidos)")
    W("-" * 78)
    ventanas = []
    nuc = [g for g in grupos if len(g["nucleo"]) >= 2]
    for k, g in enumerate(grupos, 1):
        if len(g["nucleo"]) < 2:
            continue
        segs = segmentos_grupo(g, mascaras, 1.0)
        W("  G{0} (tramo {1}):".format(k, fmt(g["tramo"])))
        if not segs:
            W("      sin ventanas de >= 1 h con dos o mas sondas")
        for s, e, on in segs:
            W("      {0} -> {1} ({2:.0f} h): {3}".format(hhmm(s), hhmm(e), (e - s).total_seconds() / 3600.0, ", ".join(on)))
            ventanas.append({"grupo": "G{0}".format(k), "tramo": fmt(g["tramo"]), "ini": s, "fin": e,
                             "horas": (e - s).total_seconds() / 3600.0, "sondas": list(on)})
        for c in clusters:
            if c["tipo"] == "transitorio" and any(p in g["sondas"] for p in c["pids"]):
                W("      (enmascarada: {0} {1} -> {2})".format(c["id"], hhmm(c["ini"]), hhmm(c["fin"])))
    if not nuc:
        W("  Sin grupos con nucleo de 2 o mas sondas.")

    # 7. Recomendacion final
    W()
    i_rec = len(out)
    W("7. RECOMENDACION FINAL (a nivel de AS-path)")
    W("-" * 78)
    rec = {}
    fuertes = [p for p in pares if p["cat"] == "FUERTE"]
    alt = [p for p in pares if p["cat"] == "POR_ALTERNAS"]
    reserva = {pid: c["motivos"] for pid, c in cal.items() if c["motivos"]}
    resumen, cand_pares, mejores, principales, en_res = [], [], [], [], []
    if nuc:
        g0 = nuc[0]
        k0 = grupos.index(g0) + 1
        principales = [p for p in g0["nucleo"] if p not in reserva]
        en_res = [p for p in g0["nucleo"] if p in reserva]
        for p in fuertes:
            ok = p["a"] not in reserva and p["b"] not in reserva
            cand_pares.append((0 if ok else 1, -len(p["rec"]["tramo"]), -p["rec"]["horas_cooc"], p))
        cand_pares.sort(key=lambda z: z[:3])
        mejores = sorted([v for v in ventanas if v["grupo"] == "G{0}".format(k0)],
                         key=lambda v: -(len(v["sondas"]) * (len(v["sondas"]) - 1) / 2.0) * v["horas"])[:3]
        top = [z for z in cand_pares if z[0] == 0][:2]
        resumen.append("RESUMEN: comparar " + " y ".join("{0}-{1} (tramo {2})".format(z[3]["a"], z[3]["b"], fmt(z[3]["rec"]["tramo"])) for z in top)
                       if top else "RESUMEN: no hay pares sin reserva en el nucleo; usar con cautela")
        if mejores:
            resumen.append("         en la ventana {0} -> {1} ({2:.0f} h, {3})".format(
                hhmm(mejores[0]["ini"]), hhmm(mejores[0]["fin"]), mejores[0]["horas"], ", ".join(mejores[0]["sondas"])))
        if clusters:
            resumen.append("         enmascarar {0} evento(s) compartido(s) transitorio(s); {1} cambio(s) persistente(s) de ruta".format(
                sum(1 for c in clusters if c["tipo"] == "transitorio"), sum(1 for c in clusters if c["tipo"] == "persistente")))
        if en_res:
            resumen.append("         sondas con reserva: " + ", ".join(en_res))
    else:
        resumen.append("RESUMEN: ninguna sonda comparte un tramo en su ruta principal con otra: no hay comparativa valida")
    for l_ in resumen:
        W("  " + l_)
    W()
    if nuc:
        W("  A. SONDAS A COMPARAR")
        W("     Nucleo: {0}  (tramo {1} en la ruta principal; G{2}).".format(", ".join(principales), fmt(g0["tramo"]), k0))
        for p in en_res:
            W("     Con reserva: {0}  ({1}). Usarla como contraste, no como base de la comparacion.".format(p, "; ".join(reserva[p])))
        rec["nucleo"], rec["reserva"] = principales, en_res
        W("  B. PARES, EN ORDEN DE PRIORIDAD (tramo mas largo y mas horas a la vez)")
        rec["pares"] = []
        for i, z in enumerate(cand_pares[:4], 1):
            p = z[3]
            r_ = p["rec"]
            W("     {0}) {1} - {2}: tramo {3}, {4:.0f} h a la vez ({5:.0f}% del periodo comun)".format(
                i, p["a"], p["b"], fmt(r_["tramo"]), r_["horas_cooc"], r_["pct_comun"]))
            rec["pares"].append({"a": p["a"], "b": p["b"], "tramo": fmt(r_["tramo"])})
        if len(cand_pares) > 4:
            W("     (los {0} pares restantes estan en la seccion 3)".format(len(cand_pares) - 4))
        W("  C. VENTANAS PARA RECORTAR LAS SALIDAS DEL HDP-HMM (seccion 6; detalle en ventanas_comparacion_*.csv)")
        for v in mejores:
            W("     {0} -> {1} ({2:.0f} h) con {3}".format(hhmm(v["ini"]), hhmm(v["fin"]), v["horas"], ", ".join(v["sondas"])))
        rec["ventanas"] = [{"ini": hhmm(v["ini"]), "fin": hhmm(v["fin"]), "sondas": v["sondas"]} for v in mejores]
        rec["resumen"] = resumen
    else:
        W("  A. Ninguna sonda comparte un tramo en su ruta principal con otra: no hay comparativa valida entre sondas.")
        for p in alt:
            W("     Solo por rutas alternas: {0} - {1} (tramo {2}, {3:.1f} h).".format(p["a"], p["b"], fmt(p["rec"]["tramo"]), p["rec"]["horas_cooc"]))
    if clusters:
        W("  D. EVENTOS COMPARTIDOS (seccion 5)")
    for c in clusters:
        if c["tipo"] == "transitorio":
            W("     {0}: enmascarar {1} -> {2} ({3:.1f} h) en {4}: evento de ruta o de alcanzabilidad asociado a {5}.".format(
                c["id"], hhmm(c["ini"]), hhmm(c["fin"]), c["dur_h"], ", ".join(c["pids"]),
                ", ".join("AS" + x for x in sorted(c["candidato"])) or "un elemento comun"))
        else:
            ctrl = sorted(set(c["no_afectadas"]))
            W("     {0}: cambio de ruta PERSISTENTE desde {1} en {2}{3}. Contrastarlo con el HDP-HMM; no tratarlo como degradacion.".format(
                c["id"], hhmm(c["ini"]), ", ".join(c["pids"]),
                " (siguen por el tramo: {0})".format(", ".join(ctrl)) if ctrl else " (sin sondas que sigan por el tramo)"))
    sin_pareja = [P["pid"] for P in perfiles if not any(P["pid"] in (p["a"], p["b"]) and p["cat"] in ("FUERTE", "POR_ALTERNAS") for p in pares)]
    if sin_pareja:
        W("  E. SIN TRAMO COMUN CON NADIE: {0}. Se pueden correr igual en el HDP-HMM como controles.".format(", ".join(sin_pareja)))
    cads_ = sorted({int(P["cad"]) for P in perfiles})
    eq = equivalencias_hdp(cadmax)
    W("  F. PARAMETROS (cadencia de la medicion: {0} s)".format("/".join(str(x) for x in cads_)))
    if len(cads_) > 1:
        W("     AVISO: las sondas tienen cadencias distintas: no se pueden comparar con los mismos parametros del HDP-HMM.")
    elif eq:
        W("     verificar_caminos --persistencia {0} = {1:.1f} h{2}.".format(
            a.persistencia, a.persistencia * eq["cad"] / 3600.0,
            "" if a.persistencia == eq["persistencia_1h"] else " (para 1 h usar --persistencia {0})".format(eq["persistencia_1h"])))
        W("     HDP-HMM, equivalentes a la corrida de referencia (900 s; min-dwell 4 = 1 h; gap 90 min = 6 ciclos): "
          "--min-dwell {0} --gap-minutes {1}".format(eq["min_dwell"], eq["gap_minutes"]))
        W("     Mismos flags en todas las sondas, periodo completo (no re-ajustar por ventana); recortar despues con la seccion 6.")
        rec["hdp"] = eq
    W("  G. ALCANCE")
    W("     Esta etapa solo compara AS-path: no mide RTT ni degradacion (eso se hace despues con el HDP-HMM) y no")
    W("     distingue por punto de entrada ni por router. Un AS compartido no implica un elemento fisico compartido.")
    guardar(out, salida, a.measurement_id)
    with open(os.path.join(salida, "recomendacion_measurement{0}.txt".format(a.measurement_id)), "w") as f:
        f.write("\n".join(out[i_rec:]) + "\n")
    exportar(salida, a.measurement_id, perfiles, pares, grupos, mat, dest, clusters, sueltos, ventanas, cal, rec)
    W()
    W("Resultados en: {0} (la seccion 7 tambien en recomendacion_measurement{1}.txt)".format(salida, a.measurement_id))
    return 0


def guardar(out, salida, mid):
    with open(os.path.join(salida, "resumen_candidatas_measurement{0}.txt".format(mid)), "w") as f:
        f.write("\n".join(out) + "\n")


def iv_txt(iv):
    return ";".join("{0}/{1}".format(s.strftime(FMT), e.strftime(FMT)) for s, e in iv)


def exportar(salida, mid, perfiles, pares, grupos, mat, dest, clusters, sueltos, ventanas, cal, rec):
    with open(os.path.join(salida, "candidatas_pares_measurement{0}.csv".format(mid)), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sonda_a", "sonda_b", "categoria", "tramo", "posicion", "horas_cooc", "pct_periodo_comun",
                    "ruta_a", "principal_a", "ruta_b", "principal_b", "intervalos_cooc"])
        for p in pares:
            r = p["rec"]
            w.writerow([p["a"], p["b"], p["cat"]] + (
                [fmt(r["tramo"]), r["pos"], "{0:.1f}".format(r["horas_cooc"]), "{0:.1f}".format(r["pct_comun"]),
                 fmt(r["ruta_a"]), int(r["ppal_a"]), fmt(r["ruta_b"]), int(r["ppal_b"]), iv_txt(r["iv"])] if r else [""] * 9))
    with open(os.path.join(salida, "candidatas_as_measurement{0}.csv".format(mid)), "w", newline="") as f:
        w = csv.writer(f)
        pids = [P["pid"] for P in perfiles]
        w.writerow(["as"] + ["pct_{0}".format(p) for p in pids] + ["principal_{0}".format(p) for p in pids])
        for asn, c in mat:
            w.writerow(["AS" + asn] + ["{0:.1f}".format(c[p]["pct"]) if p in c else "" for p in pids] +
                       [int(c[p]["ppal"]) if p in c else "" for p in pids])
    with open(os.path.join(salida, "eventos_compartidos_measurement{0}.csv".format(mid)), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["evento", "compartido", "tipo_grupo", "sonda", "tipo", "inicio", "fin", "ciclos", "ruta", "persistente", "candidato"])
        for c in clusters:
            for m in c["miembros"]:
                w.writerow([c["id"], 1, c["tipo"], m["pid"], m["tipo"], m["ini"].strftime(FMT), m["fin"].strftime(FMT),
                            m["ciclos"], fmt(m["ruta"]) if m["ruta"] else "", int(m["persistente"]),
                            ">".join(sorted(c["candidato"]))])
        for m in sueltos:
            w.writerow(["", 0, "", m["pid"], m["tipo"], m["ini"].strftime(FMT), m["fin"].strftime(FMT), m["ciclos"],
                        fmt(m["ruta"]) if m["ruta"] else "", int(m["persistente"]), ""])
    with open(os.path.join(salida, "ventanas_comparacion_measurement{0}.csv".format(mid)), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["grupo", "tramo", "inicio", "fin", "horas", "sondas"])
        for v in ventanas:
            w.writerow([v["grupo"], v["tramo"], v["ini"].strftime(FMT), v["fin"].strftime(FMT), "{0:.1f}".format(v["horas"]), ",".join(v["sondas"])])
    js = {"measurement": mid, "as_destino": dest,
          "sondas": {P["pid"]: {"ciclos": P["total_ciclos"], "principal": fmt(P["principal"]), "cadencia_s": P["cad"],
                               "calidad": cal.get(P["pid"]),
                               "rutas": {fmt(r): {"ciclos": d["ciclos"], "horas": round(d["horas"], 1)}
                                         for r, d in P["rutas"].items()}} for P in perfiles},
          "pares": [{"a": p["a"], "b": p["b"], "categoria": p["cat"],
                     "tramo": fmt(p["rec"]["tramo"]) if p["rec"] else None,
                     "horas_cooc": round(p["rec"]["horas_cooc"], 1) if p["rec"] else None,
                     "intervalos_cooc": [[s.strftime(FMT), e.strftime(FMT)] for s, e in p["rec"]["iv"]] if p["rec"] else []}
                    for p in pares],
          "grupos": [{"tramo": fmt(g["tramo"]), "sondas": sorted(g["sondas"]), "nucleo": g["nucleo"],
                      "horas_todas": round(g["horas_todas"], 1), "horas_nucleo": round(g["horas_nucleo"], 1),
                      "intervalos": {pid: [[s.strftime(FMT), e.strftime(FMT)] for s, e in m["iv"]] for pid, m in g["sondas"].items()}}
                     for g in grupos],
          "eventos_compartidos": [{"id": c["id"], "tipo": c["tipo"], "ini": c["ini"].strftime(FMT), "fin": c["fin"].strftime(FMT),
                                   "sondas": c["pids"], "candidato": sorted(c["candidato"]), "no_afectadas": c["no_afectadas"],
                                   "lectura": lectura_cluster(c)} for c in clusters],
          "recomendacion": rec}
    with open(os.path.join(salida, "candidatas_measurement{0}.json".format(mid)), "w") as f:
        json.dump(js, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    sys.exit(main())
