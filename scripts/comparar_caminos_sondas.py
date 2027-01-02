#!/usr/bin/env python3
"""
Comparativa de caminos entre sondas RIPE Atlas (misma measurement).

Entrada (por sonda, generados por verifica_caminos.py):
  - bloques_longitud_consolidado_msm<id>_probe<pid>.csv   (o bloques_longitud_msm<id>_probe<pid>.csv)
  - tramos_msm<id>_probe<pid>.csv                         (para los cortes sin alcance)

Salidas:
  - Ventanas compartidas en 3 niveles (N1 camino exacto, N2 troncal/IXP, N3 upstream de entrada)
  - Eventos simultáneos (puntos de cambio y cortes alineados en el tiempo entre sondas)
  - Cortes sin alcance (por sonda y simultáneos)
  - CSVs: comparativa_{exacta,troncal,upstream,eventos,cortes,rtt,parpadeos}_msm<id>.csv (en path_<id>/ junto a los de verifica_caminos.py)
"""
import argparse
import json
import os
import re
import time
import urllib.request

import pandas as pd

UMBRAL_COBERTURA_AVISO = 0.95
UMBRAL_FRAC_CIEGOS_DIRECTO = 0.5   # >= esto, un camino de 2 tokens no se etiqueta DIRECTO
DIR_DATOS = "."    # carpeta de los CSV de verifica_caminos.py (path_<msm>)
DIR_SALIDA = "."   # carpeta donde se escriben los CSV y el visor de la comparativa


def _ruta(nombre: str) -> str:
    return os.path.join(DIR_DATOS, nombre)


def _ruta_sal(nombre: str) -> str:
    return os.path.join(DIR_SALIDA, nombre)


SIN_ALCANCE = "SIN_ALCANCE"
SIN_ALCANCE_LOCAL = "SIN_ALCANCE_LOCAL"   # corte cuyo traceroute no sale de la red local (<= --max-saltos-local hops)


# ----------------------------------------------------------------------------------------------
# Metadatos de sondas (RIPE Atlas / RIPEstat)
# ----------------------------------------------------------------------------------------------
def consultar_json_url(url: str, reintentos: int = 2, timeout: int = 10):
    headers = {
        "User-Agent": "Mozilla/5.0 (RIPE-Atlas-Path-Analyzer/1.7)",
        "Accept": "application/json",
    }
    for intento in range(reintentos + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            if intento < reintentos:
                time.sleep(0.6)
            else:
                return None
    return None


def obtener_metadatos_sonda(probe_id: str, df_sonda: pd.DataFrame, usar_api: bool = True) -> dict:
    """ASN (traza), ASN v4/v6, Owner y País. Con usar_api=False no consulta la red."""
    asn_local = "-"
    es_ipv6 = False
    if not df_sonda.empty:
        primer_token = str(df_sonda["camino"].iloc[0]).split("->")[0].strip()
        if primer_token.startswith("AS"):
            asn_local = primer_token
        if "target_ip" in df_sonda.columns:
            es_ipv6 = ":" in str(df_sonda["target_ip"].iloc[0])

    info = {
        "probe_id": str(probe_id), "asn_traza": asn_local, "asn_v4": "-", "asn_v6": "-",
        "owner": "No disponible", "pais": "-",
    }
    desc_sonda = ""
    if usar_api:
        data_probe = consultar_json_url(f"https://atlas.ripe.net/api/v2/probes/{probe_id}/")
        if data_probe:
            info["pais"] = data_probe.get("country_code") or "-"
            asn_v4, asn_v6 = data_probe.get("asn_v4"), data_probe.get("asn_v6")
            info["asn_v4"] = f"AS{asn_v4}" if asn_v4 else "-"
            info["asn_v6"] = f"AS{asn_v6}" if asn_v6 else "-"
            desc_sonda = (data_probe.get("description") or "").strip()

    if es_ipv6 and info["asn_v6"] == "-" and asn_local.startswith("AS"):
        info["asn_v6"] = f"{asn_local}*"
    elif not es_ipv6 and info["asn_v4"] == "-" and asn_local.startswith("AS"):
        info["asn_v4"] = f"{asn_local}*"

    asn_num = None
    if asn_local.startswith("AS") and asn_local[2:].isdigit():
        asn_num = asn_local[2:]
    elif info["asn_v6"].replace("*", "").startswith("AS"):
        asn_num = info["asn_v6"].replace("*", "")[2:]
    elif info["asn_v4"].replace("*", "").startswith("AS"):
        asn_num = info["asn_v4"].replace("*", "")[2:]

    holder = None
    if usar_api and asn_num:
        data_as = consultar_json_url(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn_num}")
        if data_as:
            holder = data_as.get("data", {}).get("holder")

    if holder and desc_sonda and holder.lower() not in desc_sonda.lower():
        info["owner"] = f"{holder} ({desc_sonda})"
    elif holder:
        info["owner"] = holder
    elif desc_sonda:
        info["owner"] = desc_sonda
    return info



# ----------------------------------------------------------------------------------------------
# Owners de los ASN que aparecen en los caminos (para el visor HTML)
# ----------------------------------------------------------------------------------------------
# Tier-1 / grandes carriers de tránsito reconocidos (lista editable). Se marca "/ Tier-1" junto al nombre.
TIER1_ASN = {
    "AS174": "Cogent", "AS701": "Verizon", "AS1299": "Arelion", "AS2914": "NTT", "AS3257": "GTT",
    "AS3320": "Deutsche Telekom", "AS3356": "Lumen", "AS5511": "Orange", "AS6453": "Tata", "AS6461": "Zayo",
    "AS6762": "Telecom Italia Sparkle", "AS7018": "AT&T", "AS12956": "Telxius",
}
_SUFIJOS_EMPRESA = re.compile(
    r"\b(S\.?A\.?U?\.?|S\.?R\.?L\.?|S\.?A\.?S\.?|LTDA\.?|LLC|INC\.?|LTD\.?|S\.?P\.?A\.?|GMBH|B\.?V\.?|CORP\.?|CO\.?)\s*$", re.I)


def nombre_corto_owner(holder: str, max_len: int = 30) -> str:
    """'HANDLE - Empresa S.A., CL' -> 'Empresa'. Acorta el holder de RIPEstat para mostrarlo en el grafo."""
    h = (holder or "").strip()
    if not h:
        return ""
    if " - " in h:
        h = h.split(" - ", 1)[1]
    h = re.sub(r",\s*[A-Z]{2}$", "", h).strip()
    for _ in range(3):
        h = _SUFIJOS_EMPRESA.sub("", h).strip(" ,.")
    return h if len(h) <= max_len else h[: max_len - 1].rstrip() + "…"


def obtener_owners_asn(tokens: list, usar_api: bool = True, ruta_cache: str = "owners_asn_cache.json") -> dict:
    """token 'ASxxxx' -> 'Owner' o 'Owner / Tier-1'. Usa RIPEstat (as-overview) y un caché local en JSON."""
    cache = {}
    if os.path.exists(ruta_cache):
        try:
            with open(ruta_cache, encoding="utf-8") as f:
                cache = json.load(f)
        except Exception:
            cache = {}
    out, cambio = {}, False
    for t in sorted({x for x in tokens if re.fullmatch(r"AS\d+", x)}):
        nombre = cache.get(t)
        if nombre is None:
            nombre = ""
            if usar_api:
                data = consultar_json_url(f"https://stat.ripe.net/data/as-overview/data.json?resource={t}")
                holder = (data or {}).get("data", {}).get("holder") if data else None
                if holder:
                    nombre = nombre_corto_owner(holder)
                    cache[t], cambio = nombre, True
        if t in TIER1_ASN:
            nombre = TIER1_ASN[t]
        out[t] = f"{nombre} / Tier-1" if (t in TIER1_ASN and nombre) else nombre
    if cambio:
        try:
            with open(ruta_cache, "w", encoding="utf-8") as f:
                json.dump(cache, f, ensure_ascii=False, indent=0)
        except Exception:
            pass
    return out


# ----------------------------------------------------------------------------------------------
# Normalización de caminos por nivel
# ----------------------------------------------------------------------------------------------
def tokens_camino(camino: str) -> list:
    return [p.strip() for p in str(camino).split("->") if p.strip()]


def _etiqueta_dos_tokens(destino: str, frac_ciegos: float) -> str:
    if frac_ciegos >= UMBRAL_FRAC_CIEGOS_DIRECTO:
        return f"[SALTOS_CIEGOS] -> {destino}"
    return f"DIRECTO -> {destino}"


def normalizar_camino_sufijo(camino: str, frac_ciegos: float) -> str:
    """
    Nivel 2 (troncal): quita la primera milla.
      - Si el camino tiene un IXP, se conserva desde el primer IXP (IXP -> ... -> destino).
      - Si no, se quita solo el primer token (AS de origen).
      - Camino de 2 tokens: DIRECTO si <50% de los ciclos tuvo saltos ciegos; si no [SALTOS_CIEGOS].
    """
    partes = tokens_camino(camino)
    if len(partes) <= 1:
        return str(camino)
    idx_ixp = next((i for i, p in enumerate(partes) if p.startswith("IXP:")), None)
    if idx_ixp is not None:
        return " -> ".join(partes[idx_ixp:])
    if len(partes) == 2:
        return _etiqueta_dos_tokens(partes[1], frac_ciegos)
    return " -> ".join(partes[1:])


def normalizar_upstream_destino(camino: str, frac_ciegos: float) -> str:
    """Nivel 3: los últimos 2 tokens ('... -> upstream -> destino')."""
    partes = tokens_camino(camino)
    if len(partes) == 2:
        return _etiqueta_dos_tokens(partes[1], frac_ciegos)
    if len(partes) > 2:
        return " -> ".join(partes[-2:])
    return str(camino)


def clasificar_rol_fallback(df: pd.DataFrame) -> pd.Series:
    ciclos_por_camino = df.groupby("camino")["ciclos"].sum().sort_values(ascending=False)
    principal = ciclos_por_camino.index[0]
    ultimo = df["camino"].iloc[-1]
    ult_dur = float(df["duracion_h"].iloc[-1]) if "duracion_h" in df.columns else 0.0

    def _rol(row):
        if row["camino"] == principal:
            return "PRINCIPAL"
        if row["camino"] == ultimo and ult_dur >= 48.0:
            return "ALTERNA_ESTRUCTURAL"
        return "ALTERNA_TEMPORAL"

    return df.apply(_rol, axis=1)


# ----------------------------------------------------------------------------------------------
# Carga de datos por sonda
# ----------------------------------------------------------------------------------------------
def estimar_intervalo_s(msm_id: int, probe_ids: list) -> int:
    """Mediana de (fin-inicio)/(ciclos-1) de los tramos con >=10 ciclos, redondeada al minuto."""
    vals = []
    for pid in probe_ids:
        ruta = _ruta(f"tramos_msm{msm_id}_probe{pid}.csv")
        if not os.path.exists(ruta):
            continue
        t = pd.read_csv(ruta)
        t = t[t["ciclos"] >= 10]
        if t.empty:
            continue
        dur = (pd.to_datetime(t["fin"]) - pd.to_datetime(t["inicio"])).dt.total_seconds()
        vals.extend((dur / (t["ciclos"] - 1)).tolist())
    if not vals:
        return 1800
    mediana = float(pd.Series(vals).median())
    return max(60, int(round(mediana / 60.0)) * 60)


def cargar_bloques_sondas(msm_id: int, probe_ids: list, usar_sin_consolidar: bool = False, usar_api: bool = True):
    frames, metadatos, targets = [], [], set()
    for pid in probe_ids:
        archivo_cons = _ruta(f"bloques_longitud_consolidado_msm{msm_id}_probe{pid}.csv")
        archivo_base = _ruta(f"bloques_longitud_msm{msm_id}_probe{pid}.csv")
        if usar_sin_consolidar:
            archivo = archivo_base
        elif os.path.exists(archivo_cons):
            archivo = archivo_cons
        elif os.path.exists(archivo_base):
            print(f"[INFO] Sonda {pid}: no se encontró consolidado; usando respaldo {archivo_base}")
            archivo = archivo_base
        else:
            print(f"[ADVERTENCIA] No se encontró {archivo_cons} ni {archivo_base}. Se omitirá esta sonda.")
            continue
        if not os.path.exists(archivo):
            print(f"[ADVERTENCIA] No se encontró el archivo: {archivo}. Se omitirá esta sonda.")
            continue
        df = pd.read_csv(archivo)
        if df.empty:
            print(f"[ADVERTENCIA] El archivo {archivo} está vacío.")
            continue
        print(f"[OK] Sonda {pid} cargada desde: {archivo} ({len(df)} bloques)")

        if "target_ip" in df.columns:
            targets.update(t for t in df["target_ip"].dropna().astype(str).unique() if t and t != "DESCONOCIDA")
        else:
            df["target_ip"] = "DESCONOCIDA"
        if "min_hops" not in df.columns:
            base = df["longitud"] if "longitud" in df.columns else 0
            df["min_hops"], df["max_hops"] = base, base
        if "ciclos_ciegos" not in df.columns:
            df["ciclos_ciegos"] = 0
        if "ciclos_registrados" not in df.columns:
            df["ciclos_registrados"] = df["ciclos"]
        if "ciclos_esperados" not in df.columns:
            df["ciclos_esperados"] = df["ciclos"]
        if "rol_camino" not in df.columns:
            df["rol_camino"] = clasificar_rol_fallback(df)
        if "rtt_mediano_ms" not in df.columns:
            df["rtt_mediano_ms"] = float("nan")   # CSV de una versión anterior de verifica_caminos.py

        df["camino"] = df["camino"].astype(str).str.strip()
        df["probe_id"] = str(pid)
        df["dt_inicio"] = pd.to_datetime(df["inicio"])
        df["dt_fin"] = pd.to_datetime(df["fin"])
        df["plegado"] = False
        df = df.sort_values("dt_inicio").reset_index(drop=True)
        metadatos.append(obtener_metadatos_sonda(str(pid), df, usar_api))
        frames.append(df)

    if not frames:
        raise FileNotFoundError("No se pudo cargar ningún archivo válido de bloques.")
    target_global = ", ".join(sorted(targets)) if targets else "DESCONOCIDA"
    return frames, metadatos, target_global


def cargar_cortes_sonda(msm_id: int, pid: str, intervalo_s: int, min_ciclos: int, gap_ciclos: int, max_saltos_local: int = 2, solo_breves: bool = False) -> list:
    """
    Cortes sin alcance de una sonda desde el CSV de tramos: tramos NO_ALCANZADO unidos cuando
    entre ellos hay a lo sumo 'gap_ciclos' ciclos alcanzados, con >= min_ciclos ciclos sin alcance.
    Devuelve [(inicio, fin_ef, ciclos, tipo, max_saltos)] donde fin_ef = último ciclo del corte + un
    intervalo y tipo = "LOCAL" si ningún traceroute del corte pasó de 'max_saltos_local' hops (falla de
    la sonda o de su red local, no del camino) o "RED" en otro caso.
    """
    ruta = _ruta(f"tramos_msm{msm_id}_probe{pid}.csv")
    if not os.path.exists(ruta):
        if not solo_breves:
            print(f"[ADVERTENCIA] Sonda {pid}: no se encontró {ruta}; no se pueden calcular sus cortes sin alcance.")
        return []
    t = pd.read_csv(ruta)
    t = t[t["estado_alcance"] == "NO_ALCANZADO"].copy()
    if t.empty:
        return []
    t["dt_i"], t["dt_f"] = pd.to_datetime(t["inicio"]), pd.to_datetime(t["fin"])
    t = t.sort_values("dt_i")
    tol = 120
    max_gap = (gap_ciclos + 1) * intervalo_s + tol
    runs = []
    for _, r in t.iterrows():
        if runs and (r["dt_i"] - runs[-1]["fin"]).total_seconds() <= max_gap:
            runs[-1]["fin"] = r["dt_f"]
            runs[-1]["ciclos"] += int(r["ciclos"])
            runs[-1]["saltos"] = max(runs[-1]["saltos"], int(r["saltos"]))
            runs[-1]["bucle"] += int(r.get("ciclos_bucle", 0) or 0)
        else:
            runs.append({"inicio": r["dt_i"], "fin": r["dt_f"], "ciclos": int(r["ciclos"]), "saltos": int(r["saltos"]),
                         "bucle": int(r.get("ciclos_bucle", 0) or 0)})
    delta = pd.Timedelta(seconds=intervalo_s)
    def tipo_corte(r):
        if r["saltos"] <= max_saltos_local:
            return "LOCAL"
        return "BUCLE" if r["bucle"] >= 0.5 * r["ciclos"] else "RED"   # BUCLE: >= 50% de los ciclos rebotan entre <= 2 routers
    sel = (lambda r: r["ciclos"] < min_ciclos) if solo_breves else (lambda r: r["ciclos"] >= min_ciclos)
    return [(r["inicio"], r["fin"] + delta, r["ciclos"], tipo_corte(r), r["saltos"]) for r in runs if sel(r)]


def cargar_huecos(msm_id: int, pid: str) -> list:
    """Huecos de datos de una sonda [(inicio, fin)] desde huecos_msm<m>_probe<p>.csv (None si no existe)."""
    ruta = _ruta(f"huecos_msm{msm_id}_probe{pid}.csv")
    if not os.path.exists(ruta):
        return None
    h = pd.read_csv(ruta)
    return [(pd.Timestamp(a), pd.Timestamp(b)) for a, b in zip(h["inicio"], h["fin"])] if not h.empty else []


def _segundos_sin_datos(huecos, t0, t1, intervalo_s) -> float:
    """Segundos de [t0, t1] cubiertos por huecos de datos (un hueco empieza un intervalo después del último registro)."""
    tot = 0.0
    for a, b in huecos:
        a2 = a + pd.Timedelta(seconds=intervalo_s)
        lo, hi = max(a2, t0), min(b, t1)
        if hi > lo:
            tot += (hi - lo).total_seconds()
    return tot


def cortes_breves_simultaneos(cortes, breves, intervalo_s, tol_seg, min_sondas=3):
    """
    Cortes de red por debajo del mínimo (p. ej. 1-2 ciclos) que ocurren a la vez en varias sondas.
    Agrupa por inicio cercano (<= 2 intervalos) los cortes no LOCAL, regulares y breves; cuenta también las sondas
    que ya estaban sin alcance en ese instante. Informa los grupos con al menos un corte breve y >= min_sondas sondas.
    """
    ev = [(c[0], c[1], pid, c[2], c[3], True) for pid, cs in breves.items() for c in cs if c[3] != "LOCAL"]
    ev += [(c[0], c[1], pid, c[2], c[3], False) for pid, cs in cortes.items() for c in cs if c[3] != "LOCAL"]
    ev.sort(key=lambda e: e[0])
    ventana = pd.Timedelta(seconds=2 * intervalo_s + tol_seg)
    grupos, act = [], []
    for e in ev:
        if act and e[0] - act[0][0] <= ventana:
            act.append(e)
        else:
            if act:
                grupos.append(act)
            act = [e]
    if act:
        grupos.append(act)
    salida = []
    for g in grupos:
        if not any(e[5] for e in g):
            continue
        t0 = g[0][0]
        en_g = {e[2] for e in g}
        previos = sorted({pid for pid, cs in cortes.items() if pid not in en_g and any(c[0] < t0 < c[1] and c[3] != "LOCAL" for c in cs)})
        if len(en_g) + len(previos) >= min_sondas:
            salida.append({"inicio": t0, "fin": max(e[1] for e in g), "en_grupo": sorted(g, key=lambda e: e[2]), "previos": previos})
    return salida


# ----------------------------------------------------------------------------------------------
# Parpadeos conjuntos: tramos breves CON alcance por un camino distinto del principal, a la vez en varias sondas
# ----------------------------------------------------------------------------------------------
def cargar_parpadeos_sonda(msm_id: int, pid: str, intervalo_s: int, max_ciclos: int = 3) -> list:
    """
    Tramos breves (<= max_ciclos ciclos) de una sonda que llegan al destino por un camino distinto de su camino modal
    (el de más ciclos alcanzados). Devuelve [(inicio, fin_ef, ciclos, camino)] con fin_ef = último ciclo + un intervalo.
    Sale de tramos_msm<m>_probe<p>.csv (verifica_caminos.py); los bloques sostenidos no los contienen.
    """
    ruta = _ruta(f"tramos_msm{msm_id}_probe{pid}.csv")
    if not os.path.exists(ruta):
        return []
    t = pd.read_csv(ruta)
    t = t[t["estado_alcance"] == "ALCANZADO"].copy()
    if t.empty:
        return []
    t["ciclos"] = t["ciclos"].astype(int)
    modal = t.groupby("as_ixp_path")["ciclos"].sum().idxmax()
    t = t[(t["as_ixp_path"] != modal) & (t["ciclos"] <= max_ciclos)]
    delta = pd.Timedelta(seconds=intervalo_s)
    return [(pd.Timestamp(r["inicio"]), pd.Timestamp(r["fin"]) + delta, int(r["ciclos"]), str(r["as_ixp_path"])) for _, r in t.iterrows()]


def _upstream_parpadeo(camino: str, origen: str) -> str:
    """Upstream (últimos 2 tokens) del camino de un parpadeo; quita el AS de origen de la sonda si encabeza la traza."""
    tk = tokens_camino(camino)
    if tk and tk[0] == origen:
        tk = tk[1:]
    if len(tk) <= 1:
        return f"DIRECTO -> {tk[-1]}" if tk else str(camino)
    return " -> ".join(tk[-2:])


def calcular_parpadeos_conjuntos(parp_por_sonda: dict, df_pre, intervalo_s: int, tol_seg: int, min_sondas: int = 3, min_rep: int = 3):
    """
    Agrupa los parpadeos (ver cargar_parpadeos_sonda) que empiezan a la vez (<= 2 intervalos) en >= 2 sondas y que ocurren
    dentro de su camino PRINCIPAL. Un grupo se muestra en el visor si cumple alguno de:
      - 'n_sondas':  participan >= min_sondas sondas;
      - 'destino_comun': >= 2 sondas parpadean hacia el mismo upstream N3;
      - 'recurrente': el mismo conjunto de (sonda, camino) se repite >= min_rep veces.
    Devuelve una lista de dicts en orden cronológico (todos los grupos con >= 2 sondas; 'motivo' vacío = coincidencia probable).
    """
    origen = {}
    for pid, g in df_pre.groupby("probe_id"):
        dur = {}
        for _, r in g.iterrows():
            tk = tokens_camino(r["camino_exacto"])
            if tk:
                dur[tk[0]] = dur.get(tk[0], 0) + (r["dt_fin_ef"] - r["dt_inicio"]).total_seconds()
        origen[pid] = max(dur, key=dur.get) if dur else ""

    def en_principal(pid, t):
        g = df_pre[df_pre["probe_id"] == pid]
        return bool(((g["dt_inicio"] <= t) & (t < g["dt_fin_ef"]) & (g["rol_camino"] == "PRINCIPAL")).any())

    ev = []
    for pid, lst in parp_por_sonda.items():
        for t0, t1, ciclos, camino in lst:
            if en_principal(pid, t0):
                ev.append((t0, t1, pid, ciclos, camino))
    ev.sort(key=lambda e: e[0])
    ventana = pd.Timedelta(seconds=2 * intervalo_s + tol_seg)
    cl = []
    for e in ev:
        if cl and e[0] - cl[-1][0][0] <= ventana:
            cl[-1].append(e)
        else:
            cl.append([e])
    grupos = []
    for g in cl:
        por_sonda = {}
        for t0, t1, pid, ciclos, camino in g:
            d = por_sonda.setdefault(pid, {"p": pid, "t0": t0, "t1": t1, "ciclos": 0, "caminos": []})
            d["t0"], d["t1"] = min(d["t0"], t0), max(d["t1"], t1)
            d["ciclos"] += ciclos
            if camino not in d["caminos"]:
                d["caminos"].append(camino)
        if len(por_sonda) < 2:
            continue
        sondas = sorted(por_sonda.values(), key=lambda d: d["p"])
        for d in sondas:
            d["camino"] = " | ".join(d["caminos"])
            d["up"] = _upstream_parpadeo(d["caminos"][0], origen.get(d["p"], ""))
        t0 = min(d["t0"] for d in sondas)
        ups = {}
        for d in sondas:
            ups.setdefault(d["up"], []).append(d["p"])
        comun = max(ups.items(), key=lambda kv: len(kv[1]))
        dest_comun = comun[0] if len(comun[1]) >= 2 else ""
        nact = int(((df_pre["dt_inicio"] <= t0) & (t0 < df_pre["dt_fin_ef"])).groupby(df_pre["probe_id"]).any().sum())
        grupos.append({"t0": t0, "t1": max(d["t1"] for d in sondas), "sondas": sondas, "nact": nact,
                       "dest3": dest_comun, "clave": frozenset((d["p"], d["camino"]) for d in sondas)})
    cuenta = {}
    for g in grupos:
        cuenta[g["clave"]] = cuenta.get(g["clave"], 0) + 1
    rec_ids = {}
    for i, g in enumerate(grupos, 1):
        g["id"] = f"F{i}"
        motivo = []
        if len(g["sondas"]) >= min_sondas:
            motivo.append(f"{len(g['sondas'])} sondas")
        if g["dest3"]:
            motivo.append(f"destino común N3 ({g['dest3']})")
        g["nrep"] = cuenta[g["clave"]]
        g["rec"] = ""
        if g["nrep"] >= min_rep:
            g["rec"] = rec_ids.setdefault(g["clave"], f"FR{len(rec_ids) + 1}")
            motivo.append(f"recurrente {g['rec']} ({g['nrep']} veces)")
        g["motivo"] = motivo
    return grupos


def imprimir_parpadeos_cli(grupos, msm_id, intervalo_s):
    vis = [g for g in grupos if g["motivo"]]
    print(LINEA)
    print(f" PARPADEOS CONJUNTOS (tramos de 1-3 ciclos CON alcance, por un camino distinto del principal, en >= 2 sondas a la vez) | MSM ID: {msm_id}")
    print(LINEA)
    if not vis:
        print(" (ninguno cumple los criterios: >= 3 sondas, destino común N3 o recurrencia)")
    for g in vis:
        print(f" {g['id']:<4}| {g['t0']} -> {g['t1']} | {len(g['sondas'])}/{g['nact']} sondas | {' · '.join(g['motivo'])}")
        for d in g["sondas"]:
            print(f"      {d['p']:<8}: {d['ciclos']} ciclo(s) | {d['camino']}")
    ocultos = len(grupos) - len(vis)
    if ocultos:
        print(f" * {ocultos} grupo(s) de 2 sondas sin destino común ni recurrencia (coincidencia probable): solo en el CSV.")
    print(" * Estos tramos no están en los bloques ni en las ventanas ni en los eventos: son cambios de camino breves que vuelven al principal.")
    print(LINEA)


def exportar_parpadeos_csv(grupos, ruta):
    cols = ["grupo_id", "inicio", "fin", "duracion_min", "n_sondas", "n_activas", "sondas_ids", "ciclos_por_sonda", "caminos_por_sonda",
            "destino_comun_upstream", "motivo", "recurrente", "en_visor"]
    filas = [{
        "grupo_id": g["id"], "inicio": g["t0"], "fin": g["t1"], "duracion_min": round((g["t1"] - g["t0"]).total_seconds() / 60, 1),
        "n_sondas": len(g["sondas"]), "n_activas": g["nact"], "sondas_ids": ", ".join(d["p"] for d in g["sondas"]),
        "ciclos_por_sonda": "; ".join(f"{d['p']}:{d['ciclos']}" for d in g["sondas"]),
        "caminos_por_sonda": "; ".join(f"{d['p']}: {d['camino']}" for d in g["sondas"]),
        "destino_comun_upstream": g["dest3"], "motivo": "; ".join(g["motivo"]), "recurrente": g["rec"], "en_visor": "si" if g["motivo"] else "no",
    } for g in grupos]
    pd.DataFrame(filas, columns=cols).to_csv(ruta, index=False, encoding="utf-8")


# ----------------------------------------------------------------------------------------------
# Alternas que son silencios del camino principal
# ----------------------------------------------------------------------------------------------
def _es_subsecuencia_propia(alt: list, principal: list) -> bool:
    if len(alt) >= len(principal) or not alt:
        return False
    if alt[0] != principal[0] or alt[-1] != principal[-1]:
        return False
    it = iter(principal)
    return all(tok in it for tok in alt)


def fusionar_contiguos(df: pd.DataFrame, intervalo_s: int) -> pd.DataFrame:
    """Une filas consecutivas de una sonda con igual camino y rol (separadas por <= 1,5 intervalos)."""
    df = df.sort_values("dt_inicio").reset_index(drop=True)
    sumas = ["ciclos", "ciclos_ciegos", "ciclos_registrados", "ciclos_esperados"]
    filas = []
    for _, r in df.iterrows():
        r = r.to_dict()
        if (
            filas
            and filas[-1]["camino"] == r["camino"]
            and filas[-1]["rol_camino"] == r["rol_camino"]
            and (r["dt_inicio"] - filas[-1]["dt_fin"]).total_seconds() <= 1.5 * intervalo_s
        ):
            a = filas[-1]
            a["dt_fin"], a["fin"] = r["dt_fin"], r["fin"]
            for c in sumas:
                a[c] = a[c] + r[c]
            a["min_hops"] = min(a["min_hops"], r["min_hops"])
            a["max_hops"] = max(a["max_hops"], r["max_hops"])
            a["plegado"] = bool(a["plegado"] or r["plegado"])
        else:
            filas.append(r)
    out = pd.DataFrame(filas)
    out["frac_ciegos"] = (out["ciclos_ciegos"] / out["ciclos"].where(out["ciclos"] > 0, 1)).round(4)
    out["cobertura"] = (out["ciclos_registrados"] / out["ciclos_esperados"].where(out["ciclos_esperados"] > 0, 1)).round(4)
    out["duracion_h"] = ((out["dt_fin"] - out["dt_inicio"]).dt.total_seconds() / 3600.0).round(2)
    return out


def plegar_alternas_ciegas(df: pd.DataFrame, intervalo_s: int):
    """
    Una alterna que es el camino principal con algún token menos (mismo primer y último token),
    misma cantidad de hops que el principal y >=50% de ciclos con salto ciego, es un silencio del
    principal y no una ruta distinta: se reasigna al principal.
    """
    prin = df[df["rol_camino"] == "PRINCIPAL"]
    if prin.empty:
        return df, []
    camino_p = prin.groupby("camino")["ciclos"].sum().idxmax()
    fila_p = prin[prin["camino"] == camino_p].sort_values("ciclos", ascending=False).iloc[0]
    toks_p, hops_p = tokens_camino(camino_p), int(fila_p["min_hops"])
    plegadas = []
    df = df.copy()
    # caminos de la sonda con hops constantes, para el plegado de IXP transparente (contra cualquier otro camino de la sonda)
    base = {}
    for c, g in df.groupby("camino"):
        base[c] = (tokens_camino(c), int(g["min_hops"].min()), int(g["max_hops"].max()), g["rol_camino"].iloc[0])
    for i, r in df.iterrows():
        if r["camino"] == camino_p:
            continue
        toks_r = tokens_camino(r["camino"])
        hops_r_const = int(r["min_hops"]) == int(r["max_hops"])
        # IXP transparente: la alterna es OTRO camino de la sonda con UN token IXP interior de más y los mismos hops
        # (un hop que a veces responde con la IP del IXP): no es una ruta distinta
        destino = None
        if hops_r_const:
            for c2, (t2, h2a, h2b, rol2) in base.items():
                if c2 != r["camino"] and h2a <= int(r["min_hops"]) <= h2b and any(
                        t.startswith("IXP:") and 0 < k < len(toks_r) - 1 and toks_r[:k] + toks_r[k + 1:] == t2
                        for k, t in enumerate(toks_r)):
                    destino = (c2, rol2)
                    break
        if destino:
            plegadas.append((r["probe_id"], r["inicio"], r["fin"], int(r["ciclos"]), r["camino"]))
            df.loc[i, ["camino", "rol_camino", "plegado"]] = [destino[0], destino[1], True]
            continue
        if r["rol_camino"] == "PRINCIPAL":
            continue
        if (_es_subsecuencia_propia(toks_r, toks_p) and hops_r_const and int(r["min_hops"]) == hops_p
                and float(r["frac_ciegos"]) >= 0.5):
            plegadas.append((r["probe_id"], r["inicio"], r["fin"], int(r["ciclos"]), r["camino"]))
            df.loc[i, ["camino", "rol_camino", "plegado"]] = [camino_p, "PRINCIPAL", True]
    if plegadas:
        df = fusionar_contiguos(df, intervalo_s)
    return df, plegadas


def restar_cortes(df: pd.DataFrame, cortes: list) -> pd.DataFrame:
    """Parte los bloques de una sonda quitando los intervalos de corte (sin alcance)."""
    if not cortes:
        return df
    minimo = pd.Timedelta(seconds=0)
    filas = []
    for _, r in df.iterrows():
        segs = [(r["dt_inicio"], r["dt_fin_ef"])]
        for c0, c1, *_ in cortes:
            nuevos = []
            for s, e in segs:
                if c1 <= s or c0 >= e:
                    nuevos.append((s, e))
                    continue
                if s < c0:
                    nuevos.append((s, c0))
                if c1 < e:
                    nuevos.append((c1, e))
            segs = nuevos
        for s, e in segs:
            if e - s > minimo:
                n = r.copy()
                n["dt_inicio"], n["dt_fin_ef"] = s, e
                filas.append(n)
    return pd.DataFrame(filas)


# ----------------------------------------------------------------------------------------------
# Ventanas compartidas (barrido temporal)
# ----------------------------------------------------------------------------------------------
def resumir_roles_grupo(roles: list) -> str:
    s = set(roles)
    if s == {"PRINCIPAL"}:
        return "COINCIDENCIA_PRINCIPAL"
    if "PRINCIPAL" not in s:
        return "COINCIDENCIA_ALTERNA"
    return "COINCIDENCIA_MIXTA"


def _puntos_agrupados(puntos, tol):
    puntos = sorted(set(puntos))
    out = [puntos[0]]
    for pt in puntos[1:]:
        if (pt - out[-1]) > tol:
            out.append(pt)
        else:
            out[-1] = pt
    return out


def calcular_intersecciones_temporales(df_all, col_camino, target_global, min_horas, tolerancia_seg, intervalo_s, rangos=None, huecos=None):
    tol = pd.Timedelta(seconds=tolerancia_seg)
    pts = _puntos_agrupados(list(df_all["dt_inicio"]) + list(df_all["dt_fin_ef"]), tol)
    if len(pts) < 2:
        return pd.DataFrame()

    if rangos is None:
        rangos = {pid: (g["dt_inicio"].min(), g["dt_fin_ef"].max()) for pid, g in df_all.groupby("probe_id")}
    segmentos = []
    for i in range(len(pts) - 1):
        t_ini, t_fin = pts[i], pts[i + 1]
        dur_h = (t_fin - t_ini).total_seconds() / 3600.0
        if dur_h <= 0:
            continue
        n_datos = sum(1 for a, b in rangos.values() if a <= t_ini + tol and b >= t_fin - tol)
        activos = df_all[(df_all["dt_inicio"] <= t_ini + tol) & (df_all["dt_fin_ef"] >= t_fin - tol)]
        if activos.empty:
            continue
        for camino, grupo in activos.groupby(col_camino):
            g = grupo.copy()
            g["pid_sort"] = g["probe_id"].apply(lambda x: int(x) if str(x).isdigit() else 0)
            g = g.sort_values(["pid_sort", "probe_id"]).drop_duplicates(subset=["probe_id"])
            if len(g) < 2:
                continue
            ids, roles = g["probe_id"].tolist(), g["rol_camino"].astype(str).tolist()
            dur_s = (t_fin - t_ini).total_seconds()
            perd = {}
            for _, rr in g.iterrows():   # segundos sin datos de cada sonda dentro del segmento (huecos reales, o cobertura del bloque)
                hq = (huecos or {}).get(rr["probe_id"])
                perd[rr["probe_id"]] = _segundos_sin_datos(hq, t_ini, t_fin, intervalo_s) if hq is not None else (1 - float(rr["cobertura"])) * dur_s
            segmentos.append({
                "target_ip": target_global,
                "camino": camino,
                "cantidad_sondas": len(g),
                "sondas_con_datos": max(n_datos, len(g)),
                "sondas_ids": ", ".join(ids),
                "roles_por_sonda": ", ".join(f"{p} ({r})" for p, r in zip(ids, roles)),
                "tipo_coincidencia": resumir_roles_grupo(roles),
                "dt_inicio": t_ini,
                "dt_fin": t_fin,
                "duracion_h": dur_h,
                "ciclos_sonda_acum": len(g) * int(round(dur_h * 3600 / intervalo_s)),
                "cobertura_min": 1.0,
                "_perd": perd,
            })
    if not segmentos:
        return pd.DataFrame()

    df_seg = pd.DataFrame(segmentos).sort_values(
        ["camino", "sondas_ids", "roles_por_sonda", "dt_inicio"]
    ).reset_index(drop=True)
    fus, act = [], None
    for _, r in df_seg.iterrows():
        if act is not None and (
            r["camino"] == act["camino"] and r["sondas_ids"] == act["sondas_ids"]
            and r["roles_por_sonda"] == act["roles_por_sonda"]
            and r["sondas_con_datos"] == act["sondas_con_datos"]
            and abs((r["dt_inicio"] - act["dt_fin"]).total_seconds()) <= tolerancia_seg
        ):
            act["dt_fin"] = r["dt_fin"]
            act["duracion_h"] += r["duracion_h"]
            act["ciclos_sonda_acum"] += r["ciclos_sonda_acum"]
            act["_perd"] = {k: act["_perd"][k] + r["_perd"][k] for k in act["_perd"]}
        else:
            if act is not None:
                fus.append(act)
            act = r.to_dict()
    if act is not None:
        fus.append(act)

    df_res = pd.DataFrame(fus)
    df_res["cobertura_min"] = [
        max(0.0, 1 - max(p.values()) / max(d * 3600, 1)) for p, d in zip(df_res["_perd"], df_res["duracion_h"])
    ]   # cobertura real de la ventana = la de la sonda con más huecos dentro de ella
    df_res = df_res[df_res["duracion_h"] >= min_horas].copy()
    if df_res.empty:
        return pd.DataFrame()
    df_res["inicio"] = df_res["dt_inicio"].dt.strftime("%Y-%m-%d %H:%M:%S")
    df_res["fin"] = df_res["dt_fin"].dt.strftime("%Y-%m-%d %H:%M:%S")
    df_res["duracion_h"] = df_res["duracion_h"].round(2)
    df_res["cobertura_min"] = df_res["cobertura_min"].round(4)
    df_res = df_res.sort_values(
        ["cantidad_sondas", "duracion_h", "ciclos_sonda_acum"], ascending=[False, False, False]
    ).reset_index(drop=True)
    df_res.insert(0, "ranking", range(1, len(df_res) + 1))
    return df_res[[
        "ranking", "target_ip", "cantidad_sondas", "sondas_con_datos", "sondas_ids", "tipo_coincidencia",
        "roles_por_sonda", "inicio", "fin", "duracion_h", "ciclos_sonda_acum", "cobertura_min", "camino",
    ]]


# ----------------------------------------------------------------------------------------------
# Eventos simultáneos (cambios de upstream N3 y cortes) y cortes simultáneos
# ----------------------------------------------------------------------------------------------
def _upstream_en(df_p: pd.DataFrame, t, tol, col, hacia="cubre"):
    cubre = df_p[(df_p["dt_inicio"] <= t + tol) & (df_p["dt_fin_ef"] >= t)]
    if not cubre.empty:
        return cubre.sort_values("dt_inicio").iloc[-1][col]
    if hacia == "antes":
        prev = df_p[df_p["dt_fin_ef"] < t]
        return prev.sort_values("dt_fin_ef").iloc[-1][col] if not prev.empty else "?"
    sig = df_p[df_p["dt_inicio"] >= t - tol]
    return sig.sort_values("dt_inicio").iloc[0][col] if not sig.empty else "?"


def calcular_eventos(df_all, cortes_por_sonda, tolerancia_seg, col="camino_sin_origen", col3="upstream_destino", intervalo_s=None, lag_ciclos=2):
    """
    Eventos = cambios del camino troncal (N2) de una sonda entre bloques consecutivos, más el inicio y
    el fin de sus cortes sin alcance. Se agrupan entre sondas con la tolerancia indicada.
    Para cada transición se guarda también el upstream (N3) antes y después.
    """
    tol = pd.Timedelta(seconds=tolerancia_seg)
    por_sonda = {pid: g.sort_values("dt_inicio").reset_index(drop=True) for pid, g in df_all.groupby("probe_id")}
    rangos = {pid: (g["dt_inicio"].min(), g["dt_fin_ef"].max()) for pid, g in por_sonda.items()}

    ev = []
    for pid, g in por_sonda.items():
        for i in range(1, len(g)):
            if g.loc[i, col] != g.loc[i - 1, col]:
                ev.append({"t": g.loc[i, "dt_inicio"], "probe": pid, "de": g.loc[i - 1, col], "a": g.loc[i, col],
                           "de3": g.loc[i - 1, col3], "a3": g.loc[i, col3]})
        for c0, c1, _ciclos, tipo, _saltos in cortes_por_sonda.get(pid, []):
            marca = SIN_ALCANCE_LOCAL if tipo == "LOCAL" else SIN_ALCANCE
            d0, d1 = _upstream_en(g, c0, tol, col, "antes"), _upstream_en(g, c1, tol, col, "despues")
            e0, e1 = _upstream_en(g, c0, tol, col3, "antes"), _upstream_en(g, c1, tol, col3, "despues")
            ev.append({"t": c0, "probe": pid, "de": d0, "a": marca, "de3": e0, "a3": marca})
            ev.append({"t": c1, "probe": pid, "de": marca, "a": d1, "de3": marca, "a3": e1})
    if not ev:
        return pd.DataFrame()
    ev = sorted(ev, key=lambda x: x["t"])

    grupos, act = [], [ev[0]]
    for e in ev[1:]:
        if (e["t"] - act[-1]["t"]).total_seconds() <= tolerancia_seg:
            act.append(e)
        else:
            grupos.append(act)
            act = [e]
    grupos.append(act)

    # Rezagados: una sonda que hace el MISMO cambio (mismo upstream N3 antes y después) hasta `lag_ciclos` ciclos después
    # del inicio de un evento multi-sonda forma parte de ese evento (desfase de muestreo / convergencia), no de uno local.
    if intervalo_s and lag_ciclos and lag_ciclos > 0:
        lag_seg = lag_ciclos * intervalo_s + tolerancia_seg
        marcas = (SIN_ALCANCE, SIN_ALCANCE_LOCAL)
        es_cambio = lambda x: x["de"] not in marcas and x["a"] not in marcas
        res = []
        for g in grupos:
            unido = False
            if len(g) == 1 and es_cambio(g[0]):
                e = g[0]
                for g1 in reversed(res):
                    dt = (e["t"] - g1[0]["t"]).total_seconds()
                    if dt > lag_seg:
                        break
                    pr1 = {x["probe"] for x in g1}
                    if len(pr1) >= 2 and e["probe"] not in pr1:
                        cam1 = [x for x in g1 if es_cambio(x)]
                        if e["de3"] in {x["de3"] for x in cam1} and e["a3"] in {x["a3"] for x in cam1}:
                            g1.append(dict(e, lag=int(dt)))
                            unido = True
                            break
            if not unido:
                res.append(g)
        grupos = res

    filas = []
    n_multi = n_local = 0
    orden = lambda x: int(x) if str(x).isdigit() else 0
    for g in grupos:
        t0 = g[0]["t"]
        por_probe = {}
        for e in g:
            por_probe.setdefault(e["probe"], []).append(e)
        vistos, trans = set(por_probe), []
        for evs in por_probe.values():
            elegido = evs[0]
            # si el fin de un corte coincide con el cambio de bloque que lo sigue, se informa el fin del corte
            # (SIN_ALCANCE => camino) y no el cambio de camino previo al corte
            cortes_ev = [x for x in evs if x["de"] in (SIN_ALCANCE, SIN_ALCANCE_LOCAL)]
            if cortes_ev and any(x is not cortes_ev[0] and x["a"] == cortes_ev[0]["a"] for x in evs):
                elegido = cortes_ev[0]
            trans.append(elegido)
        activas = [p for p, (a, b) in rangos.items() if a - tol <= t0 <= b + tol]
        sin_cambio = []
        for p in sorted(set(activas) - vistos, key=orden):
            marca = None
            for c0, c1, _c, tipo, _s in cortes_por_sonda.get(p, []):
                if c0 <= t0 < c1:
                    marca = SIN_ALCANCE_LOCAL if tipo == "LOCAL" else SIN_ALCANCE
            sin_cambio.append((p, marca or _upstream_en(por_sonda[p], t0, tol, col)))
        trans = sorted(trans, key=lambda x: orden(x["probe"]))
        destinos, destinos3 = {e["a"] for e in trans}, {e["a3"] for e in trans}
        if len(trans) >= 2:
            n_multi += 1
            evento_id = f"E{n_multi}"
        else:
            n_local += 1
            evento_id = f"L{n_local}"
        filas.append({
            "evento_id": evento_id,
            "inicio": t0.strftime("%Y-%m-%d %H:%M:%S"),
            "n_cambian": len(trans),
            "n_activas": len(activas),
            "sondas_cambian": ", ".join(e["probe"] for e in trans),
            "sondas_sin_cambio": ", ".join(f"{p} ({u})" for p, u in sin_cambio),
            "destino_comun_troncal": next(iter(destinos)) if len(destinos) == 1 else "",
            "destino_comun_upstream": next(iter(destinos3)) if len(destinos3) == 1 else "",
            "detalle": " ; ".join(
                f"{e['probe']}: {e['de']} => {e['a']}" + (f" (+{e['lag'] // 60} min)" if e.get("lag") else "") for e in trans),
            "_trans": trans,
            "_sin_cambio": sin_cambio,
        })
    return pd.DataFrame(filas)


MIN_REP_RECURRENTE = 3   # un cambio idéntico (mismas sondas, mismo par de caminos) repetido >= N veces se agrupa


def agrupar_eventos_recurrentes(df_ev, min_rep: int = MIN_REP_RECURRENTE):
    """
    Agrupa eventos multi-sonda con la misma forma: mismas sondas y mismo par de caminos N2 (sin importar el sentido),
    p. ej. el ida y vuelta de un flap. Agrega la columna 'recurrente' (R1, R2, ... o '') y devuelve la lista de grupos.
    """
    if df_ev is None or df_ev.empty:
        return df_ev, []
    claves = {}
    for i, e in df_ev.iterrows():
        if e["n_cambian"] < 2:
            continue
        k = frozenset((t["probe"], frozenset((t["de"], t["a"]))) for t in e["_trans"])
        claves.setdefault(k, []).append(i)
    df_ev = df_ev.copy()
    df_ev["recurrente"] = ""
    grupos = []
    for k, idx in sorted(claves.items(), key=lambda kv: df_ev.loc[kv[1][0], "inicio"]):
        if len(idx) < min_rep:
            continue
        gid = f"R{len(grupos) + 1}"
        df_ev.loc[idx, "recurrente"] = gid
        sub = df_ev.loc[idx]
        grupos.append({
            "id": gid, "n": len(idx), "eventos": list(sub["evento_id"]),
            "primero": sub["inicio"].iloc[0], "ultimo": sub["inicio"].iloc[-1],
            "sondas": sub["sondas_cambian"].iloc[0], "ejemplo": sub["detalle"].iloc[0],
        })
    return df_ev, grupos


def asn_declarado_sonda(probe_id: str, es_ipv6: bool, usar_api: bool, manual: dict):
    """ASN declarado de la sonda ('AS123'): primero --asn-origen, luego la API de RIPE Atlas; None si no se conoce."""
    pid = str(probe_id)
    if pid in manual:
        return manual[pid]
    if usar_api:
        d = consultar_json_url(f"https://atlas.ripe.net/api/v2/probes/{pid}/")
        if d and d.get("asn_v6" if es_ipv6 else "asn_v4"):
            return f"AS{d['asn_v6' if es_ipv6 else 'asn_v4']}"
    return None


def identificar_sondas_destino(df_pre, declarados=None) -> dict:
    """
    Sondas cuyo AS de origen es el AS del destino (p. ej. una sonda dentro de la red del target).
    AS del destino = último token más frecuente (ponderado por ciclos). Origen de cada sonda = su ASN declarado
    (`declarados`, de la API o de --asn-origen) si se conoce; si no, el primer token que más ciclos ocupa en la traza.
    Con ASN declarado distinto del destino la sonda NO se excluye aunque su traza empiece en el AS destino (hops previos
    con IP privada/CGNAT sin ASN: camino DIRECTO). Esas sondas son una referencia, no un camino comparable: {probe_id: AS}.
    """
    declarados = declarados or {}
    ult, orig = {}, {}
    for _, r in df_pre.iterrows():
        toks = r["camino_exacto"].split(" -> ")
        ult[toks[-1]] = ult.get(toks[-1], 0) + int(r["ciclos"])
        orig.setdefault(r["probe_id"], {})
        orig[r["probe_id"]][toks[0]] = orig[r["probe_id"]].get(toks[0], 0) + int(r["ciclos"])
    if not ult:
        return {}
    as_destino = max(ult, key=ult.get)
    return {p: as_destino for p, d in orig.items()
            if (declarados.get(str(p)) or max(d, key=d.get)) == as_destino}


def tokens_repetidos(df_pre) -> dict:
    """AS/IXP que aparecen más de una vez dentro de un mismo camino exacto: {token: [probe_id, ...]}."""
    rep = {}
    for _, r in df_pre.iterrows():
        toks = r["camino_exacto"].split(" -> ")
        for t in {x for x in toks if toks.count(x) > 1}:
            rep.setdefault(t, set()).add(str(r["probe_id"]))
    orden = lambda x: int(x) if str(x).isdigit() else 0
    return {t: sorted(p, key=orden) for t, p in rep.items()}


def sugerir_gap_cortes(cortes, intervalo_s, gap_actual, candidato=4):
    """
    Cortes de una sonda separados por pocos ciclos alcanzados (<= candidato) que hoy quedan partidos.
    Devuelve (cortes_actuales, cortes_con_candidato) o None si no cambia nada.
    """
    if len(cortes) < 2:
        return None
    cs = sorted(cortes, key=lambda c: c[0])
    lim = (candidato + 1) * intervalo_s + 120
    n = 1
    for a, b in zip(cs, cs[1:]):
        if (b[0] - a[1]).total_seconds() + intervalo_s > lim:
            n += 1
    return (len(cs), n) if n < len(cs) and candidato > gap_actual else None


def calcular_cortes_simultaneos(cortes_por_sonda, tolerancia_seg, min_horas):
    tol = pd.Timedelta(seconds=tolerancia_seg)
    orden = lambda x: int(x) if str(x).isdigit() else 0
    todos = [(c[0], c[1], pid, c[3]) for pid, cs in cortes_por_sonda.items() for c in cs]
    if not todos:
        return pd.DataFrame()
    pts = _puntos_agrupados([t[0] for t in todos] + [t[1] for t in todos], tol)
    segs = []
    for i in range(len(pts) - 1):
        t_ini, t_fin = pts[i], pts[i + 1]
        en = [(pid, tipo) for c0, c1, pid, tipo in todos if c0 <= t_ini + tol and c1 >= t_fin - tol]
        if en:
            ids = sorted({pid for pid, _ in en}, key=orden)
            tipos = sorted({tipo for _, tipo in en})
            segs.append({"sondas": ", ".join(ids), "n": len(ids), "tipo": "+".join(tipos), "ini": t_ini, "fin": t_fin})
    fus, act = [], None
    for s in sorted(segs, key=lambda x: (x["sondas"], x["tipo"], x["ini"])):
        if act and s["sondas"] == act["sondas"] and s["tipo"] == act["tipo"] \
                and abs((s["ini"] - act["fin"]).total_seconds()) <= tolerancia_seg:
            act["fin"] = s["fin"]
        else:
            if act:
                fus.append(act)
            act = dict(s)
    if act:
        fus.append(act)
    df = pd.DataFrame(fus)
    df["duracion_h"] = ((df["fin"] - df["ini"]).dt.total_seconds() / 3600.0).round(2)
    df = df[df["duracion_h"] >= min_horas].sort_values(["n", "duracion_h"], ascending=[False, False]).reset_index(drop=True)
    df.insert(0, "ranking", range(1, len(df) + 1))
    df["inicio"], df["fin"] = df["ini"].dt.strftime("%Y-%m-%d %H:%M:%S"), df["fin"].dt.strftime("%Y-%m-%d %H:%M:%S")
    return df[["ranking", "n", "sondas", "tipo", "inicio", "fin", "duracion_h"]].rename(
        columns={"n": "cantidad_sondas", "sondas": "sondas_ids"})


# ----------------------------------------------------------------------------------------------
# Salida por CLI
# ----------------------------------------------------------------------------------------------
LINEA = "=" * 122
SEP = "-" * 122


def imprimir_tabla_sondas_cli(metadatos, msm_id, target_global):
    print("\n" + LINEA)
    print(f" DETALLE DE SONDAS EVALUADAS | MEASUREMENT ID: {msm_id} | TARGET IP: {target_global}")
    print(LINEA)
    print(f" {'PROBE ID':<10} | {'ASN Traza':<11} | {'ASN v4':<10} | {'ASN v6':<11} | {'PAÍS':<5} | OWNER / TITULAR DEL AS")
    print(SEP)
    for m in metadatos:
        print(f" {m['probe_id']:<10} | {m['asn_traza']:<11} | {m['asn_v4']:<10} | {m['asn_v6']:<11} | {m['pais']:<5} | {m['owner']}")
    print(LINEA)
    print(" (* ASN v6 inferido desde la traza cuando no está declarado en el perfil de la sonda)")


def _mediana_ponderada(vals, pesos) -> float:
    v = sorted(zip(vals, pesos))
    tot, acum = sum(p for _, p in v), 0.0
    for x, p in v:
        acum += p
        if acum >= tot / 2:
            return float(x)
    return float(v[-1][0])


def calcular_rtt_elevado(df_cmp, factor: float = 2.0, ref: str = "mediana"):
    """
    RTT mediano al destino de cada camino de cada sonda y comparación con el de los caminos PRINCIPALES de las otras sondas.
    Referencia de una sonda = mediana (o mínimo) de los RTT principales de las demás. Se marca el camino cuyo RTT la supera
    `factor` veces. Se informa también cuántas veces supera el principal de la propia sonda.
    """
    d = df_cmp[df_cmp["rtt_mediano_ms"].notna() & (df_cmp["rtt_mediano_ms"] > 0)]
    if d.empty:
        return pd.DataFrame()
    filas = []
    for (pid, cam), g in d.groupby(["probe_id", "camino_exacto"]):
        pr = (g["rol_camino"] == "PRINCIPAL").any()
        filas.append({
            "probe_id": pid, "camino": cam, "rol_camino": "PRINCIPAL" if pr else str(g["rol_camino"].iloc[0]),
            "ciclos": int(g["ciclos"].sum()),
            "horas": round(float(((g["dt_fin_ef"] - g["dt_inicio"]).dt.total_seconds() / 3600).sum()), 2),
            "rtt_mediano_ms": round(_mediana_ponderada(g["rtt_mediano_ms"], g["ciclos"]), 2),
        })
    df = pd.DataFrame(filas)
    prin = {}
    for pid, g in df[df["rol_camino"] == "PRINCIPAL"].groupby("probe_id"):
        prin[pid] = _mediana_ponderada(g["rtt_mediano_ms"], g["ciclos"])
    refs, desc = {}, {}
    for pid in df["probe_id"].unique():
        otros = {q: v for q, v in prin.items() if q != pid}
        if not otros:
            continue
        if ref == "min":
            q = min(otros, key=otros.get)
            refs[pid], desc[pid] = otros[q], f"principal de {q}"
        else:
            refs[pid], desc[pid] = float(pd.Series(list(otros.values())).median()), f"mediana de {len(otros)} sondas"
    df["ref_rtt_ms"] = df["probe_id"].map(refs).round(2)
    df["ref"] = df["probe_id"].map(desc)
    df["veces_ref"] = (df["rtt_mediano_ms"] / df["ref_rtt_ms"]).round(2)
    df["rtt_principal_propio_ms"] = df["probe_id"].map(prin).round(2)
    df["veces_propio"] = (df["rtt_mediano_ms"] / df["rtt_principal_propio_ms"]).round(2)
    df["rtt_elevado"] = df["veces_ref"] > factor
    return df.sort_values(["probe_id", "horas"], ascending=[True, False]).reset_index(drop=True)


def imprimir_rtt_cli(df_rtt, msm_id, factor, ref):
    print("\n" + LINEA)
    desc = "mediana de los RTT principales de las demás sondas" if ref == "mediana" else "RTT principal más bajo de las demás sondas"
    print(f" CAMINOS CON RTT ELEVADO (> {factor:g} x {desc}) | MSM ID: {msm_id}")
    print(LINEA)
    if df_rtt is None or df_rtt.empty:
        print(" (Sin datos de RTT: ejecute verifica_caminos.py nuevamente para generar la columna rtt_mediano_ms)")
        print(LINEA)
        return
    el = df_rtt[df_rtt["rtt_elevado"]]
    if el.empty:
        print(" (Ningún camino supera el umbral)")
    for pid, g in el.groupby("probe_id", sort=False):
        print(f" Sonda {pid} | referencia: {g['ref_rtt_ms'].iloc[0]:g} ms ({g['ref'].iloc[0]}) | RTT principal propio: {g['rtt_principal_propio_ms'].iloc[0]:g} ms")
        for _, r in g.iterrows():
            print(f"    {r['rol_camino']:<17} | {r['rtt_mediano_ms']:>7.1f} ms | x{r['veces_ref']:<5.1f} ref | x{r['veces_propio']:<5.1f} propio | "
                  f"{r['horas']:>8.1f} h ({r['ciclos']} ciclos) | {r['camino']}")
    print(" * RTT = mediana del último hop (destino) en ciclos alcanzados; depende de la distancia de la sonda, por eso es una marca para revisar,")
    print("   no un diagnóstico. '--ref-rtt min' compara contra el RTT principal más bajo de las otras sondas; '--factor-rtt' cambia el umbral.")
    print(LINEA)


def imprimir_resumen_sondas(df_all_pre, cortes_por_sonda, plegadas, intervalo_s):
    print("\n" + LINEA)
    print(f" RESUMEN POR SONDA | intervalo: {intervalo_s} s")
    print(LINEA)
    print(f" {'PROBE':<9} | {'BLOQUES':>7} | {'COBERTURA':>9} | {'CORTES SIN ALCANCE':<34} | ALTERNAS PLEGADAS EN EL PRINCIPAL")
    print(SEP)
    for pid, g in df_all_pre.groupby("probe_id", sort=False):
        reg, esp = g["ciclos_registrados"].sum(), g["ciclos_esperados"].sum()
        cob = (reg / esp * 100) if esp > 0 else 100.0
        cs = cortes_por_sonda.get(pid, [])
        cyc = sum(c[2] for c in cs)
        n_loc = sum(1 for c in cs if c[3] == "LOCAL")
        pl = [p for p in plegadas if p[0] == pid]
        pl_txt = "; ".join(f"{p[1][5:16]}->{p[2][5:16]} ({p[3]} ciclos)" for p in pl) if pl else "-"
        cortes_txt = f"{len(cs)} corte(s), {cyc} ciclos, {cyc * intervalo_s / 3600:.1f} h" + (f" ({n_loc} local)" if n_loc else "")
        print(f" {pid:<9} | {len(g):>7} | {cob:>8.2f}% | {cortes_txt:<34} | {pl_txt}")
    print(LINEA)


def imprimir_ranking_cli(df_r, titulo, msm_id, target_global, total_sondas):
    print("\n" + LINEA)
    print(f" {titulo} | MSM ID: {msm_id} | TARGET: {target_global} | SONDAS: {total_sondas}")
    print(LINEA)
    if df_r.empty:
        print(" (No se encontraron coincidencias temporales de 2 o más sondas bajo este criterio)")
        print(LINEA)
        return
    for _, r in df_r.iterrows():
        cob = r["cobertura_min"]
        cob_tag = f" [COBERTURA min {cob * 100:.1f}%]" if cob < UMBRAL_COBERTURA_AVISO else ""
        print(f" #{r['ranking']:<2} | Sondas ({r['cantidad_sondas']}/{r['sondas_con_datos']} con datos; total {total_sondas}): "
              f"[{r['sondas_ids']}] => [{r['tipo_coincidencia']}]")
        print(f"      Roles   : {r['roles_por_sonda']}")
        print(f"      Ventana : {r['inicio']} -> {r['fin']} ({r['duracion_h']:>7.2f} h | ~{r['ciclos_sonda_acum']:>5} ciclos-sonda){cob_tag}")
        print(f"      Camino  : {r['camino']}")
        print(SEP)
    res = (
        df_r.groupby(["cantidad_sondas", "sondas_con_datos", "tipo_coincidencia", "camino"], as_index=False)
        .agg(ventanas=("ranking", "count"), horas=("duracion_h", "sum"))
        .sort_values(["cantidad_sondas", "horas"], ascending=[False, False])
    )
    print(" RESUMEN (horas acumuladas por camino y cantidad de sondas):")
    for _, q in res.iterrows():
        print(f"   {q['cantidad_sondas']}/{q['sondas_con_datos']} con datos | {q['tipo_coincidencia'].replace('COINCIDENCIA_', ''):<8} | "
              f"{q['ventanas']:>2} ventana(s) | {q['horas']:>8.2f} h | {q['camino']}")
    print(SEP)
    if df_r["camino"].str.contains("DIRECTO ->", regex=False).any():
        print(" * [DIRECTO]: camino de 2 tokens con <50% de ciclos con saltos ciegos (peering directo probable).")
    if df_r["camino"].str.contains("[SALTOS_CIEGOS]", regex=False).any():
        print(" * [SALTOS_CIEGOS]: camino de 2 tokens con >=50% de ciclos con saltos sin respuesta; el upstream no es visible.")


def imprimir_eventos_cli(df_ev, msm_id, total_sondas, grupos_rec=None):
    print("\n" + LINEA)
    print(f" EVENTOS SIMULTÁNEOS (CAMBIOS DE CAMINO TRONCAL N2 Y CORTES SIN ALCANCE) | MSM ID: {msm_id} | SONDAS: {total_sondas}")
    print(LINEA)
    if df_ev.empty:
        print(" (No hay eventos)")
        print(LINEA)
        return
    multi = df_ev[df_ev["n_cambian"] >= 2]
    locales = df_ev[df_ev["n_cambian"] < 2]
    if multi.empty:
        print(" (No hay eventos con 2 o más sondas)")
    if grupos_rec:
        print(f" EVENTOS RECURRENTES (misma forma repetida >= {MIN_REP_RECURRENTE} veces; se listan abajo de forma compacta): {len(grupos_rec)} grupo(s)")
        for g in grupos_rec:
            print(f"   {g['id']:<4} x{g['n']:<3} | {g['primero']} -> {g['ultimo']} | sondas: {g['sondas']}")
            print(f"        ejemplo: {g['ejemplo']}")
            print(f"        eventos: {', '.join(g['eventos'])}")
        print(SEP)
    for _, e in multi.iterrows():
        if e.get("recurrente"):
            print(f" {e['evento_id']:<3} | {e['inicio']} | {e['n_cambian']}/{e['n_activas']} sondas cambian | [{e['recurrente']}] sondas: {e['sondas_cambian']}")
            continue
        print(f" {e['evento_id']:<3} | {e['inicio']} | {e['n_cambian']}/{e['n_activas']} sondas cambian")
        for t in e["_trans"]:
            nota = "  [upstream N3 sin cambio]" if t["de3"] == t["a3"] and SIN_ALCANCE not in (t["de"], t["a"]) \
                and SIN_ALCANCE_LOCAL not in (t["de"], t["a"]) else ""
            lag = f"  (+{t['lag'] // 60} min)" if t.get("lag") else ""
            print(f"      {t['probe']:<8}: {t['de']}  =>  {t['a']}{nota}{lag}")
        if e["_sin_cambio"]:
            print("      sin cambio: " + "; ".join(f"{p} ({u})" for p, u in e["_sin_cambio"]))
        if e["destino_comun_troncal"]:
            print(f"      destino común (N2): {e['destino_comun_troncal']}")
        elif e["destino_comun_upstream"]:
            print(f"      destino común (upstream N3): {e['destino_comun_upstream']}")
        print(SEP)
    if not locales.empty:
        print(f" EVENTOS LOCALES (1 sonda): {len(locales)}")
        for _, e in locales.iterrows():
            t = e["_trans"][0]
            print(f"   {e['evento_id']:<3} | {e['inicio']} | {t['probe']:<8}: {t['de']}  =>  {t['a']}")
    print(LINEA)


def imprimir_cortes_cli(df_c, cortes_por_sonda, intervalo_s, msm_id):
    print("\n" + LINEA)
    print(f" CORTES SIN ALCANCE (SIMULTÁNEOS ENTRE SONDAS) | MSM ID: {msm_id}")
    print(LINEA)
    if df_c.empty:
        print(" (No hay cortes sin alcance)")
        print(LINEA)
        return
    for _, r in df_c.iterrows():
        print(f" #{r['ranking']:<2} | Sondas ({r['cantidad_sondas']}): [{r['sondas_ids']}] | {r['tipo']:<5} | "
              f"{r['inicio']} -> {r['fin']} ({r['duracion_h']:>7.2f} h)")
    print(SEP)
    print(" Cortes por sonda:")
    for pid, cs in cortes_por_sonda.items():
        for c0, c1, c, tipo, saltos in cs:
            print(f"   {pid:<8}: {c0.strftime('%Y-%m-%d %H:%M:%S')} -> {c1.strftime('%Y-%m-%d %H:%M:%S')} "
                  f"({c} ciclos sin alcance | {tipo} | hasta {saltos} hops)")
    print(" * LOCAL: ningún traceroute del corte pasó de --max-saltos-local hops (falla de la sonda o de su red local);")
    print("   RED: los traceroutes salen de la red local y se pierden en el camino;")
    print("   BUCLE: como RED, pero la traza rebota entre <= 2 routers hasta agotar el TTL (bucle de ruteo).")
    print(LINEA)


# ----------------------------------------------------------------------------------------------
# Visor HTML
# ----------------------------------------------------------------------------------------------
def _ms(t) -> int:
    """Marca de tiempo (naive, tratada como UTC) -> milisegundos epoch."""
    return int(pd.Timestamp(t).tz_localize("UTC").timestamp() * 1000)


def _datos_nivel_visor(df_n, min_horas_visor: float = 0.0) -> dict:
    if df_n is None or df_n.empty:
        return {"ventanas": [], "resumen": []}
    vent = []
    for _, r in df_n.iterrows():
        if (_ms(r["fin"]) - _ms(r["inicio"])) < min_horas_visor * 3600e3:
            continue   # el visor solo muestra ventanas de al menos min_horas_visor (duración real, sin redondeo)
        vent.append({
            "p": [x.strip() for x in str(r["sondas_ids"]).split(",")],
            "t0": _ms(r["inicio"]), "t1": _ms(r["fin"]), "h": float(r["duracion_h"]),
            "camino": r["camino"], "tipo": str(r["tipo_coincidencia"]).replace("COINCIDENCIA_", ""),
            "n": int(r["cantidad_sondas"]), "nd": int(r["sondas_con_datos"]),
        })
    res = {}
    for i, v in enumerate(vent):
        k = (v["n"], v["nd"], v["tipo"], v["camino"])
        g = res.setdefault(k, {"n": v["n"], "nd": v["nd"], "tipo": v["tipo"], "camino": v["camino"], "horas": 0.0, "idx": []})
        g["horas"] += v["h"]
        g["idx"].append(i)
    resumen = sorted(res.values(), key=lambda g: (-g["n"], -g["horas"]))
    for g in resumen:
        g["horas"] = round(g["horas"], 2)
    return {"ventanas": vent, "resumen": resumen}


def _parpadeos_visor(grupos) -> list:
    """Parpadeos conjuntos visibles en el visor: los de >= 3 sondas o destino común van sueltos (F#); los recurrentes se
    agrupan en un solo elemento (FR#) con todas sus ocurrencias."""
    sal, rec = [], {}
    for g in grupos or []:
        if not g["motivo"]:
            continue
        ses = [{"p": d["p"], "t0": _ms(d["t0"]), "t1": _ms(d["t1"]), "ciclos": d["ciclos"], "camino": d["camino"], "up": d["up"]} for d in g["sondas"]]
        if g["rec"]:
            r = rec.get(g["rec"])
            if r is None:
                r = rec[g["rec"]] = {"id": g["rec"], "t0": _ms(g["t0"]), "t1": _ms(g["t1"]), "n": len(ses), "nact": g["nact"],
                                     "sondas": ses, "dest3": g["dest3"], "motivo": [], "rec": g["rec"], "nrep": g["nrep"], "occ": []}
                sal.append(r)
            r["t1"] = _ms(g["t1"])
            r["occ"].append({"id": g["id"], "t0": _ms(g["t0"]), "t1": _ms(g["t1"]), "c": "; ".join(f"{d['p']}:{d['ciclos']}" for d in g["sondas"])})
            for m in g["motivo"]:
                if m not in r["motivo"]:
                    r["motivo"].append(m)
        else:
            sal.append({"id": g["id"], "t0": _ms(g["t0"]), "t1": _ms(g["t1"]), "n": len(ses), "nact": g["nact"], "sondas": ses,
                        "dest3": g["dest3"], "motivo": g["motivo"], "rec": "", "nrep": g["nrep"], "occ": []})
    return sorted(sal, key=lambda x: x["t0"])


def construir_datos_visor(msm_id, target, metadatos, df_pre, cortes_por_sonda, df_troncal, df_upstream, df_ev, intervalo_s, min_horas_visor=0.0, owners=None, df_rtt=None, factor_rtt=2.0, ref_rtt="mediana", parpadeos=None) -> dict:
    rtt_x = {}
    if df_rtt is not None and not df_rtt.empty:
        rtt_x = {(r["probe_id"], r["camino"]): float(r["veces_ref"]) for _, r in df_rtt[df_rtt["rtt_elevado"]].iterrows()}
    sondas = []
    for m in metadatos:
        pid = m["probe_id"]
        g = df_pre[df_pre["probe_id"] == pid].sort_values("dt_inicio")
        bloques = [{
            "t0": _ms(r["dt_inicio"]), "t1": _ms(r["dt_fin_ef"]),
            "ex": r["camino_exacto"], "n2": r["camino_sin_origen"], "n3": r["upstream_destino"],
            "rol": str(r["rol_camino"]), "ciclos": int(r["ciclos"]),
            "ciegos": round(float(r["frac_ciegos"]), 3), "hops": int(r["max_hops"]),
            "rtt": (round(float(r["rtt_mediano_ms"]), 1) if pd.notna(r.get("rtt_mediano_ms")) else None),
            "rttx": rtt_x.get((pid, r["camino_exacto"])),
        } for _, r in g.iterrows()]
        cortes = [{"t0": _ms(c[0]), "t1": _ms(c[1]), "ciclos": int(c[2]), "tipo": c[3], "saltos": int(c[4])}
                  for c in cortes_por_sonda.get(pid, [])]
        sondas.append({"id": pid, "meta": m, "bloques": bloques, "cortes": cortes})

    eventos = []
    if df_ev is not None and not df_ev.empty:
        for _, e in df_ev[df_ev["n_cambian"] >= 2].iterrows():
            eventos.append({
                "id": e["evento_id"], "t": _ms(e["inicio"]), "n": int(e["n_cambian"]), "nact": int(e["n_activas"]),
                "trans": [{"p": t["probe"], "de": t["de"], "a": t["a"], "de3": t["de3"], "a3": t["a3"], "lag": int(t.get("lag", 0))} for t in e["_trans"]],
                "sin": [[p, u] for p, u in e["_sin_cambio"]],
                "dest2": e["destino_comun_troncal"], "dest3": e["destino_comun_upstream"],
            })
    # origen de cada sonda = primer token que más tiempo ocupa en sus caminos (no el de un tramo alterno aislado)
    origen_sondas, origen_pais = {}, {}
    for s in sondas:
        dur = {}
        for b in s["bloques"]:
            tk = b["ex"].split(" -> ")[0]
            dur[tk] = dur.get(tk, 0) + (b["t1"] - b["t0"])
        if not dur:
            continue
        o = max(dur, key=dur.get)
        s["origen"] = o
        origen_sondas.setdefault(o, []).append(s["id"])
        if s["meta"]["pais"] not in ("", "-"):
            origen_pais.setdefault(o, s["meta"]["pais"])
    # sondas cuyo camino empieza en el AS destino: acceso directo (hops previos sin ASN) o sonda realmente dentro del AS destino
    ult = {}
    for s_ in sondas:
        for b in s_["bloques"]:
            t_ = b["ex"].split(" -> ")[-1]
            ult[t_] = ult.get(t_, 0) + (b["t1"] - b["t0"])
    as_dest = max(ult, key=ult.get) if ult else None
    campo_asn = "asn_v6" if ":" in str(target) else "asn_v4"
    directos = {}
    for s_ in sondas:
        if as_dest and s_.get("origen") == as_dest:
            a_ = str(s_["meta"].get(campo_asn, "-"))
            conocido = a_.startswith("AS") and not a_.endswith("*")
            directos[s_["id"]] = {"asn": a_ if conocido else "", "dentro": bool(conocido and a_ == as_dest)}
    tmin = min(b["t0"] for s in sondas for b in s["bloques"])
    tmax = max(b["t1"] for s in sondas for b in s["bloques"])
    return {
        "msm": msm_id, "target": target, "intervalo_s": intervalo_s, "tmin": tmin, "tmax": tmax,
        "sondas": sondas, "n2": _datos_nivel_visor(df_troncal, min_horas_visor), "n3": _datos_nivel_visor(df_upstream, min_horas_visor),
        "min_horas_visor": min_horas_visor, "eventos": eventos, "owners": owners or {},
        "parpadeos": _parpadeos_visor(parpadeos),
        "origen_sondas": origen_sondas, "origen_pais": origen_pais, "directos": directos,
        "repetidos": tokens_repetidos(df_pre),
        "rtt": {"factor": factor_rtt, "ref": ref_rtt, "filas": [
            {"p": r["probe_id"], "camino": r["camino"], "rol": r["rol_camino"], "rtt": float(r["rtt_mediano_ms"]),
             "ref_ms": float(r["ref_rtt_ms"]), "ref": r["ref"], "x": float(r["veces_ref"]), "xp": float(r["veces_propio"]),
             "prop_ms": float(r["rtt_principal_propio_ms"]), "h": float(r["horas"]), "ciclos": int(r["ciclos"])}
            for _, r in (df_rtt[df_rtt["rtt_elevado"]] if df_rtt is not None and not df_rtt.empty else pd.DataFrame()).iterrows()]},
    }


def generar_visor_html(datos: dict, ruta: str):
    payload = json.dumps(datos, ensure_ascii=False).replace("</", "<\\/")
    html = PLANTILLA_VISOR.replace("__DATA__", payload).replace("__TITULO__", f"Comparativa de caminos | MSM {datos['msm']}")
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(html)


PLANTILLA_VISOR = r'''<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>__TITULO__</title>
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;color:#1c2330;min-height:100vh;display:flex;flex-direction:column}
header{background:#1c2b3f;color:#fff;padding:6px 14px;display:flex;gap:18px;align-items:baseline}
header h1{font-size:15px;margin:0;font-weight:600} header span{opacity:.75;font-size:12px}
.panel{background:#fff;border:1px solid #d5d9e0;border-radius:6px;overflow:hidden;display:flex;flex-direction:column;min-height:0}
.panel>h2{margin:0;padding:5px 10px;font-size:12px;letter-spacing:.04em;text-transform:uppercase;background:#eef1f5;border-bottom:1px solid #d5d9e0;color:#3a4658;display:flex;justify-content:space-between;align-items:center}
.panel .body{overflow:auto;min-height:0}
#top{margin:8px 8px 0}
#top .body{max-height:200px}
#top table{border-collapse:collapse;width:100%;font-size:12px}
#top th{background:#fafbfc;text-align:left;padding:3px 10px;border-bottom:1px solid #d5d9e0;color:#566}
#top td{padding:2px 10px;border-bottom:1px solid #eef0f3;white-space:nowrap}
#top tr.sel td{background:#fff6d6}
#main{flex:none;height:1040px;display:flex;gap:8px;padding:8px}
#center{flex:1;min-width:0}
#right{width:600px;display:flex;flex-direction:column;gap:8px;min-height:0}
#sum{flex:0 1 28%}
#evp,#rttp{flex:1 1 0;min-height:150px}
.cols{display:grid;grid-template-columns:1fr 1fr;height:100%}
.cols>div{overflow:auto;border-right:1px solid #e3e6eb;padding:4px}
.cols>div:last-child{border-right:0}
.cols h3{margin:2px 4px 4px;font-size:11px;color:#566;text-transform:uppercase;position:sticky;top:0;background:#fff;padding:2px 0;z-index:1}
.it{border:1px solid #e0e4ea;border-radius:5px;padding:4px 6px;margin-bottom:4px;cursor:pointer;background:#fff}
.it:hover{background:#f3f7ff}.it.sel{background:#fff3c4;border-color:#d9a400;box-shadow:0 0 0 1px #d9a400}
.it .h{display:flex;gap:6px;align-items:baseline;flex-wrap:wrap;font-size:11px}
.it .k{font-weight:700;font-size:12px}.it .t{padding:0 5px;border-radius:8px;background:#e8ecf2;font-size:10px}
.it .t.PRINCIPAL{background:#d9f0dd}.it .t.ALTERNA{background:#fde0d0}.it .t.MIXTA{background:#e6dcf5}
.it .p{font-size:11px;word-break:break-word;color:#243;margin-top:2px}
.it .chg{padding:0 5px;border-radius:8px;font-size:10px;background:#fde8c8;color:#7a4a00;font-weight:600}.it .chg.est{background:#e8ecf2;color:#556}
.cc{display:inline-flex;align-items:center;justify-content:center;min-width:22px;height:16px;padding:0 4px;border-radius:9px;color:#fff;font-size:10px;font-weight:700;margin-right:6px;vertical-align:middle}
.it.rel{box-shadow:inset 4px 0 0 #c0392b;background:#fff5f3}
.it.rel::after{content:'⟷ relacionado con la selección (mismo instante)';display:block;font-size:10px;color:#c0392b;margin-top:2px}
.ev .d{font-size:11px;margin-top:3px;display:none;border-top:1px dashed #ccc;padding-top:3px;word-break:break-word}
.ev.sel .d{display:block}
.ev .c{color:#667}
#chartwrap{flex:1;min-height:0;overflow:auto;position:relative}
svg text{font-family:inherit}
#chartwrap .sub{font-size:11px;color:#667;padding:4px 10px 0;text-transform:uppercase;letter-spacing:.03em}
#info{padding:5px 10px;border-top:1px solid #d5d9e0;font-size:12px;background:#fafbfc;min-height:34px;max-height:110px;overflow:auto}
#legend{border-top:1px solid #d5d9e0;max-height:110px;overflow:auto;padding:4px 8px;display:flex;flex-wrap:wrap;gap:4px 14px;font-size:11px}
.lg{display:flex;gap:5px;align-items:center;cursor:pointer;padding:0 4px;border-radius:4px}.lg:hover{background:#eef3ff}.lg.sel{background:#fff3c4;outline:1px solid #d9a400}
.lg i{width:12px;height:12px;border-radius:3px;display:inline-block;flex:none}
button{font:inherit;padding:1px 8px;border:1px solid #b8c0cc;border-radius:4px;background:#fff;cursor:pointer}button:hover{background:#eef3ff}
#epp{flex:1.5 1 0;min-height:240px}
.it .t.PARP{background:#ffe9b3}.it .t.CAMBIO{background:#fde0d0}.it .t.SINALC{background:#fbd5d5}.it .t.MIXTO{background:#e6dcf5}
.it .note{font-size:10px;color:#667;margin-top:2px}
#epn{padding:4px 8px;font-size:11px;color:#455;background:#fffdf3;border-bottom:1px solid #eef0f3}
#tip{position:fixed;pointer-events:none;background:#101826;color:#fff;padding:5px 8px;border-radius:5px;font-size:11px;max-width:460px;display:none;z-index:10;white-space:pre-wrap}
</style></head><body>
<header><h1>__TITULO__</h1><span id="sub"></span><span style="margin-left:auto">Horas en UTC · clic en un ítem de N2, N3, evento o camino para resaltar coincidencias; clic de nuevo para quitar</span></header>
<section id="top" class="panel"><h2>Detalle de sondas evaluadas</h2><div class="body"><table id="tbl"></table></div></section>
<div id="main">
 <section id="center" class="panel" style="display:flex">
  <h2>Caminos completos por sonda (ASN origen incluido)
   <span><label title="Atenúa los tramos con rol PRINCIPAL y deja resaltados los alternos y los cortes"><input type="checkbox" id="sdv"> solo desvíos</label>
   <label><input type="checkbox" id="zev"> zoom al evento</label>
   <button id="zin">+</button> <button id="zout">−</button> <button id="zall">ventana completa</button></span></h2>
  <div id="chartwrap">
   <div class="sub">Línea de tiempo de la medición · ventanas de coincidencia resaltadas</div>
   <svg id="tsvg" width="100%"></svg>
   <div class="sub">Grafo de caminos · grosor = horas acumuladas en la ventana visible · resaltado = coincidencia seleccionada</div>
   <div id="gleg" class="sub" style="display:none;text-transform:none"></div>
   <svg id="gsvg" width="100%"></svg>
   <div id="grep" class="sub" style="display:none;color:#b91c1c"></div>
   <div class="sub">Línea de tiempo por sonda · <span style="color:#dc2626">▬</span> franja roja = RTT elevado respecto de las otras sondas (ver tooltip y CLI)</div>
   <svg id="svg" width="100%"></svg>
  </div>
  <div id="legend"></div>
 </section>
 <aside id="right">
  <section id="sum" class="panel"><h2>Resumen (horas acumuladas por camino y cantidad de sondas)</h2>
   <div class="body"><div class="cols"><div id="c2"><h3>Nivel 2 · troncal / IXP</h3></div><div id="c3"><h3>Nivel 3 · upstream (últimos 2 tokens)</h3></div></div></div></section>
  <section id="epp" class="panel"><h2 id="eph">Episodios multisonda</h2><div id="epn"></div><div class="body" id="eps" style="padding:4px"></div></section>
  <section id="evp" class="panel"><h2 title="Instante en que 2 o más sondas cambian de estado a la vez: de camino, o entre camino y sin alcance">Eventos simultáneos (≥ 2 sondas cambian en el mismo instante)</h2><div class="body" id="evs" style="padding:4px"></div></section>
  <section id="rttp" class="panel"><h2 id="rtth">Caminos con RTT elevado</h2><div class="body" id="rtts" style="padding:4px"></div></section>
 </aside>
</div>
<div id="tip"></div>
<script>
const D = __DATA__;
const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt = ms => new Date(ms).toISOString().replace('T',' ').slice(0,16);
const fmtd = ms => new Date(ms).toISOString().slice(5,10);
const short = p => p.replace(/ -> /g,'›').replace('IXP:','IXP·');
const probes = D.sondas.map(s => s.id);
const rowOf = Object.fromEntries(probes.map((p,i)=>[p,i]));
let view = [D.tmin, D.tmax], sel = null, soloDv = false;

// colores por camino exacto (los más largos primero)
const dur = {};
D.sondas.forEach(s => s.bloques.forEach(b => dur[b.ex] = (dur[b.ex]||0) + (b.t1-b.t0)));
const paths = Object.keys(dur).sort((a,b)=>dur[b]-dur[a]);
const color = {}; paths.forEach((p,i)=>{ const h=(i*137.508)%360, l=[52,62,45][i%3]; color[p]=`hsl(${h.toFixed(0)},62%,${l}%)`; });
const pathProbes = {}; D.sondas.forEach(s => s.bloques.forEach(b => (pathProbes[b.ex] ||= new Set()).add(s.id)));
// tokens de un camino con el AS de origen de la sonda como primer nodo: si el camino no lo contiene (p. ej. sale por un IXP
// y el AS propio no responde), se antepone y esa primera arista se marca como "acceso" (punteada)
const ACC = {};
function ptok(s,b){ const tk=b.ex.split(' -> '); if(s.origen && !tk.includes(s.origen)){ ACC[s.origen+'|'+tk[0]]=1; return [s.origen,...tk]; } return tk; }
function ptokP(p){ const sid=[...(pathProbes[p]||[])][0], s=D.sondas.find(q=>q.id===sid); return s? ptok(s,{ex:p}) : p.split(' -> '); }

$('#sub').textContent = `Target ${D.target} · ${D.sondas.length} sondas · intervalo ${D.intervalo_s}s · ventanas ≥ ${D.min_horas_visor} h · ${fmt(D.tmin)} → ${fmt(D.tmax)}`;

// ---- color por país (mismo color en la tabla y en el nodo de origen del grafo)
const CN={AR:'Argentina',CL:'Chile',US:'Estados Unidos',BR:'Brasil',PE:'Perú',UY:'Uruguay',BO:'Bolivia',PY:'Paraguay',CO:'Colombia',EC:'Ecuador',MX:'México',ES:'España',VE:'Venezuela',PA:'Panamá',CR:'Costa Rica',DE:'Alemania',NL:'Países Bajos',FR:'Francia',GB:'Reino Unido',IT:'Italia'};
const ccList=[...new Set(D.sondas.map(s=>s.meta.pais).filter(c=>c&&c!=='-'))].sort();
const ccColor=c=>{ const i=ccList.indexOf(c); return i<0?'#2563eb':`hsl(${(i*83+205)%360},68%,42%)`; };
const ccBadge=c=>(c&&c!=='-')?`<span class="cc" style="background:${ccColor(c)}">${esc(c)}</span>`:'';
// ---- tabla de sondas
$('#tbl').innerHTML = '<tr><th>PROBE ID</th><th>ASN Traza</th><th>ASN v4</th><th>ASN v6</th><th>PAÍS</th><th>OWNER / TITULAR DEL AS</th></tr>' +
  D.sondas.map(s => { const m=s.meta; return `<tr><td><b>${esc(m.probe_id)}</b></td><td>${esc(m.asn_traza)}${(D.directos||{})[m.probe_id]&&!D.directos[m.probe_id].dentro?' <span title="El camino de la sonda empieza en el AS destino porque los hops previos no tienen ASN (IP privadas, CGNAT, ULA o link-local): acceso directo. El ASN propio de la sonda es el declarado (columna ASN v4/v6).">(inferido; hops previos sin ASN)</span>':''}</td><td>${esc(m.asn_v4)}</td><td>${esc(m.asn_v6)}</td><td>${ccBadge(m.pais)}${esc(CN[m.pais]||m.pais)}</td><td>${esc(m.owner)}</td></tr>`; }).join('');

// ---- paneles de resumen
// sondas de una coincidencia que cambian de camino en el borde de la ventana (entran o salen de él) frente a las que ya estaban en él
function cambian(key,g){
  const tol=D.intervalo_s*2000, cam=new Set(), est=new Set();
  g.idx.forEach(i=>{ const w=D[key].ventanas[i]; w.p.forEach(pid=>{
    const s=D.sondas.find(q=>q.id===pid); if(!s) return;
    const bl=s.bloques.filter(b=>b[key]===g.camino && b.t1>=w.t0-tol && b.t0<=w.t1+tol).sort((a,b)=>a.t0-b.t0);
    if(!bl.length) return; const t0=bl[0].t0, t1=bl[bl.length-1].t1;   // bloques contiguos del mismo camino de ese nivel
    const entra=t0>=w.t0-tol && t0>D.tmin+tol, sale=t1<=w.t1+tol && t1<D.tmax-tol;
    (entra||sale? cam : est).add(pid); }); });
  est.forEach(p=>{ if(cam.has(p)) est.delete(p); });
  return {cambian:[...cam], estables:[...est]};
}
function buildLevel(key, el){
  const L = D[key], box = $(el);
  L.resumen.forEach((g,i) => {
    const d = document.createElement('div'); d.className='it'; d.dataset.k = key+':'+i;
    const ch=cambian(key,g), nch=ch.cambian.length;
    const chTxt=nch? `${nch} cambia${nch>1?'n':''}` : 'sin cambios', chTip=(nch?`cambian al inicio o fin de la ventana: ${ch.cambian.join(', ')}`:'ninguna sonda cambia de camino en los bordes de la ventana')+(ch.estables.length?` · ya estaban en ese camino: ${ch.estables.join(', ')}`:'');
    d.innerHTML = `<div class="h"><span class="k">${g.n}/${g.nd}</span><span class="t ${esc(g.tipo)}">${esc(g.tipo)}</span><span class="chg${nch?'':' est'}" title="${esc(chTip)}">${chTxt}</span><span>${g.idx.length} vent.</span><b>${g.horas.toFixed(2)} h</b></div><div class="p">${esc(g.camino)}</div>`;
    d.onclick = () => select({type:key, i});
    box.appendChild(d);
  });
  if(!L.resumen.length) box.insertAdjacentHTML('beforeend','<div class="c">(sin coincidencias)</div>');
}
buildLevel('n2','#c2'); buildLevel('n3','#c3');

const evs = $('#evs');
D.eventos.forEach((e,i) => {
  const d = document.createElement('div'); d.className='it ev'; d.dataset.k='ev:'+i;
  const dest = e.dest2 ? 'N2: '+e.dest2 : (e.dest3 ? 'N3: '+e.dest3 : 'destinos distintos');
  d.innerHTML = `<div class="h"><span class="k">${esc(e.id)}</span><b>${fmt(e.t)}</b><span>${e.n}/${e.nact} sondas</span></div><div class="p c">${esc(dest)}${e.sin.length? ' · sin cambio: '+e.sin.map(x=>esc(x[0])).join(', '):''}</div>` +
    `<div class="d">${e.trans.map(t=>`<div><b>${esc(t.p)}</b>: ${esc(t.de)} <b>⇒</b> ${esc(t.a)}</div>`).join('')}` +
    (e.sin.length? `<div class="c">sin cambio: ${e.sin.map(x=>esc(x[0])+' ('+esc(x[1])+')').join('; ')}</div>`:'') + `</div>`;
  d.onclick = () => select({type:'ev', i});
  evs.appendChild(d);
});
if(!D.eventos.length) evs.innerHTML='<div class="c">(no hay eventos con 2 o más sondas)</div>';

// ---- caminos con RTT elevado
(function(){
  const R = D.rtt || {factor:2, ref:'mediana', filas:[]};
  $('#rtth').textContent = `Caminos con RTT elevado (> ${R.factor} × ${R.ref==='min' ? 'RTT principal más bajo de las demás sondas' : 'mediana de los RTT principales de las demás sondas'})`;
  const box = $('#rtts'); let last = null;
  R.filas.forEach(r => {
    if(r.p !== last){ last = r.p;
      box.insertAdjacentHTML('beforeend', `<div class="c" style="margin:4px 0 2px"><b>Sonda ${esc(r.p)}</b> · referencia ${r.ref_ms} ms (${esc(r.ref)}) · RTT principal propio ${r.prop_ms} ms</div>`); }
    const d = document.createElement('div'); d.className='it'; d.dataset.k='path:'+r.camino;
    d.innerHTML = `<div class="h"><span class="t ${r.rol==='PRINCIPAL'?'PRINCIPAL':'ALTERNA'}">${esc(r.rol)}</span><b>${r.rtt} ms</b><span>×${r.x} ref · ×${r.xp} propio</span><span class="c">${r.h} h · ${r.ciclos} ciclos</span></div><div class="p">${esc(r.camino)}</div>`;
    d.onclick = () => select({type:'path', p:r.camino});
    box.appendChild(d);
  });
  if(!R.filas.length) box.innerHTML = '<div class="c">(ningún camino supera el umbral, o faltan datos de RTT: vuelva a ejecutar verifica_caminos.py)</div>';
  else box.insertAdjacentHTML('beforeend', '<div class="c" style="margin-top:4px">RTT = mediana al destino en ciclos alcanzados; depende de la distancia de la sonda: es una marca para revisar. Clic = resaltar el camino.</div>');
})();

$('#sdv').onchange = e => { soloDv = e.target.checked; render(); };

// ---- episodios multisonda: intervalos en que >= 2 sondas están a la vez fuera de su camino principal (desvío o corte).
// Un EPISODIO es un intervalo; un EVENTO (E#) es un instante de cambio dentro de él.
const TOLE = D.intervalo_s*2000;   // 2 ciclos: une tramos contiguos de una misma sonda y episodios separados por menos que eso
const fdt = ms => fmt(ms).slice(5), fh = h => (Math.round(h*100)/100).toString().replace('.',',');
function excursiones(s){   // tramos seguidos fuera del principal (alternos + cortes) de una sonda
  const it = [...s.bloques.filter(b=>b.rol!=='PRINCIPAL').map(b=>({t0:b.t0,t1:b.t1,k:'dv',est:/^ALTERNA_EST/.test(b.rol)})),
              ...s.cortes.map(c=>({t0:c.t0,t1:c.t1+D.intervalo_s*1000,k:'ct',tipo:c.tipo}))].sort((a,b)=>a.t0-b.t0);
  const out=[]; it.forEach(x=>{ const l=out[out.length-1]; if(l && x.t0<=l.t1+TOLE){ l.t1=Math.max(l.t1,x.t1); l.parts.push(x); } else out.push({t0:x.t0,t1:x.t1,parts:[x]}); });
  return out;
}
const EP = (() => {
  const ex = D.sondas.map(s=>({id:s.id, ex:excursiones(s)})), pts=[];
  ex.forEach(e=>e.ex.forEach(x=>{ pts.push([x.t0,1],[x.t1,-1]); }));
  pts.sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
  let c=0, a=null, segs=[];
  pts.forEach(([t,d])=>{ const antes=c; c+=d; if(antes<2 && c>=2) a=t; else if(antes>=2 && c<2){ segs.push([a,t]); a=null; } });
  const mg=[]; segs.forEach(g=>{ const l=mg[mg.length-1]; if(l && g[0]-l[1]<=TOLE) l[1]=g[1]; else mg.push([...g]); });
  return mg.filter(g=>g[1]-g[0]>=D.intervalo_s*1000).map(g=>{
    const [t0,t1]=g, sondas=[];
    ex.forEach(e=>e.ex.forEach(x=>{ if(x.t0<t1 && x.t1>t0){
      const dentro=x.parts.filter(q=>q.t0<t1 && q.t1>t0), kinds=new Set(dentro.map(q=>q.k==='dv'?(q.est?'cambio estructural':'desvío'):q.tipo));
      sondas.push({p:e.id, t0:x.t0, t1:x.t1, kinds:[...kinds], sigue:x.t1>t1+TOLE, antes:x.t0<t0-TOLE}); } }));
    const kinds=new Set(sondas.flatMap(q=>q.kinds)), esDv=k=>k==='desvío'||k==='cambio estructural', hayDv=[...kinds].some(esDv), hayCt=[...kinds].some(k=>!esDv(k));
    const tipo = hayDv&&hayCt? 'MIXTO' : hayDv? 'CAMBIO' : 'SINALC';
    const evs = D.eventos.filter(e=>e.t>=t0-TOLE && e.t<=t1+TOLE && e.trans.some(q=>sondas.some(z=>z.p===q.p))).map(e=>e.id);
    const sinc = sondas.filter(q=>Math.abs(q.t0-t0)<=TOLE).length >= 2;   // >= 2 sondas salen del principal a la vez (±2 ciclos)
    return {t0, t1, h:(t1-t0)/3600e3, sondas, kinds:[...kinds], tipo, evs, sinc, p:sondas.map(q=>q.p)};
  });
})();
{ let m=0, sv=0; EP.forEach(e=>{ e.id = e.sinc? 'M'+(++m) : 'S'+(++sv); }); }
const TIPOEP = {CAMBIO:'CAMBIO DE CAMINO', SINALC:'SIN ALCANCE', MIXTO:'MIXTO'};
const PAR = D.parpadeos || [];   // parpadeos conjuntos (F#): tramos de 1-3 ciclos con alcance por otro camino, a la vez en varias sondas
let epAll = false;
function buildEp(){
  const box=$('#eps'), sin=EP.filter(e=>e.sinc), sol=EP.filter(e=>!e.sinc), c=k=>sin.filter(e=>e.tipo===k).length;
  $('#eph').textContent = `Episodios multisonda: ${sin.length} sincrónicos (${c('CAMBIO')} cambio de camino · ${c('MIXTO')} mixtos · ${c('SINALC')} sin alcance) · ${sol.length} solapados`+(PAR.length?` · ${PAR.length} parpadeos conjuntos`:'');
  $('#epn').innerHTML = '<b>Episodio</b> = intervalo con ≥ 2 sondas fuera de su camino principal (desvío o corte); contiene eventos E# (instantes de cambio). '+
    '<b>M#</b> sincrónico: ≥ 2 sondas salen a la vez (posible causa común). <b>S#</b> solapado: coinciden, pero una ya estaba fuera. '+
    '<b>F#</b> parpadeo conjunto: ≥ 2 sondas llegan por otro camino durante 1-3 ciclos, a la vez (≥ 3 sondas, destino común N3 o recurrente; no es un episodio). '+
    `<label style="white-space:nowrap"><input type="checkbox" id="epall"${epAll?' checked':''}> mostrar solapados (${sol.length})</label>`;
  $('#epall').onchange = ev => { epAll = ev.target.checked; if(!epAll && sel && sel.type==='ep' && !EP[sel.i].sinc) sel=null; buildEp(); markRelated(); render(); };
  box.innerHTML='';
  const its=[];
  EP.forEach((e,i)=>{
    if(!e.sinc && !epAll) return;
    const d=document.createElement('div'); d.className='it ev'+(sel&&sel.type==='ep'&&sel.i===i?' sel':''); d.dataset.k='ep:'+i;
    d.innerHTML = `<div class="h"><span class="k">${e.id}</span><b>${fdt(e.t0)} → ${fdt(e.t1)}</b><span>${fh(e.h)} h · ${e.sondas.length} sondas</span><span class="t ${e.tipo}">${TIPOEP[e.tipo]}</span>${e.sinc?'':'<span class="t">solapado</span>'}</div>`+
      `<div class="p c">${esc(e.kinds.join(', '))} · eventos: ${e.evs.length? e.evs.join(', ') : '—'}</div>`+
      `<div class="d">${e.sondas.map(q=>`<div><b>${esc(q.p)}</b>: ${esc(q.kinds.join(' + '))} · ${q.antes?'desde '+fdt(q.t0)+' (ya estaba fuera)':fdt(q.t0)} → ${fdt(q.t1)}${q.sigue?' <b>(sigue fuera tras el episodio)</b>':''}</div>`).join('')}</div>`;
    d.onclick=()=>select({type:'ep', i});
    its.push([e.t0,d]);
  });
  PAR.forEach((g,i)=>{
    const d=document.createElement('div'); d.className='it ev'+(sel&&sel.type==='pj'&&sel.i===i?' sel':''); d.dataset.k='pj:'+i;
    const rc=g.occ.length>0;
    d.innerHTML = `<div class="h"><span class="k">${g.id}</span><b>${fdt(g.t0)} → ${fdt(g.t1)}</b><span>${rc? g.occ.length+' veces · '+g.n+' sondas' : Math.round((g.t1-g.t0)/60e3)+' min · '+g.n+'/'+g.nact+' sondas'}</span><span class="t PARP">PARPADEO CONJUNTO${rc?' RECURRENTE':''}</span></div>`+
      `<div class="p c">${esc(g.motivo.join(' · '))}</div>`+
      `<div class="d">${rc? g.occ.map(o=>`<div>${o.id}: ${fdt(o.t0)} → ${fdt(o.t1)} · ${esc(o.c)}</div>`).join('')+'<div class="c">caminos:</div>' : ''}${g.sondas.map(q=>`<div><b>${esc(q.p)}</b>: ${rc?'':q.ciclos+' ciclo(s) · '}${esc(q.camino)}</div>`).join('')}</div>`;
    d.onclick=()=>select({type:'pj', i});
    its.push([g.t0,d]);
  });
  its.sort((a,b)=>a[0]-b[0]).forEach(([,d])=>box.appendChild(d));
  if(!box.children.length) box.innerHTML='<div class="c">(no hay episodios sincrónicos ni parpadeos conjuntos)</div>';
}
buildEp();
const cutOp = (s,c) => { if(!(sel&&sel.type==='ep')) return ''; const e=EP[sel.i]; return (e.p.includes(s.id) && c.t0<e.t1 && c.t1>e.t0)? '' : ' opacity=".2"'; };

// ---- leyenda de caminos exactos
paths.forEach(p => {
  const d = document.createElement('div'); d.className='lg'; d.dataset.k='path:'+p;
  d.innerHTML = `<i style="background:${color[p]}"></i><span>${esc(short(p))} <span style="color:#778">[${[...pathProbes[p]].join(',')}]</span></span>`;
  d.onclick = () => select({type:'path', p});
  $('#legend').appendChild(d);
});

function select(s){
  if(sel && sel.type===s.type && (sel.i===s.i) && sel.p===s.p) sel = null; else sel = s;
  document.querySelectorAll('.it,.lg').forEach(x => x.classList.remove('sel'));
  if(sel){
    const k = sel.type==='path' ? 'path:'+sel.p : sel.type+':'+sel.i;
    document.querySelectorAll('[data-k]').forEach(x => { if(x.dataset.k===k) { x.classList.add('sel'); x.scrollIntoView({block:'nearest'}); } });
    if(sel.type==='ev' && $('#zev').checked){ const e=D.eventos[sel.i]; setView(e.t-36*3600e3, e.t+36*3600e3); }
    if(sel.type==='pj' && $('#zev').checked){ const g=PAR[sel.i], m=(g.t0+g.t1)/2, hw=Math.max(18*3600e3,(g.t1-g.t0)*.6); setView(m-hw, m+hw); }
    if(sel.type==='ep' && $('#zev').checked){ const e=EP[sel.i], m=(e.t0+e.t1)/2, hw=Math.max(24*3600e3,(e.t1-e.t0)*.75); setView(m-hw, m+hw); }
  }
  markRelated();
  render();
}
// ítems de N2/N3 y eventos que ocurren en el mismo instante (inicio o fin de ventana ≈ evento, con alguna sonda en común)
function related(w,e){ return (Math.abs(w.t0-e.t)<=300e3||Math.abs(w.t1-e.t)<=300e3) && w.p.some(p=>e.trans.some(t=>t.p===p)||e.sin.some(x=>x[0]===p)); }
function markRelated(){
  document.querySelectorAll('.rel').forEach(x=>x.classList.remove('rel'));
  if(!sel) return;
  if(sel.type==='n2'||sel.type==='n3'){ const L=D[sel.type], g=L.resumen[sel.i];
    D.eventos.forEach((e,i)=>{ if(g.idx.some(k=>related(L.ventanas[k],e))) document.querySelector(`[data-k="ev:${i}"]`).classList.add('rel'); }); }
  else if(sel.type==='ep'){ const e=EP[sel.i]; e.evs.forEach(id=>{ const i=D.eventos.findIndex(x=>x.id===id); if(i>=0) document.querySelector(`[data-k="ev:${i}"]`).classList.add('rel'); }); }
  else if(sel.type==='ev'){ const e=D.eventos[sel.i];
    EP.forEach((g,i)=>{ if(g.evs.includes(e.id)) document.querySelector(`[data-k="ep:${i}"]`)?.classList.add('rel'); });
    ['n2','n3'].forEach(key=>D[key].resumen.forEach((g,i)=>{ if(g.idx.some(k=>related(D[key].ventanas[k],e))) document.querySelector(`[data-k="${key}:${i}"]`).classList.add('rel'); })); }
}

function setView(a,b){ a=Math.max(D.tmin,a); b=Math.min(D.tmax,b); if(b-a<1800e3) return; view=[a,b]; render(); }
$('#zall').onclick = () => setView(D.tmin,D.tmax);
$('#zin').onclick = () => { const c=(view[0]+view[1])/2, h=(view[1]-view[0])/4; setView(c-h,c+h); };
$('#zout').onclick = () => { const c=(view[0]+view[1])/2, h=(view[1]-view[0]); setView(c-h,c+h); };


// ---- grafo de caminos (nodos = AS/IXP; layout fijo sobre todos los caminos, grosor según ventana visible)
const G=(()=>{
  const nodes={}, edges={}, orig=new Set(), dest=new Set();
  D.sondas.forEach(s=>s.bloques.forEach(b=>{ const tk=ptok(s,b); orig.add(s.origen||tk[0]); dest.add(tk[tk.length-1]);
    tk.forEach(t=>nodes[t]=1); for(let i=0;i<tk.length-1;i++) edges[tk[i]+'|'+tk[i+1]]=[tk[i],tk[i+1]]; }));
  const names=Object.keys(nodes), lay={}; names.forEach(n=>lay[n]=0);
  // aristas de retroceso (cierran un ciclo): DFS desde los orígenes; solo se excluyen del cálculo de columnas
  const adj={}; names.forEach(n=>adj[n]=[]); Object.values(edges).forEach(([a,b])=>adj[a].push(b));
  const col={}, back=new Set();
  const dfs=u=>{ col[u]=1; adj[u].forEach(v=>{ if(col[v]===1) back.add(u+'|'+v); else if(!col[v]) dfs(v); }); col[u]=2; };
  [...orig, ...names].forEach(n=>{ if(!col[n]) dfs(n); });
  const fwd=Object.entries(edges).filter(([k])=>!back.has(k)).map(e=>e[1]);
  for(let it=0;it<=names.length;it++){ let ch=false; fwd.forEach(([a,b])=>{ if(lay[b]<lay[a]+1){lay[b]=lay[a]+1;ch=true;} }); if(!ch) break; }
  const maxL=Math.max(...names.map(n=>lay[n])); dest.forEach(n=>lay[n]=maxL);
  const layers=[]; for(let l=0;l<=maxL;l++) layers.push(names.filter(n=>lay[n]===l));
  const originOrder=probes.map(p=>D.sondas[rowOf[p]].origen||D.sondas[rowOf[p]].bloques[0].ex.split(' -> ')[0]);
  layers[0].sort((a,b)=>{const ia=originOrder.indexOf(a), ib=originOrder.indexOf(b); return (ia<0?99:ia)-(ib<0?99:ib);});
  const pos={}; const setPos=()=>layers.forEach(L=>L.forEach((n,i)=>pos[n]=(i+.5)/L.length));
  setPos();
  const nb={}; names.forEach(n=>nb[n]=[]); Object.values(edges).forEach(([a,b])=>{nb[a].push(b);nb[b].push(a);});
  for(let sw=0;sw<6;sw++){ for(let l=1;l<=maxL;l++){ const L=layers[l]; const bc={}; L.forEach(n=>{const v=nb[n].filter(m=>lay[m]!==lay[n]); bc[n]=v.length? v.reduce((s,m)=>s+pos[m],0)/v.length : pos[n];}); L.sort((a,b)=>bc[a]-bc[b]); setPos(); } }
  return {nodes:names, edges, orig, dest, lay, maxL, pos, layers, back};
})();
function edgeWeights(filterFn){ // horas por arista dentro de la vista, o bajo filtro
  const w={}; D.sondas.forEach(s=>s.bloques.forEach(b=>{ const a0=Math.max(b.t0,view[0]), a1=Math.min(b.t1,view[1]); if(a1<=a0) return;
    const f=filterFn? filterFn(s,b,a0,a1):(a1-a0); if(!f) return; const tk=ptok(s,b);
    for(let i=0;i<tk.length-1;i++){ const k=tk[i]+'|'+tk[i+1]; w[k]=(w[k]||0)+f; } })); return w; }
function renderGraph(W){
  const gs=$('#gsvg'), H=330, LMg=170, RMg=80, top=26, bot=14;
  const COLW=75; const W0=W; W=Math.max(W0, LMg+RMg+COLW*G.maxL);   // separación mínima entre columnas (si falta, el panel se desplaza)
  gs.setAttribute('height',H); gs.setAttribute('viewBox',`0 0 ${W} ${H}`); gs.setAttribute('width', W>W0? W : '100%');
  const X=l=>LMg+(G.maxL? l/G.maxL:0.5)*(W-LMg-RMg), Y=n=>top+G.pos[n]*(H-top-bot);
  const base=edgeWeights(); const wmax=Math.max(1,...Object.values(base));
  // resaltados
  let hl=null, hl2=null;   // hl: aristas (después / seleccionadas), hl2: aristas (antes del evento)
  if(sel && (sel.type==='n2'||sel.type==='n3')){ const L=D[sel.type], g=L.resumen[sel.i], win=g.idx.map(i=>L.ventanas[i]); hl={};
    D.sondas.forEach(s=>s.bloques.forEach(b=>{ win.forEach(w=>{ if(!w.p.includes(s.id)) return; if((sel.type==='n2'?b.n2:b.n3)!==g.camino) return; const a0=Math.max(b.t0,w.t0), a1=Math.min(b.t1,w.t1); if(a1-a0<D.intervalo_s*500) return; const tk=ptok(s,b);
      for(let i=0;i<tk.length-1;i++){ const k=tk[i]+'|'+tk[i+1]; hl[k]=(hl[k]||0)+(a1-a0); } }); })); }
  else if(sel && sel.type==='path'){ hl={}; const tk=ptokP(sel.p); for(let i=0;i<tk.length-1;i++) hl[tk[i]+'|'+tk[i+1]]=dur[sel.p]; }
  else if(sel && sel.type==='ev'){ const e=D.eventos[sel.i]; hl={}; hl2={};
    D.sondas.forEach(s=>{ const tr=e.trans.find(q=>q.p===s.id); if(!tr) return; s.bloques.forEach(b=>{ const near=t=>Math.abs(t-e.t)<=300e3; const tk=ptok(s,b);
      const tgt= near(b.t0)? hl : (near(b.t1)? hl2 : null); if(!tgt) return; for(let i=0;i<tk.length-1;i++){ const k=tk[i]+'|'+tk[i+1]; tgt[k]=(tgt[k]||0)+3600e3*24; } }); }); }
  const hmax=Math.max(1,...Object.values(hl||{}),...Object.values(hl2||{}));
  const sw=(v,m)=>1.2+11*Math.sqrt(v/m);
  const nodeHl=new Set(); [hl,hl2].forEach(h=>h&&Object.keys(h).forEach(k=>k.split('|').forEach(n=>nodeHl.add(n))));
  let o=''; const edgeKeys=Object.keys(G.edges);
  const path=(a,b)=>{ const x1=X(G.lay[a]), y1=Y(a), x2=X(G.lay[b]), y2=Y(b), mx=(x1+x2)/2; return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`; };
  const hours=v=>(v/3600e3).toFixed(1)+' h';
  edgeKeys.forEach(k=>{ const v=base[k]; if(!v) return; const [a,b]=G.edges[k]; const dim=hl||hl2;
    o+=`<path d="${path(a,b)}" fill="none" stroke="#64748b" stroke-opacity="${dim?.12:.38}" stroke-width="${sw(v,wmax)}" stroke-linecap="${ACC[k]?'butt':'round'}"${ACC[k]?' stroke-dasharray="7 5"':''}><title>${ACC[k]?'acceso (el AS de origen no aparece como hop en este camino): ':''}${esc(a)} → ${esc(b)} · ${hours(v)}</title></path>`; });
  if(hl2) edgeKeys.forEach(k=>{ const v=hl2[k]; if(!v) return; const [a,b]=G.edges[k]; o+=`<path d="${path(a,b)}" fill="none" stroke="#7c3aed" stroke-opacity=".9" stroke-width="${sw(v,hmax)}" stroke-dasharray="7 4"><title>antes del evento: ${esc(a)} → ${esc(b)}</title></path>`; });
  if(hl) edgeKeys.forEach(k=>{ const v=hl[k]; if(!v) return; const [a,b]=G.edges[k]; o+=`<path d="${path(a,b)}" fill="none" stroke="#f59e0b" stroke-opacity=".92" stroke-width="${sw(v,hmax)}" stroke-linecap="${ACC[k]?'butt':'round'}"${ACC[k]?' stroke-dasharray="7 5"':''}><title>${esc(a)} → ${esc(b)} · ${hours(v)}</title></path>`; });
  // columnas densas: etiquetas de intermedios a la derecha del nodo para que no se pisen
  const denso={}; G.layers.forEach(L=>{ const ys=L.map(n=>Y(n)).sort((a,b)=>a-b); let m=1e9; for(let i=1;i<ys.length;i++) m=Math.min(m,ys[i]-ys[i-1]); L.forEach(n=>denso[n]=m<30); });
  const rep=D.repetidos||{};
  G.nodes.forEach(n=>{ const x=X(G.lay[n]), y=Y(n), isO=G.orig.has(n), isD=G.dest.has(n), isI=n.startsWith('IXP');
    const tot=Object.keys(G.edges).filter(k=>k.startsWith(n+'|')||k.endsWith('|'+n)).reduce((s,k)=>s+(base[k]||0),0);
    const r=Math.min(isD?14:isO?11:5+8*Math.sqrt(tot/(2*wmax)),14), cc=D.origen_pais[n]||null, pr=D.origen_sondas[n]||[];
    const fill=isD?'#16a34a':isO?(cc?ccColor(cc):'#2563eb'):isI?'#7c3aed':'#64748b', prTxt=pr.join(', '), prS=prTxt.length>34?prTxt.slice(0,33)+'…':prTxt;
    const on=!(hl||hl2)||nodeHl.has(n), ow=D.owners[n]||'', owt=ow.length>30?ow.slice(0,29)+'…':ow;
    const DIR=D.directos||{}, prDir=pr.filter(q=>DIR[q]&&!DIR[q].dentro), prIn=pr.filter(q=>DIR[q]&&DIR[q].dentro), prOrg=pr.filter(q=>!DIR[q]);
    const asnTxt=q=>q+(DIR[q].asn?' ('+DIR[q].asn+')':' (ASN declarado desconocido)');
    const tipTxt=`${n}${ow?' · '+ow:''}${cc?' · país de la sonda: '+(CN[cc]||cc):''}${prOrg.length?' · sondas de origen: '+prOrg.join(', '):''}${prDir.length?' · acceso directo (hops previos sin ASN; el AS entre paréntesis es el declarado de la sonda): '+prDir.map(asnTxt).join(', '):''}${prIn.length?' · sondas dentro del AS destino: '+prIn.join(', '):''}`;
    o+=`<g><title>${esc(tipTxt)}</title><circle cx="${x}" cy="${y}" r="${r}" fill="${fill}" fill-opacity="${on?1:.25}" ${nodeHl.has(n)?'stroke="#f59e0b" stroke-width="3"':(rep[n]?'stroke="#dc2626" stroke-width="2" stroke-dasharray="3 2"':'')}/>`+
       (cc? `<text x="${x}" y="${y+3}" text-anchor="middle" font-size="8" font-weight="700" fill="#fff" fill-opacity="${on?1:.4}" pointer-events="none">${esc(cc)}</text>`:'');
    const op=on?1:.35;
    if(isO && !isD){ o+=(owt?`<text x="${x-r-6}" y="${y-9}" text-anchor="end" font-size="9" fill="#475569" fill-opacity="${op}">${esc(owt)}</text>`:'')+
                `<text x="${x-r-6}" y="${y+2}" text-anchor="end" font-size="10.5" font-weight="700" fill="#1c2330" fill-opacity="${op}">${esc(n)}</text>`+
                (prS?`<text x="${x-r-6}" y="${y+13}" text-anchor="end" font-size="9" font-weight="600" fill="#1d4ed8" fill-opacity="${op}">sonda${pr.length>1?'s':''}: ${esc(prS)}</text>`:'')+`</g>`; }
    else { const verOw=owt && (isD || nodeHl.has(n)), nm=esc(n)+(rep[n]?' ↺':'');
      if(denso[n] && !isD){ o+=`<text x="${x+r+4}" y="${y+3}" text-anchor="start" font-size="10" font-weight="700" fill="#1c2330" fill-opacity="${op}">${nm}</text>`+
              (verOw?`<text x="${x+r+4}" y="${y+14}" text-anchor="start" font-size="9" fill="#475569" fill-opacity="${op}">${esc(owt)}</text>`:'')+`</g>`; }
      else o+=`<text x="${x}" y="${y-r-4}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1c2330" fill-opacity="${op}">${nm}</text>`+
              (verOw?`<text x="${x}" y="${y-r-15}" text-anchor="middle" font-size="9" fill="#475569" fill-opacity="${op}">${esc(owt)}</text>`:'')+
              (isD? [[prOrg,'origen de sonda'+(prOrg.length>1?'s':'')],[prDir,'acceso directo (hops previos sin ASN)'],[prIn,'sonda'+(prIn.length>1?'s':'')+' dentro del AS destino']].filter(e=>e[0].length).map((e,k)=>{ const t=e[0].join(', '); return `<text x="${x+RMg-6}" y="${y+r+12+11*k}" text-anchor="end" font-size="9" font-weight="600" fill="#1d4ed8" fill-opacity="${op}">${esc(e[1])}: ${esc(t.length>34?t.slice(0,33)+'…':t)}</text>`; }).join('') :'')+(denso[n]&&!isD?'':`</g>`); } });
  gs.innerHTML=o;
  const gl=$('#gleg'), lsw=(st)=>`<svg width="34" height="10" style="vertical-align:middle;margin:0 4px"><line x1="1" x2="33" y1="5" y2="5" ${st} stroke-width="4" stroke-linecap="round"/></svg>`;
  const lp=[];
  if(sel && sel.type==='ev') lp.push(`${lsw('stroke="#f59e0b"')}<b>naranja continua</b>: camino al que pasa la sonda <b>después</b> del evento &nbsp;·&nbsp; ${lsw('stroke="#7c3aed" stroke-dasharray="7 4"')}<b>punteada violeta</b>: camino que tenía <b>antes</b> del evento &nbsp;·&nbsp; si la sonda pasa a <i>SIN_ALCANCE</i> no hay camino «después» (ver el corte en su línea de tiempo)`);
  if(Object.keys(ACC).some(k=>base[k])) lp.push(`${lsw('stroke="#94a3b8" stroke-dasharray="6 4"')}<b>punteada gris</b>: acceso de la sonda; su AS de origen no aparece como hop en ese camino y el primer hop con AS/IXP es el nodo al que llega la línea (no implica que el tráfico atraviese ese AS)`);
  if(lp.length){ gl.style.display='block'; gl.innerHTML=lp.join('<br>'); } else { gl.style.display='none'; gl.innerHTML=''; }
  const gr=$('#grep'); const rk=Object.keys(rep);
  gr.style.display=rk.length?'block':'none';
  gr.textContent=rk.length? '↺ AS repetido dentro de un mismo camino (posible loop o interfaz mapeada a dos AS; las aristas de vuelta se dibujan igual): '+rk.map(t=>t+' (sondas '+rep[t].join(', ')+')').join('; ') : '';
}

// ---- gráfico
const LM=150, RM=14, TM=36, RH=46, GAP=10;

// ---- barra de la línea de tiempo completa (resalta ventanas de la selección)
function renderTimeline(W){
  const ts=$('#tsvg'), H=58, a=LM, b=W-RM, BY=26, BH=18; ts.setAttribute('height',H); ts.setAttribute('viewBox',`0 0 ${W} ${H}`);
  const X=t=>a+(t-D.tmin)/(D.tmax-D.tmin)*(b-a);
  let o=`<rect x="${a}" y="${BY}" width="${b-a}" height="${BH}" rx="3" fill="#e8ebf0" stroke="#cfd5de"/>`;
  const st=7*86400e3; let t=Math.ceil(D.tmin/st)*st;
  for(; t<D.tmax; t+=st){ const xx=X(t); o+=`<line x1="${xx}" x2="${xx}" y1="${BY-3}" y2="${BY+BH}" stroke="#c4cbd6"/><text x="${xx+2}" y="${BY-6}" font-size="10" fill="#667">${fmtd(t)}</text>`; }
  o+=`<text x="${a-8}" y="${BY+13}" text-anchor="end" font-size="11" font-weight="700" fill="#445">medición</text>`;
  // intervalos a resaltar
  let ivs=[], evT=null;
  if(sel && (sel.type==='n2'||sel.type==='n3')){ const L=D[sel.type], g=L.resumen[sel.i]; ivs=g.idx.map(i=>{const w=L.ventanas[i]; return [w.t0,w.t1,`${fmt(w.t0)} → ${fmt(w.t1)} (${w.h.toFixed(1)} h) [${w.p.join(', ')}]`];}); }
  else if(sel && sel.type==='path'){ D.sondas.forEach(s=>s.bloques.forEach(bk=>{ if(bk.ex===sel.p) ivs.push([bk.t0,bk.t1,`${s.id}: ${fmt(bk.t0)} → ${fmt(bk.t1)}`]); })); }
  else if(sel && sel.type==='ev'){ evT=D.eventos[sel.i]; }
  else if(sel && sel.type==='ep'){ const e=EP[sel.i]; ivs=[[e.t0,e.t1,`${e.id}: ${fmt(e.t0)} → ${fmt(e.t1)} (${e.h.toFixed(1)} h) [${e.p.join(', ')}]`]]; }
  else if(sel && sel.type==='pj'){ const g=PAR[sel.i]; ivs=(g.occ.length? g.occ : [g]).map(o=>[o.t0,o.t1,`${g.id}${g.occ.length?' ('+o.id+')':''}: ${fmt(o.t0)} → ${fmt(o.t1)} [${g.sondas.map(q=>q.p).join(', ')}]`]); }
  ivs.forEach(([t0,t1,tx])=>{ const x0=X(t0), x1=X(t1); o+=`<rect x="${x0}" y="${BY}" width="${Math.max(x1-x0,2)}" height="${BH}" fill="#f59e0b" stroke="#b45309" stroke-width=".8"><title>${esc(tx)}</title></rect>`; });
  if(evT){ const xx=X(evT.t); o+=`<line x1="${xx}" x2="${xx}" y1="${BY-12}" y2="${BY+BH+4}" stroke="#c0392b" stroke-width="2.4"/><text x="${Math.min(xx+4,b-120)}" y="${BY-14}" font-size="11" font-weight="700" fill="#c0392b">${esc(evT.id)} ${fmt(evT.t)}</text>`; }
  // eventos conocidos (marcas tenues) y tramo visible
  D.eventos.forEach(e=>{ const xx=X(e.t); o+=`<line x1="${xx}" x2="${xx}" y1="${BY+BH}" y2="${BY+BH+5}" stroke="#c0392b" stroke-opacity=".55"><title>${esc(e.id)} ${fmt(e.t)}</title></line>`; });
  if(view[0]>D.tmin||view[1]<D.tmax){ const x0=X(view[0]), x1=X(view[1]); o+=`<rect x="${x0}" y="${BY-2}" width="${x1-x0}" height="${BH+4}" fill="none" stroke="#1c2b3f" stroke-width="1.6" stroke-dasharray="4 2"/>`; }
  ts.innerHTML=o;
  ts.onclick=e=>{ const r=ts.getBoundingClientRect(), xx=(e.clientX-r.left)/r.width*W, f=(xx-a)/(b-a); if(f<0||f>1) return; const span=view[1]-view[0], c=D.tmin+f*(D.tmax-D.tmin); setView(c-span/2,c+span/2); };
}
function render(){
  const svg=$('#svg'), W=Math.max(500, $('#chartwrap').clientWidth-2), n=probes.length, H=TM+n*(RH+GAP)+8;
  svg.setAttribute('height',H); svg.setAttribute('viewBox',`0 0 ${W} ${H}`);
  const span=view[1]-view[0], x=t=>LM+(t-view[0])/span*(W-LM-RM), inV=(a,b)=>b>view[0]&&a<view[1];
  const cl=t=>Math.min(Math.max(t,view[0]),view[1]);
  const y=i=>TM+i*(RH+GAP);
  let o = `<defs><pattern id="hR" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="7" height="7" fill="#fff" fill-opacity=".85"/><rect width="3" height="7" fill="#d62728"/></pattern>
  <pattern id="hL" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="7" height="7" fill="#fff" fill-opacity=".85"/><rect width="3" height="7" fill="#7b8794"/></pattern></defs>`;
  // ejes
  const steps=[1,3,6,12,24,48,168,336].map(h=>h*3600e3); let st=steps.find(s=>span/s<=12)||steps[steps.length-1];
  let t=Math.ceil(view[0]/st)*st;
  for(; t<=view[1]; t+=st){ const xx=x(t); o+=`<line x1="${xx}" x2="${xx}" y1="${TM-4}" y2="${H-6}" stroke="#e6e9ee"/><text x="${xx+3}" y="${TM-10}" font-size="10" fill="#667">${st<86400e3? fmt(t).slice(5):fmtd(t)}</text>`; }
  // selección -> intervalos brillantes por sonda
  let bright=null, bands=[], dimAll=false, evSel=null, epSel=null, parSel=null;
  if(sel && (sel.type==='n2'||sel.type==='n3')){
    const L=D[sel.type], g=L.resumen[sel.i]; bright={}; dimAll=true;
    g.idx.forEach(i=>{ const w=L.ventanas[i]; bands.push(w); w.p.forEach(p=>(bright[p] ||= []).push([w.t0,w.t1])); });
  } else if(sel && sel.type==='path'){ dimAll=true; }
  else if(sel && sel.type==='ev'){ evSel=D.eventos[sel.i]; dimAll=true; }
  else if(sel && sel.type==='ep'){ epSel=EP[sel.i]; dimAll=true; bands.push({t0:epSel.t0,t1:epSel.t1}); }
  else if(sel && sel.type==='pj'){ parSel=PAR[sel.i]; (parSel.occ.length? parSel.occ : [parSel]).forEach(o=>bands.push({t0:o.t0,t1:o.t1,minw:6})); }
  const dimOp=.2;
  const tips=[];
  const tipIdx=s=>{tips.push(s); return tips.length-1;};
  D.sondas.forEach((s,r)=>{
    const yy=y(r);
    o+=`<text x="${LM-8}" y="${yy+18}" text-anchor="end" font-size="12" font-weight="700">${esc(s.id)}</text><text x="${LM-8}" y="${yy+32}" text-anchor="end" font-size="10" fill="#667">${esc(s.meta.asn_traza)}</text>`;
    o+=`<rect x="${LM}" y="${yy}" width="${W-LM-RM}" height="${RH}" fill="#f3f4f6" stroke="#e1e4e9"/>`;
    s.bloques.forEach(b=>{
      if(!inV(b.t0,b.t1)) return;
      const a=x(cl(b.t0)), bb=x(cl(b.t1)), w=Math.max(bb-a, (soloDv&&b.rol!=='PRINCIPAL')?3:.8);
      let op=1, extra='';
      if(soloDv && b.rol==='PRINCIPAL') op=.07;
      if(dimAll){
        op=dimOp;
        if(sel.type==='path' && b.ex===sel.p) op=1;
        if(epSel && epSel.p.includes(s.id) && b.rol!=='PRINCIPAL' && b.t1>epSel.t0 && b.t0<epSel.t1) op=1;
        if(evSel){ const near=(tt)=>Math.abs(tt-evSel.t)<=300e3; const tr=evSel.trans.find(q=>q.p===s.id);
          if(tr && (near(b.t0)||near(b.t1))) { op=1; extra=near(b.t0)?' stroke="#000" stroke-width="2"':' stroke="#000" stroke-width="2" stroke-dasharray="4 3"'; }
          else if(b.t0<=evSel.t && b.t1>evSel.t && !tr) op=.6; }
        if(soloDv && b.rol==='PRINCIPAL') op=Math.min(op,.07);
      }
      if(soloDv && b.rol!=='PRINCIPAL') extra+=' stroke="#111" stroke-width="1.2"';
      const ti=tipIdx(`Sonda ${s.id} · ${b.rol}\n${fmt(b.t0)} → ${fmt(b.t1)} UTC (${((b.t1-b.t0)/3600e3).toFixed(1)} h, ${b.ciclos} ciclos)\nCamino: ${b.ex}\nN2: ${b.n2}\nN3: ${b.n3}\nhops ${b.hops} · ciegos ${(b.ciegos*100).toFixed(0)}%${b.rtt!=null?`\nRTT mediano ${b.rtt} ms`+(b.rttx?` · ⚠ ${b.rttx}x la referencia`:''):''}`);
      o+=`<rect data-t="${ti}" x="${a}" y="${yy+2}" width="${w}" height="${RH-4}" fill="${color[b.ex]}" fill-opacity="${op}"${extra} rx="2"/>`;
      if(b.rttx) o+=`<rect x="${a}" y="${yy+RH-8}" width="${w}" height="5" fill="#dc2626" fill-opacity="${Math.max(op,.5)}" pointer-events="none"/>`;
      if(w>70 && op>.5){ const txt=short(b.ex), mx=Math.floor(w/5.6); o+=`<text x="${a+4}" y="${yy+RH/2+3}" font-size="10" fill="#fff" pointer-events="none" style="paint-order:stroke;stroke:rgba(0,0,0,.45);stroke-width:2px">${esc(txt.length>mx? txt.slice(0,mx-1)+'…':txt)}</text>`; }
    });
    // segmentos brillantes de la selección N2/N3
    if(bright && bright[s.id]) s.bloques.forEach(b=>bright[s.id].forEach(([w0,w1])=>{
      if((sel.type==='n2'?b.n2:b.n3)!==D[sel.type].resumen[sel.i].camino) return;
      const a0=Math.max(b.t0,w0), a1=Math.min(b.t1,w1); if(a1-a0<D.intervalo_s*500||!inV(a0,a1)) return;
      const xa=x(cl(a0)), xb=x(cl(a1));
      o+=`<rect x="${xa}" y="${yy+2}" width="${Math.max(xb-xa,.8)}" height="${RH-4}" fill="${color[b.ex]}" stroke="#000" stroke-width="1.6" rx="2" pointer-events="none"/>`;
      if(xb-xa>70){ const txt=short(b.ex), mx=Math.floor((xb-xa)/5.6); o+=`<text x="${xa+4}" y="${yy+RH/2+3}" font-size="10" fill="#fff" pointer-events="none" style="paint-order:stroke;stroke:rgba(0,0,0,.5);stroke-width:2px">${esc(txt.length>mx?txt.slice(0,mx-1)+'…':txt)}</text>`; }
    }));
    // cortes
    s.cortes.forEach(c=>{ if(!inV(c.t0,c.t1)) return; const a=x(cl(c.t0)), bb=x(cl(c.t1));
      const ti=tipIdx(`Sonda ${s.id} · SIN ALCANCE (${c.tipo})\n${fmt(c.t0)} → ${fmt(c.t1)} UTC · ${c.ciclos} ciclos · hasta ${c.saltos} hops`);
      o+=`<rect data-t="${ti}" x="${a}" y="${yy+2}" width="${Math.max(bb-a,2)}" height="${RH-4}" fill="url(#${c.tipo==='LOCAL'?'hL':'hR'})" stroke="${c.tipo==='LOCAL'?'#7b8794':'#d62728'}" stroke-width="1"${cutOp(s,c)}/>`; });
  });
  // bandas de ventanas
  bands.forEach(w=>{ if(!inV(w.t0,w.t1)) return; const a=x(cl(w.t0)), bb=x(cl(w.t1));
    o+=`<rect x="${a}" y="${TM-4}" width="${Math.max(bb-a,w.minw||1.5)}" height="${H-TM-4}" fill="#ffc400" fill-opacity=".16" stroke="#d9a400" stroke-opacity=".6" pointer-events="none"/>`; });
  // línea de evento
  if(evSel && evSel.t>=view[0] && evSel.t<=view[1]){
    const xx=x(evSel.t); o+=`<line x1="${xx}" x2="${xx}" y1="${TM-6}" y2="${H-4}" stroke="#c0392b" stroke-width="1.6" stroke-dasharray="5 3" pointer-events="none"/><text x="${xx+4}" y="11" font-size="11" font-weight="700" fill="#c0392b">${esc(evSel.id)} ${fmt(evSel.t)}</text>`;
    evSel.trans.forEach(q=>{ const r=rowOf[q.p]; if(r===undefined) return; o+=`<circle cx="${xx}" cy="${y(r)+RH/2}" r="6" fill="#fff" stroke="#c0392b" stroke-width="2.5" pointer-events="none"/>`; });
    evSel.sin.forEach(q=>{ const r=rowOf[q[0]]; if(r===undefined) return; o+=`<circle cx="${xx}" cy="${y(r)+RH/2}" r="4" fill="none" stroke="#889" stroke-width="1.5" pointer-events="none"/>`; });
  }
  if(parSel){ (parSel.occ.length? parSel.occ : [parSel]).forEach((oc,k)=>{ if(oc.t0<view[0]||oc.t0>view[1]) return;
    const xx=x(oc.t0); if(k===0||!parSel.occ.length) o+=`<text x="${xx+8}" y="11" font-size="11" font-weight="700" fill="#b45309">${esc(parSel.id)} ${fmt(oc.t0)}</text>`;
    parSel.sondas.forEach(q=>{ const r=rowOf[q.p]; if(r===undefined) return; o+=`<circle cx="${xx}" cy="${y(r)+RH/2}" r="6" fill="#fff" stroke="#d9a400" stroke-width="2.5" pointer-events="none"/>`; }); }); }
  if(soloDv) o+=`<text x="${LM}" y="11" font-size="11" font-weight="700" fill="#7a4a00">solo desvíos: tramos principales atenuados · alternos con borde negro (mín. 3 px) · cortes rayados</text>`;
  svg.innerHTML=o; svg._tips=tips;
  renderTimeline(W);
  renderGraph(W);
}
// tooltip + zoom/pan con rueda y arrastre
const tip=$('#tip'), svgEl=$('#svg');
svgEl.addEventListener('mousemove',e=>{ const t=e.target.dataset&&e.target.dataset.t; if(t!==undefined){ tip.textContent=svgEl._tips[t]; tip.style.display='block'; tip.style.left=Math.min(e.clientX+14,innerWidth-480)+'px'; tip.style.top=(e.clientY+14)+'px'; } else tip.style.display='none'; });
svgEl.addEventListener('mouseleave',()=>tip.style.display='none');
svgEl.addEventListener('wheel',e=>{ e.preventDefault(); const W=svgEl.clientWidth, f=Math.min(Math.max((e.offsetX-LM)/(W-LM-RM),0),1), span=view[1]-view[0], c=view[0]+f*span, k=e.deltaY<0?.7:1.4;
  const ns=Math.min(span*k, D.tmax-D.tmin); let a=c-f*ns, b=a+ns; if(a<D.tmin){a=D.tmin;b=a+ns;} if(b>D.tmax){b=D.tmax;a=b-ns;} view=[a,b]; render(); },{passive:false});
let drag=null; svgEl.addEventListener('mousedown',e=>{drag={x:e.clientX,v:[...view]};});
addEventListener('mouseup',()=>drag=null);
addEventListener('mousemove',e=>{ if(!drag) return; const W=svgEl.clientWidth, span=drag.v[1]-drag.v[0], dt=-(e.clientX-drag.x)/(W-LM-RM)*span; let a=drag.v[0]+dt,b=drag.v[1]+dt; if(a<D.tmin){a=D.tmin;b=a+span;} if(b>D.tmax){b=D.tmax;a=b-span;} view=[a,b]; render(); });
svgEl.addEventListener('dblclick',()=>setView(D.tmin,D.tmax));
addEventListener('resize',render);
render();
</script></body></html>'''


# ----------------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Compara caminos y eventos entre sondas RIPE Atlas (salida de verifica_caminos.py).")
    ap.add_argument("-m", "--measurement", type=int, required=True, help="Measurement ID (ej. 216630138)")
    ap.add_argument("-p", "--probes", nargs="+", required=True, help="Probe IDs separados por espacio")
    ap.add_argument("--min-horas", type=float, default=0.5, help="Duración mínima de una ventana compartida (default 0.5 h)")
    ap.add_argument("--tolerancia-seg", type=int, default=120, help="Tolerancia para alinear ciclos entre sondas (default 120 s)")
    ap.add_argument("--intervalo-s", type=int, default=None, help="Intervalo entre ciclos; por defecto se estima de los tramos")
    ap.add_argument("--min-ciclos-corte", type=int, default=3, help="Ciclos sin alcance mínimos para contar un corte (default 3)")
    ap.add_argument("--gap-corte-ciclos", type=int, default=1, help="Ciclos alcanzados tolerados dentro de un mismo corte (default 1)")
    ap.add_argument("--max-saltos-local", type=int, default=2, help="Un corte cuyos traceroutes no pasan de N hops es LOCAL (default 2)")
    ap.add_argument("--lag-eventos-ciclos", type=int, default=2,
                    help="Una sonda que hace el mismo cambio hasta N ciclos después de un evento multi-sonda se une a él (default 2; 0 = no unir)")
    ap.add_argument("--factor-rtt", type=float, default=2.0,
                    help="Se marca un camino cuyo RTT mediano supera N veces el de referencia (default 2)")
    ap.add_argument("--ref-rtt", choices=["mediana", "min"], default="mediana",
                    help="Referencia de RTT: mediana (default) o mínimo de los RTT de los caminos principales de las OTRAS sondas")
    ap.add_argument("-d", "--dir", default=None,
                    help="Carpeta con los CSV de verifica_caminos.py (default: path_<measurement> si existe; si no, la carpeta actual)")
    ap.add_argument("--salida", default=None,
                    help="Carpeta para los CSV y el visor de la comparativa (default: la misma carpeta de datos)")
    ap.add_argument("--html", default=None, help="Ruta del visor HTML (default visor_comparativa_msm<id>.html)")
    ap.add_argument("--min-horas-visor", type=float, default=1.0,
                    help="El visor HTML solo dibuja ventanas de coincidencia de al menos N horas (default 1.0; CSV y CLI no se filtran)")
    ap.add_argument("--sin-html", action="store_true", help="No generar el visor HTML")
    ap.add_argument("--incluir-sondas-destino", action="store_true",
                    help="No excluir de ventanas y eventos las sondas cuyo AS de origen es el AS del destino")
    ap.add_argument("--asn-origen", nargs="+", metavar="PROBE=ASN", default=None,
                    help="ASN de origen declarado de sondas (p. ej. 10661=27651) cuando no hay API; evita excluir como 'sonda destino' "
                         "a una sonda con hops privados/CGNAT cuyo camino parece empezar en el AS destino")
    ap.add_argument("--min-rep-recurrente", type=int, default=MIN_REP_RECURRENTE,
                    help="Repeticiones mínimas para agrupar eventos idénticos (default 3)")
    ap.add_argument("--max-ciclos-parpadeo", type=int, default=3,
                    help="Un tramo con alcance por un camino distinto del principal es un parpadeo si dura <= N ciclos (default 3)")
    ap.add_argument("--min-sondas-parpadeo", type=int, default=3,
                    help="Sondas que parpadean a la vez para mostrar el grupo en el visor por sí solas (default 3; también se muestran con destino común N3 o recurrentes)")
    ap.add_argument("--usar-sin-consolidar", action="store_true", help="Leer bloques_longitud_*.csv en lugar del consolidado")
    ap.add_argument("--sin-api", action="store_true", help="No consultar RIPE Atlas / RIPEstat (metadatos de sondas)")
    args = ap.parse_args()

    msm_id, probe_ids = args.measurement, [str(p) for p in args.probes]
    global DIR_DATOS, DIR_SALIDA
    DIR_DATOS = args.dir or (f"path_{msm_id}" if os.path.isdir(f"path_{msm_id}") else ".")
    if not os.path.isdir(DIR_DATOS):
        ap.error(f"la carpeta de datos '{DIR_DATOS}' no existe")
    DIR_SALIDA = args.salida or DIR_DATOS
    os.makedirs(DIR_SALIDA, exist_ok=True)
    print(f"[INFO] CSV de entrada: '{DIR_DATOS}' | salida de la comparativa: '{DIR_SALIDA}'")
    intervalo_s = args.intervalo_s or estimar_intervalo_s(msm_id, probe_ids)
    frames, metadatos, target_global = cargar_bloques_sondas(msm_id, probe_ids, args.usar_sin_consolidar, not args.sin_api)

    # 1) alternas que son silencios del principal -> se pliegan; 2) cortes; 3) fin efectivo (+1 ciclo)
    plegadas, pre, partes, cortes_por_sonda, breves_por_sonda, huecos_por_sonda = [], [], [], {}, {}, {}
    delta = pd.Timedelta(seconds=intervalo_s)
    for df in frames:
        pid = df["probe_id"].iloc[0]
        df, pl = plegar_alternas_ciegas(df, intervalo_s)
        plegadas.extend(pl)
        df["camino_exacto"] = df["camino"]
        df["camino_sin_origen"] = [normalizar_camino_sufijo(c, f) for c, f in zip(df["camino"], df["frac_ciegos"])]
        df["upstream_destino"] = [normalizar_upstream_destino(c, f) for c, f in zip(df["camino"], df["frac_ciegos"])]
        df["dt_fin_ef"] = df["dt_fin"] + delta
        df.loc[df.index[-1], "dt_fin_ef"] = df["dt_fin"].iloc[-1]   # el último bloque de la serie no se extiende
        pre.append(df)
        cortes = cargar_cortes_sonda(msm_id, pid, intervalo_s, args.min_ciclos_corte, args.gap_corte_ciclos, args.max_saltos_local)
        cortes_por_sonda[pid] = cortes
        breves_por_sonda[pid] = cargar_cortes_sonda(msm_id, pid, intervalo_s, args.min_ciclos_corte, args.gap_corte_ciclos, args.max_saltos_local, solo_breves=True)
        huecos_por_sonda[pid] = cargar_huecos(msm_id, pid)
        if huecos_por_sonda[pid] is None:
            print(f"[INFO] Sonda {pid}: no se encontró huecos_msm{msm_id}_probe{pid}.csv (ejecute verifica_caminos.py nuevamente); "
                  "la cobertura de las ventanas usa la del bloque.")
        partes.append(restar_cortes(df, cortes))
    df_pre = pd.concat(pre, ignore_index=True)      # bloques completos (para eventos y resumen)
    df_all = pd.concat(partes, ignore_index=True)   # bloques sin los cortes (para ventanas)
    man = {}
    for kv in (args.asn_origen or []):
        k, _, v = kv.partition("=")
        man[k.strip()] = "AS" + v.strip().upper().lstrip("AS")
    for m_ in metadatos:   # el ASN indicado con --asn-origen es el declarado: se muestra como tal (sin asterisco)
        if str(m_["probe_id"]) in man:
            m_["asn_v6" if ":" in str(target_global) else "asn_v4"] = man[str(m_["probe_id"])]
    declarados = {}
    if not args.incluir_sondas_destino:
        ipv6 = ":" in str(target_global)
        for pid in sorted(df_pre["probe_id"].astype(str).unique()):
            a = asn_declarado_sonda(pid, ipv6, not args.sin_api, man)
            if a:
                declarados[pid] = a
    sondas_destino = {} if args.incluir_sondas_destino else identificar_sondas_destino(df_pre, declarados)
    for p, a in sondas_destino.items():
        fuente = f"ASN declarado {declarados[str(p)]}" if str(p) in declarados else "origen inferido de la traza (sin ASN declarado: use la API o --asn-origen PROBE=ASN)"
        print(f"[INFO] Sonda {p}: su origen es {a}, el AS del destino ({fuente}) -> sonda de referencia, se excluye de ventanas y eventos "
              f"(use --incluir-sondas-destino para incluirla).")
    if sondas_destino:
        df_all = df_all[~df_all["probe_id"].isin(sondas_destino)].reset_index(drop=True)
    df_cmp = df_pre[~df_pre["probe_id"].isin(sondas_destino)].reset_index(drop=True)   # df_pre sin sondas de referencia
    total = df_all["probe_id"].nunique()
    rangos = {pid: (g["dt_inicio"].min(), g["dt_fin_ef"].max()) for pid, g in df_cmp.groupby("probe_id")}

    imprimir_tabla_sondas_cli(metadatos, msm_id, target_global)
    imprimir_resumen_sondas(df_pre, cortes_por_sonda, plegadas, intervalo_s)
    for pid, cs in cortes_por_sonda.items():
        sug = sugerir_gap_cortes(cs, intervalo_s, args.gap_corte_ciclos)
        if sug:
            print(f"[SUGERENCIA] Sonda {pid}: {sug[0]} cortes separados por <= 4 ciclos alcanzados; con --gap-corte-ciclos 4 "
                  f"serían {sug[1]} (ventanas cortas de alcance entre cortes largos). Valor actual: {args.gap_corte_ciclos}.")
    repetidos = tokens_repetidos(df_pre)
    if repetidos:
        print("[AVISO] AS/IXP repetido dentro de un mismo camino (loop o interfaz de interconexión mapeada a dos AS); "
              "puede generar cambios aparentes entre variantes del camino: "
              + "; ".join(f"{t} (sondas: {', '.join(p)})" for t, p in sorted(repetidos.items())))

    niveles = [
        ("exacta", "camino_exacto", "NIVEL 1 - RANKING DE COINCIDENCIAS EXACTAS (AS PATH COMPLETO)"),
        ("troncal", "camino_sin_origen", "NIVEL 2 - RANKING DE COINCIDENCIAS TRONCALES / IXP (SIN PRIMERA MILLA)"),
        ("upstream", "upstream_destino", "NIVEL 3 - RANKING POR UPSTREAM / ENTRADA AL DESTINO (ÚLTIMOS 2 TOKENS)"),
    ]
    niveles_df = {}
    for nombre, col, titulo in niveles:
        df_n = calcular_intersecciones_temporales(
            df_all, col, target_global, args.min_horas, args.tolerancia_seg, intervalo_s, rangos, huecos_por_sonda)
        niveles_df[nombre] = df_n
        ruta = _ruta_sal(f"comparativa_{nombre}_msm{msm_id}.csv")
        df_n.to_csv(ruta, index=False, encoding="utf-8")
        imprimir_ranking_cli(df_n, titulo, msm_id, target_global, total)
        print(f" [OK] CSV {nombre} exportado en: {ruta}")

    cortes_cmp = {p: c for p, c in cortes_por_sonda.items() if p not in sondas_destino}
    df_ev = calcular_eventos(df_cmp, cortes_cmp, args.tolerancia_seg, intervalo_s=intervalo_s, lag_ciclos=args.lag_eventos_ciclos)
    df_ev, grupos_rec = agrupar_eventos_recurrentes(df_ev, args.min_rep_recurrente)
    ruta_ev = _ruta_sal(f"comparativa_eventos_msm{msm_id}.csv")
    if not df_ev.empty:
        df_ev.drop(columns=["_trans", "_sin_cambio"]).to_csv(ruta_ev, index=False, encoding="utf-8")
    imprimir_eventos_cli(df_ev, msm_id, total, grupos_rec)
    print(f" [OK] CSV eventos exportado en: {ruta_ev}")

    df_rtt = calcular_rtt_elevado(df_cmp, args.factor_rtt, args.ref_rtt)
    imprimir_rtt_cli(df_rtt, msm_id, args.factor_rtt, args.ref_rtt)
    if not df_rtt.empty:
        ruta_rtt = _ruta_sal(f"comparativa_rtt_msm{msm_id}.csv")
        df_rtt.to_csv(ruta_rtt, index=False, encoding="utf-8")
        print(f" [OK] CSV RTT exportado en: {ruta_rtt}")

    df_c = calcular_cortes_simultaneos(cortes_por_sonda, args.tolerancia_seg, 0.0)
    ruta_c = _ruta_sal(f"comparativa_cortes_msm{msm_id}.csv")
    df_c.to_csv(ruta_c, index=False, encoding="utf-8")
    imprimir_cortes_cli(df_c, cortes_por_sonda, intervalo_s, msm_id)
    print(f" [OK] CSV cortes exportado en: {ruta_c}\n")
    cb = cortes_breves_simultaneos({p: c for p, c in cortes_por_sonda.items() if p not in sondas_destino},
                                   {p: c for p, c in breves_por_sonda.items() if p not in sondas_destino},
                                   intervalo_s, args.tolerancia_seg)
    if cb:
        print(LINEA)
        print(f" CORTES BREVES SIMULTÁNEOS (por debajo de {args.min_ciclos_corte} ciclos, en >= 3 sondas a la vez) | MSM ID: {msm_id}")
        print(LINEA)
        for g in cb:
            print(f" {g['inicio']} -> {g['fin']}")
            for c0, c1, pid, ciclos, tipo, breve in g["en_grupo"]:
                print(f"    {pid:<8}: {ciclos} ciclo(s) sin alcance | {tipo} | {'BREVE (no cuenta como corte)' if breve else 'corte'}")
            if g["previos"]:
                print(f"    ya sin alcance en ese instante: {', '.join(g['previos'])}")
        print(" * Estos cortes cortos no figuran en las ventanas ni en los eventos: no atribuya 'sin cambio' a una sonda que aparece aquí.")
        print(LINEA)

    parp_por_sonda = {pid: cargar_parpadeos_sonda(msm_id, pid, intervalo_s, args.max_ciclos_parpadeo)
                      for pid in probe_ids if pid not in sondas_destino}
    grupos_parp = calcular_parpadeos_conjuntos(parp_por_sonda, df_pre[~df_pre["probe_id"].isin(sondas_destino)], intervalo_s,
                                               args.tolerancia_seg, args.min_sondas_parpadeo, args.min_rep_recurrente)
    imprimir_parpadeos_cli(grupos_parp, msm_id, intervalo_s)
    ruta_parp = _ruta_sal(f"comparativa_parpadeos_msm{msm_id}.csv")
    exportar_parpadeos_csv(grupos_parp, ruta_parp)
    print(f" [OK] CSV parpadeos exportado en: {ruta_parp}\n")

    if not args.sin_html:
        ruta_html = args.html or _ruta_sal(f"visor_comparativa_msm{msm_id}.html")
        tokens = {t for c in df_pre["camino_exacto"] for t in c.split(" -> ")}
        owners = obtener_owners_asn(sorted(tokens), not args.sin_api)
        datos = construir_datos_visor(msm_id, target_global, metadatos, df_pre, cortes_por_sonda,
                                      niveles_df.get("troncal"), niveles_df.get("upstream"), df_ev, intervalo_s, args.min_horas_visor, owners, df_rtt, args.factor_rtt, args.ref_rtt, grupos_parp)
        generar_visor_html(datos, ruta_html)
        print(f" [OK] Visor HTML generado en: {ruta_html}\n")

    print(" NOTAS:")
    print("  * Las ventanas excluyen, por sonda, los ciclos de cortes sin alcance (>= "
          f"{args.min_ciclos_corte} ciclos): una sonda sin alcance no 'comparte' camino.")
    print("  * Cada bloque se extiende un intervalo tras su último ciclo (salvo el último de la serie); ciclos-sonda ~ horas / intervalo.")
    print("  * 'k/n con datos': k sondas coinciden de las n que tenían datos en esa ventana (el total incluye sondas que aún no medían).")
    print("  * Los eventos se detectan sobre el camino troncal (N2); '[upstream N3 sin cambio]' marca cambios previos al upstream.")
    print("  * Las alternas que son el principal con algún token menos, mismos hops y >=50% ciegos se tratan")
    print("    como silencio del principal (columna 'Alternas plegadas').")
    print("  * Eventos recurrentes (R#): mismas sondas y mismo par de caminos N2 repetidos; en el CSV de eventos van en la columna 'recurrente'.")
    if sondas_destino:
        print(f"  * Sondas de referencia (origen = AS del destino) excluidas de ventanas y eventos: {', '.join(sorted(sondas_destino))}.")
    print("  * Cobertura de ventana: se calcula con los huecos reales de datos de cada sonda (huecos_*.csv de verifica_caminos.py).")
    print("  * Cortes tipo BUCLE: >= 50% de los ciclos del corte llegan a >= 30 hops rebotando entre <= 2 direcciones (bucle de ruteo).")
    print("  * Una alterna que es el principal con un token IXP interior de más (mismos hops) se pliega al principal (IXP transparente).")
    print(f"  * Eventos: una sonda que hace el mismo cambio (mismo upstream N3) hasta {args.lag_eventos_ciclos} ciclos después se une al evento y se marca '(+N min)'.")
    print("  * RTT: mediana del destino por camino; se marcan los que superan --factor-rtt veces la referencia de las otras sondas (ver sección RTT).")
    print("  * Los eventos de pocos ciclos (transitorios) no están en los bloques ni en los eventos; cuando coinciden en varias sondas")
    print("    se listan como PARPADEOS CONJUNTOS (criterios: >= --min-sondas-parpadeo sondas, destino común N3 o recurrencia) y en comparativa_parpadeos_*.csv.")


if __name__ == "__main__":
    main()
