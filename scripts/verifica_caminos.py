import argparse
import glob
import json
import os
import re
import sys
from collections import Counter
from itertools import groupby
import numpy as np
import pandas as pd

# Un hop (posición) sin respuesta en al menos esta fracción de los ciclos alcanzados se
# considera 'ciego estructural' (p. ej. un CPE/gateway que nunca responde) y no cuenta como ciego.
UMBRAL_HOP_ESTRUCTURAL = 0.95
MIN_CICLOS_ESTRUCTURAL = 20
# Por debajo de esta cobertura de datos (ciclos registrados / esperados) se muestra el aviso en el CLI.
UMBRAL_COBERTURA_AVISO = 0.95


def formatear_fecha(dt_str: str) -> str:
    """
    Convierte formato ISO '2026-10-01T16:32:47.000Z' a '2026-10-01 16:32:47'.
    """
    return pd.to_datetime(dt_str).strftime("%Y-%m-%d %H:%M:%S")


def obtener_prefijo_red(ip: str) -> str:
    """
    Extrae el prefijo de red aproximado (/24 para IPv4, /48 para IPv6)
    para validar que el último salto alcanzado corresponda al bloque del target.
    """
    if not ip or not isinstance(ip, str):
        return ""
    if ":" in ip:
        # IPv6: primeros 3 bloques (prefijo /48)
        partes = ip.split(":")
        return ":".join(partes[:3])
    elif "." in ip:
        # IPv4: primeros 3 octetos (prefijo /24)
        partes = ip.split(".")
        return ".".join(partes[:3])
    return ip


def extraer_target_info(data: dict, traceroutes_ord: list) -> tuple[str, str]:
    """
    Extrae la IP/Host del target desde la cabecera del JSON de Path Analysis
    o, como respaldo, infiriendo la IP final más frecuente (modal) entre los
    traceroutes válidos para evitar capturar saltos intermedios truncados.
    """
    target_ip = (
        data.get("targetIp")
        or data.get("destinationIp")
        or data.get("dst_addr")
        or data.get("target")
    )
    target_name = data.get("targetName") or data.get("dst_name") or ""

    if not target_ip:
        ips_finales = []
        hostnames_por_ip = {}
        for tr in traceroutes_ord:
            path = tr.get("path", [])
            if path:
                ultimo = path[-1]
                ip_fin = ultimo.get("ip")
                if ip_fin is not None and ultimo.get("rtt") is not None:
                    ips_finales.append(ip_fin)
                    if ultimo.get("hostname") and ip_fin not in hostnames_por_ip:
                        hostnames_por_ip[ip_fin] = ultimo.get("hostname")

        if ips_finales:
            target_ip = Counter(ips_finales).most_common(1)[0][0]
            if not target_name:
                target_name = hostnames_por_ip.get(target_ip, "")

    return (target_ip or "DESCONOCIDA"), target_name


def verificar_alcance_target(path: list, target_ip: str) -> bool:
    """
    Verifica si el traceroute alcanzó efectivamente el target o su red /24 (IPv4)
    o /48 (IPv6), evitando falsos positivos cuando la traza se trunca en un
    router intermedio con IP y RTT válidos.
    """
    if not path:
        return False

    ultimo_salto = path[-1]
    ip_final = ultimo_salto.get("ip")
    rtt_final = ultimo_salto.get("rtt")

    if ip_final is None or rtt_final is None:
        return False

    if not target_ip or target_ip == "DESCONOCIDA":
        return True

    if ip_final == target_ip:
        return True

    prefijo_target = obtener_prefijo_red(target_ip)
    prefijo_final = obtener_prefijo_red(ip_final)

    return bool(prefijo_target) and (prefijo_target == prefijo_final)


def extraer_as_ixp_path(hops: list, hops_estructurales=frozenset()) -> tuple[str, bool]:
    """
    Construye el camino colapsado conservando ASNs e IXPs explícitos.
    Además devuelve 'tiene_saltos_ciegos': True si hubo al menos un tramo de hops sin respuesta
    (ip=null) DESPUÉS del primer ASN/IXP y ENTRE DOS TOKENS DISTINTOS (p. ej. AS27901 -> ... -> IXP).
    Un silencio rodeado por el mismo token (AS27901 -> * -> AS27901) no oculta ningún AS y no cuenta.
    Un silencio sin token posterior (el camino termina ciego) sí cuenta, por no poder verificarse.
    Los hops ciegos estructurales no cuentan.
    """
    tokens = []
    tiene_saltos_ciegos = False
    pendiente_ciego = False  # hubo silencio desde el último token

    for h in hops:
        asn = h.get("asn")
        ixp = h.get("ixp")
        ip = h.get("ip")

        token = f"AS{asn}" if asn is not None else (f"IXP:{ixp}" if ixp is not None else None)
        if token is not None:
            if pendiente_ciego and tokens and tokens[-1] != token:
                tiene_saltos_ciegos = True
            pendiente_ciego = False
            tokens.append(token)
        elif ip is None and tokens and h.get("hop") not in hops_estructurales:
            pendiente_ciego = True

    if pendiente_ciego:
        tiene_saltos_ciegos = True

    camino_colapsado = [clave for clave, _ in groupby(tokens)]
    path_str = " -> ".join(camino_colapsado) if camino_colapsado else "SIN_AS_RESOLUBLE"
    return path_str, tiene_saltos_ciegos


def detectar_hops_estructurales(traceroutes_ord: list, target_ip: str) -> frozenset:
    """
    Posiciones de hop sin respuesta (ip=null) en >= UMBRAL_HOP_ESTRUCTURAL de los ciclos
    que alcanzaron el target. Se calcula con los datos de la propia sonda.
    """
    alcanzados = [
        tr["path"] for tr in traceroutes_ord
        if tr.get("path") and verificar_alcance_target(tr["path"], target_ip)
    ]
    if len(alcanzados) < MIN_CICLOS_ESTRUCTURAL:
        return frozenset()
    nulos = Counter(h.get("hop") for path in alcanzados for h in path if h.get("ip") is None)
    return frozenset(
        hop for hop, n in nulos.items()
        if hop is not None and n / len(alcanzados) >= UMBRAL_HOP_ESTRUCTURAL
    )


def estimar_intervalo_s(traceroutes_ord: list) -> int:
    """
    Intervalo entre ciclos (s): mediana de las diferencias de timestamp, redondeada al minuto.
    """
    ts = [tr["timestamp"] for tr in traceroutes_ord]
    if len(ts) < 2:
        return 1800
    difs = np.diff(np.array(ts, dtype="int64")) / 1000.0
    mediana = float(np.median(difs))
    return max(int(round(mediana / 60.0)) * 60, 60) if mediana >= 30 else max(int(round(mediana)), 1)


def agregar_cobertura(df, df_ciclos, intervalo_s, despues_de, con_registrados):
    """
    Agrega columnas de cobertura de datos para la ventana [inicio, fin] de cada fila:
      ciclos_registrados (solo bloques): ciclos con traza dentro de la ventana, sean cuales sean
      ciclos_esperados : round((fin - inicio) / intervalo) + 1
      cobertura        : registrados / esperados (<= 1)
    En tramos, los ciclos registrados coinciden con 'ciclos'.
    """
    nuevas = (["ciclos_registrados"] if con_registrados else []) + ["ciclos_esperados", "cobertura"]
    pos = list(df.columns).index(despues_de) + 1
    if df.empty:
        for k, nombre in enumerate(nuevas):
            df.insert(pos + k, nombre, pd.Series(dtype="float"))
        return df
    fechas = np.array(sorted(df_ciclos["datetime"]), dtype=str)
    ini = df["inicio"].astype(str).to_numpy(dtype=str)
    fin = df["fin"].astype(str).to_numpy(dtype=str)
    reg = np.searchsorted(fechas, fin, side="right") - np.searchsorted(fechas, ini, side="left")
    dur = (pd.to_datetime(df["fin"]) - pd.to_datetime(df["inicio"])).dt.total_seconds().to_numpy()
    esp = np.maximum(np.rint(dur / intervalo_s).astype(int) + 1, reg)
    cob = np.round(reg / esp, 4)
    valores = ([reg] if con_registrados else []) + [esp, cob]
    for k, (nombre, v) in enumerate(zip(nuevas, valores)):
        df.insert(pos + k, nombre, v)
    return df


def clasificar_persistencia(ciclos: int, saltos: int, saltos_modales: int, alcanzado: bool) -> str:
    """
    Clasifica la persistencia del tramo según la cantidad de ciclos y la longitud modal.
    """
    if not alcanzado:
        if ciclos == 1:
            return "parpadeo_sin_alcance"
        elif 2 <= ciclos <= 3:
            return "transitorio_sin_alcance"
        else:
            return "sostenido_sin_alcance"

    es_modal = (saltos == saltos_modales)

    if ciclos == 1:
        return "parpadeo" if not es_modal else "ciclo_unico_modal"
    elif 2 <= ciclos <= 3:
        return "transitorio" if not es_modal else "transitorio_modal"
    else:
        return "sostenido_modal" if es_modal else "sostenido_no_modal"


def clasificar_rol_caminos(df_bloques: pd.DataFrame) -> pd.DataFrame:
    """
    Clasifica cada camino dentro de df_bloques como:
    - PRINCIPAL: El camino con mayor cantidad acumulada de ciclos sostenidos.
    - ALTERNA_ESTRUCTURAL: Camino alterno que aparece en el último bloque y dura >= 48h (cambio de peering).
    - ALTERNA_TEMPORAL: Camino alterno transitorio o de contingencia (desvíos puntuales).
    """
    if df_bloques.empty:
        df_bloques["rol_camino"] = pd.Series(dtype=str)
        return df_bloques

    ciclos_por_camino = df_bloques.groupby("camino")["ciclos"].sum().sort_values(ascending=False)
    camino_principal = ciclos_por_camino.index[0]
    ultimo_camino = df_bloques["camino"].iloc[-1]
    ultima_duracion = float(df_bloques["duracion_h"].iloc[-1])

    def asignar_rol(row) -> str:
        cam = row["camino"]
        if cam == camino_principal:
            return "PRINCIPAL"
        if cam == ultimo_camino and ultima_duracion >= 48.0:
            return "ALTERNA_ESTRUCTURAL"
        return "ALTERNA_TEMPORAL"

    df_bloques["rol_camino"] = df_bloques.apply(asignar_rol, axis=1)
    return df_bloques


def construir_bloques_longitud(df_tramos: pd.DataFrame) -> pd.DataFrame:
    """
    Une tramos sostenidos (sostenido_modal / sostenido_no_modal) que comparten
    exactamente el mismo camino y la misma longitud de saltos cuando entre ellos
    solo ocurren parpadeos o transitorios (1 a 3 ciclos).
    """
    categorias_sostenidas_validas = {"sostenido_modal", "sostenido_no_modal"}

    bloques = []
    bloque_actual = None

    for _, tramo in df_tramos.iterrows():
        pers = tramo["persistencia"]
        es_sostenido_valido = pers in categorias_sostenidas_validas

        if es_sostenido_valido:
            if bloque_actual is None:
                bloque_actual = {
                    "inicio": tramo["inicio"],
                    "fin": tramo["fin"],
                    "ciclos": int(tramo["ciclos"]),
                    "tramos_sostenidos": 1,
                    "longitud": int(tramo["saltos"]),
                    "ciclos_ciegos": int(tramo["ciclos_ciegos"]),
                    "camino": tramo["as_ixp_path"],
                }
            else:
                if (
                    tramo["as_ixp_path"] == bloque_actual["camino"]
                    and int(tramo["saltos"]) == bloque_actual["longitud"]
                ):
                    bloque_actual["fin"] = tramo["fin"]
                    bloque_actual["ciclos"] += int(tramo["ciclos"])
                    bloque_actual["tramos_sostenidos"] += 1
                    bloque_actual["ciclos_ciegos"] += int(tramo["ciclos_ciegos"])
                else:
                    bloques.append(bloque_actual)
                    bloque_actual = {
                        "inicio": tramo["inicio"],
                        "fin": tramo["fin"],
                        "ciclos": int(tramo["ciclos"]),
                        "tramos_sostenidos": 1,
                        "longitud": int(tramo["saltos"]),
                        "ciclos_ciegos": int(tramo["ciclos_ciegos"]),
                        "camino": tramo["as_ixp_path"],
                    }
        else:
            if pers == "sostenido_sin_alcance" and bloque_actual is not None:
                bloques.append(bloque_actual)
                bloque_actual = None

    if bloque_actual is not None:
        bloques.append(bloque_actual)

    if not bloques:
        return pd.DataFrame(
            columns=[
                "bloque_id",
                "inicio",
                "fin",
                "duracion_h",
                "ciclos",
                "ciclos_ciegos",
                "frac_ciegos",
                "tramos_sostenidos",
                "longitud",
                "rol_camino",
                "camino",
            ]
        )

    df_bloques = pd.DataFrame(bloques)
    df_bloques.insert(0, "bloque_id", range(1, len(df_bloques) + 1))

    dt_inicio = pd.to_datetime(df_bloques["inicio"])
    dt_fin = pd.to_datetime(df_bloques["fin"])
    df_bloques["duracion_h"] = ((dt_fin - dt_inicio).dt.total_seconds() / 3600.0).round(2)
    df_bloques["frac_ciegos"] = (df_bloques["ciclos_ciegos"] / df_bloques["ciclos"]).round(4)

    df_bloques = clasificar_rol_caminos(df_bloques)

    columnas_ordenadas = [
        "bloque_id",
        "inicio",
        "fin",
        "duracion_h",
        "ciclos",
        "ciclos_ciegos",
        "frac_ciegos",
        "tramos_sostenidos",
        "longitud",
        "rol_camino",
        "camino",
    ]
    return df_bloques[columnas_ordenadas]


def construir_bloques_consolidados(df_bloques: pd.DataFrame) -> pd.DataFrame:
    """
    Nivel adicional de consolidación: une bloques consecutivos de df_bloques
    que comparten exactamente el mismo AS/IXP path, independientemente de que
    varíe su cantidad de saltos IP (longitud).
    """
    columnas_salida = [
        "bloque_consolidado_id",
        "inicio",
        "fin",
        "duracion_h",
        "ciclos",
        "ciclos_ciegos",
        "frac_ciegos",
        "bloques_origen",
        "tramos_sostenidos",
        "longitudes_hops",
        "min_hops",
        "max_hops",
        "rol_camino",
        "camino",
    ]
    if df_bloques.empty:
        return pd.DataFrame(columns=columnas_salida)

    consolidados = []
    actual = None

    for _, b in df_bloques.iterrows():
        camino = b["camino"]
        hop = int(b["longitud"])

        if actual is None:
            actual = {
                "inicio": b["inicio"],
                "fin": b["fin"],
                "ciclos": int(b["ciclos"]),
                "bloques_origen": 1,
                "tramos_sostenidos": int(b["tramos_sostenidos"]),
                "hops_set": {hop},
                "ciclos_ciegos": int(b["ciclos_ciegos"]),
                "rol_camino": b["rol_camino"],
                "camino": camino,
            }
        elif camino == actual["camino"]:
            actual["fin"] = b["fin"]
            actual["ciclos"] += int(b["ciclos"])
            actual["bloques_origen"] += 1
            actual["tramos_sostenidos"] += int(b["tramos_sostenidos"])
            actual["hops_set"].add(hop)
            actual["ciclos_ciegos"] += int(b["ciclos_ciegos"])
        else:
            consolidados.append(actual)
            actual = {
                "inicio": b["inicio"],
                "fin": b["fin"],
                "ciclos": int(b["ciclos"]),
                "bloques_origen": 1,
                "tramos_sostenidos": int(b["tramos_sostenidos"]),
                "hops_set": {hop},
                "ciclos_ciegos": int(b["ciclos_ciegos"]),
                "rol_camino": b["rol_camino"],
                "camino": camino,
            }

    if actual is not None:
        consolidados.append(actual)

    registros = []
    for idx, item in enumerate(consolidados, start=1):
        hops_ordenados = sorted(item["hops_set"])
        dt_ini = pd.to_datetime(item["inicio"])
        dt_fin = pd.to_datetime(item["fin"])
        dur_h = round((dt_fin - dt_ini).total_seconds() / 3600.0, 2)

        registros.append(
            {
                "bloque_consolidado_id": idx,
                "inicio": item["inicio"],
                "fin": item["fin"],
                "duracion_h": dur_h,
                "ciclos": item["ciclos"],
                "ciclos_ciegos": item["ciclos_ciegos"],
                "frac_ciegos": round(item["ciclos_ciegos"] / item["ciclos"], 4),
                "bloques_origen": item["bloques_origen"],
                "tramos_sostenidos": item["tramos_sostenidos"],
                "longitudes_hops": ",".join(str(h) for h in hops_ordenados),
                "min_hops": hops_ordenados[0],
                "max_hops": hops_ordenados[-1],
                "rol_camino": item["rol_camino"],
                "camino": item["camino"],
            }
        )

    return pd.DataFrame(registros)[columnas_salida]


def construir_bloques_sin_destino(df_tramos: pd.DataFrame) -> pd.DataFrame:
    """
    Construye bloques consolidados de periodos donde el target no fue alcanzado
    (sostenido_sin_alcance), para auditar por CLI los cortes que separan bloques válidos.
    """
    df_sin = df_tramos[df_tramos["persistencia"] == "sostenido_sin_alcance"].copy()
    if df_sin.empty:
        return pd.DataFrame(
            columns=["sin_destino_id", "inicio", "fin", "duracion_h", "ciclos", "saltos_observados"]
        )

    registros = []
    for idx, (_, row) in enumerate(df_sin.iterrows(), start=1):
        dt_ini = pd.to_datetime(row["inicio"])
        dt_fin = pd.to_datetime(row["fin"])
        dur_h = round((dt_fin - dt_ini).total_seconds() / 3600.0, 2)
        registros.append(
            {
                "sin_destino_id": idx,
                "inicio": row["inicio"],
                "fin": row["fin"],
                "duracion_h": dur_h,
                "ciclos": int(row["ciclos"]),
                "saltos_observados": int(row["saltos"]),
            }
        )
    return pd.DataFrame(registros)


def etiqueta_ciegos(ciclos_ciegos, ciclos) -> str:
    """
    Etiqueta con la fracción de ciclos que tuvieron algún salto sin respuesta (*)
    en tránsito. Si ninguno, no se imprime nada.
    """
    ciclos_ciegos, ciclos = int(ciclos_ciegos), int(ciclos)
    if ciclos_ciegos <= 0 or ciclos <= 0:
        return ""
    return f" [CIEGOS {ciclos_ciegos}/{ciclos} = {ciclos_ciegos / ciclos * 100:.2f}%]"


def etiqueta_cobertura(registrados, esperados) -> str:
    """
    Aviso cuando la cobertura de datos de la ventana cae por debajo de UMBRAL_COBERTURA_AVISO.
    """
    registrados, esperados = int(registrados), int(esperados)
    if esperados <= 0 or registrados / esperados >= UMBRAL_COBERTURA_AVISO:
        return ""
    return f" [COBERTURA {registrados}/{esperados} = {registrados / esperados * 100:.2f}%]"


def imprimir_resumen_cli(
    df_tramos: pd.DataFrame,
    df_bloques: pd.DataFrame,
    df_bloques_cons: pd.DataFrame,
    df_sin_destino: pd.DataFrame,
    msm_id: int,
    probe_id: int,
    target_ip: str,
    target_name: str,
    saltos_modales: int,
    ruta_tramos_csv: str,
    ruta_bloques_csv: str,
    ruta_bloques_cons_csv: str,
    hops_estructurales=frozenset(),
    intervalo_s=None,
    cobertura_global=(0, 0),
):
    total_ciclos = df_tramos["ciclos"].sum()
    ciclos_ok = df_tramos[df_tramos["estado_alcance"] == "ALCANZADO"]["ciclos"].sum()
    ciclos_fail = total_ciclos - ciclos_ok
    pct_ok = (ciclos_ok / total_ciclos * 100) if total_ciclos > 0 else 0
    inicio_global = df_tramos["inicio"].iloc[0]
    fin_global = df_tramos["fin"].iloc[-1]
    target_str = f"{target_ip} ({target_name})" if target_name and target_name != target_ip else target_ip
    mapa_roles = {}
    if not df_bloques.empty:
        mapa_roles = dict(zip(df_bloques["camino"], df_bloques["rol_camino"]))

    print("\n" + "=" * 105)
    print(f" RESUMEN DE VERIFICACIÓN DE CAMINOS | MSM ID: {msm_id} | PROBE ID: {probe_id}")
    print("=" * 105)
    print(f" Target evaluado   : {target_str}")
    print(f" Ventana analizada : {inicio_global}  -->  {fin_global}")
    print(f" Total de ciclos   : {total_ciclos} (Alcanzados: {ciclos_ok} [{pct_ok:.2f}%] | Fallidos: {ciclos_fail})")
    print(f" Saltos IP modales : {saltos_modales}")
    ciclos_ciegos_tot = int(df_tramos["ciclos_ciegos"].sum())
    pct_ciegos = (ciclos_ciegos_tot / ciclos_ok * 100) if ciclos_ok > 0 else 0
    print(f" Ciclos con salto ciego : {ciclos_ciegos_tot} de {ciclos_ok} alcanzados ({pct_ciegos:.2f}%)")
    estr_txt = ", ".join(str(h) for h in sorted(hops_estructurales)) if hops_estructurales else "ninguno"
    print(
        f" Hops ciegos estructurales : {estr_txt} "
        f"(sin respuesta en >= {UMBRAL_HOP_ESTRUCTURAL * 100:.0f}% de los ciclos alcanzados; no cuentan como ciegos)"
    )
    reg_g, esp_g = cobertura_global
    pct_cob = (reg_g / esp_g * 100) if esp_g > 0 else 0
    print(
        f" Intervalo estimado : {intervalo_s} s | Cobertura de datos : {reg_g} de {esp_g} ciclos esperados ({pct_cob:.2f}%)"
    )
    print(
        f" Total de tramos   : {len(df_tramos)}  |  "
        f"Bloques por longitud: {len(df_bloques)}  |  "
        f"Bloques consolidados AS-path: {len(df_bloques_cons)}"
    )
    print("-" * 105)

    # 1. Distribución por persistencia (Tramos)
    print(" DISTRIBUCIÓN DE TRAMOS POR PERSISTENCIA:")
    resumen_pers = (
        df_tramos.groupby("persistencia")
        .agg(tramos=("tramo_id", "count"), ciclos=("ciclos", "sum"))
        .sort_values(by="ciclos", ascending=False)
    )
    for pers, row in resumen_pers.iterrows():
        pct_c = row["ciclos"] / total_ciclos * 100
        print(f"   • {pers:<25} : {row['tramos']:>3} tramos  | {row['ciclos']:>5} ciclos ({pct_c:>5.2f}%)")
    print("-" * 105)

    # 2. Desglose de tramos por camino único
    print(" CAMINOS ÚNICOS Y SUS TRAMOS:")
    orden_caminos = (
        df_tramos.groupby("as_ixp_path")["ciclos"]
        .sum()
        .sort_values(ascending=False)
        .index
    )
    for path in orden_caminos:
        sub_df = df_tramos[df_tramos["as_ixp_path"] == path]
        ciclos_path = sub_df["ciclos"].sum()
        pct_path = ciclos_path / total_ciclos * 100
        if path == "NO_ALCANZADO":
            print(f"\n >> DESTINO: {path}")
        else:
            rol_tag = mapa_roles.get(path, "SOLO_TRANSITORIO/PARPADEO")
            print(f"\n >> CAMINO [{rol_tag}]: {path}")
        print(f"    Total: {ciclos_path} ciclos ({pct_path:.2f}%) en {len(sub_df)} tramos")
        for _, row in sub_df.iterrows():
            ciego_tag = etiqueta_ciegos(row["ciclos_ciegos"], row["ciclos"])
            cob_tag = etiqueta_cobertura(row["ciclos"], row["ciclos_esperados"])
            print(
                f"      - Tramo #{row['tramo_id']:<3} | "
                f"{row['inicio']} -> {row['fin']} | "
                f"{row['ciclos']:>4} ciclos | "
                f"{row['saltos']:>2} hops | "
                f"[{row['persistencia']}]{ciego_tag}{cob_tag}"
            )
    print("\n" + "-" * 105)

    # 3. Resumen de Bloques Consolidados por longitud (Tramos sostenidos unidos)
    print(" BLOQUES CONSOLIDADOS (TRAMOS SOSTENIDOS UNIDOS DE IGUAL LONGITUD):")
    if df_bloques.empty:
        print("   (No se detectaron bloques sostenidos)")
    else:
        for _, b in df_bloques.iterrows():
            ciego_tag = etiqueta_ciegos(b["ciclos_ciegos"], b["ciclos"])
            cob_tag = etiqueta_cobertura(b["ciclos_registrados"], b["ciclos_esperados"])
            print(
                f"   [Bloque #{b['bloque_id']:<3}] {b['inicio']} -> {b['fin']} "
                f"({b['duracion_h']:>6.2f} h | {b['ciclos']:>4} ciclos | "
                f"{b['tramos_sostenidos']:>2} tramos | {b['longitud']:>2} hops) "
                f"[{b['rol_camino']}] => {b['camino']}{ciego_tag}{cob_tag}"
            )
    print("\n" + "-" * 105)

    # 4. Resumen de Bloques Consolidados por AS-path (sin fragmentación por longitud)
    print(" BLOQUES CONSOLIDADOS POR AS-PATH (BLOQUES CONSECUTIVOS DE IGUAL CAMINO):")
    if df_bloques_cons.empty:
        print("   (No se detectaron bloques consolidados por AS-path)")
    else:
        for _, bc in df_bloques_cons.iterrows():
            ciego_tag = etiqueta_ciegos(bc["ciclos_ciegos"], bc["ciclos"])
            cob_tag = etiqueta_cobertura(bc["ciclos_registrados"], bc["ciclos_esperados"])
            print(
                f"   [Cons. #{bc['bloque_consolidado_id']:<2}] {bc['inicio']} -> {bc['fin']} "
                f"({bc['duracion_h']:>7.2f} h | {bc['ciclos']:>4} ciclos | "
                f"{bc['bloques_origen']:>2} bloq / {bc['tramos_sostenidos']:>2} tramos | "
                f"hops: {bc['longitudes_hops']:<8}) "
                f"[{bc['rol_camino']}] => {bc['camino']}{ciego_tag}{cob_tag}"
            )
    print("\n" + "-" * 105)

    # 5. Control interno: Bloques consolidados target sin destino
    print(" BLOQUES CONSOLIDADOS TARGET SIN DESTINO (CORTES SOSTENIDOS DE ALCANCE):")
    if df_sin_destino.empty:
        print("   (No se detectaron cortes sostenidos sin destino)")
    else:
        for _, sd in df_sin_destino.iterrows():
            print(
                f"   [Corte #{sd['sin_destino_id']:<2}] {sd['inicio']} -> {sd['fin']} "
                f"({sd['duracion_h']:>6.2f} h | {sd['ciclos']:>4} ciclos | "
                f"{sd['saltos_observados']:>2} hops) => DESTINO: NO_ALCANZADO"
            )
    print("=" * 105)
    print(" * [CIEGOS n/N = x%]: ciclos del tramo/bloque con algún salto sin respuesta (*) entre dos tokens")
    print("   distintos (AS/IXP) tras el primer ASN/IXP; no cuentan los silencios dentro del mismo token ni los hops estructurales.")
    print(f" * [COBERTURA r/e = x%]: ciclos registrados / esperados en la ventana (se muestra si < {UMBRAL_COBERTURA_AVISO * 100:.0f}%).")
    print(f" [OK] CSV Tramos               : {ruta_tramos_csv}")
    print(f" [OK] CSV Bloques              : {ruta_bloques_csv}")
    print(f" [OK] CSV Bloques Consolidados : {ruta_bloques_cons_csv}\n")


MIN_CICLOS_INGRESO = 4   # bloques de ingreso más cortos se cuentan pero no se listan


def firma_ingreso(path: list, n: int = 2) -> str:
    """
    Firma de ingreso al destino: IPs de los últimos `n` hops que RESPONDIERON antes del destino
    (el hop final se excluye). Los hops ciegos se ignoran para que un silencio no cambie la firma.
    Detecta cambios del router/enlace de entrada que el camino AS no refleja (p. ej. un router sin ASN
    que reemplaza a un router con ASN en la misma posición).
    """
    previos = [h for h in path[:-1] if h.get("ip")]
    ips = [h["ip"] for h in previos[-n:]]
    return " > ".join(ips) if ips else "SIN_HOPS_PREVIOS"


def construir_bloques_ingreso(df_ciclos: pd.DataFrame) -> pd.DataFrame:
    """Run-length de la firma de ingreso sobre ciclos alcanzados (un ciclo no alcanzado corta el bloque)."""
    d = df_ciclos.copy()
    d["firma"] = np.where(d["alcanzado"], d["ingreso"], "NO_ALCANZADO")
    d["bloque"] = (d["firma"] != d["firma"].shift()).cumsum()
    filas = []
    for _, g in d.groupby("bloque"):
        if g["firma"].iloc[0] == "NO_ALCANZADO":
            continue
        rtt = g["rtt_destino"].dropna()
        filas.append({
            "inicio": g["datetime"].iloc[0],
            "fin": g["datetime"].iloc[-1],
            "ciclos": len(g),
            "ingreso": g["firma"].iloc[0],
            "rtt_mediano_ms": round(float(rtt.median()), 1) if not rtt.empty else np.nan,
            "saltos_modal": int(g["saltos"].mode().iloc[0]),
            "as_path_modal": g["as_ixp_path"].mode().iloc[0],
        })
    return pd.DataFrame(filas)


def imprimir_resumen_ingreso(df_ing: pd.DataFrame, msm_id, probe_id, intervalo_s, ruta_csv,
                             min_ciclos: int = MIN_CICLOS_INGRESO):
    print("\n" + "=" * 122)
    print(f" INGRESO AL DESTINO (últimos 2 hops con respuesta) | msm {msm_id} | sonda {probe_id}")
    print("=" * 122)
    if df_ing.empty:
        print(" Sin ciclos alcanzados.")
        return
    res = (df_ing.groupby("ingreso")
           .agg(ciclos=("ciclos", "sum"), episodios=("ciclos", "size"),
                primer_inicio=("inicio", "min"), ultimo_fin=("fin", "max"),
                rtt_mediano_ms=("rtt_mediano_ms", "median"),
                as_path_modal=("as_path_modal", lambda x: x.mode().iloc[0]))
           .sort_values("ciclos", ascending=False))
    print(" Firmas distintas (ordenadas por tiempo acumulado):")
    for firma, r in res.iterrows():
        horas = r["ciclos"] * intervalo_s / 3600
        print(f"   {firma:<44} {horas:8.2f} h | {int(r['episodios']):>3} episodio(s) | RTT med {r['rtt_mediano_ms']:>6.1f} ms"
              f" | {r['primer_inicio']} -> {r['ultimo_fin']} | {r['as_path_modal']}")
    if len(res) == 1:
        print(" Ingreso único en toda la medición.")
    else:
        principal = res.index[0]
        rtt_p = res.iloc[0]["rtt_mediano_ms"]
        print(f"\n Cambios de ingreso respecto del principal ({principal}), bloques >= {min_ciclos} ciclos:")
        largos = df_ing[(df_ing["ingreso"] != principal) & (df_ing["ciclos"] >= min_ciclos)]
        cortos = int(((df_ing["ingreso"] != principal) & (df_ing["ciclos"] < min_ciclos)).sum())
        for _, r in largos.head(40).iterrows():
            dh = r["ciclos"] * intervalo_s / 3600
            d_rtt = r["rtt_mediano_ms"] - rtt_p
            print(f"   {r['inicio']} -> {r['fin']} | {dh:7.2f} h | {r['ingreso']:<44} | dRTT {d_rtt:+7.1f} ms | {r['as_path_modal']}")
        if len(largos) > 40:
            print(f"   ... {len(largos) - 40} bloques más (ver CSV)")
        if cortos:
            print(f"   (+ {cortos} bloques de < {min_ciclos} ciclos no listados)")
    print(f" CSV: {ruta_csv}")


MIN_HOPS_BUCLE = 30       # un traceroute que llega casi al TTL máximo sin alcanzar el destino
MIN_RESP_BUCLE = 6        # hops con respuesta que se examinan al final de la traza


def detectar_bucle(path: list) -> bool:
    """
    Bucle de ruteo: traza sin alcance, de >= MIN_HOPS_BUCLE hops, cuyos últimos hops con respuesta
    repiten <= 2 direcciones distintas (el paquete rebota entre dos routers hasta agotar el TTL).
    """
    if len(path) < MIN_HOPS_BUCLE:
        return False
    ips = [h["ip"] for h in path if h.get("ip")]
    cola = ips[-max(MIN_RESP_BUCLE, 8):]
    return len(cola) >= MIN_RESP_BUCLE and len(set(cola)) <= 2


def _toks(camino: str) -> list:
    return [t for t in str(camino).split(" -> ") if t]


def _es_subsecuencia(corta: list, larga: list) -> bool:
    """corta es subsecuencia propia de larga (mismo primer y último token, menos tokens)."""
    if not (0 < len(corta) < len(larga)) or corta[0] != larga[0] or corta[-1] != larga[-1]:
        return False
    it = iter(larga)
    return all(t in it for t in corta)


def _ixp_interior_de_mas(con_ixp: list, sin_ixp: list) -> bool:
    """con_ixp es sin_ixp más UN token IXP interior."""
    return len(con_ixp) == len(sin_ixp) + 1 and any(
        t.startswith("IXP:") and 0 < k < len(con_ixp) - 1 and con_ixp[:k] + con_ixp[k + 1:] == sin_ixp
        for k, t in enumerate(con_ixp)
    )


def canonizar_caminos(df_ciclos: pd.DataFrame, min_frac_ciegos: float = 0.5) -> dict:
    """
    Caminos equivalentes a nivel de ciclo (misma cantidad de hops): una variante es la misma ruta que otra más
    frecuente cuando solo difiere por un hop silencioso, es decir:
      - R1: la variante X es el camino Y sin UN token interior (mismo primer y último token) y X es mayormente ciega, o
      - R2: X es Y con UN token IXP interior de más (un hop que a veces responde con la IP del IXP) e Y es mayormente ciego.
    Se reasignan los ciclos de X a Y antes de armar tramos y bloques; así los parpadeos entre variantes no cortan los
    bloques. Devuelve {(camino_X, saltos): camino_Y}. Los ciclos sin alcance no se tocan.
    """
    r = df_ciclos[df_ciclos["alcanzado"]]
    if r.empty:
        return {}
    est = r.groupby(["as_ixp_path", "saltos"]).agg(n=("datetime", "size"), ciegos=("tiene_saltos_ciegos", "mean"))
    items = [(p, int(s), int(v.n), float(v.ciegos)) for (p, s), v in est.iterrows()]
    mapa = {}
    for px, sx, nx, cx in items:
        tx, mejor = _toks(px), None
        for py, sy, ny, cy in items:
            if sy != sx or py == px or ny <= nx:
                continue
            ty = _toks(py)
            r1 = cx >= min_frac_ciegos and len(ty) == len(tx) + 1 and _es_subsecuencia(tx, ty)
            r2 = cy >= min_frac_ciegos and _ixp_interior_de_mas(tx, ty)
            if (r1 or r2) and (mejor is None or ny > mejor[1]):
                mejor = (py, ny)
        if mejor:
            mapa[(px, sx)] = mejor[0]
    for k in list(mapa):          # resolver cadenas X -> Y -> Z
        y, vistos = mapa[k], {k[0]}
        while (y, k[1]) in mapa and y not in vistos:
            vistos.add(y)
            y = mapa[(y, k[1])]
        mapa[k] = y
    return mapa


def agregar_rtt(df: pd.DataFrame, df_ciclos: pd.DataFrame, col_camino: str) -> pd.DataFrame:
    """RTT mediano al destino (ms) de cada fila: ciclos alcanzados dentro de [inicio, fin] con ese camino."""
    if df.empty:
        df["rtt_mediano_ms"] = pd.Series(dtype=float)
        return df
    c = df_ciclos[df_ciclos["alcanzado"] & df_ciclos["rtt_destino"].notna() & (df_ciclos["rtt_destino"] > 0)]
    t = pd.to_datetime(c["datetime"]).values
    vals = []
    for _, f in df.iterrows():
        m = (t >= pd.Timestamp(f["inicio"]).to_datetime64()) & (t <= pd.Timestamp(f["fin"]).to_datetime64()) \
            & (c["as_ixp_path"].values == f[col_camino])
        v = c["rtt_destino"].values[m]
        vals.append(round(float(pd.Series(v).median()), 2) if len(v) else None)
    df["rtt_mediano_ms"] = vals
    return df


def calcular_huecos(df_ciclos: pd.DataFrame, intervalo_s: int) -> pd.DataFrame:
    """Huecos de datos: pares de registros consecutivos separados por > 1,5 intervalos (ciclos sin traza)."""
    t = pd.to_datetime(df_ciclos["datetime"]).reset_index(drop=True)
    d = t.diff().dt.total_seconds()
    idx = d.index[d > 1.5 * intervalo_s]
    filas = [{
        "inicio": t[i - 1].strftime("%Y-%m-%d %H:%M:%S"),
        "fin": t[i].strftime("%Y-%m-%d %H:%M:%S"),
        "ciclos_faltantes": int(max(round(d[i] / intervalo_s) - 1, 1)),
    } for i in idx]
    return pd.DataFrame(filas, columns=["inicio", "fin", "ciclos_faltantes"])


def verificar_caminos(ruta_json: str, intervalo_s=None):
    with open(ruta_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    msm_id = data.get("measurementId")
    probe_id = data.get("sourceProbeId")
    traceroutes = data.get("traceroutes", [])
    if not traceroutes:
        raise ValueError(f"El archivo {ruta_json} no contiene traceroutes.")

    traceroutes_ord = sorted(traceroutes, key=lambda x: x["timestamp"])
    target_ip, target_name = extraer_target_info(data, traceroutes_ord)
    hops_estructurales = detectar_hops_estructurales(traceroutes_ord, target_ip)
    if intervalo_s is None:
        intervalo_s = estimar_intervalo_s(traceroutes_ord)

    registros_ciclos = []
    for tr in traceroutes_ord:
        path = tr.get("path", [])
        if not path:
            continue

        alcanzado = verificar_alcance_target(path, target_ip)
        cantidad_saltos = len(path)
        if alcanzado:
            as_path, tiene_saltos_ciegos = extraer_as_ixp_path(path, hops_estructurales)
        else:
            as_path, tiene_saltos_ciegos = "NO_ALCANZADO", False

        registros_ciclos.append(
            {
                "datetime": formatear_fecha(tr["datetime"]),
                "timestamp": tr["timestamp"],
                "alcanzado": alcanzado,
                "as_ixp_path": as_path,
                "tiene_saltos_ciegos": tiene_saltos_ciegos,
                "saltos": cantidad_saltos,
                "bucle": (not alcanzado) and detectar_bucle(path),
                "ingreso": firma_ingreso(path) if alcanzado else "NO_ALCANZADO",
                "rtt_destino": path[-1].get("rtt") if alcanzado else None,
            }
        )

    df_ciclos = pd.DataFrame(registros_ciclos)
    df_ciclos["rtt_destino"] = pd.to_numeric(df_ciclos["rtt_destino"], errors="coerce")
    df_ciclos["as_ixp_path_orig"] = df_ciclos["as_ixp_path"]
    mapa_equiv = canonizar_caminos(df_ciclos)
    if mapa_equiv:
        df_ciclos["as_ixp_path"] = [
            mapa_equiv.get((p, s), p) if a else p
            for p, s, a in zip(df_ciclos["as_ixp_path"], df_ciclos["saltos"], df_ciclos["alcanzado"])
        ]
    saltos_validos = df_ciclos[df_ciclos["alcanzado"]]["saltos"]
    if not saltos_validos.empty:
        saltos_modales = Counter(saltos_validos).most_common(1)[0][0]
    else:
        saltos_modales = Counter(df_ciclos["saltos"]).most_common(1)[0][0]

    cambio_tramo = (
        (df_ciclos["alcanzado"] != df_ciclos["alcanzado"].shift())
        | (df_ciclos["as_ixp_path"] != df_ciclos["as_ixp_path"].shift())
        | (df_ciclos["saltos"] != df_ciclos["saltos"].shift())
    )
    df_ciclos["tramo_id"] = cambio_tramo.cumsum()

    tramos = []
    for tramo_id, grupo in df_ciclos.groupby("tramo_id"):
        ciclos = len(grupo)
        alcanzado = bool(grupo["alcanzado"].iloc[0])
        as_path = grupo["as_ixp_path"].iloc[0]
        saltos = int(grupo["saltos"].iloc[0])
        ciclos_ciegos = int(grupo["tiene_saltos_ciegos"].sum())
        persistencia = clasificar_persistencia(ciclos, saltos, saltos_modales, alcanzado)

        tramos.append(
            {
                "msm_id": msm_id,
                "probe_id": probe_id,
                "target_ip": target_ip,
                "tramo_id": int(tramo_id),
                "inicio": grupo["datetime"].iloc[0],
                "fin": grupo["datetime"].iloc[-1],
                "ciclos": ciclos,
                "estado_alcance": "ALCANZADO" if alcanzado else "NO_ALCANZADO",
                "as_ixp_path": as_path,
                "ciclos_ciegos": ciclos_ciegos,
                "frac_ciegos": round(ciclos_ciegos / ciclos, 4),
                "saltos": saltos,
                "saltos_modales": int(saltos_modales),
                "persistencia": persistencia,
                "hops_ciegos_estructurales": ",".join(str(h) for h in sorted(hops_estructurales)),
                "ciclos_bucle": int(grupo["bucle"].sum()),
                "ciclos_reasignados": int((grupo["as_ixp_path"] != grupo["as_ixp_path_orig"]).sum()),
                "rtt_mediano_ms": (round(float(grupo["rtt_destino"][grupo["rtt_destino"] > 0].median()), 2)
                                   if alcanzado and (grupo["rtt_destino"] > 0).any() else None),
            }
        )

    df_tramos = pd.DataFrame(tramos)
    df_tramos = agregar_cobertura(df_tramos, df_ciclos, intervalo_s, "ciclos", False)
    df_bloques = construir_bloques_longitud(df_tramos)
    df_bloques = agregar_cobertura(df_bloques, df_ciclos, intervalo_s, "frac_ciegos", True)
    df_bloques_cons = construir_bloques_consolidados(df_bloques)
    df_bloques_cons = agregar_cobertura(df_bloques_cons, df_ciclos, intervalo_s, "frac_ciegos", True)
    df_sin_destino = construir_bloques_sin_destino(df_tramos)
    df_bloques = agregar_rtt(df_bloques, df_ciclos, "camino")
    df_bloques_cons = agregar_rtt(df_bloques_cons, df_ciclos, "camino")

    reg_global = len(df_ciclos)
    dur_global = (
        pd.to_datetime(df_ciclos["datetime"].iloc[-1]) - pd.to_datetime(df_ciclos["datetime"].iloc[0])
    ).total_seconds()
    esp_global = max(int(round(dur_global / intervalo_s)) + 1, reg_global)

    if not df_bloques.empty:
        df_bloques.insert(1, "target_ip", target_ip)
    if not df_bloques_cons.empty:
        df_bloques_cons.insert(1, "target_ip", target_ip)

    ruta_tramos_csv = f"tramos_msm{msm_id}_probe{probe_id}.csv"
    ruta_bloques_csv = f"bloques_longitud_msm{msm_id}_probe{probe_id}.csv"
    ruta_bloques_cons_csv = f"bloques_longitud_consolidado_msm{msm_id}_probe{probe_id}.csv"

    df_tramos.to_csv(ruta_tramos_csv, index=False, encoding="utf-8")
    df_bloques.to_csv(ruta_bloques_csv, index=False, encoding="utf-8")
    df_bloques_cons.to_csv(ruta_bloques_cons_csv, index=False, encoding="utf-8")

    imprimir_resumen_cli(
        df_tramos,
        df_bloques,
        df_bloques_cons,
        df_sin_destino,
        msm_id,
        probe_id,
        target_ip,
        target_name,
        saltos_modales,
        ruta_tramos_csv,
        ruta_bloques_csv,
        ruta_bloques_cons_csv,
        hops_estructurales=hops_estructurales,
        intervalo_s=intervalo_s,
        cobertura_global=(reg_global, esp_global),
    )
    df_huecos = calcular_huecos(df_ciclos, intervalo_s)
    ruta_huecos_csv = f"huecos_msm{msm_id}_probe{probe_id}.csv"
    df_huecos.to_csv(ruta_huecos_csv, index=False, encoding="utf-8")
    if mapa_equiv:
        est = df_ciclos[df_ciclos["alcanzado"]].groupby(["as_ixp_path_orig", "saltos"]).size()
        print(f"\n CAMINOS EQUIVALENTES (variante con hop silencioso / IXP transparente, mismos hops): {len(mapa_equiv)} variante(s) reasignada(s)")
        for (px, sx), py in sorted(mapa_equiv.items(), key=lambda kv: -int(est.get((kv[0][0], kv[0][1]), 0))):
            print(f"   {int(est.get((px, sx), 0)):>5} ciclos | {sx} hops | {px}  ==>  {py}")
    n_bucle = int(df_ciclos["bucle"].sum())
    print(f"\n DATOS FALTANTES: {len(df_huecos)} hueco(s), {int(df_huecos['ciclos_faltantes'].sum()) if len(df_huecos) else 0} ciclo(s) sin traza | CSV: {ruta_huecos_csv}")
    if n_bucle:
        print(f" BUCLES DE RUTEO: {n_bucle} ciclo(s) sin alcance con >= {MIN_HOPS_BUCLE} hops que rebotan entre <= 2 direcciones (columna ciclos_bucle en tramos)")
    df_ing = construir_bloques_ingreso(df_ciclos)
    ruta_ingreso_csv = f"ingreso_msm{msm_id}_probe{probe_id}.csv"
    df_ing.to_csv(ruta_ingreso_csv, index=False, encoding="utf-8")
    imprimir_resumen_ingreso(df_ing, msm_id, probe_id, intervalo_s, ruta_ingreso_csv)
    return df_tramos, df_bloques, df_bloques_cons, df_sin_destino


def buscar_json_sonda(msm_id, probe_id, carpeta="."):
    """Busca traceroutes_msm<msm>_prb<probe>_all_*.json (el * es la fecha de descarga, variable).
    Admite un prefijo antes de 'traceroutes_' (p. ej. 'f0ede8d0-'). Si hay varios, usa el de descarga más
    reciente (por la fecha del nombre; si no se puede leer, por fecha de modificación)."""
    patron = os.path.join(carpeta, f"*traceroutes_msm{msm_id}_prb{probe_id}_all_*.json")
    candidatos = glob.glob(patron)
    if not candidatos:
        return None

    def clave(ruta):
        m = re.search(r"_all_(\d{8}T\d{6})", os.path.basename(ruta))
        return (m.group(1) if m else "", os.path.getmtime(ruta))

    candidatos.sort(key=clave)
    if len(candidatos) > 1:
        print(f"[INFO] Sonda {probe_id}: {len(candidatos)} archivos coinciden; se usa el más reciente: "
              f"{os.path.basename(candidatos[-1])}")
    return candidatos[-1]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="Verificación de caminos AS/IXP a partir del JSON de Path Analysis. "
                    "Lote: verifica_caminos.py -m <measurement> -p <probe> [<probe> ...]  "
                    "(busca traceroutes_msm<m>_prb<p>_all_*.json). También acepta un archivo .json directo.")
    ap.add_argument("ruta_json", nargs="*", help="(opcional) archivo(s) .json exportado(s) de Path Analysis")
    ap.add_argument("-m", "--measurement", type=int, default=None, help="Measurement ID (modo lote)")
    ap.add_argument("-p", "--probes", nargs="+", default=None, help="Probe IDs separados por espacio (modo lote)")
    ap.add_argument("-d", "--dir", default=".", help="carpeta donde buscar los .json (default: carpeta actual)")
    ap.add_argument(
        "--intervalo-s", type=int, default=None,
        help="intervalo entre ciclos en segundos (por defecto se estima con la mediana de los timestamps)",
    )
    args = ap.parse_args()

    if bool(args.measurement) != bool(args.probes):
        ap.error("-m y -p se usan juntos")
    if not args.ruta_json and not args.measurement:
        ap.error("indique -m <measurement> -p <probes...> o la ruta de un .json")

    trabajos = [(None, r) for r in args.ruta_json]      # (probe_id, ruta)
    faltan = []
    if args.measurement:
        vistos = set()
        for pid in args.probes:
            pid = str(pid)
            if pid in vistos:
                continue
            vistos.add(pid)
            ruta = buscar_json_sonda(args.measurement, pid, args.dir)
            if ruta:
                trabajos.append((pid, ruta))
            else:
                faltan.append(pid)
                print(f"[ADVERTENCIA] Sonda {pid}: no se encontró traceroutes_msm{args.measurement}_prb{pid}_all_*.json en '{args.dir}'")

    resultados = []   # (probe, estado, detalle)
    for pid, ruta in trabajos:
        print("\n" + "#" * 122)
        print(f"# PROCESANDO {'sonda ' + pid + ' | ' if pid else ''}{os.path.basename(ruta)}")
        print("#" * 122)
        try:
            verificar_caminos(ruta, args.intervalo_s)
            resultados.append((pid or os.path.basename(ruta), "OK", ""))
        except Exception as e:   # una sonda con problemas no detiene el lote
            print(f"[ERROR] {ruta}: {type(e).__name__}: {e}")
            resultados.append((pid or os.path.basename(ruta), "ERROR", f"{type(e).__name__}: {e}"))
    for pid in faltan:
        resultados.append((pid, "SIN ARCHIVO", "no se encontró el .json"))

    if len(resultados) > 1 or faltan:
        print("\n" + "=" * 122)
        print(" RESUMEN DEL LOTE")
        print("=" * 122)
        for pid, est, det in resultados:
            print(f" {pid:<14} | {est:<11} | {det}")
        print("=" * 122)
        if args.measurement:
            ok = [r[0] for r in resultados if r[1] == "OK"]
            if ok:
                print(f" Siguiente paso: python3 comparar_caminos_sondas.py -m {args.measurement} -p {' '.join(ok)}")
    if any(r[1] != "OK" for r in resultados):
        sys.exit(1)
