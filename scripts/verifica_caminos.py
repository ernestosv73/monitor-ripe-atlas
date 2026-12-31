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


# ----------------------------------------------------------------------------------------------
# Visor HTML por sonda: traza completa (hop por hop) de cada camino, para validar lo que reporta la comparativa
# ----------------------------------------------------------------------------------------------
PLANTILLA_VISOR_SONDA = r'''<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>__TITULO__</title>
<style>
*{box-sizing:border-box}body{margin:0;font:13px/1.35 system-ui,Segoe UI,Roboto,sans-serif;color:#1d2733;background:#f3f5f8}
header{background:#1f2d3d;color:#fff;padding:8px 14px;display:flex;gap:18px;align-items:baseline;flex-wrap:wrap}
header h1{margin:0;font-size:16px}header span{font-size:12px;opacity:.85}
.panel{background:#fff;border:1px solid #d5d9e0;border-radius:6px;margin:8px;overflow:hidden}
.panel>h2{margin:0;padding:5px 10px;font-size:12px;letter-spacing:.04em;text-transform:uppercase;background:#eef1f5;border-bottom:1px solid #d5d9e0;color:#3a4658;display:flex;justify-content:space-between;align-items:center;gap:8px}
.panel .body{padding:6px 8px;overflow:auto}
.grid{display:grid;grid-template-columns:minmax(330px,1fr) 2fr;gap:0 0;align-items:start}
#gbox{max-height:640px}.gtitle{font-size:12px;font-weight:700;margin:10px 4px 4px}table.tr{margin:0 4px}.grid>div{min-width:0}.gtxt{paint-order:stroke;stroke:#fff;stroke-width:3px;stroke-linejoin:round}
button,select{font:12px system-ui;padding:2px 8px;border:1px solid #9aa5b5;border-radius:4px;background:#fff;cursor:pointer}
table{border-collapse:collapse;width:100%;font-size:12px}
th{background:#fafbfc;text-align:left;padding:3px 6px;border-bottom:1px solid #d5d9e0;color:#566;position:sticky;top:0}
td{padding:2px 6px;border-bottom:1px solid #eef0f3;vertical-align:top}
tr.clk{cursor:pointer}tr.clk:hover td{background:#f3f7ff}tr.sel td{background:#fff3c4}tr.sel2 td{background:#fffae6}
tr.cambio td{border-top:2px solid #94a3b8}
.chip{display:inline-block;width:11px;height:11px;border-radius:2px;margin-right:5px;vertical-align:-1px}
.c{color:#667}.mono{font-family:ui-monospace,Consolas,monospace;font-size:11.5px}
.tag{display:inline-block;padding:0 5px;border-radius:8px;background:#e8ecf2;font-size:10px;margin-left:3px}
.tag.loop{background:#fbd5d5;color:#8b1a1a}.tag.est{background:#e6dcf5}.tag.red{background:#fde0d0}.tag.loc{background:#e5e7eb}
.silent{color:#b45309}.muerte td{background:#fdecec}
#tip{position:fixed;pointer-events:none;background:#111c;color:#fff;padding:3px 7px;border-radius:4px;font-size:11px;display:none;white-space:pre;z-index:9}
.note{font-size:11px;color:#667;margin:4px 0}
</style></head><body>
<header><h1 id="h1"></h1><span id="h2"></span></header>
<div class="panel"><h2><span>Línea de tiempo (arrastre para acercar · clic = inspeccionar ciclo)</span><span><button id="b-full">ventana completa</button> <button id="b-in">+</button> <button id="b-out">−</button></span></h2>
 <div class="body"><svg id="tl" width="100%" height="84"></svg><div class="note" id="tlnote"></div></div></div>
<div class="panel"><h2><span>Caminos completos: AS/IXP, saltos e IPs</span><span id="gsel"></span></h2><div class="body" id="gbox"></div></div>
<div class="grid"><div>
 <div class="panel"><h2>Cortes sin alcance</h2><div class="body" id="cuts"></div></div>
 <div class="panel"><h2 id="ih">Ciclo inspeccionado</h2><div class="body" id="insp"><div class="c">Haga clic en la línea de tiempo.</div></div></div>
</div><div>
 <div class="panel"><h2>Bloques consolidados (tramos sostenidos unidos de igual longitud)</h2><div class="body" id="blen"></div></div>
 <div class="panel"><h2>Bloques consolidados por AS-path (bloques consecutivos de igual camino)</h2><div class="body" id="bcons"></div></div>
</div></div>
<div id="tip"></div>
<script>
const D = __DATA__;
const $=s=>document.querySelector(s), esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt=t=>new Date(t*1000).toISOString().replace('T',' ').slice(0,16), fmts=t=>new Date(t*1000).toISOString().replace('T',' ').slice(0,19);
const med=a=>{ if(!a.length) return null; const b=[...a].sort((x,y)=>x-y), m=b.length>>1; return b.length%2?b[m]:(b[m-1]+b[m])/2; };
const pct=x=>x===0?'0%':(x<.0005?'<0.1%':(x*100).toFixed(x>=.995?0:1)+'%');
const C=D.ciclos, IP=D.ipinfo, CAM=D.caminos, itv=D.intervalo_s;
// campos de ciclo: 0 t, 1 camino canónico (-1 sin alcance), 2 camino original, 3 hops, 4 flags (1 bucle, 2 ciego), 5 rtt destino, 6 ips, 7 rtts
const T0=C[0][0], T1=C[C.length-1][0]+itv;
let view=[T0,T1], selPath=null, selCycle=null, selWin=null;
const tok=i=>{ const x=IP[i]; if(!x) return ''; return x[1]?('AS'+x[1]):(x[2]?('IXP:'+x[2]):''); };
// ---- estadísticas por camino
const ps={}; C.forEach((c,i)=>{ if(c[1]<0) return; const o=ps[c[1]]||(ps[c[1]]={id:c[1],n:0,first:c[0],last:c[0],rtt:[],hmin:1e9,hmax:0,merged:0,ciegos:0});
  o.n++; o.last=c[0]; o.hmin=Math.min(o.hmin,c[3]); o.hmax=Math.max(o.hmax,c[3]); if(c[5]!=null) o.rtt.push(c[5]); if(c[2]!==c[1]) o.merged++; if(c[4]&2) o.ciegos++; });
const plist=Object.values(ps).sort((a,b)=>b.n-a.n); plist.forEach((p,k)=>{ p.k=k; p.color=`hsl(${(k*137.5)%360|0},60%,${[50,60,42][k%3]}%)`; p.rtts=med(p.rtt); });
const pcol={}; plist.forEach(p=>pcol[p.id]=p.color);
// ---- segmentos y cortes
const segs=[]; const cuts=[];
for(let i=0;i<C.length;){ const c=C[i]; let j=i;
  if(c[1]<0){ while(j+1<C.length && C[j+1][1]<0 && C[j+1][0]-C[j][0]<=1.5*itv) j++;
    let mh=0,lp=0,death={}; for(let k=i;k<=j;k++){ mh=Math.max(mh,C[k][3]); if(C[k][4]&1) lp++; const ips=C[k][6]; let d=-1; for(let q=ips.length-1;q>=0;q--) if(ips[q]>=0){d=q;break;}
      const key=d<0?'ninguno':('hop '+(d+1)+' · '+IP[ips[d]][0]); death[key]=(death[key]||0)+1; }
    const n=j-i+1, tipo = mh<=2?'LOCAL':(lp>=0.5*n?'BUCLE':'RED');
    const cut={i0:i,i1:j,t0:c[0],t1:C[j][0]+itv,n,mh,lp,tipo,death:Object.entries(death).sort((a,b)=>b[1]-a[1]).slice(0,3)};
    if(tipo==='BUCLE'){ const cnt={}; for(let k=i;k<=j;k++) if(C[k][4]&1){ C[k][6].slice(-8).forEach(x=>{ if(x>=0) cnt[IP[x][0]]=(cnt[IP[x][0]]||0)+1; }); } cut.loopips=Object.entries(cnt).sort((a,b)=>b[1]-a[1]).slice(0,2).map(x=>x[0]); }
    cuts.push(cut); segs.push({t0:c[0],t1:Math.min(C[j][0]+itv,j+1<C.length?C[j+1][0]:1e18),pc:-1,cut,i0:i,i1:j});
  } else { while(j+1<C.length && C[j+1][1]===c[1] && C[j+1][0]-C[j][0]<=1.5*itv) j++;
    segs.push({t0:c[0],t1:Math.min(C[j][0]+itv,j+1<C.length?C[j+1][0]:1e18),pc:c[1],i0:i,i1:j}); }
  i=j+1; }
// ---- cabecera
$('#h1').textContent=`MSM ${D.msm} · sonda ${D.probe}`;
const reach=C.filter(c=>c[1]>=0).length;
$('#h2').textContent=`destino ${D.target}${D.target_name?' ('+D.target_name+')':''} · intervalo ${itv}s · ${C.length} ciclos (${pct(reach/C.length)} con alcance) · ${fmt(T0)} → ${fmt(T1)} UTC · ${plist.length} camino(s) · ${cuts.length} corte(s) · ${D.huecos.length} hueco(s) de datos · hops ciegos estructurales: ${D.estructurales.length?D.estructurales.join(','):'ninguno'}`;
// ---- línea de tiempo
const svg=$('#tl'); const LM=46, RM=10;
function W(){ return svg.clientWidth||1200; }
const xs=t=>LM+(t-view[0])/(view[1]-view[0])*(W()-LM-RM), tx=x=>view[0]+(x-LM)/(W()-LM-RM)*(view[1]-view[0]);
const tip=$('#tip'); function tipShow(e,t){ tip.textContent=t; tip.style.display='block'; tip.style.left=(e.clientX+12)+'px'; tip.style.top=(e.clientY+12)+'px'; }
function drawTL(){
  const w=W(); let o=`<defs><pattern id="hR" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="#fff"/><line x1="0" y1="0" x2="0" y2="6" stroke="#d62728" stroke-width="2.4"/></pattern>
  <pattern id="hL" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="#fff"/><line x1="0" y1="0" x2="0" y2="6" stroke="#7b8794" stroke-width="2.4"/></pattern>
  <pattern id="hB" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="#fde68a"/><line x1="0" y1="0" x2="0" y2="6" stroke="#b91c1c" stroke-width="2.4"/></pattern></defs>`;
  // eje
  const span=view[1]-view[0], nt=Math.max(4,Math.floor((w-LM)/120)); for(let k=0;k<=nt;k++){ const t=view[0]+span*k/nt, x=xs(t); o+=`<line x1="${x}" x2="${x}" y1="14" y2="64" stroke="#e5e8ee"/><text x="${x}" y="10" font-size="10" fill="#556" text-anchor="${k==0?'start':(k==nt?'end':'middle')}">${fmt(t).slice(span>3*86400?5:5)}</text>`; }
  // carril de caminos
  o+=`<text x="${LM-4}" y="40" font-size="10" fill="#556" text-anchor="end">camino</text><rect x="${LM}" y="20" width="${w-LM-RM}" height="34" fill="#f3f4f6" stroke="#e1e4e9"/>`;
  D.huecos.forEach(h=>{ if(h[1]<view[0]||h[0]>view[1]) return; const a=xs(Math.max(h[0]+itv,view[0])), b=xs(Math.min(h[1],view[1])); if(b>a) o+=`<rect x="${a}" y="20" width="${Math.max(b-a,1)}" height="34" fill="#cbd5e1" fill-opacity=".55"><title>sin datos · ${h[2]} ciclo(s) · ${fmt(h[0])} → ${fmt(h[1])}</title></rect>`; });
  segs.forEach((s,k)=>{ if(s.t1<view[0]||s.t0>view[1]) return; const a=xs(Math.max(s.t0,view[0])), b=xs(Math.min(s.t1,view[1])), bw=Math.max(b-a,.7);
    if(s.pc<0){ const f=s.cut.tipo==='BUCLE'?'hB':(s.cut.tipo==='LOCAL'?'hL':'hR'); o+=`<rect data-s="${k}" x="${a}" y="22" width="${bw}" height="30" fill="url(#${f})" stroke="${s.cut.tipo==='LOCAL'?'#7b8794':'#d62728'}" stroke-width=".8"/>`; }
    else o+=`<rect data-s="${k}" x="${a}" y="22" width="${bw}" height="30" fill="${pcol[s.pc]}" fill-opacity="${selPath===null||selPath===s.pc?1:.4}"/>`; });
  // reasignados
  C.forEach(c=>{ if(c[1]>=0 && c[2]!==c[1] && c[0]>=view[0] && c[0]<=view[1]) o+=`<line x1="${xs(c[0])}" x2="${xs(c[0])}" y1="54" y2="59" stroke="#7c3aed" stroke-width="1"/>`; });
  o+=`<text x="${LM-4}" y="68" font-size="9" fill="#7c3aed" text-anchor="end">variante</text>`;
  const y0=64,hh=0;
  // ciclos de bucle/sin alcance marcados en el RTT
  if(selCycle!==null){ const x=xs(C[selCycle][0]); o+=`<line x1="${x}" x2="${x}" y1="14" y2="${y0+hh}" stroke="#c0392b" stroke-width="1.5" stroke-dasharray="4 3"/>`; }
  if(brush) o+=`<rect x="${Math.min(brush[0],brush[1])}" y="14" width="${Math.abs(brush[1]-brush[0])}" height="${y0+hh-14}" fill="#2563eb" fill-opacity=".15" stroke="#2563eb"/>`;
  svg.innerHTML=o;
  svg.querySelectorAll('rect[data-s]').forEach(r=>{ const s=segs[+r.dataset.s];
    r.onmousemove=e=>tipShow(e, s.pc<0?`SIN ALCANCE (${s.cut.tipo})\n${fmts(s.t0)} → ${fmts(s.t1)}\n${s.cut.n} ciclos · hasta ${s.cut.mh} hops`:`${CAM[s.pc]}\n${fmts(s.t0)} → ${fmts(s.t1)} UTC · ${s.i1-s.i0+1} ciclos`);
    r.onmouseleave=()=>tip.style.display='none'; });
  $('#tlnote').innerHTML=`Colores = camino AS/IXP canónico · <span class="tag red">rayado rojo</span> sin alcance · <span class="tag loop">rayado amarillo/rojo</span> bucle de ruteo · <span class="tag loc">rayado gris</span> corte local · gris = sin datos · marcas violetas = ciclos reasignados al camino canónico · ventana: ${fmt(view[0])} → ${fmt(view[1])} UTC`;
}
let brush=null, down=false;
svg.addEventListener('mousedown',e=>{ const r=svg.getBoundingClientRect(), x=e.clientX-r.left; if(x<LM) return; down=true; brush=[x,x]; });
window.addEventListener('mousemove',e=>{ if(!down) return; const r=svg.getBoundingClientRect(); brush[1]=e.clientX-r.left; drawTL(); });
window.addEventListener('mouseup',e=>{ if(!down) return; down=false; const r=svg.getBoundingClientRect(); brush[1]=e.clientX-r.left; const a=Math.min(brush[0],brush[1]), b=Math.max(brush[0],brush[1]); brush=null;
  if(b-a>6){ view=[tx(a),tx(b)]; selWin=null; renderAll(); } else { clickAt(tx(b)); } });
function clickAt(t){ let lo=0,hi=C.length-1; while(lo<hi){ const m=(lo+hi)>>1; if(C[m][0]<t) lo=m+1; else hi=m; } if(lo>0 && Math.abs(C[lo-1][0]-t)<Math.abs(C[lo][0]-t)) lo--; selCycle=lo; selWin=null; selPath=C[lo][1]>=0?C[lo][1]:selPath; renderAll(); }
function zoom(f){ const c=(view[0]+view[1])/2, h=(view[1]-view[0])/2*f; view=[Math.max(T0,c-h),Math.min(T1,c+h)]; selWin=null; renderAll(); }
$('#b-full').onclick=()=>{ view=[T0,T1]; selWin=null; renderAll(); }; $('#b-in').onclick=()=>zoom(.5); $('#b-out').onclick=()=>zoom(2);
function goTo(t0,t1,i){ const m=Math.max(t1-t0,itv*6); view=[Math.max(T0,t0-m*.4),Math.min(T1,t1+m*.4)]; if(i!=null){ selCycle=i; if(C[i][1]>=0) selPath=C[i][1]; } renderAll(); }
// ---- paneles de bloques
// resaltado entre paneles: exacto -> sel; el bloque consolidado que CONTIENE la ventana -> sel; los bloques por longitud CONTENIDOS en la ventana -> sel2 (suave)
const selRow=(a,b,mode)=>{ if(!selWin) return ''; const e=b+itv;
  if(selWin[0]===a&&selWin[1]===e) return ' sel';
  if(mode==='cont'&&a<=selWin[0]&&e>=selWin[1]) return ' sel';
  if(mode==='inside'&&a>=selWin[0]&&e<=selWin[1]) return ' sel2';
  return ''; };
function pickBlock(b){ selPath=b[4]>=0?b[4]:null; selWin=[b[0],b[1]+itv]; goTo(b[0],b[1]+itv,null); }
function renderBlocks(){
  let h='<table><tr><th>#</th><th>inicio → fin (UTC)</th><th>horas</th><th>ciclos</th><th>tramos</th><th>hops</th><th>rol</th></tr>';
  D.bloques_len.forEach((b,k)=>{ h+=`<tr class="clk${selRow(b[0],b[1],'inside')}" data-k="${k}"><td>${k+1}</td><td>${fmt(b[0])} → ${fmt(b[1])}<div class="c"><i class="chip" style="background:${pcol[b[4]]||'#999'}"></i>${esc(CAM[b[4]]||'')}</div></td><td>${((b[1]-b[0]+itv)/3600).toFixed(1)}</td><td>${b[2]}</td><td>${b[6]}</td><td>${b[5]}</td><td>${esc(b[3].replace('ALTERNA_','ALT_'))}</td></tr>`; });
  $('#blen').innerHTML=h+'</table>';
  $('#blen').querySelectorAll('tr[data-k]').forEach(r=>r.onclick=()=>pickBlock(D.bloques_len[+r.dataset.k]));
  const dOri={}; D.bloques.forEach(b=>{ const t=(CAM[b[4]]||'').split(' -> ')[0]; if(t) dOri[t]=(dOri[t]||0)+(b[1]-b[0]+itv); });
  const ORI=Object.keys(dOri).sort((a,b)=>dOri[b]-dOri[a])[0]||'';   // AS de origen de la sonda = primer token que más tiempo ocupa
  const sinAS=b=>{ const tk=(CAM[b[4]]||'').split(' -> '); return ORI&&tk.length&&!tk.includes(ORI)&&!tk[0].startsWith('SIN_'); };
  const rv=(b)=>C.filter(c=>c[1]===b[4]&&c[0]>=b[0]&&c[0]<=b[1]&&c[5]!=null).map(c=>c[5]);
  const prinV=[]; D.bloques.forEach(b=>{ if(b[3]==='PRINCIPAL') prinV.push(...rv(b)); }); const rP=med(prinV);
  h='<table><tr><th>#</th><th>inicio → fin (UTC)</th><th>horas</th><th>ciclos</th><th>bloq / tramos</th><th>hops</th><th>rol</th><th>RTT ms</th><th>× principal</th></tr>';
  D.bloques.forEach((b,k)=>{ const m=med(rv(b)), x=(m!=null&&rP)?m/rP:null;
    h+=`<tr class="clk${selRow(b[0],b[1],'cont')}" data-k="${k}"><td>${k+1}</td><td>${fmt(b[0])} → ${fmt(b[1])}<div class="c"><i class="chip" style="background:${pcol[b[4]]||'#999'}"></i>${esc(CAM[b[4]]||'')}${sinAS(b)?` <span class="tag est" title="El camino no contiene el AS de origen de la sonda (${esc(ORI)}): el primer hop con AS/IXP ya es otro. Suele indicar un cambio en el acceso o que el AS propio no responde.">sin AS propio</span>`:''}</div></td><td>${((b[1]-b[0]+itv)/3600).toFixed(1)}</td><td>${b[2]}</td><td>${b[5]} / ${b[6]}</td><td>${esc(b[7])}</td><td>${esc(b[3].replace('ALTERNA_','ALT_'))}</td><td>${m==null?'-':m.toFixed(1)}</td><td${x!=null&&x>=2?' style="color:#b45309;font-weight:700"':''}>${x==null?'-':'×'+x.toFixed(2)}</td></tr>`; });
  $('#bcons').innerHTML=h+'</table>'+`<div class="note">RTT = mediana del RTT al destino en los ciclos del bloque. × principal = cociente contra la mediana de RTT de los bloques PRINCIPAL de esta misma sonda (${rP==null?'sin principal':rP.toFixed(1)+' ms'}); en naranja si es ≥ 2.</div>`;
  $('#bcons').querySelectorAll('tr[data-k]').forEach(r=>r.onclick=()=>pickBlock(D.bloques[+r.dataset.k]));
}
function renderCuts(){
  if(!cuts.length){ $('#cuts').innerHTML='<div class="c">(sin cortes sin alcance)</div>'; return; }
  let h='<table><tr><th>inicio → fin</th><th>ciclos</th><th>tipo</th><th>dónde se pierde</th></tr>';
  cuts.forEach((c,k)=>{ h+=`<tr class="clk" data-k="${k}"><td>${fmt(c.t0)} → ${fmt(c.t1)}</td><td>${c.n}</td><td><span class="tag ${c.tipo==='BUCLE'?'loop':(c.tipo==='LOCAL'?'loc':'red')}">${c.tipo}</span></td><td class="c">hasta ${c.mh} hops · último hop con respuesta: ${c.death.map(d=>esc(d[0])+' ×'+d[1]).join('; ')}${c.loopips?`<br>rebota entre ${c.loopips.map(esc).join(' ↔ ')}`:''}</td></tr>`; });
  $('#cuts').innerHTML=h+'</table>';
  $('#cuts').querySelectorAll('tr[data-k]').forEach(r=>r.onclick=()=>{ const c=cuts[+r.dataset.k]; selWin=null; goTo(c.t0,c.t1,c.i0); });
}
// ---- grafo de caminos completos (AS/IXP) con saltos e IPs
// ---- traza típica (hop por hop) del camino resaltado: por cada posición, la IP más frecuente entre los ciclos de la longitud más frecuente
const esPriv=ip=>/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|127\.)/i.test(ip)||/^(f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);
function traceStrip(use){
  if(selPath===null) return '<div class="note">Elija un bloque o un punto de la línea de tiempo para ver la traza hop por hop del camino.</div>';
  if(!use.length) return '';
  const byLen={}; use.forEach(c=>{ (byLen[c[6].length]=byLen[c[6].length]||[]).push(c); });
  const lens=Object.entries(byLen).sort((a,b)=>b[1].length-a[1].length), L=+lens[0][0], cy=lens[0][1], N=cy.length;
  const top=[]; for(let j=0;j<L;j++){ const m={}; cy.forEach(c=>{ const k=c[6][j]; m[k]=(m[k]||0)+1; }); const [k,n]=Object.entries(m).sort((a,b)=>b[1]-a[1])[0]; top.push({ip:+k,n,rtt:med(cy.filter(c=>c[6][j]===+k).map(c=>c[7][j]).filter(r=>r!=null&&r>0))}); }
  let k0=L; if(L>=24){ k0=2; for(let j=2;j<L;j++) if(top[j].ip!==top[j-2].ip) k0=j+1; }   // bucle: desde k0 la traza solo alterna dos direcciones
  const loop=L-k0>=6&&top[k0].ip>=0, shown=loop?k0+2:L;
  let h=`<div class="gtitle">Traza típica del camino resaltado · ${L} hops · ${N} de ${use.length} ciclos de la selección tienen esa longitud${lens.length>1?' (otras longitudes: '+lens.slice(1).map(x=>x[0]+' hops ×'+x[1].length).join(', ')+')':''}</div>`;
  h+='<table class="tr"><tr><th>hop</th><th>IP</th><th>AS / IXP</th><th>hostname</th><th>% ciclos</th><th>RTT ms</th></tr>';
  for(let j=0;j<shown;j++){ const t=top[j], ip=t.ip, t0=ip>=0?tok(ip):'';
    const cls=ip<0?'<span class="silent">sin respuesta</span>':(t0?esc(t0):(esPriv(IP[ip][0])?'<span class="silent">privado</span>':'<span class="silent">sin AS/IXP</span>'));
    h+=`<tr><td>${j+1}</td><td class="mono">${ip>=0?esc(IP[ip][0]):'*'}</td><td>${cls}</td><td class="c">${ip>=0?esc(IP[ip][3]||''):''}</td><td>${pct(t.n/N)}</td><td>${t.rtt!=null?t.rtt.toFixed(1):''}</td></tr>`; }
  if(loop) h+=`<tr><td>${shown+1}–${L}</td><td class="mono" colspan="2">rebota entre ${esc(IP[top[k0].ip][0])} ↔ ${esc(IP[top[k0+1].ip][0])}</td><td class="c" colspan="3">bucle hasta el TTL máximo</td></tr>`;
  return h+'</table><div class="note">Por cada posición se muestra la IP que más veces respondió (o “*” si lo más frecuente es no responder). Los hops privados, sin respuesta o sin AS/IXP no generan nodo en el grafo, pero forman parte del camino real.</div>';
}
function renderGraph(){
  const box=$('#gbox'), t0=selWin?selWin[0]:view[0], t1=selWin?selWin[1]:view[1];
  const cyc=C.filter(c=>c[1]>=0), win=cyc.filter(c=>c[0]>=t0&&c[0]<t1);   // estructura y grosor: toda la medición; selección: ventana
  $('#gsel').innerHTML=`${fmt(t0)} → ${fmt(t1)} UTC · ${win.length} ciclos${selPath!==null?' · camino resaltado':''} ${(selPath!==null||selWin)?'<button id="gclr">ver todo</button>':''}`;
  const gc=$('#gclr'); if(gc) gc.onclick=()=>{ selPath=null; selWin=null; renderAll(); };
  if(!cyc.length){ box.innerHTML='<div class="c">(sin ciclos con alcance en la ventana visible: use “ventana completa”)</div>'; return; }
  const nc={}, toks={}; cyc.forEach(c=>nc[c[1]]=(nc[c[1]]||0)+1);
  const edges={}, acc={}, layer={'@S':0}, tot={'@S':0};   // '@S' = nodo de la sonda (origen de la traza); acc = aristas de acceso sonda -> primer token
  Object.keys(nc).forEach(p=>{ const tk=CAM[p].split(' -> '), seen=new Set(); tk.forEach((x,i)=>{ if(!seen.has(x)){ seen.add(x); layer[x]=Math.max(layer[x]??1,i+1); } tot[x]=(tot[x]||0)+nc[p]; });
    tot['@S']+=nc[p]; const a0='@S|'+tk[0]; acc[a0]=(acc[a0]||0)+nc[p];
    for(let i=0;i<tk.length-1;i++){ const k=tk[i]+'|'+tk[i+1]; edges[k]=(edges[k]||0)+nc[p]; } });
  const hl={}; if(selPath!==null&&nc[selPath]){ const tk=CAM[selPath].split(' -> '); hl['@S|'+tk[0]]=1; for(let i=0;i<tk.length-1;i++) hl[tk[i]+'|'+tk[i+1]]=1; }
  const hlN=new Set(Object.keys(hl).flatMap(k=>k.split('|')));
  // estadísticas de IP por AS/IXP (solo ciclos del camino resaltado, si lo hay)
  const use=selPath!==null?win.filter(c=>c[1]===selPath):win, nu=Math.max(use.length,1), st={};
  use.forEach(c=>c[6].forEach((ip,j)=>{ if(ip<0) return; const t=tok(ip); if(!t) return; const o=st[t]||(st[t]={}); const e=o[ip]||(o[ip]={n:0,h:{}}); e.n++; e.h[j+1]=(e.h[j+1]||0)+1; }));   // h = hops observados de esa IP
  const info={}; Object.entries(st).forEach(([t,o])=>{ const l=Object.entries(o).map(([ip,e])=>{ const hm=Object.entries(e.h).sort((a,b)=>b[1]-a[1])[0][0]; const hk=Object.keys(e.h).map(Number); return {ip:IP[ip][0],n:e.n,h:+hm,h0:Math.min(...hk),h1:Math.max(...hk),hn:IP[ip][3]||''}; }).sort((a,b)=>b.n-a.n);
    const top=l.slice(0,3).sort((a,b)=>a.h-b.h||b.n-a.n); info[t]={top,more:l.length-top.length,hmin:Math.min(...l.map(x=>x.h0)),hmax:Math.max(...l.map(x=>x.h1))}; });
  const nodes=Object.keys(layer), L=Math.max(...Object.values(layer))+1, byL=[...Array(L)].map(()=>[]); nodes.forEach(n=>byL[layer[n]].push(n)); byL.forEach(a=>a.sort((x,y)=>tot[y]-tot[x]));
  const NH=96, COLW=300, LMg=120, RMg=140, top0=30, maxN=Math.max(...byL.map(a=>a.length)), H=top0+maxN*NH+70, Wd=LMg+RMg+(L-1)*COLW;
  const pos={}; byL.forEach((a,li)=>{ const slots=[]; for(let i=0;i<a.length;i++) slots.push(i%2?-((i+1)>>1):(i>>1)); // centro, arriba, abajo...
    a.forEach((n,i)=>{ const off=slots[i]; pos[n]=[LMg+li*COLW, top0+(maxN*NH)/2+off*NH-NH/2+NH/2-6]; }); });
  const wmax=Math.max(1,...Object.values(edges)), sw=v=>1.5+11*Math.sqrt(v/wmax), hrs=v=>(v*itv/3600).toFixed(1)+' h';
  const dim=Object.keys(hl).length>0; let o='';
  const pth=(a,b)=>{ const [x1,y1]=pos[a],[x2,y2]=pos[b],mx=(x1+x2)/2; return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`; };
  const nm=n=>n==='@S'?'Sonda '+D.probe:n;
  Object.entries(acc).forEach(([k,v])=>{ const [a,b]=k.split('|'); o+=`<path d="${pth(a,b)}" fill="none" stroke="#94a3b8" stroke-opacity="${dim?.3:.8}" stroke-width="2" stroke-dasharray="7 5" stroke-linecap="butt"><title>acceso: ${esc(nm(a))} → ${esc(b)} (hops sin AS/IXP) · ${hrs(v)}</title></path>`; });
  Object.entries(edges).forEach(([k,v])=>{ const [a,b]=k.split('|'); o+=`<path d="${pth(a,b)}" fill="none" stroke="#64748b" stroke-opacity="${dim?.14:.4}" stroke-width="${sw(v)}" stroke-linecap="round"><title>${esc(a)} → ${esc(b)} · ${hrs(v)}</title></path>`; });
  Object.keys(hl).forEach(k=>{ const [a,b]=k.split('|'), ia=a==='@S'; o+=`<path d="${pth(a,b)}" fill="none" stroke="#f59e0b" stroke-opacity=".92" stroke-width="${ia?2.5:sw(edges[k]||1)}" ${ia?'stroke-dasharray="7 5" stroke-linecap="butt"':'stroke-linecap="round"'}><title>${esc(nm(a))} → ${esc(b)} · ${hrs((ia?acc[k]:edges[k])||0)}</title></path>`; });
  const lastL=L-1;
  nodes.forEach(n=>{ const [x,y]=pos[n], isO=n==='@S', isI=n.startsWith('IXP'), isD=layer[n]===lastL, r=Math.min(5+8*Math.sqrt(tot[n]/Math.max(...Object.values(tot))),13), on=!dim||hlN.has(n), op=on?1:.4;
    const fill=isD?'#16a34a':isO?'#2563eb':isI?'#7c3aed':'#64748b'; const f=info[n];
    o+=`<g fill-opacity="${op}"><title>${esc(nm(n))}</title><circle cx="${x}" cy="${y}" r="${r}" fill="${fill}" ${hlN.has(n)?'stroke="#f59e0b" stroke-width="3"':''}/>`;
    let ty=y+r+13; o+=`<text class="gtxt" x="${x}" y="${ty}" text-anchor="middle" font-size="11" font-weight="700" fill="#1c2330">${esc(nm(n))}</text>`;
    if(isO){ ty+=11; o+=`<text class="gtxt" x="${x}" y="${ty}" text-anchor="middle" font-size="9.5" fill="#475569">origen de la traza</text>`; }
    if(f){ ty+=11; o+=`<text class="gtxt" x="${x}" y="${ty}" text-anchor="middle" font-size="9.5" fill="#475569">${f.hmin===f.hmax?'salto '+f.hmin:'saltos '+f.hmin+'–'+f.hmax}</text>`;
      f.top.forEach(e=>{ ty+=10.5; o+=`<text class="gtxt mono" x="${x}" y="${ty}" text-anchor="middle" font-size="9" fill="#1d4ed8"><title>${esc(e.ip)}${e.hn?' · '+esc(e.hn):''}</title>#${e.h0===e.h1?e.h:e.h0+'–'+e.h1} ${esc(e.ip)} · ${pct(e.n/nu)}</text>`;
        if(isI&&e.hn){ ty+=10; o+=`<text class="gtxt" x="${x}" y="${ty}" text-anchor="middle" font-size="8.5" fill="#6d28d9"><title>${esc(e.hn)}</title>${esc(e.hn.length>34?e.hn.slice(0,33)+'…':e.hn)}</text>`; } });
      if(f.more>0){ ty+=10.5; o+=`<text class="gtxt" x="${x}" y="${ty}" text-anchor="middle" font-size="9" fill="#889">+${f.more} IP más</text>`; } }
    o+='</g>'; });
  box.innerHTML=`<svg width="${Wd}" height="${H}" viewBox="0 0 ${Wd} ${H}">${o}</svg><div class="note">Cada nodo es un AS/IXP y el grafo muestra todos los caminos de la medición; el grosor de la arista es el tiempo acumulado en toda la medición. El nodo <b>Sonda</b> es el origen de la traza; la arista punteada gris es el acceso hasta el primer AS/IXP (hops privados, silenciosos o sin AS). Bajo cada nodo: saltos (posición del hop, o rango si varía) y sus IP más frecuentes (#salto IP · % de los ciclos ${selPath!==null?'del camino resaltado en la ventana':'de la ventana visible'}). Naranja = camino resaltado (clic en un bloque o en la línea de tiempo). Los saltos que no responden o no tienen AS/IXP no son nodos: se ven en la traza hop por hop.</div>${traceStrip(use)}`;
}
// ---- ciclo inspeccionado
function renderInsp(){
  const box=$('#insp'); if(selCycle===null){ return; } const c=C[selCycle]; const alc=c[1]>=0;
  $('#ih').textContent=`Ciclo inspeccionado · ${fmts(c[0])} UTC`;
  let h=`<div>${alc?`<i class="chip" style="background:${pcol[c[1]]}"></i><b>${esc(CAM[c[1]])}</b>`:'<span class="tag red">SIN ALCANCE</span>'}${alc&&c[2]!==c[1]?`<div class="c">camino original de este ciclo: ${esc(CAM[c[2]])} <span class="tag est">reasignado</span></div>`:''}<div class="c">${c[3]} hops${c[5]!=null?' · RTT destino '+c[5]+' ms':''}${c[4]&1?' <span class="tag loop">BUCLE</span>':''}${c[4]&2?' · con hops ciegos':''}</div></div>`;
  h+='<table><tr><th>hop</th><th>IP</th><th>AS / IXP</th><th>nombre</th><th>RTT ms</th></tr>';
  let death=-1; if(!alc){ for(let q=c[6].length-1;q>=0;q--) if(c[6][q]>=0){death=q;break;} }
  c[6].forEach((ip,j)=>{ const r=c[7][j]; h+=`<tr class="${j===death?'muerte':''}"><td>${j+1}${j===death?' <span class="tag red">último con respuesta</span>':''}</td><td class="mono">${ip>=0?esc(IP[ip][0]):'<span class="silent">—</span>'}</td><td>${ip>=0?esc(tok(ip)):''}</td><td class="c">${ip>=0?esc(IP[ip][3]||''):''}</td><td>${r!=null&&r>0?r:''}</td></tr>`; });
  box.innerHTML=h+'</table><div class="row"><button id="pv">◀ ciclo anterior</button> <button id="nx">ciclo siguiente ▶</button></div>';
  $('#pv').onclick=()=>{ if(selCycle>0){ selCycle--; if(C[selCycle][1]>=0){selPath=C[selCycle][1];} renderAll(); } };
  $('#nx').onclick=()=>{ if(selCycle<C.length-1){ selCycle++; if(C[selCycle][1]>=0){selPath=C[selCycle][1];} renderAll(); } };
}
function renderAll(){ drawTL(); renderBlocks(); renderCuts(); renderGraph(); renderInsp(); }
window.addEventListener('resize',drawTL);
renderAll();
</script></body></html>'''


def generar_visor_sonda(ruta_html, df_ciclos, paths_hops, df_bloques, df_bloques_cons, df_huecos, msm_id, probe_id,
                        target_ip, target_name, intervalo_s, hops_estructurales, mapa_equiv):
    """Visor HTML autocontenido de una sonda: línea de tiempo por camino, RTT, cortes, hops de cada camino y ciclo a ciclo."""
    epoch = lambda s: ((pd.to_datetime(s) - pd.Timestamp("1970-01-01")).dt.total_seconds()).astype("int64")
    t = epoch(df_ciclos["datetime"]).tolist()
    caminos, idx = [], {}

    def cid(p):
        if p not in idx:
            idx[p] = len(caminos)
            caminos.append(p)
        return idx[p]

    ipidx, ipinfo_c = {}, []
    for path in paths_hops:
        for h in path:
            ip = h.get("ip")
            if ip and ip not in ipidx:
                ipidx[ip] = len(ipidx)
                ipinfo_c.append((ip, Counter(), Counter(), Counter()))
            if ip:
                _, ca, ci, cn = ipinfo_c[ipidx[ip]]
                if h.get("asn") is not None:
                    ca[h["asn"]] += 1
                if h.get("ixp"):
                    ci[str(h["ixp"])] += 1
                if h.get("hostname"):
                    cn[str(h["hostname"])] += 1
    ipinfo = [[ip, (ca.most_common(1)[0][0] if ca else None), (ci.most_common(1)[0][0] if ci else None),
               (cn.most_common(1)[0][0] if cn else None)] for ip, ca, ci, cn in ipinfo_c]

    ciclos = []
    for k, (row, path) in enumerate(zip(df_ciclos.itertuples(index=False), paths_hops)):
        alc = bool(row.alcanzado)
        pc = cid(row.as_ixp_path) if alc else -1
        po = cid(row.as_ixp_path_orig) if alc else -1
        rd = row.rtt_destino
        ciclos.append([
            t[k], pc, po, int(row.saltos), (1 if row.bucle else 0) | (2 if row.tiene_saltos_ciegos else 0),
            (round(float(rd), 1) if alc and pd.notna(rd) and rd > 0 else None),
            [ipidx[h["ip"]] if h.get("ip") else -1 for h in path],
            [(round(float(h["rtt"]), 1) if isinstance(h.get("rtt"), (int, float)) and h["rtt"] > 0 else None) for h in path],
        ])
    def _filas(df, extra):
        out = []
        if df is not None and not df.empty:
            ini, fin = epoch(df["inicio"]).tolist(), epoch(df["fin"]).tolist()
            for k, r in enumerate(df.itertuples(index=False)):
                out.append([ini[k], fin[k], int(r.ciclos), str(r.rol_camino), cid(str(r.camino))] + extra(r))
        return out

    bloques = _filas(df_bloques_cons, lambda r: [int(r.bloques_origen), int(r.tramos_sostenidos), str(r.longitudes_hops)])
    bloques_len = _filas(df_bloques, lambda r: [int(r.longitud), int(r.tramos_sostenidos)])
    huecos = []
    if df_huecos is not None and not df_huecos.empty:
        a, b = epoch(df_huecos["inicio"]).tolist(), epoch(df_huecos["fin"]).tolist()
        huecos = [[a[k], b[k], int(f)] for k, f in enumerate(df_huecos["ciclos_faltantes"])]
    est = df_ciclos[df_ciclos["alcanzado"]].groupby(["as_ixp_path_orig", "saltos"]).size()
    variantes = [[px, int(sx), int(est.get((px, sx), 0)), py] for (px, sx), py in mapa_equiv.items()]
    variantes.sort(key=lambda v: -v[2])
    datos = {"msm": msm_id, "probe": probe_id, "target": target_ip, "target_name": target_name or "", "intervalo_s": int(intervalo_s),
             "caminos": caminos, "ipinfo": ipinfo, "ciclos": ciclos, "bloques": bloques, "bloques_len": bloques_len, "huecos": huecos,
             "estructurales": sorted(int(h) for h in hops_estructurales), "variantes": variantes}
    payload = json.dumps(datos, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    html = PLANTILLA_VISOR_SONDA.replace("__DATA__", payload).replace("__TITULO__", f"MSM {msm_id} · sonda {probe_id}")
    with open(ruta_html, "w", encoding="utf-8") as f:
        f.write(html)



def verificar_caminos(ruta_json: str, intervalo_s=None, dir_base: str = "."):
    with open(ruta_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    msm_id = data.get("measurementId")
    probe_id = data.get("sourceProbeId")
    dir_out = os.path.join(dir_base, f"path_{msm_id}")     # todos los CSV y visores de la medición van a esta carpeta
    os.makedirs(dir_out, exist_ok=True)
    traceroutes = data.get("traceroutes", [])
    if not traceroutes:
        raise ValueError(f"El archivo {ruta_json} no contiene traceroutes.")

    traceroutes_ord = sorted(traceroutes, key=lambda x: x["timestamp"])
    target_ip, target_name = extraer_target_info(data, traceroutes_ord)
    hops_estructurales = detectar_hops_estructurales(traceroutes_ord, target_ip)
    if intervalo_s is None:
        intervalo_s = estimar_intervalo_s(traceroutes_ord)

    registros_ciclos, paths_hops = [], []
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

        paths_hops.append(path)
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

    ruta_tramos_csv = os.path.join(dir_out, f"tramos_msm{msm_id}_probe{probe_id}.csv")
    ruta_bloques_csv = os.path.join(dir_out, f"bloques_longitud_msm{msm_id}_probe{probe_id}.csv")
    ruta_bloques_cons_csv = os.path.join(dir_out, f"bloques_longitud_consolidado_msm{msm_id}_probe{probe_id}.csv")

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
    ruta_huecos_csv = os.path.join(dir_out, f"huecos_msm{msm_id}_probe{probe_id}.csv")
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
    ruta_ingreso_csv = os.path.join(dir_out, f"ingreso_msm{msm_id}_probe{probe_id}.csv")
    df_ing.to_csv(ruta_ingreso_csv, index=False, encoding="utf-8")
    imprimir_resumen_ingreso(df_ing, msm_id, probe_id, intervalo_s, ruta_ingreso_csv)
    ruta_visor = os.path.join(dir_out, f"visor_msm{msm_id}_probe{probe_id}.html")
    generar_visor_sonda(ruta_visor, df_ciclos, paths_hops, df_bloques, df_bloques_cons, df_huecos, msm_id, probe_id,
                        target_ip, target_name, intervalo_s, hops_estructurales, mapa_equiv)
    print(f" [OK] Visor HTML de la sonda (traza completa, hop por hop): {ruta_visor}")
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
    ap.add_argument("-o", "--salida", default=".",
                    help="carpeta base donde crear path_<measurementID> con los CSV y visores (default: carpeta actual)")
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
            verificar_caminos(ruta, args.intervalo_s, args.salida)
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
                print(f" Archivos en: {os.path.join(args.salida, 'path_' + str(args.measurement))}")
                print(f" Siguiente paso: python3 comparar_caminos_sondas.py -m {args.measurement} -p {' '.join(ok)}"
                      + ("" if args.salida == "." else f" -d {os.path.join(args.salida, 'path_' + str(args.measurement))}"))
    if any(r[1] != "OK" for r in resultados):
        sys.exit(1)
