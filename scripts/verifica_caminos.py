import ipaddress
import json
import sys
from collections import Counter
from itertools import groupby
import pandas as pd


def formatear_fecha(dt_str: str) -> str:
    """
    Convierte formato ISO '2026-10-01T16:32:47.000Z' a '2026-10-01 16:32:47'.
    """
    return pd.to_datetime(dt_str).strftime("%Y-%m-%d %H:%M:%S")


def es_ip_valida(ip_str: str) -> bool:
    """
    Verifica si una cadena corresponde a una dirección IPv4 o IPv6 válida.
    """
    if not ip_str:
        return False
    try:
        ipaddress.ip_address(str(ip_str).strip())
        return True
    except ValueError:
        return False


def extraer_target_info(data: dict, traceroutes_ord: list) -> tuple[str, str]:
    """
    Extrae la IP/Host del target desde la cabecera del JSON de Path Analysis
    o, como respaldo, desde el último salto más frecuente en los traceroutes.
    """
    target_ip = (
        data.get("targetIp")
        or data.get("destinationIp")
        or data.get("dst_addr")
        or data.get("target")
    )
    target_name = data.get("targetName") or data.get("dst_name") or ""

    if not es_ip_valida(target_ip):
        ultimas_ips = []
        for tr in traceroutes_ord:
            path = tr.get("path", [])
            if path:
                ultimo = path[-1]
                ip_cand = ultimo.get("ip")
                if es_ip_valida(ip_cand) and ultimo.get("rtt") is not None:
                    ultimas_ips.append(ip_cand)
        if ultimas_ips:
            target_ip = Counter(ultimas_ips).most_common(1)[0][0]

    return (target_ip or "DESCONOCIDA"), target_name


def verificar_alcance_target(path: list, target_ip: str) -> bool:
    """
    Verifica si el traceroute alcanzó efectivamente al destino:
      1. Si target_ip es una IP válida: comprueba si algún salto (revisando desde el final)
         coincide con la IP exacta del target o pertenece a su mismo prefijo (/48 IPv6 o /24 IPv4).
      2. Si target_ip no pudo resolverse como IP: exige al menos que el último salto tenga IP y RTT.
    """
    if not path:
        return False

    if not es_ip_valida(target_ip):
        ultimo = path[-1]
        return (ultimo.get("ip") is not None) and (ultimo.get("rtt") is not None)

    target_obj = ipaddress.ip_address(str(target_ip).strip())
    prefijo_len = 48 if target_obj.version == 6 else 24
    red_target = ipaddress.ip_network(f"{target_obj}/{prefijo_len}", strict=False)

    for salto in reversed(path):
        ip_salto = salto.get("ip")
        rtt_salto = salto.get("rtt")
        if ip_salto is None or rtt_salto is None:
            continue
        try:
            ip_obj = ipaddress.ip_address(str(ip_salto).strip())
            if ip_obj == target_obj:
                return True
            if ip_obj.version == target_obj.version and ip_obj in red_target:
                return True
        except ValueError:
            continue

    return False


def extraer_as_ixp_path(hops: list) -> tuple[str, bool]:
    """
    Construye el camino colapsado conservando ASNs e IXPs explícitos (sin alterar
    los tramos por saltos '*' intermedios), y devuelve además una bandera booleana
    indicando si hubo saltos sin respuesta ('*') entre distintos ASNs/IXPs.
    """
    tokens = []
    hay_ciego_pendiente = False
    enmascarado_entre_as = False

    for h in hops:
        asn = h.get("asn")
        ixp = h.get("ixp")
        ip = h.get("ip")

        if asn is not None or ixp is not None:
            etiqueta = f"AS{asn}" if asn is not None else f"IXP:{ixp}"
            if hay_ciego_pendiente and tokens and tokens[-1] != etiqueta:
                enmascarado_entre_as = True
            tokens.append(etiqueta)
            hay_ciego_pendiente = False
        else:
            if ip is None:
                hay_ciego_pendiente = True

    camino_colapsado = [clave for clave, _ in groupby(tokens)]
    path_str = " -> ".join(camino_colapsado) if camino_colapsado else "SIN_AS_RESOLUBLE"
    return path_str, enmascarado_entre_as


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
                    "tiene_saltos_ciegos": bool(tramo["tiene_saltos_ciegos"]),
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
                    bloque_actual["tiene_saltos_ciegos"] = (
                        bloque_actual["tiene_saltos_ciegos"] or bool(tramo["tiene_saltos_ciegos"])
                    )
                else:
                    bloques.append(bloque_actual)
                    bloque_actual = {
                        "inicio": tramo["inicio"],
                        "fin": tramo["fin"],
                        "ciclos": int(tramo["ciclos"]),
                        "tramos_sostenidos": 1,
                        "longitud": int(tramo["saltos"]),
                        "tiene_saltos_ciegos": bool(tramo["tiene_saltos_ciegos"]),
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
                "tramos_sostenidos",
                "longitud",
                "tiene_saltos_ciegos",
                "rol_camino",
                "camino",
            ]
        )

    df_bloques = pd.DataFrame(bloques)
    df_bloques.insert(0, "bloque_id", range(1, len(df_bloques) + 1))

    dt_inicio = pd.to_datetime(df_bloques["inicio"])
    dt_fin = pd.to_datetime(df_bloques["fin"])
    df_bloques["duracion_h"] = ((dt_fin - dt_inicio).dt.total_seconds() / 3600.0).round(2)

    df_bloques = clasificar_rol_caminos(df_bloques)

    columnas_ordenadas = [
        "bloque_id",
        "inicio",
        "fin",
        "duracion_h",
        "ciclos",
        "tramos_sostenidos",
        "longitud",
        "tiene_saltos_ciegos",
        "rol_camino",
        "camino",
    ]
    return df_bloques[columnas_ordenadas]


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


def imprimir_resumen_cli(
    df_tramos: pd.DataFrame,
    df_bloques: pd.DataFrame,
    df_sin_destino: pd.DataFrame,
    msm_id: int,
    probe_id: int,
    target_ip: str,
    target_name: str,
    saltos_modales: int,
    ruta_tramos_csv: str,
    ruta_bloques_csv: str,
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
    print(f" Total de tramos   : {len(df_tramos)}  |  Total de bloques consolidados: {len(df_bloques)}")
    print("-" * 105)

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
            ciego_tag = " [SALTOS_CIEGOS]" if row["tiene_saltos_ciegos"] else ""
            print(
                f"      - Tramo #{row['tramo_id']:<3} | "
                f"{row['inicio']} -> {row['fin']} | "
                f"{row['ciclos']:>4} ciclos | "
                f"{row['saltos']:>2} hops | "
                f"[{row['persistencia']}]{ciego_tag}"
            )

    print("\n" + "-" * 105)

    print(" BLOQUES CONSOLIDADOS (TRAMOS SOSTENIDOS UNIDOS DE IGUAL LONGITUD):")
    if df_bloques.empty:
        print("   (No se detectaron bloques sostenidos)")
    else:
        for _, b in df_bloques.iterrows():
            ciego_tag = " [SALTOS_CIEGOS]" if b["tiene_saltos_ciegos"] else ""
            print(
                f"   [Bloque #{b['bloque_id']:<2}] {b['inicio']} -> {b['fin']} "
                f"({b['duracion_h']:>6.2f} h | {b['ciclos']:>4} ciclos | "
                f"{b['tramos_sostenidos']:>2} tramos | {b['longitud']:>2} hops) "
                f"[{b['rol_camino']}] => {b['camino']}{ciego_tag}"
            )

    print("\n" + "-" * 105)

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
    print(f" [OK] CSV Tramos  : {ruta_tramos_csv}")
    print(f" [OK] CSV Bloques : {ruta_bloques_csv}\n")


def verificar_caminos(ruta_json: str):
    with open(ruta_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    msm_id = data.get("measurementId")
    probe_id = data.get("sourceProbeId")
    traceroutes = data.get("traceroutes", [])

    if not traceroutes:
        raise ValueError(f"El archivo {ruta_json} no contiene traceroutes.")

    traceroutes_ord = sorted(traceroutes, key=lambda x: x["timestamp"])
    target_ip, target_name = extraer_target_info(data, traceroutes_ord)

    registros_ciclos = []
    for tr in traceroutes_ord:
        path = tr.get("path", [])
        if not path:
            continue

        alcanzado = verificar_alcance_target(path, target_ip)
        cantidad_saltos = len(path)
        if alcanzado:
            as_path, tiene_ciegos = extraer_as_ixp_path(path)
        else:
            as_path, tiene_ciegos = "NO_ALCANZADO", False

        registros_ciclos.append(
            {
                "datetime": formatear_fecha(tr["datetime"]),
                "timestamp": tr["timestamp"],
                "alcanzado": alcanzado,
                "as_ixp_path": as_path,
                "tiene_saltos_ciegos": tiene_ciegos,
                "saltos": cantidad_saltos,
            }
        )

    df_ciclos = pd.DataFrame(registros_ciclos)

    saltos_validos = df_ciclos[df_ciclos["alcanzado"]]["saltos"]
    if not saltos_validos.empty:
        saltos_modales = Counter(saltos_validos).most_common(1)[0][0]
    else:
        saltos_modales = Counter(df_ciclos["saltos"]).most_common(1)[0][0]

    # El corte de tramo depende únicamente de alcance, as_ixp_path y saltos (nunca de tiene_saltos_ciegos)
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
        tiene_ciegos = bool(grupo["tiene_saltos_ciegos"].any())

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
                "tiene_saltos_ciegos": tiene_ciegos,
                "saltos": saltos,
                "saltos_modales": int(saltos_modales),
                "persistencia": persistencia,
            }
        )

    df_tramos = pd.DataFrame(tramos)
    df_bloques = construir_bloques_longitud(df_tramos)
    df_sin_destino = construir_bloques_sin_destino(df_tramos)

    if not df_bloques.empty:
        df_bloques.insert(1, "target_ip", target_ip)

    ruta_tramos_csv = f"tramos_msm{msm_id}_probe{probe_id}.csv"
    ruta_bloques_csv = f"bloques_longitud_msm{msm_id}_probe{probe_id}.csv"

    df_tramos.to_csv(ruta_tramos_csv, index=False, encoding="utf-8")
    df_bloques.to_csv(ruta_bloques_csv, index=False, encoding="utf-8")

    imprimir_resumen_cli(
        df_tramos,
        df_bloques,
        df_sin_destino,
        msm_id,
        probe_id,
        target_ip,
        target_name,
        saltos_modales,
        ruta_tramos_csv,
        ruta_bloques_csv,
    )

    return df_tramos, df_bloques, df_sin_destino


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python verifica_caminos.py <ruta_archivo.json>")
        sys.exit(1)

    verificar_caminos(sys.argv[1])
