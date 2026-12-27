import argparse
import json
import os
import time
import urllib.request
import pandas as pd


def consultar_json_url(url: str, reintentos: int = 2, timeout: int = 10) -> dict | None:
    """
    Realiza una petición GET con reintentos y User-Agent estándar para evitar
    fallos esporádicos de timeout o bloqueo en las APIs de RIPE.
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (RIPE-Atlas-Path-Analyzer/1.6)",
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


def obtener_metadatos_sonda(probe_id: str, df_sonda: pd.DataFrame) -> dict:
    """
    Obtiene ASN (traza), ASN v4, ASN v6, Owner (Holder/Descripción) y País de una sonda
    consultando la API pública de RIPE Atlas y RIPEstat (con respaldo local del CSV).
    """
    asn_local = "-"
    es_ipv6 = False
    if not df_sonda.empty:
        primer_camino = str(df_sonda["camino"].iloc[0])
        primer_token = primer_camino.split("->")[0].strip()
        if primer_token.startswith("AS"):
            asn_local = primer_token
        if "target_ip" in df_sonda.columns:
            t_ip = str(df_sonda["target_ip"].iloc[0])
            es_ipv6 = ":" in t_ip

    info = {
        "probe_id": str(probe_id),
        "asn_traza": asn_local,
        "asn_v4": "-",
        "asn_v6": "-",
        "owner": "No disponible",
        "pais": "-",
    }

    url_probe = f"https://atlas.ripe.net/api/v2/probes/{probe_id}/"
    data_probe = consultar_json_url(url_probe)

    asn_num_para_holder = None
    desc_sonda = ""

    if data_probe:
        info["pais"] = data_probe.get("country_code") or "-"
        asn_v4 = data_probe.get("asn_v4")
        asn_v6 = data_probe.get("asn_v6")
        info["asn_v4"] = f"AS{asn_v4}" if asn_v4 else "-"
        info["asn_v6"] = f"AS{asn_v6}" if asn_v6 else "-"
        desc_sonda = (data_probe.get("description") or "").strip()

    # Inferir ASN faltante desde la traza según la familia IP del target
    if es_ipv6 and info["asn_v6"] == "-" and asn_local.startswith("AS"):
        info["asn_v6"] = f"{asn_local}*"
    elif not es_ipv6 and info["asn_v4"] == "-" and asn_local.startswith("AS"):
        info["asn_v4"] = f"{asn_local}*"

    if asn_local.startswith("AS") and asn_local[2:].isdigit():
        asn_num_para_holder = asn_local[2:]
    elif info["asn_v6"].replace("*", "").startswith("AS"):
        asn_num_para_holder = info["asn_v6"].replace("*", "")[2:]
    elif info["asn_v4"].replace("*", "").startswith("AS"):
        asn_num_para_holder = info["asn_v4"].replace("*", "")[2:]

    holder_oficial = None
    if asn_num_para_holder:
        url_as = f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn_num_para_holder}"
        data_as = consultar_json_url(url_as)
        if data_as:
            holder_oficial = data_as.get("data", {}).get("holder")

    if holder_oficial and desc_sonda and holder_oficial.lower() not in desc_sonda.lower():
        info["owner"] = f"{holder_oficial} ({desc_sonda})"
    elif holder_oficial:
        info["owner"] = holder_oficial
    elif desc_sonda:
        info["owner"] = desc_sonda

    return info


def normalizar_camino_sufijo(row: pd.Series) -> str:
    """
    Nivel 2: Elimina el ASN de origen para comparar el camino troncal/IXP compartido.
    Si la ruta tiene exactamente 2 tokens ('AS_Origen -> AS_Destino'), distingue si hubo
    saltos ciegos ('[SALTOS_CIEGOS] -> AS_Destino') o peering real ('DIRECTO -> AS_Destino').
    """
    camino = row["camino_exacto"]
    tiene_ciegos = bool(row.get("tiene_saltos_ciegos", False))
    partes = [p.strip() for p in camino.split("->")]
    if not partes:
        return camino

    primer_token = partes[0]

    if primer_token.startswith("IXP:"):
        return " -> ".join(partes)

    if primer_token.startswith("AS"):
        if len(partes) == 2:
            if tiene_ciegos:
                return f"[SALTOS_CIEGOS] -> {partes[1]}"
            return f"DIRECTO -> {partes[1]}"
        elif len(partes) > 2:
            return " -> ".join(partes[1:])

    return camino


def normalizar_upstream_destino(row: pd.Series) -> str:
    """
    Nivel 3: Extrae el punto de entrada / upstream inmediato hacia el destino
    (los últimos 2 tokens: '... -> AS_Upstream -> AS_Destino').
    Si la ruta tiene 2 tokens, distingue '[SALTOS_CIEGOS] -> AS_Destino' de 'DIRECTO -> AS_Destino'.
    """
    camino = row["camino_exacto"]
    tiene_ciegos = bool(row.get("tiene_saltos_ciegos", False))
    partes = [p.strip() for p in camino.split("->")]
    if len(partes) == 2:
        if tiene_ciegos:
            return f"[SALTOS_CIEGOS] -> {partes[1]}"
        return f"DIRECTO -> {partes[1]}"
    elif len(partes) > 2:
        return " -> ".join(partes[-2:])
    return camino


def clasificar_rol_fallback(df: pd.DataFrame) -> pd.Series:
    """
    Respaldo por si se lee un CSV antiguo sin la columna 'rol_camino'.
    """
    ciclos_por_camino = df.groupby("camino")["ciclos"].sum().sort_values(ascending=False)
    camino_principal = ciclos_por_camino.index[0]
    ultimo_camino = df["camino"].iloc[-1]
    ultima_duracion = float(df["duracion_h"].iloc[-1])

    def _rol(row):
        if row["camino"] == camino_principal:
            return "PRINCIPAL"
        if row["camino"] == ultimo_camino and ultima_duracion >= 48.0:
            return "ALTERNA_ESTRUCTURAL"
        return "ALTERNA_TEMPORAL"

    return df.apply(_rol, axis=1)


def cargar_bloques_sondas(
    msm_id: int, probe_ids: list, usar_sin_consolidar: bool = False
) -> tuple[pd.DataFrame, list, str]:
    """
    Lee preferentemente bloques_longitud_consolidado_msm<msm_id>_probe<probe_id>.csv
    (con respaldo a bloques_longitud_msm<msm_id>_probe<probe_id>.csv).
    """
    frames = []
    metadatos_sondas = []
    targets_detectados = set()

    for pid in probe_ids:
        archivo_cons = f"bloques_longitud_consolidado_msm{msm_id}_probe{pid}.csv"
        archivo_base = f"bloques_longitud_msm{msm_id}_probe{pid}.csv"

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
            t_vals = df["target_ip"].dropna().astype(str).unique()
            for t in t_vals:
                if t and t != "DESCONOCIDA":
                    targets_detectados.add(t)
        else:
            df["target_ip"] = "DESCONOCIDA"

        if "tiene_saltos_ciegos" not in df.columns:
            df["tiene_saltos_ciegos"] = False

        if "rol_camino" not in df.columns:
            df["rol_camino"] = clasificar_rol_fallback(df)

        meta = obtener_metadatos_sonda(str(pid), df)
        metadatos_sondas.append(meta)

        df["probe_id"] = str(pid)
        df["dt_inicio"] = pd.to_datetime(df["inicio"])
        df["dt_fin"] = pd.to_datetime(df["fin"])
        df["camino_exacto"] = df["camino"].astype(str).str.strip()
        df["camino_sin_origen"] = df.apply(normalizar_camino_sufijo, axis=1)
        df["upstream_destino"] = df.apply(normalizar_upstream_destino, axis=1)
        frames.append(df)

    if not frames:
        raise FileNotFoundError("No se pudo cargar ningún archivo válido de bloques.")

    target_global = ", ".join(sorted(targets_detectados)) if targets_detectados else "DESCONOCIDA"
    return pd.concat(frames, ignore_index=True), metadatos_sondas, target_global


def imprimir_tabla_sondas_cli(metadatos_sondas: list, msm_id: int, target_global: str):
    """
    Muestra al inicio de la ejecución el target evaluado y el detalle completo
    de las sondas: Probe ID, ASN (Traza), ASN v4, ASN v6, País y Owner/Titular.
    """
    print("\n" + "=" * 122)
    print(f" DETALLE DE SONDAS EVALUADAS | MEASUREMENT ID: {msm_id} | TARGET IP: {target_global}")
    print("=" * 122)
    print(
        f" {'PROBE ID':<10} | {'ASN Traza':<11} | {'ASN v4':<10} | {'ASN v6':<11} | {'PAÍS':<5} | {'OWNER / TITULAR DEL AS'}"
    )
    print("-" * 122)
    for m in metadatos_sondas:
        print(
            f" {m['probe_id']:<10} | {m['asn_traza']:<11} | {m['asn_v4']:<10} | "
            f"{m['asn_v6']:<11} | {m['pais']:<5} | {m['owner']}"
        )
    print("=" * 122)
    print(" (* El asterisco indica ASN v6 inferido desde la traza cuando no está declarado en el perfil de la sonda)")


def resumir_roles_grupo(roles_sondas: list[str]) -> str:
    """
    Clasifica la naturaleza de la coincidencia según los roles de cada sonda participante:
      - COINCIDENCIA_PRINCIPAL: Todas las sondas coinciden usando su camino PRINCIPAL.
      - COINCIDENCIA_ALTERNA: Todas las sondas coinciden usando una ruta ALTERNA.
      - COINCIDENCIA_MIXTA: Al menos una sonda usa su PRINCIPAL y otra una ruta ALTERNA.
    """
    set_roles = set(roles_sondas)
    if set_roles == {"PRINCIPAL"}:
        return "COINCIDENCIA_PRINCIPAL"
    elif "PRINCIPAL" not in set_roles:
        return "COINCIDENCIA_ALTERNA"
    else:
        return "COINCIDENCIA_MIXTA"


def calcular_intersecciones_temporales(
    df_all: pd.DataFrame,
    col_camino: str,
    target_global: str,
    min_horas: float = 0.0,
    tolerancia_seg: int = 120,
) -> pd.DataFrame:
    """
    Construye una línea de tiempo atómica (sweep-line) con tolerancia de desfase de reloj
    entre sondas (default: 120s) para detectar exactamente qué sondas comparten el mismo
    camino en cada sub-ventana de tiempo continuo, preservando el rol de cada sonda.
    """
    tol_delta = pd.Timedelta(seconds=tolerancia_seg)

    puntos_brutos = sorted(set(df_all["dt_inicio"]).union(set(df_all["dt_fin"])))
    if len(puntos_brutos) < 2:
        return pd.DataFrame()

    puntos_tiempo = [puntos_brutos[0]]
    for pt in puntos_brutos[1:]:
        if (pt - puntos_tiempo[-1]) > tol_delta:
            puntos_tiempo.append(pt)
        else:
            puntos_tiempo[-1] = pt

    if len(puntos_tiempo) < 2:
        return pd.DataFrame()

    segmentos_atomicos = []

    for i in range(len(puntos_tiempo) - 1):
        t_ini = puntos_tiempo[i]
        t_fin = puntos_tiempo[i + 1]
        duracion_h = (t_fin - t_ini).total_seconds() / 3600.0

        if duracion_h <= 0:
            continue

        activos = df_all[
            (df_all["dt_inicio"] <= (t_ini + tol_delta))
            & (df_all["dt_fin"] >= (t_fin - tol_delta))
        ]
        if activos.empty:
            continue

        for camino, grupo in activos.groupby(col_camino):
            grupo_ord = grupo.copy()
            grupo_ord["pid_sort"] = grupo_ord["probe_id"].apply(lambda x: int(x) if str(x).isdigit() else 0)
            grupo_ord = grupo_ord.sort_values(by=["pid_sort", "probe_id"]).drop_duplicates(subset=["probe_id"])

            cant_sondas = len(grupo_ord)
            if cant_sondas < 2:
                continue

            sondas_ids_list = grupo_ord["probe_id"].tolist()
            roles_list = grupo_ord["rol_camino"].astype(str).tolist()
            detalle_roles = [f"{pid} ({rol})" for pid, rol in zip(sondas_ids_list, roles_list)]
            tipo_coincidencia = resumir_roles_grupo(roles_list)

            ciclos_sonda_acum = 0
            for _, row in grupo_ord.iterrows():
                dur_bloque = (row["dt_fin"] - row["dt_inicio"]).total_seconds()
                if dur_bloque > 0:
                    fraccion = min(1.0, (t_fin - t_ini).total_seconds() / dur_bloque)
                    ciclos_sonda_acum += round(row["ciclos"] * fraccion)
                else:
                    ciclos_sonda_acum += int(row["ciclos"])

            segmentos_atomicos.append(
                {
                    "target_ip": target_global,
                    "camino": camino,
                    "cantidad_sondas": cant_sondas,
                    "sondas_ids": ", ".join(sondas_ids_list),
                    "roles_por_sonda": ", ".join(detalle_roles),
                    "tipo_coincidencia": tipo_coincidencia,
                    "dt_inicio": t_ini,
                    "dt_fin": t_fin,
                    "duracion_h": duracion_h,
                    "ciclos_sonda_acum": ciclos_sonda_acum,
                }
            )

    if not segmentos_atomicos:
        return pd.DataFrame()

    df_seg = pd.DataFrame(segmentos_atomicos)
    df_seg = df_seg.sort_values(
        by=["camino", "sondas_ids", "roles_por_sonda", "dt_inicio"]
    ).reset_index(drop=True)

    fusionados = []
    actual = None

    for _, row in df_seg.iterrows():
        if actual is None:
            actual = row.to_dict()
        else:
            es_mismo_grupo = (
                row["camino"] == actual["camino"]
                and row["sondas_ids"] == actual["sondas_ids"]
                and row["roles_por_sonda"] == actual["roles_por_sonda"]
                and abs((row["dt_inicio"] - actual["dt_fin"]).total_seconds()) <= tolerancia_seg
            )
            if es_mismo_grupo:
                actual["dt_fin"] = row["dt_fin"]
                actual["duracion_h"] += row["duracion_h"]
                actual["ciclos_sonda_acum"] += row["ciclos_sonda_acum"]
            else:
                fusionados.append(actual)
                actual = row.to_dict()

    if actual is not None:
        fusionados.append(actual)

    df_res = pd.DataFrame(fusionados)
    df_res = df_res[df_res["duracion_h"] >= min_horas].copy()
    if df_res.empty:
        return pd.DataFrame()

    df_res["inicio"] = df_res["dt_inicio"].dt.strftime("%Y-%m-%d %H:%M:%S")
    df_res["fin"] = df_res["dt_fin"].dt.strftime("%Y-%m-%d %H:%M:%S")
    df_res["duracion_h"] = df_res["duracion_h"].round(2)

    df_res = df_res.sort_values(
        by=["cantidad_sondas", "duracion_h", "ciclos_sonda_acum"],
        ascending=[False, False, False],
    ).reset_index(drop=True)

    df_res.insert(0, "ranking", range(1, len(df_res) + 1))

    columnas_finales = [
        "ranking",
        "target_ip",
        "cantidad_sondas",
        "sondas_ids",
        "tipo_coincidencia",
        "roles_por_sonda",
        "inicio",
        "fin",
        "duracion_h",
        "ciclos_sonda_acum",
        "camino",
    ]
    return df_res[columnas_finales]


def imprimir_ranking_cli(
    df_ranking: pd.DataFrame, titulo: str, msm_id: int, target_global: str, total_sondas: int
):
    print("\n" + "=" * 122)
    print(f" {titulo} | MSM ID: {msm_id} | TARGET: {target_global} | SONDAS: {total_sondas}")
    print("=" * 122)

    if df_ranking.empty:
        print(" (No se encontraron coincidencias temporales de 2 o más sondas bajo este criterio)")
        print("=" * 122)
        return

    tiene_directo = df_ranking["camino"].str.contains("DIRECTO ->", regex=False).any()
    tiene_ciegos = df_ranking["camino"].str.contains("[SALTOS_CIEGOS]", regex=False).any()

    for _, r in df_ranking.iterrows():
        print(
            f" #{r['ranking']:<2} | Sondas ({r['cantidad_sondas']}/{total_sondas}): [{r['sondas_ids']}] "
            f"=> [{r['tipo_coincidencia']}]"
        )
        print(f"      Roles   : {r['roles_por_sonda']}")
        print(
            f"      Ventana : {r['inicio']} -> {r['fin']} "
            f"({r['duracion_h']:>7.2f} h | ~{r['ciclos_sonda_acum']:>5} ciclos-sonda)"
        )
        print(f"      Camino  : {r['camino']}")
        print("-" * 122)

    if tiene_directo:
        print(" * Nota [DIRECTO]: Peering BGP directo comprobado entre AS de origen y destino (sin ASNs intermedios ni saltos '*').")
    if tiene_ciegos:
        print(" * Nota [SALTOS_CIEGOS]: Existen saltos intermedios sin respuesta ICMP ('*'); el upstream inmediato no es visible.")

def generar_reporte_hallazgos_txt(
    df_exacto: pd.DataFrame,
    df_troncal: pd.DataFrame,
    df_upstream: pd.DataFrame,
    metadatos_sondas: list,
    msm_id: int,
    target_global: str,
    total_sondas: int,
    tolerancia_seg: int,
    min_horas: float,
) -> str:
    """
    Genera un archivo de texto (.txt) con la interpretación automatizada de los
    hallazgos principales en los Niveles 1, 2 y 3.
    """
    ruta_txt = f"hallazgos_msm{msm_id}.txt"
    todas_sondas = sorted(
        {m["probe_id"] for m in metadatos_sondas},
        key=lambda x: int(x) if str(x).isdigit() else 0,
    )
    asns_origen_unicos = {m["asn_traza"] for m in metadatos_sondas if m["asn_traza"] != "-"}

    lineas = [
        "=" * 95,
        f"INFORME DE HALLAZGOS PRINCIPALES | MEASUREMENT ID: {msm_id}",
        "=" * 95,
        f"Target evaluado       : {target_global}",
        f"Sondas analizadas     : {total_sondas} ({', '.join(todas_sondas)})",
        f"ASNs de origen únicos : {len(asns_origen_unicos)}",
        f"Tolerancia alineación : {tolerancia_seg} s",
        f"Ventana mínima        : {min_horas:.2f} h",
        "",
        "Resumen de sondas:",
    ]
    for m in metadatos_sondas:
        lineas.append(
            f"  - Probe {m['probe_id']} | {m['asn_traza']} ({m['pais']}) | {m['owner']}"
        )

    niveles = [
        (
            "NIVEL 1 - CAMINO EXACTO (AS-PATH COMPLETO)",
            df_exacto,
            (
                "No se detectaron coincidencias exactas. Esto es esperable cuando todas las "
                "sondas pertenecen a ASNs de origen distintos."
                if len(asns_origen_unicos) == total_sondas and total_sondas > 1
                else "No se detectaron coincidencias temporales exactas bajo el umbral configurado."
            ),
        ),
        (
            "NIVEL 2 - CAMINO TRONCAL / IXP (SIN ASN DE ORIGEN)",
            df_troncal,
            "No se detectaron caminos troncales ni IXPs compartidos entre 2 o más sondas.",
        ),
        (
            "NIVEL 3 - UPSTREAM / ENTRADA AL DESTINO (ÚLTIMOS 2 ASNs)",
            df_upstream,
            "No se detectaron upstreams compartidos de entrada al destino.",
        ),
    ]

    hubo_directo = False
    hubo_ciegos = False

    for titulo, df_n, msg_vacio in niveles:
        lineas.extend(["", "=" * 95, titulo, "-" * 95])

        if df_n.empty:
            lineas.append(f"  * {msg_vacio}")
            continue

        if df_n["camino"].str.contains("DIRECTO ->", regex=False).any():
            hubo_directo = True
        if df_n["camino"].str.contains("[SALTOS_CIEGOS]", regex=False).any():
            hubo_ciegos = True

        max_sondas = int(df_n["cantidad_sondas"].max())
        top_cobertura = df_n[df_n["cantidad_sondas"] == max_sondas].iloc[0]
        sondas_top = {s.strip() for s in str(top_cobertura["sondas_ids"]).split(",")}
        sondas_fuera = [p for p in todas_sondas if p not in sondas_top]

        lineas.append(
            f"  * Ventanas compartidas detectadas : {len(df_n)} "
            f"(máxima cobertura: {max_sondas}/{total_sondas} sondas)"
        )
        lineas.append(
            f"  * Coincidencia principal (#{int(top_cobertura['ranking'])})    : "
            f"[{top_cobertura['sondas_ids']}] => {top_cobertura['tipo_coincidencia']}"
        )
        lineas.append(f"    Camino  : {top_cobertura['camino']}")
        lineas.append(
            f"    Ventana : {top_cobertura['inicio']} -> {top_cobertura['fin']} "
            f"({top_cobertura['duracion_h']:.2f} h)"
        )
        if sondas_fuera:
            lineas.append(
                f"    Sondas fuera de esta cobertura: {', '.join(sondas_fuera)}"
            )

        lineas.append("  * Resumen por camino y tipo de coincidencia:")
        resumen = (
            df_n.groupby(["tipo_coincidencia", "camino"], as_index=False)
            .agg(
                ventanas=("ranking", "count"),
                horas_totales=("duracion_h", "sum"),
                max_sondas=("cantidad_sondas", "max"),
            )
            .sort_values(by=["horas_totales", "max_sondas"], ascending=[False, False])
        )
        for _, r in resumen.iterrows():
            lineas.append(
                f"    - [{r['tipo_coincidencia']}] {r['camino']} | "
                f"{int(r['ventanas'])} ventana(s) | {r['horas_totales']:.2f} h acum. | "
                f"hasta {int(r['max_sondas'])}/{total_sondas} sondas"
            )

        df_alt = df_n[df_n["tipo_coincidencia"] == "COINCIDENCIA_ALTERNA"]
        if not df_alt.empty:
            lineas.append("  * Eventos alternos destacados (hasta 5 más largos):")
            for _, alt in df_alt.sort_values("duracion_h", ascending=False).head(5).iterrows():
                etiqueta_est = " [ESTRUCTURAL]" if "ALTERNA_ESTRUCTURAL" in str(alt["roles_por_sonda"]) else ""
                lineas.append(
                    f"    - {alt['inicio']} -> {alt['fin']} ({alt['duracion_h']:.2f} h) | "
                    f"{int(alt['cantidad_sondas'])}/{total_sondas} sondas [{alt['sondas_ids']}]"
                    f"{etiqueta_est} => {alt['camino']}"
                )

    if hubo_directo or hubo_ciegos:
        lineas.extend(["", "-" * 95, "NOTAS TÉCNICAS:"])
        if hubo_directo:
            lineas.append(
                "  * [DIRECTO]: Peering BGP directo comprobado entre AS de origen y destino "
                "(sin ASNs intermedios ni saltos '*')."
            )
        if hubo_ciegos:
            lineas.append(
                "  * [SALTOS_CIEGOS]: Existen saltos intermedios sin respuesta ICMP ('*'); "
                "el upstream inmediato podría no ser visible."
            )

    lineas.append("=" * 95)

    with open(ruta_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(lineas) + "\n")

    return ruta_txt

def main():
    parser = argparse.ArgumentParser(
        description="Compara ventanas de tiempo y caminos compartidos entre sondas RIPE Atlas."
    )
    parser.add_argument(
        "-m", "--measurement", type=int, required=True, help="Measurement ID (ej. 216630138)"
    )
    parser.add_argument(
        "-p", "--probes", nargs="+", required=True, help="Lista de Probe IDs separados por espacio"
    )
    parser.add_argument(
        "--min-horas",
        type=float,
        default=0.5,
        help="Duración mínima en horas de la ventana compartida para incluirla (default: 0.5h)",
    )
    parser.add_argument(
        "--tolerancia-seg",
        type=int,
        default=120,
        help="Tolerancia en segundos para alinear ciclos asíncronos entre sondas (default: 120s)",
    )

    parser.add_argument(
        "--usar-sin-consolidar",
        action="store_true",
        help="Forzar lectura de bloques_longitud_*.csv en lugar de bloques_longitud_consolidado_*.csv",
    )
    
    args = parser.parse_args()
    msm_id = args.measurement
    probe_ids = args.probes

    df_all, metadatos_sondas, target_global = cargar_bloques_sondas(
        msm_id, probe_ids, args.usar_sin_consolidar
    )
    sondas_cargadas = df_all["probe_id"].nunique()

    imprimir_tabla_sondas_cli(metadatos_sondas, msm_id, target_global)

    # 1. Nivel 1: Comparativa por AS-IXP Path Completo (incluyendo ASN de origen)
    df_exacto = calcular_intersecciones_temporales(
        df_all, "camino_exacto", target_global, args.min_horas, args.tolerancia_seg
    )
    csv_exacto = f"comparativa_exacta_msm{msm_id}.csv"
    df_exacto.to_csv(csv_exacto, index=False, encoding="utf-8")
    imprimir_ranking_cli(
        df_exacto,
        "NIVEL 1 - RANKING DE COINCIDENCIAS EXACTAS (AS PATH COMPLETO)",
        msm_id,
        target_global,
        sondas_cargadas,
    )
    print(f" [OK] CSV Exacto exportado en: {csv_exacto}")

    # 2. Nivel 2: Comparativa por Camino Troncal / IXP (excluyendo el primer ASN de origen)
    df_troncal = calcular_intersecciones_temporales(
        df_all, "camino_sin_origen", target_global, args.min_horas, args.tolerancia_seg
    )
    csv_troncal = f"comparativa_troncal_msm{msm_id}.csv"
    df_troncal.to_csv(csv_troncal, index=False, encoding="utf-8")
    imprimir_ranking_cli(
        df_troncal,
        "NIVEL 2 - RANKING DE COINCIDENCIAS TRONCALES / IXP (SIN ASN DE ORIGEN)",
        msm_id,
        target_global,
        sondas_cargadas,
    )
    print(f" [OK] CSV Troncal exportado en: {csv_troncal}")

    # 3. Nivel 3: Comparativa por Upstream / Punto de Entrada al Destino (últimos 2 ASNs)
    df_upstream = calcular_intersecciones_temporales(
        df_all, "upstream_destino", target_global, args.min_horas, args.tolerancia_seg
    )
    csv_upstream = f"comparativa_upstream_msm{msm_id}.csv"
    df_upstream.to_csv(csv_upstream, index=False, encoding="utf-8")
    imprimir_ranking_cli(
        df_upstream,
        "NIVEL 3 - RANKING POR UPSTREAM / ENTRADA AL DESTINO (ÚLTIMOS 2 ASNs)",
        msm_id,
        target_global,
        sondas_cargadas,
    )
    print(f" [OK] CSV Upstream exportado en: {csv_upstream}\n")
    ruta_hallazgos = generar_reporte_hallazgos_txt(
        df_exacto,
        df_troncal,
        df_upstream,
        metadatos_sondas,
        msm_id,
        target_global,
        sondas_cargadas,
        args.tolerancia_seg,
        args.min_horas,
    )
    print(f" [OK] Reporte de hallazgos TXT exportado en: {ruta_hallazgos}\n")

if __name__ == "__main__":
    main()
