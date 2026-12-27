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

def generar_visor_html(
    df_all: pd.DataFrame,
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
    Genera un visor HTML interactivo y autocontenido (sin panel RTT) con:
    - Panel superior: target, ASNs de origen, tolerancia y ventana global.
    - Resumen de sondas evaluadas.
    - Panel principal: línea de tiempo (inicio/fin + puntos de cambio) y grafo
      interactivo de caminos mostrando siempre los ASNs de origen.
    - Panel derecho: pestañas para Nivel 1, Nivel 2 y Nivel 3.
    """
    ruta_html = f"visor_hallazgos_msm{msm_id}.html"

    def _a_ms(ts) -> int:
        t = pd.Timestamp(ts)
        if t.tzinfo is None:
            t = t.tz_localize("UTC")
        else:
            t = t.tz_convert("UTC")
        return int(t.timestamp() * 1000)

    ventana_ini = "-"
    ventana_fin = "-"
    ventana_ini_ms = 0
    ventana_fin_ms = 0
    if not df_all.empty:
        dt_min = df_all["dt_inicio"].min()
        dt_max = df_all["dt_fin"].max()
        ventana_ini = dt_min.strftime("%Y-%m-%d %H:%M:%S")
        ventana_fin = dt_max.strftime("%Y-%m-%d %H:%M:%S")
        ventana_ini_ms = _a_ms(dt_min)
        ventana_fin_ms = _a_ms(dt_max)

    asns_origen = sorted({m["asn_traza"] for m in metadatos_sondas if m["asn_traza"] != "-"})

    def df_a_lista(df_n: pd.DataFrame) -> list:
        if df_n is None or df_n.empty:
            return []
        cols = [
            "ranking",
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
        sub = df_n[[c for c in cols if c in df_n.columns]].copy()
        if "inicio" in sub.columns:
            sub["inicio_ms"] = sub["inicio"].map(_a_ms)
        if "fin" in sub.columns:
            sub["fin_ms"] = sub["fin"].map(_a_ms)
        return sub.to_dict(orient="records")
    payload = {
        "meta": {
            "msm_id": str(msm_id),
            "target": target_global,
            "total_sondas": int(total_sondas),
            "asns_origen": asns_origen,
            "tolerancia_seg": int(tolerancia_seg),
            "min_horas": float(min_horas),
            "ventana_ini": ventana_ini,
            "ventana_fin": ventana_fin,
            "ventana_ini_ms": ventana_ini_ms,
            "ventana_fin_ms": ventana_fin_ms,
        },
        "sondas": metadatos_sondas,
        "niveles": {
            "n1": df_a_lista(df_exacto),
            "n2": df_a_lista(df_troncal),
            "n3": df_a_lista(df_upstream),
        },
    }

    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")

    html = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Visor de hallazgos · MSM {msm_id}</title>
<style>
:root{{
  --bg:#f4f6f9;--panel:#ffffff;--ink:#1b2430;--mut:#667386;--line:#d8dee7;--accent:#2563eb;
  --src:#2563eb;--tgt:#16a34a;--ixp:#7c3aed;--alt:#f59e0b;--fail:#dc2626;--node:#64748b;--edge:#9aa5b4;
  --chip:#eef2f7;--hover:#e8eef8;--tlbg:#f8fafc;
}}
@media (prefers-color-scheme:dark){{
  :root{{
    --bg:#11151b;--panel:#1a2029;--ink:#e6ebf2;--mut:#93a0b3;--line:#2c3542;--accent:#6ea0ff;
    --src:#6ea0ff;--tgt:#34d399;--ixp:#a78bfa;--alt:#fbbf24;--fail:#f87171;--node:#8896aa;--edge:#5b6778;
    --chip:#232c38;--hover:#222c3a;--tlbg:#151b23;
  }}
}}
*{{box-sizing:border-box}}
html,body{{margin:0;background:var(--bg);color:var(--ink);font:13px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
header{{padding:10px 16px;display:flex;flex-wrap:wrap;gap:8px 14px;align-items:baseline;border-bottom:1px solid var(--line);background:var(--panel)}}
header h1{{font-size:16px;margin:0;font-weight:650}}
.chip{{background:var(--chip);border-radius:999px;padding:2px 10px;color:var(--mut);font-size:12px}}
.chip b{{color:var(--ink);font-weight:600}}
.wrap{{padding:12px 16px;display:flex;flex-direction:column;gap:12px}}
main{{display:grid;gap:12px;grid-template-columns:minmax(0,1fr) 410px;align-items:start}}
@media (max-width:1050px){{main{{grid-template-columns:minmax(0,1fr)}}}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}}
.card-hd{{padding:8px 12px;border-bottom:1px solid var(--line);font-weight:600;display:flex;justify-content:space-between;align-items:center;gap:8px}}
.card-hd .mut{{font-weight:400;font-size:12px}}
.probes-wrap{{max-height:190px;overflow:auto}}
.toolbar{{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;padding:8px 10px;border-bottom:1px solid var(--line)}}
.grp{{display:flex;align-items:center;gap:5px}}
.grp>label{{color:var(--mut);font-size:12px}}
.seg{{display:inline-flex;border:1px solid var(--line);border-radius:7px;overflow:hidden}}
.seg button{{border:0;background:transparent;color:var(--ink);padding:4px 9px;cursor:pointer;font:inherit}}
.seg button+button{{border-left:1px solid var(--line)}}
.seg button.on{{background:var(--accent);color:#fff}}
button.b{{font:inherit;color:var(--ink);background:var(--panel);border:1px solid var(--line);border-radius:7px;padding:4px 9px;cursor:pointer}}
button.b:hover,.seg button:hover:not(.on){{background:var(--hover)}}
.count{{margin-left:auto;color:var(--mut);font-size:12px}}
#tlwrap{{padding:8px 12px;border-bottom:1px solid var(--line);background:var(--tlbg)}}
.tl-head{{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;font-size:12px;flex-wrap:wrap}}
.tl-head b{{font-weight:600}}
.tl-sel{{color:var(--alt);font-weight:600}}
#tlSvg{{width:100%;height:78px;display:block}}
#stage{{position:relative;height:490px;overflow:hidden;background:var(--panel)}}
#svg{{width:100%;height:100%;display:block;cursor:grab;user-select:none}}
#svg.pan{{cursor:grabbing}}
.zoombtns{{position:absolute;right:10px;top:10px;display:flex;flex-direction:column;gap:4px}}
.hint{{position:absolute;left:10px;bottom:8px;color:var(--mut);font-size:11px}}
.legend{{display:flex;flex-wrap:wrap;gap:4px 14px;color:var(--mut);font-size:12px;padding:7px 10px;border-top:1px solid var(--line)}}
.legend i{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:-1px}}
.tabs{{display:flex;border-bottom:1px solid var(--line)}}
.tabs button{{flex:1;border:0;background:transparent;color:var(--mut);padding:9px 4px;cursor:pointer;font:inherit;border-bottom:2px solid transparent}}
.tabs button.on{{color:var(--ink);border-bottom-color:var(--accent);font-weight:600}}
.pane{{padding:10px;max-height:625px;overflow:auto}}
table{{border-collapse:collapse;width:100%;font-size:12px}}
th,td{{text-align:left;padding:5px 7px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--mut);font-weight:500;position:sticky;top:0;background:var(--panel)}}
.row-item{{border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:8px;cursor:pointer;transition:background .12s,border-color .12s}}
.row-item:hover{{background:var(--hover)}}
.row-item.on{{border-color:var(--alt);background:var(--hover)}}
.row-top{{display:flex;justify-content:space-between;gap:8px;align-items:center;margin-bottom:3px}}
.badge{{font-size:11px;padding:1px 7px;border-radius:999px;font-weight:600;background:var(--chip);color:var(--ink)}}
.badge.princ{{color:var(--tgt)}}
.badge.alt{{color:var(--alt)}}
.badge.mix{{color:var(--ixp)}}
.path-txt{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;word-break:break-word;margin:4px 0}}
.mut{{color:var(--mut)}}
.empty{{color:var(--mut);padding:14px 4px;text-align:center}}
.tip{{position:fixed;z-index:20;max-width:320px;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:8px;box-shadow:0 4px 18px rgba(0,0,0,.22);padding:8px 10px;font-size:12px;pointer-events:none}}
.tip.pin{{pointer-events:auto}}
.tip h4{{margin:0 0 4px;font-size:13px}}
.tip .x{{float:right;cursor:pointer;color:var(--mut);margin-left:8px}}
</style>
</head>
<body>
<header>
  <h1>Visor de hallazgos · MSM <span id="hM"></span></h1>
  <span class="chip">Target <b id="hT"></b></span>
  <span class="chip">ASNs origen <b id="hA"></b></span>
  <span class="chip">Tolerancia <b id="hTol"></b></span>
  <span class="chip">Ventana <b id="hW"></b></span>
</header>

<div class="wrap">
  <section class="card">
    <div class="card-hd">
      <span>Resumen de sondas evaluadas</span>
      <span class="mut" id="sCount"></span>
    </div>
    <div class="probes-wrap">
      <table>
        <thead>
          <tr><th>Probe ID</th><th>ASN Traza</th><th>ASN v4</th><th>ASN v6</th><th>País</th><th>Owner / Titular</th></tr>
        </thead>
        <tbody id="sBody"></tbody>
      </table>
    </div>
  </section>

  <main>
    <section class="card">
      <div class="toolbar">
        <div class="grp"><label>Nivel</label>
          <span class="seg" id="sgLvl">
            <button data-l="n1">Nivel 1</button>
            <button data-l="n2" class="on">Nivel 2</button>
            <button data-l="n3">Nivel 3</button>
          </span>
        </div>
        <div class="grp"><label>Disposición</label>
          <span class="seg" id="sgLay">
            <button data-v="h" class="on">Horizontal</button>
            <button data-v="v">Vertical</button>
          </span>
        </div>
        <button class="b" id="bClearSel" style="display:none">Quitar resaltado</button>
        <span class="count" id="gCount"></span>
      </div>

      <div id="tlwrap">
        <div class="tl-head">
          <span><b>Mediciones:</b> <span id="tlRange"></span></span>
          <span class="tl-sel" id="tlSel"></span>
        </div>
        <svg id="tlSvg" viewBox="0 0 900 78" preserveAspectRatio="none"></svg>
      </div>

      <div id="stage">
        <svg id="svg" xmlns="http://www.w3.org/2000/svg"><g id="vp"></g></svg>
        <div class="zoombtns">
          <button class="b" id="zIn" title="Acercar">+</button>
          <button class="b" id="zOut" title="Alejar">−</button>
          <button class="b" id="zFit" title="Ajustar">⤢</button>
        </div>
        <div class="hint">Arrastrar: mover · Rueda: zoom · Hover: detalle · Clic en nodo: fijar cuadro</div>
      </div>

      <div class="legend">
        <span><i style="background:var(--src)"></i>ASN Origen</span>
        <span><i style="background:var(--ixp)"></i>IXP</span>
        <span><i style="background:var(--node)"></i>Tránsito</span>
        <span><i style="background:var(--tgt)"></i>Destino</span>
        <span><i style="background:var(--fail)"></i>Saltos ciegos (*)</span>
        <span><i style="background:var(--alt)"></i>Selección / Punto de cambio</span>
      </div>
    </section>

    <aside class="card">
      <div class="tabs" id="tabs">
        <button data-l="n1">Nivel 1</button>
        <button data-l="n2" class="on">Nivel 2</button>
        <button data-l="n3">Nivel 3</button>
      </div>
      <div class="pane" id="pane"></div>
    </aside>
  </main>
</div>

<script>
(function(){{
  "use strict";
  const D = {data_json};
  const S = {{ lvl: "n2", lay: "h", selIdx: null, tx: 0, ty: 0, sc: 1 }};
  const svg = document.getElementById("svg");
  const vp = document.getElementById("vp");
  const tlSvg = document.getElementById("tlSvg");
  const pane = document.getElementById("pane");
  let tipEl = null, tipPinned = false;

  const probeToAsn = new Map();
  D.sondas.forEach(m => probeToAsn.set(String(m.probe_id), m.asn_traza || "-"));

  // Header
  document.getElementById("hM").textContent = D.meta.msm_id;
  document.getElementById("hT").textContent = D.meta.target;
  document.getElementById("hA").textContent = D.meta.asns_origen.length
    ? `${{D.meta.asns_origen.length}} (${{D.meta.asns_origen.join(", ")}})`
    : "0";
  document.getElementById("hTol").textContent = `${{D.meta.tolerancia_seg}} s`;
  document.getElementById("hW").textContent = `${{D.meta.ventana_ini}} → ${{D.meta.ventana_fin}}`;
  document.getElementById("tlRange").textContent = `${{D.meta.ventana_ini}} → ${{D.meta.ventana_fin}}`;

  // Tabla de sondas
  document.getElementById("sCount").textContent = `${{D.sondas.length}} sondas`;
  document.getElementById("sBody").innerHTML = D.sondas.map(m =>
    `<tr><td><b>${{esc(m.probe_id)}}</b></td><td>${{esc(m.asn_traza)}}</td><td>${{esc(m.asn_v4)}}</td><td>${{esc(m.asn_v6)}}</td><td>${{esc(m.pais)}}</td><td>${{esc(m.owner)}}</td></tr>`
  ).join("");

  function esc(s){{
    return String(s ?? "").replace(/[&<>"]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c]));
  }}

  function badgeCls(t){{
    if (t === "COINCIDENCIA_PRINCIPAL") return "badge princ";
    if (t === "COINCIDENCIA_ALTERNA") return "badge alt";
    return "badge mix";
  }}

  function tipoColor(t){{
    if (t === "COINCIDENCIA_PRINCIPAL") return "var(--tgt)";
    if (t === "COINCIDENCIA_ALTERNA") return "var(--alt)";
    return "var(--ixp)";
  }}

  function syncButtons(){{
    document.querySelectorAll("#sgLvl button").forEach(b => b.classList.toggle("on", b.dataset.l === S.lvl));
    document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.l === S.lvl));
    document.querySelectorAll("#sgLay button").forEach(b => b.classList.toggle("on", b.dataset.v === S.lay));
    document.getElementById("bClearSel").style.display = S.selIdx === null ? "none" : "inline-block";
  }}

  function setLevel(l){{
    S.lvl = l;
    S.selIdx = null;
    hideTip();
    syncButtons();
    renderPane();
    renderTimeline();
    renderGraph();
  }}

  function fmtDateShort(ms){{
    const d = new Date(ms);
    const pad = n => String(n).padStart(2, "0");
    return `${{d.getUTCFullYear()}}-${{pad(d.getUTCMonth()+1)}}-${{pad(d.getUTCDate())}} ${{pad(d.getUTCHours())}}:${{pad(d.getUTCMinutes())}}`;
  }}

  function renderTimeline(){{
    const rows = D.niveles[S.lvl] || [];
    const t0 = D.meta.ventana_ini_ms;
    const t1 = D.meta.ventana_fin_ms;
    const span = Math.max(1, t1 - t0);
    const W = 900, L = 12, R = 888, barY = 18, barH = 26;
    const toX = ms => L + ((ms - t0) / span) * (R - L);

    const out = [];
    // Fondo de la barra
    out.push(`<rect x="${{L}}" y="${{barY}}" width="${{R - L}}" height="${{barH}}" rx="4" fill="var(--chip)" stroke="var(--line)" stroke-width="1"/>`);

    // Segmentos por ventana del nivel seleccionado
    const changePts = new Set();
    rows.forEach((r, i) => {{
      const sMs = Number(r.inicio_ms) || t0;
      const eMs = Number(r.fin_ms) || sMs;
      const x1 = toX(Math.max(t0, Math.min(t1, sMs)));
      const x2 = toX(Math.max(t0, Math.min(t1, eMs)));
      const w = Math.max(2.5, x2 - x1);
      const isSel = S.selIdx === i;
      const dim = S.selIdx !== null && !isSel;
      const col = isSel ? "var(--alt)" : tipoColor(r.tipo_coincidencia);
      out.push(`<rect class="tl-seg" data-i="${{i}}" x="${{x1.toFixed(1)}}" y="${{barY}}" width="${{w.toFixed(1)}}" height="${{barH}}" rx="2" fill="${{col}}" fill-opacity="${{dim ? 0.22 : (isSel ? 0.95 : 0.72)}}" stroke="${{isSel ? "var(--ink)" : "none"}}" stroke-width="${{isSel ? 1.5 : 0}}" style="cursor:pointer"><title>#${{r.ranking}} ${{esc(r.inicio)}} → ${{esc(r.fin)}} (${{Number(r.duracion_h).toFixed(2)}} h) | ${{esc(r.camino)}}</title></rect>`);
      changePts.add(sMs);
      changePts.add(eMs);
    }});

    // Puntos de cambio (líneas verticales)
    changePts.forEach(ms => {{
      const x = toX(Math.max(t0, Math.min(t1, ms)));
      out.push(`<line x1="${{x.toFixed(1)}}" y1="${{barY - 4}}" x2="${{x.toFixed(1)}}" y2="${{barY + barH + 4}}" stroke="var(--alt)" stroke-width="1" stroke-dasharray="2,2" opacity="0.75"/>`);
    }});

    // Resaltado fuerte del rango seleccionado
    const tlSel = document.getElementById("tlSel");
    if (S.selIdx !== null && rows[S.selIdx]){{
      const r = rows[S.selIdx];
      const x1 = toX(Math.max(t0, Math.min(t1, Number(r.inicio_ms) || t0)));
      const x2 = toX(Math.max(t0, Math.min(t1, Number(r.fin_ms) || t0)));
      out.push(`<line x1="${{x1.toFixed(1)}}" y1="${{barY - 6}}" x2="${{x1.toFixed(1)}}" y2="${{barY + barH + 6}}" stroke="var(--alt)" stroke-width="2.2"/>`);
      out.push(`<line x1="${{x2.toFixed(1)}}" y1="${{barY - 6}}" x2="${{x2.toFixed(1)}}" y2="${{barY + barH + 6}}" stroke="var(--alt)" stroke-width="2.2"/>`);
      tlSel.textContent = `Rango #${{r.ranking}}: ${{r.inicio}} → ${{r.fin}} (${{Number(r.duracion_h).toFixed(2)}} h)`;
    }} else {{
      tlSel.textContent = rows.length ? `${{changePts.size}} marcas de cambio en ${{S.lvl.toUpperCase()}}` : "Sin cambios en este nivel";
    }}

    // Eje con etiquetas inicio, medio y fin
    const midMs = t0 + span / 2;
    out.push(`<text x="${{L}}" y="68" fill="var(--mut)" font-size="11" text-anchor="start">${{esc(D.meta.ventana_ini)}}</text>`);
    if (span > 0){{
      out.push(`<text x="${{W / 2}}" y="68" fill="var(--mut)" font-size="11" text-anchor="middle">${{fmtDateShort(midMs)}}</text>`);
    }}
    out.push(`<text x="${{R}}" y="68" fill="var(--mut)" font-size="11" text-anchor="end">${{esc(D.meta.ventana_fin)}}</text>`);

    tlSvg.innerHTML = out.join("");
    tlSvg.querySelectorAll(".tl-seg").forEach(el => {{
      el.addEventListener("click", () => {{
        const idx = Number(el.dataset.i);
        S.selIdx = (S.selIdx === idx) ? null : idx;
        syncButtons();
        renderPane();
        renderTimeline();
        renderGraph();
      }});
    }});
  }}

  function renderPane(){{
    const rows = D.niveles[S.lvl] || [];
    if (!rows.length){{
      pane.innerHTML = `<div class="empty">No se encontraron coincidencias temporales de 2 o más sondas en este nivel.</div>`;
      return;
    }}
    pane.innerHTML = rows.map((r, i) => `
      <div class="row-item ${{S.selIdx === i ? "on" : ""}}" data-i="${{i}}">
        <div class="row-top">
          <b>#${{r.ranking}} · ${{r.cantidad_sondas}}/${{D.meta.total_sondas}} sondas</b>
          <span class="${{badgeCls(r.tipo_coincidencia)}}">${{esc(r.tipo_coincidencia.replace("COINCIDENCIA_",""))}}</span>
        </div>
        <div class="mut">Sondas: ${{esc(r.sondas_ids)}}</div>
        <div class="path-txt">${{esc(r.camino)}}</div>
        <div class="mut">${{esc(r.inicio)}} → ${{esc(r.fin)}} · <b>${{Number(r.duracion_h).toFixed(2)}} h</b></div>
      </div>
    `).join("");

    pane.querySelectorAll(".row-item").forEach(el => {{
      el.addEventListener("click", () => {{
        const idx = Number(el.dataset.i);
        S.selIdx = (S.selIdx === idx) ? null : idx;
        syncButtons();
        renderPane();
        renderTimeline();
        renderGraph();
      }});
    }});
  }}

  function buildGraph(rows){{
    const nodes = new Map();
    const edges = new Map();
    const selRow = S.selIdx !== null ? rows[S.selIdx] : null;
    const selNodes = new Set();
    const selEdges = new Set();

    function getOriginAsns(row){{
      const ids = String(row.sondas_ids || "").split(",").map(s => s.trim()).filter(Boolean);
      const asns = new Map();
      ids.forEach(pid => {{
        const asn = probeToAsn.get(pid);
        if (asn && asn !== "-"){{
          if (!asns.has(asn)) asns.set(asn, []);
          asns.get(asn).push(pid);
        }}
      }});
      return asns;
    }}

    function ensureNode(id, role){{
      if (!nodes.has(id)){{
        nodes.set(id, {{
          id, role, posSum: 0, count: 0, hours: 0, maxSondas: 0, paths: 0, probes: new Set()
        }});
      }}
      return nodes.get(id);
    }}

    function addEdge(from, to, w, nS){{
      const key = from + "||" + to;
      if (!edges.has(key)){{
        edges.set(key, {{ from, to, hours: 0, maxSondas: 0, count: 0 }});
      }}
      const ed = edges.get(key);
      ed.hours += w; ed.count += 1; ed.maxSondas = Math.max(ed.maxSondas, nS);
      return key;
    }}

    rows.forEach(r => {{
      const baseToks = String(r.camino || "").split("->").map(s => s.trim()).filter(Boolean);
      if (!baseToks.length) return;
      const w = Number(r.duracion_h) || 1;
      const nS = Number(r.cantidad_sondas) || 1;
      const isSelRow = selRow === r;
      const probeIds = String(r.sondas_ids || "").split(",").map(s => s.trim()).filter(Boolean);

      const offset = (S.lvl !== "n1") ? 1 : 0;

      // En Nivel 2 y 3 anteponer los ASNs de origen reales de cada sonda participante
      if (S.lvl !== "n1"){{
        const origins = getOriginAsns(r);
        origins.forEach((pids, asn) => {{
          const nd = ensureNode(asn, "src");
          nd.posSum += 0; nd.count += 1; nd.hours += w; nd.paths += 1;
          nd.maxSondas = Math.max(nd.maxSondas, nS);
          pids.forEach(pid => nd.probes.add(pid));
          const ek = addEdge(asn, baseToks[0], w, nS);
          if (isSelRow){{ selNodes.add(asn); selEdges.add(ek); }}
        }});
      }}

      baseToks.forEach((t, idx) => {{
        const role = (idx === 0 && S.lvl === "n1")
          ? "src"
          : (idx === baseToks.length - 1
              ? "tgt"
              : (t.startsWith("IXP:") ? "ixp" : (t.includes("SALTOS_CIEGOS") ? "fail" : "mid")));
        const nd = ensureNode(t, role);
        nd.posSum += (idx + offset); nd.count += 1; nd.hours += w; nd.paths += 1;
        nd.maxSondas = Math.max(nd.maxSondas, nS);
        if (idx === 0 && S.lvl === "n1") probeIds.forEach(pid => nd.probes.add(pid));
        if (isSelRow) selNodes.add(t);
      }});

      for (let i = 0; i < baseToks.length - 1; i++){{
        const ek = addEdge(baseToks[i], baseToks[i+1], w, nS);
        if (isSelRow) selEdges.add(ek);
      }}
    }});

    return {{ nodes: [...nodes.values()], edges: [...edges.values()], selNodes, selEdges }};
  }}

  function nodeColor(nd){{
    if (nd.role === "src") return "var(--src)";
    if (nd.role === "tgt") return "var(--tgt)";
    if (nd.role === "ixp") return "var(--ixp)";
    if (nd.role === "fail") return "var(--fail)";
    return "var(--node)";
  }}

  function renderGraph(){{
    const rows = D.niveles[S.lvl] || [];
    const {{ nodes, edges, selNodes, selEdges }} = buildGraph(rows);
    document.getElementById("gCount").textContent = `${{rows.length}} ventana(s) · ${{nodes.length}} nodos · ${{edges.length}} enlaces`;

    if (!nodes.length){{
      vp.innerHTML = `<text x="50%" y="50%" text-anchor="middle" fill="var(--mut)" font-size="14">Sin caminos compartidos para graficar en este nivel</text>`;
      return;
    }}

    const cols = new Map();
    nodes.forEach(n => {{
      const layer = Math.round(n.posSum / n.count);
      n.layer = layer;
      if (!cols.has(layer)) cols.set(layer, []);
      cols.get(layer).push(n);
    }});
    const layerKeys = [...cols.keys()].sort((a,b) => a - b);
    const maxHours = Math.max(1, ...nodes.map(n => n.hours));
    const maxEdgeH = Math.max(1, ...edges.map(e => e.hours));

    const pad = 70, stepMain = 185, stepCross = 68;
    const pos = new Map();
    layerKeys.forEach((lk, li) => {{
      const list = cols.get(lk).sort((a,b) => b.hours - a.hours);
      const offset = -((list.length - 1) * stepCross) / 2;
      list.forEach((n, ni) => {{
        const c = offset + ni * stepCross;
        const m = pad + li * stepMain;
        const pt = S.lay === "h" ? {{ x: m, y: 245 + c }} : {{ x: 360 + c, y: m }};
        pos.set(n.id, pt);
      }});
    }});

    const out = [];
    edges.forEach(e => {{
      const a = pos.get(e.from), b = pos.get(e.to);
      if (!a || !b) return;
      const isSel = selEdges.has(e.from + "||" + e.to);
      const dim = S.selIdx !== null && !isSel;
      const w = 1.6 + (Math.sqrt(e.hours / maxEdgeH) * 5.2);
      let d;
      if (S.lay === "h"){{
        const cx = (a.x + b.x) / 2;
        d = `M ${{a.x}} ${{a.y}} C ${{cx}} ${{a.y}}, ${{cx}} ${{b.y}}, ${{b.x}} ${{b.y}}`;
      }} else {{
        const cy = (a.y + b.y) / 2;
        d = `M ${{a.x}} ${{a.y}} C ${{a.x}} ${{cy}}, ${{b.x}} ${{cy}}, ${{b.x}} ${{b.y}}`;
      }}
      out.push(`<path d="${{d}}" fill="none" stroke="${{isSel ? "var(--alt)" : "var(--edge)"}}" stroke-width="${{isSel ? Math.max(w, 3.5) : w}}" stroke-opacity="${{dim ? 0.18 : (isSel ? 0.95 : 0.65)}}" />`);
    }});

    nodes.forEach(n => {{
      const p = pos.get(n.id);
      const r = 9.5 + Math.sqrt(n.hours / maxHours) * 9.5;
      const isSel = selNodes.has(n.id);
      const dim = S.selIdx !== null && !isSel;
      const dash = n.role === "fail" ? `stroke-dasharray="3,2"` : "";
      const txtDy = S.lay === "h" ? -(r + 6) : 4;
      const txtDx = S.lay === "h" ? 0 : r + 8;
      const anchor = S.lay === "h" ? "middle" : "start";
      out.push(`<g class="nd" data-id="${{esc(n.id)}}" style="cursor:pointer;opacity:${{dim ? 0.25 : 1}}">
        <circle cx="${{p.x}}" cy="${{p.y}}" r="${{r.toFixed(1)}}" fill="${{nodeColor(n)}}" stroke="${{isSel ? "var(--alt)" : "var(--panel)"}}" stroke-width="${{isSel ? 3 : 2}}" ${{dash}}/>
        <text x="${{p.x + txtDx}}" y="${{p.y + txtDy}}" text-anchor="${{anchor}}" fill="var(--ink)" font-size="11.5" font-weight="${{isSel ? 700 : 500}}">${{esc(n.id)}}</text>
      </g>`);
    }});

    vp.innerHTML = out.join("");
    vp.querySelectorAll(".nd").forEach(el => {{
      const nd = nodes.find(x => x.id === el.dataset.id);
      el.addEventListener("mouseenter", ev => {{ if (!tipPinned) showTip(nd, ev, false); }});
      el.addEventListener("mousemove", ev => {{ if (!tipPinned && tipEl) moveTip(ev); }});
      el.addEventListener("mouseleave", () => {{ if (!tipPinned) hideTip(); }});
      el.addEventListener("click", ev => {{ ev.stopPropagation(); showTip(nd, ev, true); }});
    }});

    fitGraph();
  }}

  function showTip(nd, ev, pin){{
    hideTip();
    tipPinned = pin;
    tipEl = document.createElement("div");
    tipEl.className = "tip" + (pin ? " pin" : "");
    const probesTxt = nd.probes && nd.probes.size
      ? `<div><span class="mut">Sondas origen:</span> ${{esc([...nd.probes].join(", "))}}</div>`
      : "";
    tipEl.innerHTML = `${{pin ? '<span class="x" id="tipX">✕</span>' : ""}}<h4>${{esc(nd.id)}}</h4>
      ${{probesTxt}}
      <div><span class="mut">Ventanas:</span> ${{nd.paths}}</div>
      <div><span class="mut">Horas acum.:</span> ${{nd.hours.toFixed(2)}} h</div>
      <div><span class="mut">Máx. sondas:</span> ${{nd.maxSondas}}/${{D.meta.total_sondas}}</div>`;
    document.body.appendChild(tipEl);
    if (pin){{
      document.getElementById("tipX").addEventListener("click", hideTip);
    }}
    moveTip(ev);
  }}

  function moveTip(ev){{
    if (!tipEl) return;
    tipEl.style.left = Math.min(window.innerWidth - 330, ev.clientX + 12) + "px";
    tipEl.style.top = Math.min(window.innerHeight - 150, ev.clientY + 12) + "px";
  }}

  function hideTip(){{
    if (tipEl){{ tipEl.remove(); tipEl = null; }}
    tipPinned = false;
  }}

  function applyTransform(){{
    vp.setAttribute("transform", `translate(${{S.tx}},${{S.ty}}) scale(${{S.sc}})`);
  }}

  function fitGraph(){{
    const bbox = vp.getBBox();
    if (!bbox.width || !bbox.height) return;
    const rw = svg.clientWidth || 700;
    const rh = svg.clientHeight || 490;
    const pad = 42;
    S.sc = Math.min((rw - pad * 2) / bbox.width, (rh - pad * 2) / bbox.height, 1.35);
    S.tx = (rw - bbox.width * S.sc) / 2 - bbox.x * S.sc;
    S.ty = (rh - bbox.height * S.sc) / 2 - bbox.y * S.sc;
    applyTransform();
  }}

  document.querySelectorAll("#sgLvl button, #tabs button").forEach(b => b.addEventListener("click", () => setLevel(b.dataset.l)));
  document.querySelectorAll("#sgLay button").forEach(b => b.addEventListener("click", () => {{
    S.lay = b.dataset.v; syncButtons(); renderGraph();
  }}));
  document.getElementById("bClearSel").addEventListener("click", () => {{
    S.selIdx = null; syncButtons(); renderPane(); renderTimeline(); renderGraph();
  }});
  document.getElementById("zIn").addEventListener("click", () => {{ S.sc *= 1.2; applyTransform(); }});
  document.getElementById("zOut").addEventListener("click", () => {{ S.sc /= 1.2; applyTransform(); }});
  document.getElementById("zFit").addEventListener("click", fitGraph);

  let dragging = false, sx = 0, sy = 0;
  svg.addEventListener("mousedown", ev => {{
    if (ev.target.closest(".nd")) return;
    hideTip(); dragging = true; sx = ev.clientX - S.tx; sy = ev.clientY - S.ty; svg.classList.add("pan");
  }});
  window.addEventListener("mousemove", ev => {{
    if (!dragging) return; S.tx = ev.clientX - sx; S.ty = ev.clientY - sy; applyTransform();
  }});
  window.addEventListener("mouseup", () => {{ dragging = false; svg.classList.remove("pan"); }});
  svg.addEventListener("wheel", ev => {{
    ev.preventDefault();
    const f = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
    const rect = svg.getBoundingClientRect();
    const mx = ev.clientX - rect.left, my = ev.clientY - rect.top;
    S.tx = mx - (mx - S.tx) * f;
    S.ty = my - (my - S.ty) * f;
    S.sc *= f;
    applyTransform();
  }}, {{ passive: false }});

  syncButtons();
  renderPane();
  renderTimeline();
  renderGraph();
}})();
</script>
</body>
</html>"""

    with open(ruta_html, "w", encoding="utf-8") as f:
        f.write(html)

    return ruta_html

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
    ruta_visor = generar_visor_html(
        df_all,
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
    print(f" [OK] Visor HTML exportado en: {ruta_visor}\n")

if __name__ == "__main__":
    main()
