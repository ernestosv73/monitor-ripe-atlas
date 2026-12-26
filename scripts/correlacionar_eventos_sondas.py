#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================================
Correlación Espacio-Temporal de Anomalías y Puntos de Cambio entre Sondas
=============================================================================
Cruza:
  1. Las ventanas de coincidencia topológica (comparativa_troncal_msm<ID>.csv y
     comparativa_exacta_msm<ID>.csv generados por comparar_caminos_sondas.py).
  2. Las degradaciones sostenidas detectadas por HDP-HMM en cada sonda
     (segmentos_caracterizados_agrupados_msm<ID>_probe<ID>_auto.csv y
     cambios_de_ruta_msm<ID>_probe<ID>_auto.csv).

Clasifica cada evento correlacionado en:
  - FALLA_DESTINO_O_CORE_COMUN : Degradación simultánea en >= 2 cohortes troncales distintas.
  - CONGESTION_TRONCAL_O_IXP   : Degradación simultánea en >= 2 sondas de la MISMA cohorte troncal.
  - DESVIO_BGP_SINCRONIZADO    : Cambios de ruta BGP simultáneos con degradación en >= 2 sondas.
  - ANOMALIA_LOCAL_ULTIMA_MILLA: Degradación sostenida en 1 sola sonda mientras sus pares
                                 de cohorte permanecen estables.

Uso:
  python3 correlacionar_eventos_sondas.py -m 216630138 -p 10661 60598 64447 1017158 --tolerancia-min 60
=============================================================================
"""
import os
import sys
import glob
import argparse
from datetime import datetime, timedelta
import pandas as pd


def parse_dt(ts_str):
    return datetime.strptime(str(ts_str).strip(), "%Y-%m-%d %H:%M:%S")


def fmt_dt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def buscar_archivo_sonda(base_dir, patron_glob):
    """
    Busca el archivo CSV de una sonda tanto en el directorio base como en
    subcarpetas estándar resultados_hdphmm_<probe_id>/.
    """
    candidatos = glob.glob(os.path.join(base_dir, patron_glob))
    if not candidatos:
        candidatos = glob.glob(os.path.join(base_dir, "*", patron_glob))
    if not candidatos:
        return None
    candidatos.sort()
    return candidatos[-1]


def cargar_eventos_sonda(msm_id, probe_id, base_dir):
    """
    Carga los segmentos agrupados y cambios de ruta de una sonda y extrae
    únicamente las anomalías relevantes (degradaciones sostenidas y desvíos BGP).
    """
    path_seg = buscar_archivo_sonda(
        base_dir, f"segmentos_caracterizados_agrupados_msm{msm_id}_probe{probe_id}*.csv"
    )
    path_cr = buscar_archivo_sonda(
        base_dir, f"cambios_de_ruta_msm{msm_id}_probe{probe_id}*.csv"
    )

    if not path_seg:
        print(f"  [AVISO] No se encontró segmentos_caracterizados_agrupados para probe {probe_id}. Se omite.")
        return [], []

    df_seg = pd.read_csv(path_seg)
    eventos_latencia = []

    tipos_degradacion = {"degradacion_moderada_sostenida", "degradacion_severa_sostenida"}

    for _, row in df_seg.iterrows():
        tipo = str(row["tipo_degradacion"]).strip()
        if tipo not in tipos_degradacion:
            continue

        ini = parse_dt(row["start_ts"])
        fin = parse_dt(row["end_ts"])
        mediana = float(row["mediana"])
        clave_ref = str(row.get("clave_referencia", "")).strip()

        eventos_latencia.append({
            "probe_id": int(probe_id),
            "tipo_evento": "DEGRADACION_INTERNA",
            "severidad": tipo,
            "inicio": ini,
            "fin": fin,
            "duracion_min": float(row["duracion_minutos"]),
            "mediana_rtt_ms": mediana,
            "ruta": clave_ref
        })

    eventos_bgp = []
    if path_cr and os.path.exists(path_cr):
        df_cr = pd.read_csv(path_cr)
        for _, row in df_cr.iterrows():
            tipo_c = str(row["tipo_cambio"]).strip()
            if not tipo_c.startswith("degradacion_"):
                continue

            ts = parse_dt(row["timestamp"])
            eventos_bgp.append({
                "probe_id": int(probe_id),
                "tipo_evento": "DESVIO_BGP",
                "severidad": tipo_c,
                "timestamp": ts,
                "delta_rtt_ms": float(row["delta_rtt_ms"]),
                "ruta_anterior": str(row.get("ruta_anterior", "")).strip(),
                "ruta_siguiente": str(row.get("ruta_siguiente", "")).strip()
            })

    return eventos_latencia, eventos_bgp


def cargar_cohortes_troncales(msm_id, base_dir):
    """
    Lee comparativa_troncal_msm<ID>.csv para mapear qué sondas comparten camino
    troncal / IXP en cada ventana de tiempo.
    """
    path_troncal = os.path.join(base_dir, f"comparativa_troncal_msm{msm_id}.csv")
    if not os.path.exists(path_troncal):
        print(f"  [AVISO] No se encontró {path_troncal}. El diagnóstico usará agrupación temporal global.")
        return []

    df = pd.read_csv(path_troncal)
    cohortes = []
    for _, row in df.iterrows():
        sondas_str = str(row["sondas_ids"]).replace("[", "").replace("]", "")
        sondas = [int(x.strip()) for x in sondas_str.split(",") if x.strip()]
        cohortes.append({
            "inicio": parse_dt(row["inicio"]),
            "fin": parse_dt(row["fin"]),
            "sondas": set(sondas),
            "camino_troncal": str(row["camino"]).strip()
        })
    return cohortes


def obtener_cohorte_en_instante(ts_mid, sondas_afectadas, cohortes):
    """
    Determina a qué camino(s) troncal(es) pertenecen las sondas afectadas en el
    punto medio del evento.
    """
    caminos_encontrados = set()
    sondas_cubiertas = set()

    for c in cohortes:
        if c["inicio"] <= ts_mid <= c["fin"]:
            inter = sondas_afectadas.intersection(c["sondas"])
            if inter:
                caminos_encontrados.add(c["camino_troncal"])
                sondas_cubiertas.update(inter)

    return caminos_encontrados, sondas_cubiertas


def correlacionar_desvios_bgp(todos_bgp, tolerancia_min):
    """
    Agrupa cambios de ruta BGP con degradación que ocurren dentro de una ventana
    de +/- tolerancia_min entre distintas sondas.
    """
    if not todos_bgp:
        return []

    ordenados = sorted(todos_bgp, key=lambda x: x["timestamp"])
    tol = timedelta(minutes=tolerancia_min)
    grupos_bgp = []
    usados = [False] * len(ordenados)

    for i in range(len(ordenados)):
        if usados[i]:
            continue
        base = ordenados[i]
        cluster = [base]
        usados[i] = True
        sondas_en_cluster = {base["probe_id"]}

        for j in range(i + 1, len(ordenados)):
            if usados[j]:
                continue
            cand = ordenados[j]
            if (cand["timestamp"] - base["timestamp"]) <= tol:
                if cand["probe_id"] not in sondas_en_cluster:
                    cluster.append(cand)
                    sondas_en_cluster.add(cand["probe_id"])
                    usados[j] = True
            else:
                break

        if len(cluster) >= 2:
            ts_ini = min(x["timestamp"] for x in cluster)
            ts_fin = max(x["timestamp"] for x in cluster)
            sondas_ids = sorted(list(sondas_en_cluster))
            delta_med = sorted([x["delta_rtt_ms"] for x in cluster])[len(cluster) // 2]
            detalle = "; ".join(
                f"{x['probe_id']} (+{x['delta_rtt_ms']:.1f}ms -> {x['ruta_siguiente']})"
                for x in sorted(cluster, key=lambda z: z["probe_id"])
            )
            grupos_bgp.append({
                "diagnostico": "DESVIO_BGP_SINCRONIZADO",
                "inicio": fmt_dt(ts_ini),
                "fin": fmt_dt(ts_fin),
                "duracion_h": round((ts_fin - ts_ini).total_seconds() / 3600.0, 2),
                "n_sondas": len(sondas_ids),
                "sondas_ids": str(sondas_ids),
                "camino_troncal": "CAMBIO_RUTA_MULTI_ISP",
                "delta_rtt_mediano_ms": round(delta_med, 2),
                "detalle": detalle
            })

    return grupos_bgp


def correlacionar_degradaciones_latencia(todos_lat, cohortes, tolerancia_min, min_horas):
    """
    Aplica barrido temporal (Sweep-Line) con expansión de bordes +/- (tolerancia_min / 2)
    para detectar solapamientos de degradación sostenida entre sondas y diagnosticar
    su origen espacial.
    """
    if not todos_lat:
        return []

    pad = timedelta(minutes=tolerancia_min / 2.0)
    puntos_corte = set()
    intervalos = []

    for ev in todos_lat:
        ini_pad = ev["inicio"] - pad
        fin_pad = ev["fin"] + pad
        puntos_corte.add(ini_pad)
        puntos_corte.add(fin_pad)
        intervalos.append({
            **ev,
            "ini_pad": ini_pad,
            "fin_pad": fin_pad
        })

    fechas = sorted(list(puntos_corte))
    segmentos_atomicos = []

    for i in range(len(fechas) - 1):
        t0, t1 = fechas[i], fechas[i + 1]
        if t1 <= t0:
            continue
        t_mid = t0 + (t1 - t0) / 2

        activos_por_sonda = {}
        for iv in intervalos:
            if iv["ini_pad"] <= t_mid <= iv["fin_pad"]:
                pid = iv["probe_id"]
                if pid not in activos_por_sonda or iv["mediana_rtt_ms"] > activos_por_sonda[pid]["mediana_rtt_ms"]:
                    activos_por_sonda[pid] = iv

        if not activos_por_sonda:
            continue

        sondas_clave = tuple(sorted(activos_por_sonda.keys()))
        segmentos_atomicos.append({
            "inicio": t0,
            "fin": t1,
            "sondas_clave": sondas_clave,
            "activos": activos_por_sonda
        })

    # Fusionar intervalos contiguos con exactamente el mismo conjunto de sondas degradadas
    fusionados = []
    for seg in segmentos_atomicos:
        if not fusionados:
            fusionados.append(seg)
        else:
            prev = fusionados[-1]
            if prev["sondas_clave"] == seg["sondas_clave"] and prev["fin"] == seg["inicio"]:
                prev["fin"] = seg["fin"]
                for pid, info in seg["activos"].items():
                    if info["mediana_rtt_ms"] > prev["activos"][pid]["mediana_rtt_ms"]:
                        prev["activos"][pid] = info
            else:
                fusionados.append(seg)

    resultados = []
    for f in fusionados:
        # Restar el padding artificial para reportar la ventana real aproximada
        real_ini = f["inicio"] + pad
        real_fin = f["fin"] - pad
        if real_fin <= real_ini:
            real_ini, real_fin = f["inicio"], f["fin"]

        dur_h = (real_fin - real_ini).total_seconds() / 3600.0
        if dur_h < min_horas:
            continue

        sondas_set = set(f["sondas_clave"])
        t_mid = real_ini + (real_fin - real_ini) / 2
        caminos_troncales, _ = obtener_cohorte_en_instante(t_mid, sondas_set, cohortes)

        n_sondas = len(sondas_set)
        if n_sondas == 1:
            diagnostico = "ANOMALIA_LOCAL_ULTIMA_MILLA"
            camino_str = next(iter(caminos_troncales)) if caminos_troncales else "RUTA_INDIVIDUAL"
        else:
            if len(caminos_troncales) >= 2:
                diagnostico = "FALLA_DESTINO_O_CORE_COMUN"
                camino_str = "MULTI_COHORTE (" + " + ".join(sorted(caminos_troncales)) + ")"
            elif len(caminos_troncales) == 1:
                diagnostico = "CONGESTION_TRONCAL_O_IXP"
                camino_str = next(iter(caminos_troncales))
            else:
                diagnostico = "CONGESTION_MULTI_SONDA"
                camino_str = "SIN_COHORTE_COMUN_EXPLICITA"

        rtts = [f["activos"][pid]["mediana_rtt_ms"] for pid in f["sondas_clave"]]
        rtt_med = sorted(rtts)[len(rtts) // 2]

        detalle = "; ".join(
            f"{pid} (Med:{f['activos'][pid]['mediana_rtt_ms']:.1f}ms, {f['activos'][pid]['severidad']})"
            for pid in f["sondas_clave"]
        )

        resultados.append({
            "diagnostico": diagnostico,
            "inicio": fmt_dt(real_ini),
            "fin": fmt_dt(real_fin),
            "duracion_h": round(dur_h, 2),
            "n_sondas": n_sondas,
            "sondas_ids": str(list(f["sondas_clave"])),
            "camino_troncal": camino_str,
            "delta_rtt_mediano_ms": round(rtt_med, 2),
            "detalle": detalle
        })

    return resultados


def main():
    parser = argparse.ArgumentParser(
        description="Correlación espacio-temporal de anomalías HDP-HMM entre sondas RIPE Atlas."
    )
    parser.add_argument("-m", "--measurement", type=int, required=True, help="Measurement ID")
    parser.add_argument("-p", "--probes", type=int, nargs="+", required=True, help="Listado de Probe IDs")
    parser.add_argument("--tolerancia-min", type=float, default=60.0,
                        help="Tolerancia de sincronización en minutos entre sondas (default: 60)")
    parser.add_argument("--min-horas", type=float, default=1.0,
                        help="Duración mínima en horas del evento correlacionado (default: 1.0)")
    parser.add_argument("-d", "--dir", default=".", help="Directorio base donde están los CSVs (default: .)")

    args = parser.parse_args()

    print("\n" + "=" * 105)
    print(f" CORRELACIÓN ESPACIO-TEMPORAL DE ANOMALÍAS | MSM ID: {args.measurement} | SONDAS: {len(args.probes)}")
    print(f" Tolerancia de sincronización: +/- {args.tolerancia_min:g} min | Duración mínima: {args.min_horas:g} h")
    print("=" * 105)

    cohortes = cargar_cohortes_troncales(args.measurement, args.dir)

    todos_lat = []
    todos_bgp = []
    sondas_cargadas = 0

    for pid in args.probes:
        ev_lat, ev_bgp = cargar_eventos_sonda(args.measurement, pid, args.dir)
        if ev_lat or ev_bgp:
            sondas_cargadas += 1
        todos_lat.extend(ev_lat)
        todos_bgp.extend(ev_bgp)
        print(f"  • Probe {pid:<8}: {len(ev_lat):>3} degradaciones sostenidas internas | {len(ev_bgp):>2} desvíos BGP degradados")

    print("-" * 105)

    eventos_bgp_sync = correlacionar_desvios_bgp(todos_bgp, args.tolerancia_min)
    eventos_lat_sync = correlacionar_degradaciones_latencia(
        todos_lat, cohortes, args.tolerancia_min, args.min_horas
    )

    todos_eventos = eventos_bgp_sync + eventos_lat_sync
    # Ordenar: primero multi-sonda (mayor impacto espacial) y luego por duración
    todos_eventos.sort(key=lambda x: (-x["n_sondas"], -x["duracion_h"], x["inicio"]))

    if not todos_eventos:
        print(" (No se encontraron eventos correlacionados con los umbrales especificados)")
    else:
        for idx, ev in enumerate(todos_eventos, 1):
            print(f" #{idx:<2} | [{ev['diagnostico']}] | Sondas ({ev['n_sondas']}/{len(args.probes)}): {ev['sondas_ids']}")
            print(f"      Ventana : {ev['inicio']} -> {ev['fin']} ({ev['duracion_h']:>6.2f} h)")
            print(f"      Camino  : {ev['camino_troncal']}")
            print(f"      Detalle : {ev['detalle']}")
            print("-" * 105)

    out_csv = os.path.join(args.dir, f"correlacion_eventos_msm{args.measurement}.csv")
    cols = [
        "ranking", "diagnostico", "inicio", "fin", "duracion_h",
        "n_sondas", "sondas_ids", "camino_troncal", "delta_rtt_mediano_ms", "detalle"
    ]
    if todos_eventos:
        df_out = pd.DataFrame(todos_eventos)
        df_out.insert(0, "ranking", range(1, len(df_out) + 1))
        df_out[cols].to_csv(out_csv, index=False, encoding="utf-8")
    else:
        pd.DataFrame(columns=cols).to_csv(out_csv, index=False, encoding="utf-8")

    print(f" [OK] Reporte espacio-temporal exportado en: {out_csv}\n")


if __name__ == "__main__":
    main()
