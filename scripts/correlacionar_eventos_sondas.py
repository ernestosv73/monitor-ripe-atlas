#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================================
Correlación Espacio-Temporal de Anomalías y Puntos de Cambio entre Sondas (v2)
=============================================================================
Mejoras v2:
  1. Filtra estrictamente eventos multi-sonda (>= 2 sondas coincidentes).
  2. Resuelve el camino troncal individual de CADA sonda en cada ventana
     (eliminando etiquetas 'SIN_COHORTE_COMUN_EXPLICITA' y evitando asignar
     el camino de una sola sonda a sondas de otra cohorte).
  3. Diagnostica con precisión:
       - FALLA_DESTINO_O_CORE_COMUN : >= 2 caminos troncales distintos degradados a la vez.
       - CONGESTION_TRONCAL_O_IXP   : >= 2 sondas de la MISMA cohorte troncal degradadas.
       - DESVIO_BGP_SINCRONIZADO    : Cambios de ruta BGP simultáneos con degradación.
  4. Genera un Resumen Ejecutivo Agrupado al inicio (por cohorte de sondas +
     caminos troncales, total de eventos, horas acumuladas y ventana máxima)
     y ordena el detalle jerárquicamente sin mezclar grupos.

Uso:
  python3 correlacionar_eventos_sondas.py -m 216630138 -p 10661 60598 64447 1017158 --tolerancia-min 60
=============================================================================
"""
import os
import sys
import glob
import argparse
from datetime import datetime, timedelta
from collections import defaultdict
import pandas as pd


def parse_dt(ts_str):
    return datetime.strptime(str(ts_str).strip(), "%Y-%m-%d %H:%M:%S")


def fmt_dt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def normalizar_troncal_ruta(clave_ruta):
    """
    Extrae el camino troncal / IXP a partir de la clave de ruta (ej. 'L12:AS52376 -> AS16814 -> ...'
    o 'AS27651 -> IXP:PIT Sant -> ...'), quitando el prefijo L<N>: y el ASN de origen
    (salvo si empieza con IXP:).
    """
    s = str(clave_ruta).strip()
    if ":" in s and s.split(":")[0].startswith("L") and s.split(":")[0][1:].isdigit():
        s = s.split(":", 1)[1].strip()

    tokens = [t.strip() for t in s.split("->") if t.strip()]
    if not tokens:
        return "DESCONOCIDO"
    if tokens[0].startswith("IXP:"):
        return " -> ".join(tokens)
    if len(tokens) == 1:
        return tokens[0]
    if len(tokens) == 2:
        return f"DIRECTO -> {tokens[1]}"
    return " -> ".join(tokens[1:])


def buscar_archivo_sonda(base_dir, patron_glob):
    candidatos = glob.glob(os.path.join(base_dir, patron_glob))
    if not candidatos:
        candidatos = glob.glob(os.path.join(base_dir, "*", patron_glob))
    if not candidatos:
        return None
    candidatos.sort()
    return candidatos[-1]


def cargar_eventos_sonda(msm_id, probe_id, base_dir):
    path_seg = buscar_archivo_sonda(
        base_dir, f"segmentos_caracterizados_agrupados_msm{msm_id}_probe{probe_id}*.csv"
    )
    path_cr = buscar_archivo_sonda(
        base_dir, f"cambios_de_ruta_msm{msm_id}_probe{probe_id}*.csv"
    )
    path_blq = buscar_archivo_sonda(
        base_dir, f"bloques_longitud_msm{msm_id}_probe{probe_id}*.csv"
    )

    if not path_seg:
        print(f"  [AVISO] No se encontró segmentos_caracterizados_agrupados para probe {probe_id}. Se omite.")
        return [], []

    # Cargar bloques para mapear con exactitud el camino troncal en cualquier instante
    bloques_sonda = []
    if path_blq and os.path.exists(path_blq):
        df_b = pd.read_csv(path_blq)
        for _, rb in df_b.iterrows():
            bloques_sonda.append({
                "inicio": parse_dt(rb["inicio"]),
                "fin": parse_dt(rb["fin"]),
                "troncal": normalizar_troncal_ruta(rb["camino"])
            })

    def resolver_troncal(ts_mid, fallback_ruta):
        for b in bloques_sonda:
            if b["inicio"] <= ts_mid <= b["fin"]:
                return b["troncal"]
        if fallback_ruta:
            return normalizar_troncal_ruta(fallback_ruta)
        return "DESCONOCIDO"

    df_seg = pd.read_csv(path_seg)
    eventos_latencia = []
    tipos_degradacion = {"degradacion_moderada_sostenida", "degradacion_severa_sostenida"}

    for _, row in df_seg.iterrows():
        tipo = str(row["tipo_degradacion"]).strip()
        if tipo not in tipos_degradacion:
            continue

        ini = parse_dt(row["start_ts"])
        fin = parse_dt(row["end_ts"])
        t_mid = ini + (fin - ini) / 2
        clave_ref = str(row.get("clave_referencia", "")).strip()
        troncal = resolver_troncal(t_mid, clave_ref)

        eventos_latencia.append({
            "probe_id": int(probe_id),
            "tipo_evento": "DEGRADACION_INTERNA",
            "severidad": tipo,
            "inicio": ini,
            "fin": fin,
            "duracion_min": float(row["duracion_minutos"]),
            "mediana_rtt_ms": float(row["mediana"]),
            "troncal": troncal
        })

    eventos_bgp = []
    if path_cr and os.path.exists(path_cr):
        df_cr = pd.read_csv(path_cr)
        for _, row in df_cr.iterrows():
            tipo_c = str(row["tipo_cambio"]).strip()
            if not tipo_c.startswith("degradacion_"):
                continue

            ts = parse_dt(row["timestamp"])
            ruta_sig = str(row.get("ruta_siguiente", "")).strip()
            eventos_bgp.append({
                "probe_id": int(probe_id),
                "tipo_evento": "DESVIO_BGP",
                "severidad": tipo_c,
                "timestamp": ts,
                "delta_rtt_ms": float(row["delta_rtt_ms"]),
                "ruta_siguiente": ruta_sig,
                "troncal": normalizar_troncal_ruta(ruta_sig)
            })

    return eventos_latencia, eventos_bgp


def correlacionar_desvios_bgp(todos_bgp, tolerancia_min):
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
            troncales_involucradas = sorted(list(set(x["troncal"] for x in cluster)))
            delta_med = sorted([x["delta_rtt_ms"] for x in cluster])[len(cluster) // 2]

            detalle = "; ".join(
                f"{x['probe_id']} (+{x['delta_rtt_ms']:.1f}ms -> {x['troncal']})"
                for x in sorted(cluster, key=lambda z: z["probe_id"])
            )

            grupos_bgp.append({
                "diagnostico": "DESVIO_BGP_SINCRONIZADO",
                "inicio": fmt_dt(ts_ini),
                "fin": fmt_dt(ts_fin),
                "duracion_h": round((ts_fin - ts_ini).total_seconds() / 3600.0, 2),
                "n_sondas": len(sondas_ids),
                "sondas_ids": str(sondas_ids),
                "caminos_troncales": " | ".join(troncales_involucradas),
                "n_caminos": len(troncales_involucradas),
                "rtt_mediano_ms": round(delta_med, 2),
                "detalle": detalle
            })

    return grupos_bgp


def correlacionar_degradaciones_latencia(todos_lat, tolerancia_min, min_horas):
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

        # Filtrar estrictamente coincidencias de >= 2 sondas
        if len(activos_por_sonda) < 2:
            continue

        sondas_clave = tuple(sorted(activos_por_sonda.keys()))
        troncales_clave = tuple(sorted(set(activos_por_sonda[p]["troncal"] for p in sondas_clave)))

        segmentos_atomicos.append({
            "inicio": t0,
            "fin": t1,
            "sondas_clave": sondas_clave,
            "troncales_clave": troncales_clave,
            "activos": activos_por_sonda
        })

    # Fusionar intervalos contiguos idénticos en sondas y caminos troncales
    fusionados = []
    for seg in segmentos_atomicos:
        if not fusionados:
            fusionados.append(seg)
        else:
            prev = fusionados[-1]
            if (prev["sondas_clave"] == seg["sondas_clave"] and
                prev["troncales_clave"] == seg["troncales_clave"] and
                prev["fin"] == seg["inicio"]):
                prev["fin"] = seg["fin"]
                for pid, info in seg["activos"].items():
                    if info["mediana_rtt_ms"] > prev["activos"][pid]["mediana_rtt_ms"]:
                        prev["activos"][pid] = info
            else:
                fusionados.append(seg)

    resultados = []
    for f in fusionados:
        real_ini = f["inicio"] + pad
        real_fin = f["fin"] - pad
        if real_fin <= real_ini:
            real_ini, real_fin = f["inicio"], f["fin"]

        dur_h = (real_fin - real_ini).total_seconds() / 3600.0
        if dur_h < min_horas:
            continue

        sondas_list = list(f["sondas_clave"])
        troncales_list = list(f["troncales_clave"])
        n_sondas = len(sondas_list)
        n_caminos = len(troncales_list)

        if n_caminos >= 2:
            diagnostico = "FALLA_DESTINO_O_CORE_COMUN"
        else:
            diagnostico = "CONGESTION_TRONCAL_O_IXP"

        rtts = [f["activos"][pid]["mediana_rtt_ms"] for pid in sondas_list]
        rtt_med = sorted(rtts)[len(rtts) // 2]

        detalle = "; ".join(
            f"{pid} [{f['activos'][pid]['troncal']}] (Med:{f['activos'][pid]['mediana_rtt_ms']:.1f}ms, {f['activos'][pid]['severidad']})"
            for pid in sondas_list
        )

        resultados.append({
            "diagnostico": diagnostico,
            "inicio": fmt_dt(real_ini),
            "fin": fmt_dt(real_fin),
            "duracion_h": round(dur_h, 2),
            "n_sondas": n_sondas,
            "sondas_ids": str(sondas_list),
            "caminos_troncales": " | ".join(troncales_list),
            "n_caminos": n_caminos,
            "rtt_mediano_ms": round(rtt_med, 2),
            "detalle": detalle
        })

    return resultados


def imprimir_resumen_y_ranking(todos_eventos, total_sondas, msm_id, tol_min, min_horas, out_csv, out_resumen_csv):
    print("\n" + "=" * 112)
    print(f" CORRELACIÓN ESPACIO-TEMPORAL MULTI-SONDA (>= 2 SONDAS) | MSM ID: {msm_id} | SONDAS EVALUADAS: {total_sondas}")
    print(f" Tolerancia de sincronización: +/- {tol_min:g} min | Duración mínima por ventana: {min_horas:g} h")
    print("=" * 112)

    if not todos_eventos:
        print(" (No se encontraron eventos sincronizados entre 2 o más sondas con los umbrales actuales)\n")
        return

    # 1. TABLA RESUMEN AGRUPADA POR COHORTE DE SONDAS + CAMINOS TRONCALES
    agrupado = defaultdict(lambda: {
        "eventos": 0,
        "horas_totales": 0.0,
        "max_ventana_h": 0.0,
        "diagnosticos": set()
    })

    for ev in todos_eventos:
        clave = (ev["n_sondas"], ev["sondas_ids"], ev["caminos_troncales"])
        agrupado[clave]["eventos"] += 1
        agrupado[clave]["horas_totales"] += ev["duracion_h"]
        if ev["duracion_h"] > agrupado[clave]["max_ventana_h"]:
            agrupado[clave]["max_ventana_h"] = ev["duracion_h"]
        agrupado[clave]["diagnosticos"].add(ev["diagnostico"])

    filas_resumen = []
    for (n_s, s_ids, cam), info in agrupado.items():
        filas_resumen.append({
            "n_sondas": n_s,
            "sondas_ids": s_ids,
            "caminos_troncales": cam,
            "eventos": info["eventos"],
            "horas_totales": round(info["horas_totales"], 2),
            "max_ventana_h": round(info["max_ventana_h"], 2),
            "diagnostico": " / ".join(sorted(info["diagnosticos"]))
        })

    # Ordenar resumen: mayor cantidad de sondas -> mayor horas totales -> mayor eventos
    filas_resumen.sort(key=lambda x: (-x["n_sondas"], -x["horas_totales"], -x["eventos"], x["sondas_ids"]))

    print(" 1. RESUMEN EJECUTIVO AGRUPADO POR COHORTE DE SONDAS Y CAMINOS TRONCALES:")
    print("-" * 112)
    for idx, r in enumerate(filas_resumen, 1):
        print(
            f" Grupo #{idx:<2} | Sondas ({r['n_sondas']}/{total_sondas}): {r['sondas_ids']:<26} | "
            f"Eventos: {r['eventos']:>2} | Total: {r['horas_totales']:>6.2f} h (Max: {r['max_ventana_h']:>5.2f} h)"
        )
        print(f"           Diagnóstico : {r['diagnostico']}")
        print(f"           Caminos     : {r['caminos_troncales']}")
        print("-" * 112)

    pd.DataFrame(filas_resumen).to_csv(out_resumen_csv, index=False, encoding="utf-8")

    # 2. DETALLE JERÁRQUICO ORDENADO (SIN MEZCLAR COHORTES NI CAMINOS)
    # Orden: Mayor n_sondas -> sondas_ids -> caminos_troncales -> cronológico (inicio)
    todos_eventos.sort(key=lambda x: (-x["n_sondas"], x["sondas_ids"], x["caminos_troncales"], x["inicio"]))

    print("\n 2. DETALLE CRONOLÓGICO ORDENADO POR COHORTE Y CAMINO:")
    print("=" * 112)

    grupo_actual = None
    for idx, ev in enumerate(todos_eventos, 1):
        clave_grp = (ev["n_sondas"], ev["sondas_ids"], ev["caminos_troncales"])
        if clave_grp != grupo_actual:
            grupo_actual = clave_grp
            print(f"\n >>> COHORTE ({ev['n_sondas']}/{total_sondas}): {ev['sondas_ids']}  |  CAMINOS: {ev['caminos_troncales']}")
            print(" " + "-" * 110)

        print(
            f"   #{idx:<2} | {ev['inicio']} -> {ev['fin']} ({ev['duracion_h']:>5.2f} h) | "
            f"[{ev['diagnostico']}]"
        )
        print(f"        {ev['detalle']}")

    print("\n" + "=" * 112)
    print(f" [OK] CSV Resumen Agrupado : {out_resumen_csv}")
    print(f" [OK] CSV Detalle Eventos  : {out_csv}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Correlación espacio-temporal multi-sonda de anomalías HDP-HMM (v2)."
    )
    parser.add_argument("-m", "--measurement", type=int, required=True, help="Measurement ID")
    parser.add_argument("-p", "--probes", type=int, nargs="+", required=True, help="Listado de Probe IDs")
    parser.add_argument("--tolerancia-min", type=float, default=60.0,
                        help="Tolerancia de sincronización en minutos entre sondas (default: 60)")
    parser.add_argument("--min-horas", type=float, default=1.0,
                        help="Duración mínima en horas del evento correlacionado (default: 1.0)")
    parser.add_argument("-d", "--dir", default=".", help="Directorio base donde están los CSVs (default: .)")

    args = parser.parse_args()

    todos_lat = []
    todos_bgp = []

    print("\nCargando anomalías HDP-HMM por sonda...")
    for pid in args.probes:
        ev_lat, ev_bgp = cargar_eventos_sonda(args.measurement, pid, args.dir)
        todos_lat.extend(ev_lat)
        todos_bgp.extend(ev_bgp)
        print(f"  • Probe {pid:<8}: {len(ev_lat):>3} degradaciones sostenidas internas | {len(ev_bgp):>2} desvíos BGP degradados")

    eventos_bgp_sync = correlacionar_desvios_bgp(todos_bgp, args.tolerancia_min)
    eventos_lat_sync = correlacionar_degradaciones_latencia(
        todos_lat, args.tolerancia_min, args.min_horas
    )

    todos_eventos = eventos_bgp_sync + eventos_lat_sync

    out_csv = os.path.join(args.dir, f"correlacion_eventos_msm{args.measurement}.csv")
    out_resumen_csv = os.path.join(args.dir, f"correlacion_resumen_msm{args.measurement}.csv")

    imprimir_resumen_y_ranking(
        todos_eventos, len(args.probes), args.measurement,
        args.tolerancia_min, args.min_horas, out_csv, out_resumen_csv
    )

    cols = [
        "ranking", "diagnostico", "inicio", "fin", "duracion_h",
        "n_sondas", "sondas_ids", "caminos_troncales", "n_caminos", "rtt_mediano_ms", "detalle"
    ]
    if todos_eventos:
        df_out = pd.DataFrame(todos_eventos)
        df_out.insert(0, "ranking", range(1, len(df_out) + 1))
        df_out[cols].to_csv(out_csv, index=False, encoding="utf-8")
    else:
        pd.DataFrame(columns=cols).to_csv(out_csv, index=False, encoding="utf-8")


if __name__ == "__main__":
    main()
