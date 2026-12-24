# -*- coding: utf-8 -*-
"""
=============================================================================
HDP-HMM con bnpy para Segmentación de Latencia en RIPE Atlas (v6 - Integración JSON + Tramos)
+ Análisis por BLOQUES (Lectura directa de CSV de bloques_longitud)
+ Caracterización de Segmentos y Puntos de Cambio
+ Fusión de Estados (Automática por Bhattacharyya)
+ Agrupamiento de Segmentos Consecutivos por Tipo de Degradación
=============================================================================
Adaptación v6 sobre los nuevos insumos generados por verificar_caminos.py:
  1. --json-crudo : Archivo .json crudo descargado de RIPE Atlas Path Analysis
                    (traceroutes_msm<ID>_prb<ID>_all_*.json) en lugar del CSV historial.
  2. --bloques-csv: Archivo bloques_longitud_msm<ID>_probe<ID>.csv generado por
                    verificar_caminos.py (columnas: bloque_id, [target_ip], inicio, fin,
                    duracion_h, ciclos, tramos_sostenidos, longitud, [rol_camino], camino).
  3. --tramos-csv : Archivo tramos_msm<ID>_probe<ID>.csv generado por verificar_caminos.py.
                    Reemplaza al antiguo --ciclos-excluidos: filtra todos los tramos
                    cuya persistencia NO sea 'sostenido_modal' ni 'sostenido_no_modal'
                    (parpadeos, transitorios y cortes sin alcance) para alinear con
                    exactitud los ciclos de cada bloque consolidado.
  4. Compatibilidad Python 2.7 / Python 3.x (entorno bnpy).
=============================================================================
"""
from __future__ import print_function, division
import os
import sys
import json
import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime

try:
    import numpy as np
    import pandas as pd
except ImportError:
    sys.stderr.write("Este script necesita numpy y pandas instalados.\n")
    sys.exit(1)


# ============================================================================
# CONFIGURACIÓN GLOBAL
# ============================================================================
MAPA_MACRO_ESTADOS_DEFAULT = {
    10: 0, 13: 0, 14: 0,  # Macro 0: Base Óptimo
    0: 1, 1: 1,            # Macro 1: Degradación Leve
    2: 2,                  # Macro 2: Congestión
    5: 3,                  # Macro 3: Outlier
}

UMBRAL_SEVERA_MS = 5.0
UMBRAL_MODERADA_MS = 2.0


# ============================================================================
# UTILIDADES
# ============================================================================
def formatear_fecha_iso(dt_str):
    """
    Convierte '2026-10-01T16:32:47.000Z' a '2026-10-01 16:32:47' sin depender
    de zonas horarias de pandas, compatible con Python 2.7 y 3.x.
    """
    limpio = str(dt_str).strip().replace("T", " ").replace("Z", "")
    if "." in limpio:
        limpio = limpio.split(".")[0]
    return limpio


def extraer_ids_de_nombre(filename):
    basename = os.path.basename(filename)
    match = re.search(r'(?:msm|measurement)(\d+)_(?:prb|probe)(\d+)', basename)
    if match:
        return match.group(1), match.group(2)
    return None, None


def cargar_mapa_macro_estados(ruta_archivo):
    if not ruta_archivo or not os.path.exists(ruta_archivo):
        return dict(MAPA_MACRO_ESTADOS_DEFAULT)
    mapa = {}
    with open(ruta_archivo, 'r') as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) >= 2:
                try:
                    mapa[int(row[0].strip())] = int(row[1].strip())
                except ValueError:
                    continue
    return mapa


# ============================================================================
# FASE 1: PREPROCESAMIENTO DE DATOS (JSON CRUDO + TRAMOS + BLOQUES)
# ============================================================================
def cargar_exclusiones_desde_tramos(tramos_path):
    """
    Lee el archivo tramos_msm<ID>_probe<ID>.csv generado por verificar_caminos.py.
    Todos los tramos cuya persistencia NO sea 'sostenido_modal' ni 'sostenido_no_modal'
    corresponden a:
      - sin_destino (parpadeo_sin_alcance, transitorio_sin_alcance, sostenido_sin_alcance)
      - parpadeo (parpadeo, ciclo_unico_modal)
      - transitorio (transitorio, transitorio_modal)
    Devuelve:
      ventanas_excluidas : lista de tuplas (inicio_str, fin_str, motivo_general, ciclos)
    """
    print("[FASE 1a] Cargando tramos para exclusión de ruido/cortes desde: {}".format(tramos_path))
    df_tramos = pd.read_csv(tramos_path)

    categorias_sostenidas_validas = set(['sostenido_modal', 'sostenido_no_modal'])
    ventanas_excluidas = []
    conteo_motivos = defaultdict(int)

    for _, row in df_tramos.iterrows():
        pers = str(row['persistencia']).strip()
        if pers in categorias_sostenidas_validas:
            continue

        inicio_str = str(row['inicio']).strip()
        fin_str = str(row['fin']).strip()
        ciclos = int(row['ciclos'])

        if 'sin_alcance' in pers or str(row.get('estado_alcance', '')).strip() == 'NO_ALCANZADO':
            motivo = 'sin_destino'
        elif 'parpadeo' in pers or 'ciclo_unico' in pers:
            motivo = 'parpadeo'
        else:
            motivo = 'transitorio'

        ventanas_excluidas.append((inicio_str, fin_str, motivo, ciclos))
        conteo_motivos[motivo] += ciclos

    total_ciclos_excl = sum(conteo_motivos.values())
    resumen_str = ", ".join("{}: {}".format(m, n) for m, n in sorted(conteo_motivos.items())) or "ninguno"
    print("  - Ciclos marcados para exclusión desde tramos: {} ({})".format(total_ciclos_excl, resumen_str))
    return ventanas_excluidas


def timestamp_en_ventanas_excluidas(ts_str, ventanas_excluidas):
    """
    Verifica si un timestamp 'YYYY-MM-DD HH:MM:SS' cae dentro de alguna ventana
    [inicio, fin] de un tramo excluido. Devuelve el motivo o None.
    """
    for ini, fin, motivo, _ in ventanas_excluidas:
        if ini <= ts_str <= fin:
            return motivo
    return None


def cargar_json_crudo(json_path, dest_hop=None, ventanas_excluidas=None):
    """
    Lee directamente el archivo .json descargado de RIPE Atlas Path Analysis.
    Extrae por cada ciclo: (timestamp_formateado, rtt_ms_destino, longitud_saltos)
    y descarta los ciclos que caen dentro de las ventanas de tramos excluidos.
    """
    print("[FASE 1b] Cargando JSON crudo de RIPE Atlas: {}".format(json_path))
    with open(json_path, 'r') as f:
        data = json.load(f)

    msm_id = data.get("measurementId")
    probe_id = data.get("sourceProbeId")
    traceroutes = data.get("traceroutes", [])
    traceroutes_ord = sorted(traceroutes, key=lambda x: x.get("timestamp", 0))

    serie = []
    longitudes = []
    cambios_longitud = []
    longitud_anterior = None

    n_total_tr = len(traceroutes_ord)
    n_excluidos = 0
    n_sin_rtt = 0

    for tr in traceroutes_ord:
        path = tr.get("path", [])
        if not path:
            continue

        ts = formatear_fecha_iso(tr["datetime"])

        if ventanas_excluidas:
            motivo_excl = timestamp_en_ventanas_excluidas(ts, ventanas_excluidas)
            if motivo_excl is not None:
                n_excluidos += 1
                continue

        longitud_actual = len(path)

        if dest_hop is not None:
            hop_obj = next((h for h in path if int(h.get("hop", -1)) == dest_hop), None)
        else:
            hop_obj = path[-1]

        if hop_obj is None or hop_obj.get("ip") is None or hop_obj.get("rtt") is None:
            n_sin_rtt += 1
            continue

        try:
            rtt_val = float(hop_obj["rtt"])
        except (ValueError, TypeError):
            n_sin_rtt += 1
            continue

        if longitud_anterior is not None and longitud_actual != longitud_anterior:
            cambios_longitud.append({
                'timestamp': ts,
                'longitud_anterior': longitud_anterior,
                'longitud_nueva': longitud_actual,
                'diferencia': longitud_actual - longitud_anterior
            })

        longitud_anterior = longitud_actual
        longitudes.append((ts, longitud_actual))
        serie.append((ts, rtt_val, longitud_actual))

    print("  - Traceroutes en JSON: {}".format(n_total_tr))
    print("  - Ciclos excluidos por tramos (parpadeos/transitorios/cortes): {}".format(n_excluidos))
    if n_sin_rtt > 0:
        print("  - Ciclos adicionales sin IP/RTT válido en destino: {}".format(n_sin_rtt))
    print("  - Ciclos válidos extraídos para análisis: {}".format(len(serie)))

    return serie, longitudes, cambios_longitud, msm_id, probe_id


def cargar_bloques_desde_csv(bloques_path):
    """
    Lee el CSV bloques_longitud_msm<ID>_probe<ID>.csv generado por verificar_caminos.py.
    Columnas esperadas:
      bloque_id, [target_ip], inicio, fin, duracion_h, ciclos, tramos_sostenidos,
      longitud, [rol_camino], camino
    """
    print("[FASE 1c] Cargando bloques consolidados desde: {}".format(bloques_path))
    df = pd.read_csv(bloques_path)

    bloques = []
    tiene_camino = 'camino' in df.columns
    tiene_ruta_legacy = 'ruta' in df.columns
    tiene_longitudes = 'longitudes' in df.columns

    for _, row in df.iterrows():
        if tiene_camino and pd.notnull(row['camino']):
            ruta = str(row['camino']).strip()
            tiene_ruta = True
        elif tiene_ruta_legacy and pd.notnull(row['ruta']):
            ruta = str(row['ruta']).strip()
            tiene_ruta = True
        else:
            ruta = ''
            tiene_ruta = False

        if tiene_longitudes and pd.notnull(row['longitudes']):
            lons = set(int(float(x)) for x in str(row['longitudes']).split('|') if x.strip())
        else:
            lons = set([int(row['longitud'])])

        bloques.append({
            'bloque_id': int(row['bloque_id']),
            'target_ip': str(row['target_ip']).strip() if 'target_ip' in df.columns and pd.notnull(row['target_ip']) else '',
            'longitud': int(row['longitud']),
            'longitudes': lons,
            'ruta': ruta,
            'rol_camino': str(row['rol_camino']).strip() if 'rol_camino' in df.columns and pd.notnull(row['rol_camino']) else '',
            'tiene_ruta': tiene_ruta,
            'inicio': str(row['inicio']).strip(),
            'fin': str(row['fin']).strip(),
            'ciclos': int(row['ciclos']),
            'tramos_sostenidos': int(row['tramos_sostenidos'])
        })

    print("  - Bloques coherentes cargados: {}".format(len(bloques)))
    return bloques


def extraer_sub_serie(serie_completa, bloque):
    """
    Extrae los ciclos del bloque dentro de [inicio, fin] (ambos inclusive).
    Como verificar_caminos.py almacena en 'ciclos' la suma exacta de los
    tramos sostenidos que componen el bloque (sin contar parpadeos, transitorios
    ni cortes), la cantidad de ciclos válidos extraídos de serie_completa
    debe coincidir exactamente con bloque['ciclos'].
    """
    inicio_str = bloque['inicio']
    fin_str = bloque['fin']
    longitudes_bloque = bloque.get('longitudes') or set([bloque['longitud']])
    ciclos_esperados = bloque['ciclos']

    window = [(ts, rtt, lon) for ts, rtt, lon in serie_completa if inicio_str <= ts <= fin_str]

    if not window:
        print("    [ADVERTENCIA] No hay ciclos entre {} y {}".format(inicio_str, fin_str))
        return []

    sub_serie = [(ts, rtt) for ts, rtt, lon in window if lon in longitudes_bloque]

    if len(sub_serie) != ciclos_esperados:
        print("    [ADVERTENCIA] El bloque #{} tiene {} ciclos válidos entre {} y {}, pero el CSV indica {} ciclos. "
              "Revisar que --json-crudo, --bloques-csv y --tramos-csv correspondan a la misma corrida."
              .format(bloque['bloque_id'], len(sub_serie), inicio_str, fin_str, ciclos_esperados))

    return sub_serie


# ============================================================================
# FASE 2: SEGMENTACIÓN TEMPORAL POR HUECOS
# ============================================================================
def fmt_min(x):
    return "{:.2f}".format(x).rstrip('0').rstrip('.')


def parse_ts(ts_str):
    return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")


def cortar_en_secuencias(serie, gap_minutes):
    if not serie:
        return []
    secuencias = []
    actual = [serie[0]]
    for i in range(1, len(serie)):
        ts_prev = parse_ts(serie[i - 1][0])
        ts_cur = parse_ts(serie[i][0])
        delta_min = (ts_cur - ts_prev).total_seconds() / 60.0
        if delta_min > gap_minutes:
            secuencias.append(actual)
            actual = [serie[i]]
        else:
            actual.append(serie[i])
    secuencias.append(actual)
    return secuencias


# ============================================================================
# FASE 3: ENTRENAMIENTO DEL HDP-HMM CON BNPY
# ============================================================================
def correr_hdphmm(secuencias, K, nlap, transAlpha, startAlpha, hmmKappa, sF, seed, bnpy_outdir, alg_name):
    print("[FASE 3] Entrenando HDP-HMM con bnpy...")
    print("  - Parámetros: K={}, nlap={}, transAlpha={}, startAlpha={}, hmmKappa={}, sF={}".format(
        K, nlap, transAlpha, startAlpha, hmmKappa, sF))

    if not os.environ.get("BNPYOUTDIR"):
        os.environ["BNPYOUTDIR"] = bnpy_outdir
    if not os.path.isdir(os.environ["BNPYOUTDIR"]):
        os.makedirs(os.environ["BNPYOUTDIR"])

    try:
        import bnpy
    except ImportError:
        print("  [ERROR] bnpy no está disponible en este intérprete.")
        return None, None, None

    X = np.concatenate(
        [np.array([rtt for (_, rtt) in seq], dtype=np.float64).reshape(-1, 1)
         for seq in secuencias], axis=0)
    doc_range = [0]
    for seq in secuencias:
        doc_range.append(doc_range[-1] + len(seq))
    doc_range = np.array(doc_range, dtype=np.int32)

    Data = bnpy.data.GroupXData(X=X, doc_range=doc_range)
    Data.name = "ripe_atlas_rtt"

    try:
        hmodel, RInfo = bnpy.run(
            Data, "HDPHMM", "Gauss", alg_name,
            jobname="hdphmm-segment", nLap=nlap, nTask=1, nBatch=1,
            K=K, initname="randexamples",
            transAlpha=transAlpha, startAlpha=startAlpha, hmmKappa=hmmKappa,
            sF=sF, ECovMat="eye", printEvery=25, saveEvery=-1, traceEvery=-1,
            seed=seed, doWriteStdOut=False)
    except Exception as e:
        print("  [ERROR] Entrenando HDP-HMM: {}".format(e))
        return None, None, None

    LP = hmodel.calc_local_params(Data)
    resp = LP["resp"]
    estados = resp.argmax(axis=1)

    estados_por_secuencia = []
    for i in range(len(secuencias)):
        ini, fin = doc_range[i], doc_range[i + 1]
        estados_por_secuencia.append(estados[ini:fin])

    n_estados_usados = len(set(int(e) for arr in estados_por_secuencia for e in arr))
    print("  - Estados activos usados: {} (de K={} truncados)".format(n_estados_usados, K))

    todos_estados = [int(e) for arr in estados_por_secuencia for e in arr]
    todos_rtts = [rtt for seq in secuencias for (_, rtt) in seq]

    for est in sorted(set(todos_estados)):
        mask = [i for i, e in enumerate(todos_estados) if e == est]
        rtt_mean = np.mean([todos_rtts[i] for i in mask])
        rtt_std = np.std([todos_rtts[i] for i in mask])
        count = len(mask)
        pct = 100.0 * count / len(todos_estados)
        print("      Estado {}: {} puntos ({:.1f}%) | RTT={:.2f}±{:.2f}ms".format(
            est, count, pct, rtt_mean, rtt_std))

    return hmodel, Data, estados_por_secuencia


# ============================================================================
# FASE 3b: FUSIÓN DE ESTADOS (BHATTACHARYYA + COMPLETE LINKAGE)
# ============================================================================
def _distancia_bhattacharyya(m1, s1, m2, s2):
    s1 = max(s1, 1e-6)
    s2 = max(s2, 1e-6)
    var_sum = (s1 * s1) + (s2 * s2)
    term1 = 0.25 * ((m1 - m2) ** 2) / var_sum
    term2 = 0.5 * np.log(var_sum / (2.0 * s1 * s2))
    return float(term1 + term2)


def fusionar_estados_automatico(estados_por_secuencia, todos_rtts, umbral_db):
    print("
[FASE 3b] Fusionando estados automáticamente (Bhattacharyya + Complete Linkage)...")
    print("  - Umbral D_B: {:.2f}".format(umbral_db))

    flat_states = [int(e) for arr in estados_por_secuencia for e in arr]
    unique_states = sorted(set(flat_states))

    stats = {}
    for s in unique_states:
        indices = [i for i, x in enumerate(flat_states) if x == s]
        rtts_s = [todos_rtts[i] for i in indices]
        stats[s] = {'mean': float(np.mean(rtts_s)), 'std': float(np.std(rtts_s)), 'count': len(rtts_s)}

    n = len(unique_states)
    db_matrix = np.zeros((n, n))
    for i in range(n):
        for j in range(i + 1, n):
            s1, s2 = unique_states[i], unique_states[j]
            d = _distancia_bhattacharyya(stats[s1]['mean'], stats[s1]['std'], stats[s2]['mean'], stats[s2]['std'])
            db_matrix[i, j] = d
            db_matrix[j, i] = d

    clusters = [[s] for s in unique_states]
    merged = True
    while merged:
        merged = False
        min_dist = float('inf')
        best_i, best_j = -1, -1

        for i in range(len(clusters)):
            for j in range(i + 1, len(clusters)):
                max_db = max(db_matrix[unique_states.index(s_i), unique_states.index(s_j)]
                             for s_i in clusters[i] for s_j in clusters[j])
                if max_db < min_dist:
                    min_dist = max_db
                    best_i, best_j = i, j

        if min_dist <= umbral_db:
            clusters[best_i] = clusters[best_i] + clusters[best_j]
            clusters.pop(best_j)
            merged = True

    mapa_fusion = {}
    sorted_clusters = sorted(clusters, key=lambda cluster: min(stats[s]['mean'] for s in cluster))

    print("  - Mapa de fusión generado ({} macro-estados):".format(len(sorted_clusters)))
    for macro_id, cluster in enumerate(sorted_clusters):
        all_rtts = [todos_rtts[i] for s in cluster for i, x in enumerate(flat_states) if x == s]
        print("      Macro-Estado {}: estados {} | RTT={:.2f}±{:.2f}ms ({} pts)".format(
            macro_id, sorted(cluster), np.mean(all_rtts), np.std(all_rtts), len(all_rtts)))
        for s in cluster:
            mapa_fusion[s] = macro_id

    return [[mapa_fusion[int(e)] for e in seq] for seq in estados_por_secuencia], mapa_fusion


# ============================================================================
# FASE 4: SUAVIZADO POST-HOC
# ============================================================================
def suavizar_estados(estados, min_dwell):
    estados = list(estados)
    n = len(estados)
    if n == 0 or min_dwell <= 1:
        return estados

    for _ in range(20):
        runs = []
        i = 0
        while i < n:
            j = i
            while j < n and estados[j] == estados[i]:
                j += 1
            runs.append([i, j, estados[i]])
            i = j
        if len(runs) <= 1:
            break

        hubo_cambio = False
        for idx in range(len(runs)):
            ini, fin, val = runs[idx]
            if fin - ini >= min_dwell:
                continue
            vecino_izq = runs[idx - 1] if idx > 0 else None
            vecino_der = runs[idx + 1] if idx < len(runs) - 1 else None
            if vecino_izq is not None and vecino_der is not None:
                elegido = vecino_izq if (vecino_izq[1] - vecino_izq[0]) >= (vecino_der[1] - vecino_der[0]) else vecino_der
            elif vecino_izq is not None:
                elegido = vecino_izq
            elif vecino_der is not None:
                elegido = vecino_der
            else:
                continue

            for k in range(ini, fin):
                estados[k] = elegido[2]
            hubo_cambio = True
        if not hubo_cambio:
            break
    return estados


# ============================================================================
# FASE 5: DETECCIÓN Y CARACTERIZACIÓN
# ============================================================================
def detectar_change_points(secuencias, estados_por_secuencia, bloque_id=None, camino=''):
    change_points = []
    for seq, estados in zip(secuencias, estados_por_secuencia):
        for i in range(1, len(estados)):
            if estados[i] != estados[i - 1]:
                change_points.append({
                    'timestamp': seq[i][0],
                    'estado_anterior': int(estados[i - 1]),
                    'estado_nuevo': int(estados[i]),
                    'bloque_id': bloque_id if bloque_id is not None else '',
                    'camino': camino
                })
    return change_points


def caracterizar_segmentos(seq_list, estados_suaves_por_secuencia, intervalo_min):
    segmentos = []
    for seq_id, (seq, estados_suaves) in enumerate(zip(seq_list, estados_suaves_por_secuencia)):
        start_idx = 0
        estado_actual = estados_suaves[0]

        for i in range(1, len(estados_suaves)):
            if estados_suaves[i] != estado_actual:
                segmentos.append(_procesar_segmento(seq, start_idx, i - 1, seq_id, int(estado_actual), intervalo_min))
                start_idx = i
                estado_actual = estados_suaves[i]

        segmentos.append(_procesar_segmento(seq, start_idx, len(estados_suaves) - 1, seq_id, int(estado_actual), intervalo_min))

    return segmentos


def _procesar_segmento(seq, start_idx, end_idx, seq_id, estado, intervalo_min):
    rtts_seg = [rtt for _, rtt in seq[start_idx:end_idx + 1]]
    return {
        'seq_id': seq_id,
        'estado': estado,
        'start_ts': seq[start_idx][0],
        'end_ts': seq[end_idx][0],
        'n_ciclos': end_idx - start_idx + 1,
        'duracion_minutos': (end_idx - start_idx + 1) * intervalo_min,
        'media': float(np.mean(rtts_seg)),
        'mediana': float(np.median(rtts_seg)),
        'std': float(np.std(rtts_seg)),
        'min': float(np.min(rtts_seg)),
        'max': float(np.max(rtts_seg))
    }


def clasificar_tipo_degradacion(segmento, rtt_referencia):
    desviacion = segmento['mediana'] - rtt_referencia
    magnitud = abs(desviacion)
    duracion = segmento['duracion_minutos']
    prefijo = 'degradacion' if desviacion > 0 else 'mejora'

    if duracion > 60 and magnitud > UMBRAL_SEVERA_MS:
        return prefijo + '_severa_sostenida'
    elif duracion > 30 and magnitud > UMBRAL_MODERADA_MS:
        return prefijo + '_moderada_sostenida'
    elif duracion < 10 and magnitud > 10:
        return 'pico_transitorio'
    elif magnitud < 1:
        return 'regimen_base'
    else:
        return 'variacion_normal'


def clave_referencia(bloque, modo):
    if modo == 'longitud_ruta':
        if not bloque.get('tiene_ruta'):
            return bloque['longitud']
        return 'L{}:{}'.format(bloque['longitud'], bloque.get('ruta', ''))
    if modo == 'ruta':
        return bloque.get('ruta') or 'L{}'.format(bloque['longitud'])
    return bloque['longitud']


def calcular_referencias_por_ruta(rtts_por_longitud):
    return dict((lon, float(np.percentile(rtts, 25))) for lon, rtts in rtts_por_longitud.items() if rtts)


def clasificar_cambio_rtt(delta):
    magnitud = abs(delta)
    if magnitud > UMBRAL_SEVERA_MS:
        nivel = 'severa'
    elif magnitud > UMBRAL_MODERADA_MS:
        nivel = 'moderada'
    else:
        return 'sin_cambio_relevante'
    return ('degradacion_' if delta > 0 else 'mejora_') + nivel


def detectar_cambios_de_ruta(info_bloques, ventana):
    cambios = []
    for ant, sig in zip(info_bloques[:-1], info_bloques[1:]):
        if sig['idx'] != ant['idx'] + 1:
            continue
        w = min(ventana, ant['n'], sig['n'])
        antes = float(np.median(ant['rtts_fin'][-w:]))
        despues = float(np.median(sig['rtts_ini'][:w]))
        delta = despues - antes
        cambios.append({
            'timestamp': sig['start_ts'],
            'bloque_anterior': ant['bloque_id'],
            'bloque_siguiente': sig['bloque_id'],
            'longitud_anterior': ant['longitud'],
            'longitud_siguiente': sig['longitud'],
            'ruta_anterior': ant.get('ruta', ''),
            'ruta_siguiente': sig.get('ruta', ''),
            'rtt_antes': antes,
            'rtt_despues': despues,
            'delta_rtt': delta,
            'tipo_cambio': clasificar_cambio_rtt(delta),
            'ventana': w
        })
    return cambios


# ============================================================================
# FASE 5b: AGRUPAMIENTO DE SEGMENTOS CONSECUTIVOS
# ============================================================================
def agrupar_segmentos_consecutivos(segmentos):
    if not segmentos:
        return []

    grupos_raw = []
    current_group = []

    for seg in segmentos:
        if (not current_group or (current_group[-1]['tipo_degradacion'] == seg['tipo_degradacion']
                                  and current_group[-1].get('clave_ref') == seg.get('clave_ref'))):
            current_group.append(seg)
        else:
            grupos_raw.append(current_group)
            current_group = [seg]
    if current_group:
        grupos_raw.append(current_group)

    grupos_finales = []
    for idx, group in enumerate(grupos_raw):
        total_n = sum(s['n_ciclos'] for s in group)
        total_dur = sum(s['duracion_minutos'] for s in group)

        weighted_mean = sum(s['media'] * s['n_ciclos'] for s in group) / total_n
        sum_sq = sum(s['n_ciclos'] * (s['std'] ** 2 + s['media'] ** 2) for s in group)
        pooled_var = (sum_sq / total_n) - (weighted_mean ** 2)
        pooled_std = np.sqrt(max(0, pooled_var))

        min_val = min(s['min'] for s in group)
        max_val = max(s['max'] for s in group)
        median_proxy = max(group, key=lambda s: s['n_ciclos'])['mediana']

        grupos_finales.append({
            'grupo_id': idx + 1,
            'start_ts': group[0]['start_ts'],
            'end_ts': group[-1]['end_ts'],
            'n_ciclos': total_n,
            'duracion_minutos': total_dur,
            'media': weighted_mean,
            'mediana': median_proxy,
            'std': pooled_std,
            'min': min_val,
            'max': max_val,
            'tipo_degradacion': group[0]['tipo_degradacion'],
            'clave_ref': group[0].get('clave_ref', ''),
            'n_segmentos_originales': len(group)
        })

    return grupos_finales


# ============================================================================
# FASE 6: EXPORTACIÓN
# ============================================================================
def exportar_resultados(serie_completa, secuencias, estados_por_secuencia, estados_suaves_por_secuencia,
                        change_points, segmentos, output_dir, measurement_id, probe_id,
                        tipo_fusion=None, cambios_ruta=None, referencias=None):
    print("[FASE 6] Exportando resultados a: {}".format(output_dir))
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    ids_suffix = "_msm{}_probe{}".format(measurement_id, probe_id) if measurement_id and probe_id else ""
    fusion_suffix = "_macro" if tipo_fusion == 'manual' else ("_auto" if tipo_fusion == 'auto' else "")

    # 1. Estados ciclo a ciclo
    with open(os.path.join(output_dir, 'estados_hdphmm{}{}.csv'.format(ids_suffix, fusion_suffix)), 'w') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'rtt_ms', 'seq_id', 'state_raw', 'state'])
        for seq_id, (seq, crudos, suaves) in enumerate(zip(secuencias, estados_por_secuencia, estados_suaves_por_secuencia)):
            for (ts, rtt), e_crudo, e_suave in zip(seq, crudos, suaves):
                writer.writerow([ts, "{:.3f}".format(rtt), seq_id, int(e_crudo), int(e_suave)])

    # 2. Segmentos caracterizados
    path_segmentos = os.path.join(output_dir, 'segmentos_caracterizados{}{}.csv'.format(ids_suffix, fusion_suffix))
    with open(path_segmentos, 'w') as f:
        writer = csv.writer(f)
        writer.writerow(['seq_id', 'estado', 'start_ts', 'end_ts', 'n_ciclos', 'duracion_minutos',
                         'media', 'mediana', 'std', 'min', 'max', 'tipo_degradacion',
                         'bloque_id', 'longitud', 'rol_camino', 'rtt_referencia', 'desviacion_ms', 'clave_referencia'])
        for seg in segmentos:
            writer.writerow([
                seg['seq_id'], seg['estado'], seg['start_ts'], seg['end_ts'],
                seg['n_ciclos'], fmt_min(seg['duracion_minutos']), "{:.3f}".format(seg['media']),
                "{:.3f}".format(seg['mediana']), "{:.3f}".format(seg['std']),
                "{:.3f}".format(seg['min']), "{:.3f}".format(seg['max']), seg['tipo_degradacion'],
                seg.get('bloque_id', ''), seg.get('longitud', ''), seg.get('rol_camino', ''),
                "{:.3f}".format(seg['rtt_referencia']), "{:.3f}".format(seg['desviacion_ms']),
                seg.get('clave_ref', '')
            ])
    print("  - Segmentos caracterizados: {}".format(path_segmentos))

    # 2b. Segmentos caracterizados AGRUPADOS
    segmentos_agrupados = agrupar_segmentos_consecutivos(segmentos)
    path_agrupados = os.path.join(output_dir, 'segmentos_caracterizados_agrupados{}{}.csv'.format(ids_suffix, fusion_suffix))
    with open(path_agrupados, 'w') as f:
        writer = csv.writer(f)
        writer.writerow(['grupo_id', 'start_ts', 'end_ts', 'n_ciclos', 'duracion_minutos',
                         'media', 'mediana', 'std', 'min', 'max', 'tipo_degradacion',
                         'clave_referencia', 'n_segmentos_originales'])
        for grp in segmentos_agrupados:
            writer.writerow([
                grp['grupo_id'], grp['start_ts'], grp['end_ts'],
                grp['n_ciclos'], fmt_min(grp['duracion_minutos']),
                "{:.3f}".format(grp['media']), "{:.3f}".format(grp['mediana']),
                "{:.3f}".format(grp['std']), "{:.3f}".format(grp['min']),
                "{:.3f}".format(grp['max']), grp['tipo_degradacion'],
                grp.get('clave_ref', ''), grp['n_segmentos_originales']
            ])
    print("  - Segmentos agrupados: {} ({} grupos)".format(path_agrupados, len(segmentos_agrupados)))

    # 2c. Cambios de ruta
    cambios_ruta = cambios_ruta or []
    path_cr = os.path.join(output_dir, 'cambios_de_ruta{}{}.csv'.format(ids_suffix, fusion_suffix))
    with open(path_cr, 'w') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'bloque_anterior', 'bloque_siguiente', 'longitud_anterior', 'longitud_siguiente',
                         'delta_saltos', 'rtt_antes_ms', 'rtt_despues_ms', 'delta_rtt_ms', 'tipo_cambio', 'ciclos_ventana',
                         'ruta_anterior', 'ruta_siguiente'])
        for c in cambios_ruta:
            writer.writerow([
                c['timestamp'], c['bloque_anterior'], c['bloque_siguiente'], c['longitud_anterior'],
                c['longitud_siguiente'], c['longitud_siguiente'] - c['longitud_anterior'],
                "{:.3f}".format(c['rtt_antes']), "{:.3f}".format(c['rtt_despues']),
                "{:.3f}".format(c['delta_rtt']), c['tipo_cambio'], c['ventana'],
                c.get('ruta_anterior', ''), c.get('ruta_siguiente', '')
            ])
    print("  - Cambios de ruta: {} ({} cambios)".format(path_cr, len(cambios_ruta)))

    # 3. Puntos de cambio (ahora incluye bloque_id y camino para el cruce posterior)
    path_cp = os.path.join(output_dir, 'change_points{}{}.csv'.format(ids_suffix, fusion_suffix))
    with open(path_cp, 'w') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'estado_anterior', 'estado_nuevo', 'bloque_id', 'camino'])
        for cp in change_points:
            writer.writerow([cp['timestamp'], cp['estado_anterior'], cp['estado_nuevo'],
                             cp.get('bloque_id', ''), cp.get('camino', '')])
    print("  - Puntos de cambio: {} ({} eventos)".format(path_cp, len(change_points)))

    # 4. Resumen ejecutivo
    with open(os.path.join(output_dir, 'resumen_ejecucion{}{}.txt'.format(ids_suffix, fusion_suffix)), 'w') as f:
        f.write("=" * 70 + "
RESUMEN DE EJECUCIÓN HDP-HMM (ANÁLISIS POR BLOQUES)
" + "=" * 70 + "

")
        if measurement_id and probe_id:
            f.write("Measurement ID: {}
Probe ID: {}

".format(measurement_id, probe_id))
        f.write("Fecha: {}
Dataset: {} puntos temporales
".format(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), len(serie_completa)))
        f.write("Rango temporal: {} a {}
Tipo de fusión: {}

".format(serie_completa[0][0], serie_completa[-1][0], tipo_fusion or 'Ninguna'))

        rtts = [rtt for _, rtt, _ in serie_completa]
        f.write("--- ESTADÍSTICAS DE RTT ---
Min: {:.2f} ms
Max: {:.2f} ms
Media: {:.2f} ms
Desv. Est.: {:.2f} ms

".format(
            min(rtts), max(rtts), np.mean(rtts), np.std(rtts)))

        f.write("--- MODELO HDP-HMM ---
Estados activos: {}
Change-points detectados: {}

".format(
            len(set(int(e) for arr in estados_por_secuencia for e in arr)), len(change_points)))

        f.write("--- CARACTERIZACIÓN DE SEGMENTOS ---
")
        f.write("Total de segmentos originales: {}
".format(len(segmentos)))
        f.write("Total de grupos agrupados: {}
".format(len(segmentos_agrupados)))
        f.write("Reducción: {:.1f}%

".format(100.0 * (1 - len(segmentos_agrupados) / max(len(segmentos), 1))))

        tipo_counts = defaultdict(int)
        for seg in segmentos:
            tipo_counts[seg['tipo_degradacion']] += 1
        f.write("Distribución de segmentos originales:
")
        for tipo, count in sorted(tipo_counts.items(), key=lambda x: -x[1]):
            f.write("  {}: {} segmentos
".format(tipo, count))

        tipo_counts_agrup = defaultdict(int)
        for grp in segmentos_agrupados:
            tipo_counts_agrup[grp['tipo_degradacion']] += 1
        f.write("
Distribución de grupos agrupados:
")
        for tipo, count in sorted(tipo_counts_agrup.items(), key=lambda x: -x[1]):
            f.write("  {}: {} grupos
".format(tipo, count))

        f.write("
--- RTT DE REFERENCIA POR RUTA (P25) ---
")
        for lon in sorted((referencias or {}).keys()):
            f.write("  {}: {:.2f} ms
".format(lon, referencias[lon]))
        f.write("
--- CAMBIOS DE RUTA ---
Cambios de ruta clasificados: {}
".format(len(cambios_ruta)))
        for c in cambios_ruta:
            f.write("  B{}->B{} ({}->{} saltos): {:.2f} -> {:.2f} ms (delta {:+.2f}) {}
".format(
                c['bloque_anterior'], c['bloque_siguiente'], c['longitud_anterior'], c['longitud_siguiente'],
                c['rtt_antes'], c['rtt_despues'], c['delta_rtt'], c['tipo_cambio']))
        f.write("
--- PUNTOS DE CAMBIO ---
Puntos de cambio detectados: {}
".format(len(change_points)))
        f.write("
" + "=" * 70 + "
")


# ============================================================================
# FUNCIÓN PRINCIPAL
# ============================================================================
def main():
    parser = argparse.ArgumentParser(description="HDP-HMM con bnpy para segmentación de latencia en RIPE Atlas (v6)")
    parser.add_argument('--json-crudo', required=True, help='Archivo .json crudo descargado de RIPE Atlas Path Analysis')
    parser.add_argument('--bloques-csv', required=True, help='CSV bloques_longitud_msm<ID>_probe<ID>.csv de verificar_caminos.py')
    parser.add_argument('--tramos-csv', required=True, help='CSV tramos_msm<ID>_probe<ID>.csv de verificar_caminos.py')
    parser.add_argument('--interval', type=float, required=True,
                        help='Intervalo de medicion de la sonda en segundos (p. ej. 900 o 1800)')
    parser.add_argument('--output-dir', default='resultados_hdphmm', help='Directorio de salida')
    parser.add_argument('--dest-hop', type=int, default=None, help='Hop fijo de destino (default: último salto de la traza)')
    parser.add_argument('--gap-minutes', type=float, default=90.0, help='Hueco temporal máximo continuo (min)')
    parser.add_argument('--K', type=int, default=15, help='Truncamiento de estados')
    parser.add_argument('--nlap', type=int, default=100, help='Pasadas de entrenamiento')
    parser.add_argument('--trans-alpha', type=float, default=0.5, help='Concentración transiciones')
    parser.add_argument('--start-alpha', type=float, default=10.0, help='Concentración inicial')
    parser.add_argument('--hmm-kappa', type=float, default=1000.0, help='Sticky-ness')
    parser.add_argument('--sF', type=float, default=1.0, help='Escala covarianza prior')
    parser.add_argument('--min-dwell', type=int, default=3, help='Dwell mínimo (suavizado)')
    parser.add_argument('--seed', type=int, default=0, help='Semilla aleatoria')
    parser.add_argument('--bnpy-outdir', default='./bnpy-output', help='Carpeta bnpy')
    parser.add_argument('--alg-name', default='moVB', help='Algoritmo bnpy')

    parser.add_argument('--macro-estados', action='store_true', help='Fusionar estados manualmente')
    parser.add_argument('--mapa-macro', type=str, default=None, help='Archivo CSV con mapa personalizado')
    parser.add_argument('--fusion-auto', action='store_true', help='Fusionar estados automáticamente por Bhattacharyya')
    parser.add_argument('--percentil-outliers', type=float, default=0.0,
                        help='Descarta por bloque los ciclos con RTT por encima de este percentil (default 0 = desactivado)')
    parser.add_argument('--clave-referencia', choices=['longitud_ruta', 'longitud', 'ruta'], default='longitud_ruta',
                        help="Clave que define 'la misma ruta' para el RTT de referencia (P25) y agrupamiento")
    parser.add_argument('--ventana-borde', type=int, default=10,
                        help='Ciclos a cada lado de la frontera entre bloques para medir el cambio de RTT (default 10)')
    parser.add_argument('--umbral-db', type=float, default=0.5, help='Distancia de Bhattacharyya máxima (default: 0.5)')

    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval debe ser mayor que 0 (segundos entre ciclos)")
    if args.ventana_borde < 1:
        parser.error("--ventana-borde debe ser al menos 1")
    intervalo_min = args.interval / 60.0

    print("=" * 70)
    print("HDP-HMM con bnpy para Segmentación de Latencia en RIPE Atlas (v6 - JSON + Tramos)")
    print("=" * 70)
    print("Python: {}".format(sys.version.split()[0]))
    print("NumPy: {}".format(np.__version__))
    print("Intervalo de medición: {:g} s ({:g} min por ciclo)".format(args.interval, intervalo_min))
    print("=" * 70)

    ventanas_excluidas = cargar_exclusiones_desde_tramos(args.tramos_csv)
    serie_completa, longitudes, cambios_longitud, msm_json, prb_json = cargar_json_crudo(
        args.json_crudo, dest_hop=args.dest_hop, ventanas_excluidas=ventanas_excluidas
    )

    measurement_id = msm_json
    probe_id = prb_json
    if not measurement_id or not probe_id:
        measurement_id, probe_id = extraer_ids_de_nombre(args.json_crudo)

    if measurement_id and probe_id:
        print("Measurement ID: {}
Probe ID: {}".format(measurement_id, probe_id))
    print("=" * 70)

    bloques = cargar_bloques_desde_csv(args.bloques_csv)
    if args.clave_referencia != 'longitud' and not any(b['tiene_ruta'] for b in bloques):
        print("[AVISO] --clave-referencia {}, pero el CSV de bloques no trae columna de ruta: se usa longitud.".format(
            args.clave_referencia))
    print("  - Clave de referencia: {}".format(args.clave_referencia))

    if not serie_completa or not bloques:
        print("[ERROR] No se pudieron cargar los datos del JSON o los bloques.")
        sys.exit(1)

    print("
[FASE 2] Procesando {} bloques coherentes...".format(len(bloques)))

    todos_segmentos = []
    todos_change_points = []
    estados_por_secuencia_global = []
    estados_suaves_por_secuencia_global = []
    secuencias_global = []
    rtts_por_longitud = defaultdict(list)
    info_bloques = []
    tipo_fusion = None

    for idx, bloque in enumerate(bloques):
        print("
  [BLOQUE {}/{}] ID: {}, Longitud: {} hops, Ciclos esperados: {} [{}]".format(
            idx + 1, len(bloques), bloque['bloque_id'], bloque['longitud'],
            bloque['ciclos'], bloque.get('rol_camino', '')))

        sub_serie = extraer_sub_serie(serie_completa, bloque)
        if len(sub_serie) < 10:
            print("    -> Bloque demasiado pequeño (<10 ciclos), omitido.")
            continue

        if args.percentil_outliers > 0:
            rtts_bloque = [rtt for _, rtt in sub_serie]
            umbral_p = np.percentile(rtts_bloque, args.percentil_outliers)
            sub_serie_filtrada = [(ts, rtt) for ts, rtt in sub_serie if rtt <= umbral_p]
            n_filtrados = len(sub_serie) - len(sub_serie_filtrada)
            print("    -> Outliers filtrados (RTT > P{:g}={:.2f}ms): {}".format(
                args.percentil_outliers, umbral_p, n_filtrados))
            sub_serie = sub_serie_filtrada

            if len(sub_serie) < 10:
                print("    -> Bloque demasiado pequeño tras filtrar outliers, omitido.")
                continue
        else:
            print("    -> Sin filtro de outliers por percentil (RTT max del bloque: {:.2f}ms)".format(
                max(rtt for _, rtt in sub_serie)))

        print("    -> Ciclos extraídos para análisis: {}".format(len(sub_serie)))

        rtts_sub = [rtt for _, rtt in sub_serie]
        rtts_por_longitud[clave_referencia(bloque, args.clave_referencia)].extend(rtts_sub)
        info_bloques.append({
            'idx': idx,
            'bloque_id': bloque['bloque_id'],
            'longitud': bloque['longitud'],
            'ruta': bloque.get('ruta', ''),
            'start_ts': sub_serie[0][0],
            'n': len(rtts_sub),
            'rtts_ini': rtts_sub[:args.ventana_borde],
            'rtts_fin': rtts_sub[-args.ventana_borde:]
        })

        secuencias = cortar_en_secuencias(sub_serie, args.gap_minutes)
        secuencias = [s for s in secuencias if len(s) >= 2]

        if not secuencias:
            print("    -> No quedaron secuencias utilizables.")
            continue

        hmodel, Data, estados_por_secuencia = correr_hdphmm(
            secuencias, K=args.K, nlap=args.nlap, transAlpha=args.trans_alpha,
            startAlpha=args.start_alpha, hmmKappa=args.hmm_kappa, sF=args.sF,
            seed=args.seed, bnpy_outdir=args.bnpy_outdir, alg_name=args.alg_name)

        if estados_por_secuencia is None:
            continue

        estados_trabajo = estados_por_secuencia

        if args.fusion_auto:
            todos_rtts = [rtt for seq in secuencias for (_, rtt) in seq]
            estados_trabajo, _ = fusionar_estados_automatico(estados_por_secuencia, todos_rtts, args.umbral_db)
            tipo_fusion = 'auto'
        elif args.macro_estados:
            mapa_fusion = cargar_mapa_macro_estados(args.mapa_macro)
            estados_trabajo = [[mapa_fusion.get(int(e), int(e)) for e in seq] for seq in estados_por_secuencia]
            tipo_fusion = 'manual'

        estados_suaves = [suavizar_estados(arr, args.min_dwell) for arr in estados_trabajo]

        segmentos = caracterizar_segmentos(secuencias, estados_suaves, intervalo_min)
        for seg in segmentos:
            seg['bloque_id'] = bloque['bloque_id']
            seg['longitud'] = bloque['longitud']
            seg['rol_camino'] = bloque.get('rol_camino', '')
            seg['clave_ref'] = clave_referencia(bloque, args.clave_referencia)
        todos_segmentos.extend(segmentos)

        cps = detectar_change_points(secuencias, estados_suaves,
                                     bloque_id=bloque['bloque_id'],
                                     camino=bloque.get('ruta', ''))
        todos_change_points.extend(cps)

        estados_por_secuencia_global.extend(estados_por_secuencia)
        estados_suaves_por_secuencia_global.extend(estados_suaves)
        secuencias_global.extend(secuencias)

    rtts = [rtt for _, rtt, _ in serie_completa]
    referencias = calcular_referencias_por_ruta(rtts_por_longitud)
    print("
  - RTT de referencia por ruta (P25 de los ciclos con la misma clave: {}):".format(
        args.clave_referencia))
    for lon in sorted(referencias):
        print("      {}{}: {:.2f} ms ({} ciclos)".format(
            lon, " saltos" if isinstance(lon, int) else "", referencias[lon], len(rtts_por_longitud[lon])))
    print("  - (Informativo) P25 global de la serie: {:.2f}ms".format(np.percentile(rtts, 25)))

    for seg in todos_segmentos:
        ref = referencias[seg['clave_ref']]
        seg['rtt_referencia'] = ref
        seg['desviacion_ms'] = seg['mediana'] - ref
        seg['tipo_degradacion'] = clasificar_tipo_degradacion(seg, ref)

    cambios_ruta = detectar_cambios_de_ruta(info_bloques, args.ventana_borde)
    print("  - Cambios de ruta clasificados: {}".format(len(cambios_ruta)))
    for c in cambios_ruta:
        print("      B{}->B{} ({}->{} saltos): {:.2f} -> {:.2f} ms (delta {:+.2f}) {}".format(
            c['bloque_anterior'], c['bloque_siguiente'], c['longitud_anterior'], c['longitud_siguiente'],
            c['rtt_antes'], c['rtt_despues'], c['delta_rtt'], c['tipo_cambio']))

    print("  - Puntos de cambio detectados: {}".format(len(todos_change_points)))

    exportar_resultados(
        serie_completa, secuencias_global, estados_por_secuencia_global, estados_suaves_por_secuencia_global,
        todos_change_points, todos_segmentos, args.output_dir,
        measurement_id, probe_id, tipo_fusion=tipo_fusion, cambios_ruta=cambios_ruta, referencias=referencias)

    print("
" + "=" * 70)
    print("EJECUCIÓN COMPLETADA EXITOSAMENTE")
    print("=" * 70)
    print("Resultados disponibles en: {}".format(args.output_dir))


if __name__ == '__main__':
    main()
