import json
import sys
from collections import Counter
from itertools import groupby
import pandas as pd

def extraer_as_ixp_path(hops: list) -> str:
    """
    Construye el camino colapsado conservando ASNs e IXPs explícitos.
    Ignora saltos intermedios donde tanto 'asn' como 'ixp' son null.
    """
    tokens = []
    for h in hops:
        if h.get("asn") is not None:
            tokens.append(f"AS{h['asn']}")
        elif h.get("ixp") is not None:
            tokens.append(f"IXP:{h['ixp']}")
            
    camino_colapsado = [clave for clave, _ in groupby(tokens)]
    return " -> ".join(camino_colapsado) if camino_colapsado else "SIN_AS_RESOLUBLE"

def clasificar_persistencia(ciclos: int, saltos: int, saltos_modales: int, alcanzado: bool) -> str:
    """
    Clasifica la persistencia del bloque según la cantidad de ciclos y la longitud modal.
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

def imprimir_resumen_cli(df_bloques: pd.DataFrame, msm_id: int, probe_id: int, saltos_modales: int, ruta_csv: str):
    """
    Imprime un resumen estructurado en la terminal, incluyendo las ventanas de tiempo
    de cada aparición por cada camino único detectado.
    """
    total_ciclos = df_bloques["ciclos"].sum()
    ciclos_ok = df_bloques[df_bloques["estado_alcance"] == "ALCANZADO"]["ciclos"].sum()
    ciclos_fail = total_ciclos - ciclos_ok
    pct_ok = (ciclos_ok / total_ciclos * 100) if total_ciclos > 0 else 0

    inicio_global = df_bloques["inicio"].iloc[0]
    fin_global = df_bloques["fin"].iloc[-1]

    print("\n" + "=" * 95)
    print(f" RESUMEN DE VERIFICACIÓN DE CAMINOS | MSM ID: {msm_id} | PROBE ID: {probe_id}")
    print("=" * 95)
    print(f" Ventana analizada : {inicio_global}  -->  {fin_global}")
    print(f" Total de ciclos   : {total_ciclos} (Alcanzados: {ciclos_ok} [{pct_ok:.2f}%] | Fallidos: {ciclos_fail})")
    print(f" Saltos IP modales : {saltos_modales}")
    print(f" Total de bloques  : {len(df_bloques)}")
    print("-" * 95)

    # 1. Resumen por categoría de persistencia
    print(" DISTRIBUCIÓN POR PERSISTENCIA:")
    resumen_pers = (
        df_bloques.groupby("persistencia")
        .agg(bloques=("bloque_id", "count"), ciclos=("ciclos", "sum"))
        .sort_values(by="ciclos", ascending=False)
    )
    for pers, row in resumen_pers.iterrows():
        pct_c = (row["ciclos"] / total_ciclos * 100)
        print(f"   • {pers:<25} : {row['bloques']:>3} bloques | {row['ciclos']:>5} ciclos ({pct_c:>5.2f}%)")

    print("-" * 95)

    # 2. Desglose de ventanas de tiempo por cada camino único
    print(" CAMINOS ÚNICOS Y SUS VENTANAS DE TIEMPO:")
    
    # Ordenar caminos únicos por volumen total de ciclos descendente
    orden_caminos = (
        df_bloques.groupby("as_ixp_path")["ciclos"]
        .sum()
        .sort_values(ascending=False)
        .index
    )

    for path in orden_caminos:
        sub_df = df_bloques[df_bloques["as_ixp_path"] == path]
        ciclos_path = sub_df["ciclos"].sum()
        pct_path = (ciclos_path / total_ciclos * 100)
        
        print(f"\n >> CAMINO: {path}")
        print(f"    Total: {ciclos_path} ciclos ({pct_path:.2f}%) en {len(sub_df)} bloques")
        
        for _, row in sub_df.iterrows():
            print(
                f"      - Bloque #{row['bloque_id']:<2} | "
                f"{row['inicio']} -> {row['fin']} | "
                f"{row['ciclos']:>4} ciclos | "
                f"{row['saltos']:>2} hops | "
                f"[{row['persistencia']}]"
            )

    print("\n" + "=" * 95)
    print(f" [OK] CSV exportado en: {ruta_csv}\n")

def verificar_caminos(ruta_json: str, ruta_salida_csv: str = None) -> pd.DataFrame:
    with open(ruta_json, "r", encoding="utf-8") as f:
        data = json.load(f)

    msm_id = data.get("measurementId")
    probe_id = data.get("sourceProbeId")
    traceroutes = data.get("traceroutes", [])

    if not traceroutes:
        raise ValueError(f"El archivo {ruta_json} no contiene traceroutes.")

    # 1. Ordenar cronológicamente
    traceroutes_ord = sorted(traceroutes, key=lambda x: x["timestamp"])

    # 2. Procesar cada ciclo
    registros_ciclos = []
    for tr in traceroutes_ord:
        path = tr.get("path", [])
        if not path:
            continue

        ultimo_salto = path[-1]
        alcanzado = (ultimo_salto.get("ip") is not None) and (ultimo_salto.get("rtt") is not None)
        cantidad_saltos = len(path)
        as_path = extraer_as_ixp_path(path) if alcanzado else "NO_ALCANZADO"

        registros_ciclos.append({
            "datetime": tr["datetime"],
            "timestamp": tr["timestamp"],
            "alcanzado": alcanzado,
            "as_ixp_path": as_path,
            "saltos": cantidad_saltos
        })

    df_ciclos = pd.DataFrame(registros_ciclos)

    # 3. Calcular longitud de saltos modal
    saltos_validos = df_ciclos[df_ciclos["alcanzado"]]["saltos"]
    if not saltos_validos.empty:
        saltos_modales = Counter(saltos_validos).most_common(1)[0][0]
    else:
        saltos_modales = Counter(df_ciclos["saltos"]).most_common(1)[0][0]

    # 4. Agrupar ciclos consecutivos idénticos
    cambio_bloque = (
        (df_ciclos["alcanzado"] != df_ciclos["alcanzado"].shift()) |
        (df_ciclos["as_ixp_path"] != df_ciclos["as_ixp_path"].shift()) |
        (df_ciclos["saltos"] != df_ciclos["saltos"].shift())
    )
    df_ciclos["bloque_id"] = cambio_bloque.cumsum()

    # 5. Consolidar bloques
    bloques = []
    for bloque_id, grupo in df_ciclos.groupby("bloque_id"):
        ciclos = len(grupo)
        alcanzado = bool(grupo["alcanzado"].iloc[0])
        as_path = grupo["as_ixp_path"].iloc[0]
        saltos = int(grupo["saltos"].iloc[0])

        persistencia = clasificar_persistencia(ciclos, saltos, saltos_modales, alcanzado)

        bloques.append({
            "msm_id": msm_id,
            "probe_id": probe_id,
            "bloque_id": int(bloque_id),
            "inicio": grupo["datetime"].iloc[0],
            "fin": grupo["datetime"].iloc[-1],
            "ciclos": ciclos,
            "estado_alcance": "ALCANZADO" if alcanzado else "NO_ALCANZADO",
            "as_ixp_path": as_path,
            "saltos": saltos,
            "saltos_modales": int(saltos_modales),
            "persistencia": persistencia
        })

    df_bloques = pd.DataFrame(bloques)

    if ruta_salida_csv is None:
        ruta_salida_csv = f"bloques_msm{msm_id}_probe{probe_id}.csv"

    df_bloques.to_csv(ruta_salida_csv, index=False, encoding="utf-8")
    imprimir_resumen_cli(df_bloques, msm_id, probe_id, saltos_modales, ruta_salida_csv)

    return df_bloques

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python verificar_caminos.py <ruta_archivo.json>")
        sys.exit(1)

    verificar_caminos(sys.argv[1])
