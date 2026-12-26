#!/usr/bin/env python3
"""
Genera las URL de RIPE Atlas Path Analysis para un rango de fechas dado, para
una o varias sondas de una misma medición, sin descargar ni procesar ninguna
medición -- pensado para abrir rápido en el navegador el mismo tramo que
reporta extract_traceroute_v2.py y poder contrastar a mano ("changes
detected") durante la validación cruzada.

Uso con una sonda (igual que antes):
    python3 pathanalysis_url.py --measurement-id 59176905 --probe-id 23108 \
        --start-time "2026-03-02 12:00" --stop-time "2026-04-04 12:00"

Uso con varias sondas (separadas por espacios, por comas, o repitiendo -p):
    python3 pathanalysis_url.py -m 223088524 -p 1008832 1005002 65322 64447 1017158 \
        --start-time "2026-10-14 18:19" --stop-time "2026-12-19 18:19"
    python3 pathanalysis_url.py -m 223088524 -p 1008832,1005002,65322 \
        --start-time "2026-10-14 18:19" --stop-time "2026-12-19 18:19"

Imprime por stdout una URL por línea, en el orden en que se pidieron las
sondas (sin texto adicional, para poder usarlo directo en un pipe). Con
--etiquetar cada línea es "<probe_id><TAB><url>". Ejemplos:
    xdg-open "$(python3 pathanalysis_url.py -m ... -p 23108 --start-time ... --stop-time ...)"
    python3 pathanalysis_url.py -m ... -p 1 2 3 --start-time ... --stop-time ... | xargs -n1 xdg-open
    python3 pathanalysis_url.py -m ... -p 1 2 3 --start-time ... --stop-time ... --etiquetar > urls.tsv

Las sondas repetidas se ignoran (se avisa por stderr, que no mezcla con la
salida). Si algún dato es inválido no se imprime ninguna URL.

Nota sobre 'window': Path Analysis lo interpreta como el RADIO alrededor
de 'center', no como el rango total -- confirmado empíricamente
comparando el 'window' pasado contra el 'Found N traceroute(s) from .. to
..' que reporta la propia UI (ver measurement 59176905/probe 23108: para
cubrir 2026-03-02 12:00 → 2026-04-04 12:00 completo, RIPE generó
center=2026-03-19T00:00:00Z y window=1425600000, que es exactamente la
mitad del rango). Por eso acá 'window' se calcula como la mitad del
rango pedido y 'center' como su punto medio.
"""
import argparse
import sys
from datetime import datetime, timezone


def parse_dt(dt_str):
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(dt_str.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"Formato de fecha no válido: {dt_str!r} (usar 'YYYY-MM-DD HH:MM[:SS]', UTC)")


def parse_probes(valores):
    """Une los valores de -p (separados por espacios, comas o punto y coma) en una lista de ids sin repetir,
    en el orden pedido. Devuelve (probes, repetidas)."""
    probes, repetidas = [], []
    # con action="append" y nargs="+", cada -p entrega una lista: se aplanan todas, en el orden pedido
    planos = [v for grupo in valores for v in (grupo if isinstance(grupo, list) else [grupo])]
    for valor in planos:
        for tok in valor.replace(";", ",").split(","):
            tok = tok.strip()
            if not tok:
                continue
            try:
                p = int(tok)
            except ValueError:
                raise ValueError(f"probe-id no válido: {tok!r} (debe ser un número entero)")
            if p <= 0:
                raise ValueError(f"probe-id no válido: {tok!r} (debe ser positivo)")
            if p in probes:
                repetidas.append(p)
            else:
                probes.append(p)
    if not probes:
        raise ValueError("--probe-id necesita al menos una sonda")
    return probes, repetidas


def build_url(measurement_id, probe_id, start, stop):
    if stop <= start:
        raise ValueError("--stop-time debe ser posterior a --start-time")
    start_ms = int(start.timestamp() * 1000)
    stop_ms = int(stop.timestamp() * 1000)
    window_ms = (stop_ms - start_ms) // 2   # radio -- ver nota en el docstring del módulo
    center_ms = start_ms + window_ms        # punto medio del rango pedido
    center_iso = datetime.fromtimestamp(center_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        "https://atlas.ripe.net/pathanalysis/embed?"
        f"sourceProbeId={probe_id}&measurementId={measurement_id}&"
        f"sequentialMode=true&center={center_iso}&window={window_ms}"
    )


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Genera las URL de RIPE Atlas Path Analysis para un rango de fechas, de una o varias sondas.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--measurement-id", "-m", type=int, required=True)
    parser.add_argument("--probe-id", "-p", nargs="+", action="append", required=True, metavar="PROBE",
                         help="Una o varias sondas: separadas por espacios (-p 1 2 3), por comas (-p 1,2,3) "
                              "o repitiendo -p. Se imprime una URL por sonda, en ese orden.")
    parser.add_argument("--start-time", type=str, required=True,
                         help="Formato 'YYYY-MM-DD HH:MM[:SS]', en UTC (igual que extract_traceroute_v2.py)")
    parser.add_argument("--stop-time", type=str, required=True,
                         help="Formato 'YYYY-MM-DD HH:MM[:SS]', en UTC (igual que extract_traceroute_v2.py)")
    parser.add_argument("--etiquetar", "-l", action="store_true",
                         help="Imprime '<probe_id><TAB><url>' en cada línea en vez de solo la URL")
    return parser.parse_args()


def main():
    args = parse_arguments()
    try:
        start = parse_dt(args.start_time)
        stop = parse_dt(args.stop_time)
        probes, repetidas = parse_probes(args.probe_id)
        urls = [(p, build_url(args.measurement_id, p, start, stop)) for p in probes]
    except ValueError as e:
        print(f"❌ {e}", file=sys.stderr)
        sys.exit(1)
    if repetidas:
        print("⚠ sondas repetidas ignoradas: " + ", ".join(str(p) for p in repetidas), file=sys.stderr)
    for p, url in urls:
        print(f"{p}\t{url}" if args.etiquetar else url)


if __name__ == "__main__":
    main()
