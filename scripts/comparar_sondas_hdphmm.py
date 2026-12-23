#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
comparar_sondas_hdphmm.py
=========================
Compara, DESPUES de correr HDP-HMM, los segmentos de varias sondas de una misma
measurement de RIPE Atlas. NO modifica ni llama al script HDP-HMM: solo lee sus
CSV  segmentos_caracterizados_measurement<M>_probe<P>_auto.csv  (o un texto
pegado con secciones "== <probe>") y escribe UN archivo .html con tablas y resumen.

Que calcula (todo sobre una grilla comun de ciclos de --interval segundos):
  1. Resumen por sonda: baseline, puntos de cambio, % de tiempo elevado.
  2. Fraccion de tiempo elevado y desvio medio en ventanas (previa al cambio de
     ruta, episodios, calma...), por sonda.
  3. Episodios simultaneos detectados (>= --frac-sim de las sondas elevadas).
  4. Correlacion phi entre series elevada/no-elevada, con p por
     desplazamiento circular (nulo de permutacion).
  5. Coincidencia de puntos de cambio (+-tol ciclos) con p por desplazamiento circular.
  6. Linea de tiempo (SVG) y lectura automatica orientativa.

Definiciones (decisiones del analista, ajustables por flags):
  * nivel de un ciclo = mediana del segmento que lo cubre.
  * baseline de la sonda = percentil --baseline-pct (20) de sus niveles en el
    rango comun. En sondas ruidosas o sin regimen_base sobreestima o subestima:
    usar --baseline "sonda=ms,..." para fijarlo a mano.
  * elevado = nivel - baseline > --umbral-elev ms (3.0).

Uso (solo numpy; Python 3):
  python3 comparar_sondas_hdphmm.py --measurement 216630138 \
      --sondas 10661,60598,15483 --controles 1017158,64447 \
      --cambio "2026-12-10 05:30" --interval 1800 \
      --desde "2026-12-05 03:00" --hasta "2026-12-20 23:30" \
      --dir-resultados . --salida comparativa_hdphmm_216630138.html

  Los CSV se buscan en  <dir-resultados>/resultados_hdphmm_<P>/segmentos_caracterizados_measurement<M>_probe<P>_auto.csv
  (cambiable con --patron). Alternativa: --texto archivo.txt con secciones "== <probe>"
  y cabecera start_ts,end_ts,n_ciclos,mediana,tipo_degradacion,bloque_id,desviacion_ms.
  Ventanas propias: --ventanas "previa|2026-12-09 23:30|2026-12-10 05:30;ep1|2026-12-10 22:00|2026-12-11 03:30"
"""
import argparse, csv, sys, os, html
from datetime import datetime, timedelta
import numpy as np

ALIAS = {
    "start": ["start_ts", "inicio", "start", "ts_inicio", "fecha_inicio"],
    "end": ["end_ts", "fin", "end", "ts_fin", "fecha_fin"],
    "n": ["n_ciclos", "ciclos"],
    "med": ["mediana", "mediana_ms", "median", "rtt_mediana"],
    "tipo": ["tipo_degradacion", "tipo"],
    "bloque": ["bloque_id", "bloque"],
}

def parse_ts(s):
    s = s.strip()
    try:
        return datetime.fromisoformat(s).replace(tzinfo=None)
    except ValueError:
        pass
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, f)
        except ValueError:
            pass
    raise ValueError("fecha no reconocida: %r" % s)

def mapear(cols, origen):
    low = {c.strip().lower(): c for c in cols}
    m = {}
    for k, al in ALIAS.items():
        for a in al:
            if a in low:
                m[k] = low[a]
                break
    faltan = [k for k in ("start", "end", "med") if k not in m]
    if faltan:
        sys.exit("ERROR: en %s faltan columnas para %s. Columnas encontradas: %s"
                 % (origen, faltan, list(cols)))
    return m

def segs_desde_filas(rows, cols, origen):
    m = mapear(cols, origen)
    out = []
    for r in rows:
        try:
            med = float(r[m["med"]])
        except (ValueError, TypeError):
            continue
        if med != med:
            continue
        out.append({"s": parse_ts(r[m["start"]]), "e": parse_ts(r[m["end"]]), "med": med,
                    "tipo": r.get(m.get("tipo", ""), "") or "", "bloque": r.get(m.get("bloque", ""), "") or ""})
    out.sort(key=lambda d: d["s"])
    return out

def leer_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        rows = list(rd)
        return segs_desde_filas(rows, rd.fieldnames or [], path)

def leer_texto(path):
    secs, cur, buf = {}, None, []
    def cierra():
        if cur is not None and buf:
            rd = csv.DictReader(buf)
            secs[cur] = segs_desde_filas(list(rd), rd.fieldnames or [], "%s [%s]" % (path, cur))
    with open(path, encoding="utf-8") as f:
        for l in f.read().splitlines():
            if l.startswith("== "):
                cierra(); cur = l[3:].strip(); buf = []
            elif l.strip():
                buf.append(l)
    cierra()
    return secs

def phi(x, y):
    m = ~np.isnan(x) & ~np.isnan(y)
    if m.sum() < 50:
        return np.nan
    a, b = x[m], y[m]
    if a.std() == 0 or b.std() == 0:
        return np.nan
    return float(np.corrcoef(a, b)[0, 1])

def runs(mask, gap=2):
    """tramos [i,j] de True, uniendo huecos <= gap"""
    idx = np.flatnonzero(mask)
    out = []
    for i in map(int, idx):
        if out and i - out[-1][1] <= gap + 1:
            out[-1][1] = i
        else:
            out.append([i, i])
    return out

def fmt(x, nd=1, signo=False):
    if x is None or (isinstance(x, float) and np.isnan(x)):
        return "–"
    return ("%+.*f" if signo else "%.*f") % (nd, x)

def main():
    ap = argparse.ArgumentParser(description="Comparativa post-HDP-HMM entre sondas de una measurement (salida .html)")
    ap.add_argument("--measurement", required=True)
    ap.add_argument("--sondas", required=True, help="sondas de interes (coma). Ej: 10661,60598,15483")
    ap.add_argument("--controles", default="", help="sondas de control (coma), opcional")
    ap.add_argument("--dir-resultados", default=".")
    ap.add_argument("--patron", default="resultados_hdphmm_{P}/segmentos_caracterizados_measurement{M}_probe{P}_auto.csv")
    ap.add_argument("--texto", default=None, help="archivo con secciones '== <probe>' en lugar de CSV")
    ap.add_argument("--interval", type=int, default=1800, help="cadencia en segundos")
    ap.add_argument("--desde", default=None); ap.add_argument("--hasta", default=None)
    ap.add_argument("--cambio", default=None, help="instante del cambio de ruta (define la ventana 'post')")
    ap.add_argument("--umbral-elev", type=float, default=3.0)
    ap.add_argument("--baseline-pct", type=float, default=20.0)
    ap.add_argument("--baseline", default="", help="fijar baseline: 'sonda=ms,sonda=ms'")
    ap.add_argument("--ventanas", default="", help="'nombre|ini|fin;nombre|ini|fin'")
    ap.add_argument("--frac-sim", type=float, default=0.8)
    ap.add_argument("--min-ep-ciclos", type=int, default=6)
    ap.add_argument("--tol-ciclos", type=int, default=1)
    ap.add_argument("--nperm", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--salida", default=None)
    a = ap.parse_args()

    sondas = [s.strip() for s in a.sondas.split(",") if s.strip()]
    ctrl = [s.strip() for s in a.controles.split(",") if s.strip()]
    todas = sondas + [c for c in ctrl if c not in sondas]
    grupo = {p: ("sonda" if p in sondas else "control") for p in todas}
    iv = a.interval

    # ---- carga
    segs = {}
    if a.texto:
        sec = leer_texto(a.texto)
        for p in todas:
            if p not in sec:
                sys.exit("ERROR: la seccion '== %s' no esta en %s (hay: %s)" % (p, a.texto, list(sec)))
            segs[p] = sec[p]
    else:
        for p in todas:
            ruta = os.path.join(a.dir_resultados, a.patron.format(P=p, M=a.measurement))
            if not os.path.exists(ruta):
                sys.exit("ERROR: no existe %s (ajustar --dir-resultados o --patron)" % ruta)
            segs[p] = leer_csv(ruta)
    for p in todas:
        if not segs[p]:
            sys.exit("ERROR: sin segmentos para la sonda %s" % p)

    # ---- rango comun y grilla
    def redond(t):
        return datetime(1970, 1, 1) + timedelta(seconds=round((t - datetime(1970, 1, 1)).total_seconds() / iv) * iv)
    d0 = parse_ts(a.desde) if a.desde else max(segs[p][0]["s"] for p in todas)
    d1 = parse_ts(a.hasta) if a.hasta else min(segs[p][-1]["e"] for p in todas)
    T0 = redond(d0)
    N = int(round((redond(d1) - T0).total_seconds() / iv)) + 1
    if N < 60:
        sys.exit("ERROR: rango comun demasiado corto (%d ciclos)" % N)
    rd = lambda t: int(round((t - T0).total_seconds() / iv))
    ts = lambda i: T0 + timedelta(seconds=int(i) * iv)
    cph = 3600.0 / iv  # ciclos por hora

    lev, cps = {}, {}
    for p in todas:
        v = np.full(N, np.nan)
        for g in segs[p]:
            i, j = rd(g["s"]), rd(g["e"])
            if j < 0 or i > N - 1:
                continue
            v[max(i, 0):min(j, N - 1) + 1] = g["med"]
        lev[p] = v
        cps[p] = np.unique([rd(g["s"]) for g in segs[p][1:] if 0 <= rd(g["s"]) < N])
    base = {}
    manual = {}
    for kv in a.baseline.split(","):
        if "=" in kv:
            k, v = kv.split("="); manual[k.strip()] = float(v)
    for p in todas:
        x = lev[p][~np.isnan(lev[p])]
        base[p] = manual.get(p, float(np.percentile(x, a.baseline_pct)))
    dev = {p: lev[p] - base[p] for p in todas}
    el = {}
    for p in todas:
        e = (dev[p] > a.umbral_elev).astype(float)
        e[np.isnan(lev[p])] = np.nan
        el[p] = e

    cambio_i = rd(parse_ts(a.cambio)) if a.cambio else None
    i0 = max(cambio_i, 0) if cambio_i is not None else 0
    rng = np.random.default_rng(a.seed)

    # ---- ventanas
    vent = []
    for chunk in [c for c in a.ventanas.split(";") if c.strip()]:
        nm, ini, fin = [x.strip() for x in chunk.split("|")]
        vent.append((nm, rd(parse_ts(ini)), rd(parse_ts(fin))))
    if not vent and cambio_i is not None:
        vent.append(("previa al cambio (-6 h)", cambio_i - int(6 * cph), cambio_i - 1))
    vent.append(("post-cambio" if cambio_i is not None else "todo el rango", i0, N - 1))

    def vstats(p, i, j):
        i, j = max(i, 0), min(j, N - 1)
        if j < i:
            return np.nan, np.nan
        x, d = el[p][i:j + 1], dev[p][i:j + 1]
        if np.all(np.isnan(x)):
            return np.nan, np.nan
        return float(np.nanmean(x)), float(np.nanmean(d))

    # ---- episodios simultaneos
    M = np.vstack([el[p] for p in todas])
    nval = np.sum(~np.isnan(M), axis=0)
    frac = np.where(nval > 0, np.nansum(M, axis=0) / np.maximum(nval, 1), 0.0)
    eps = [r for r in runs(frac >= a.frac_sim, 2) if r[1] - r[0] + 1 >= a.min_ep_ciclos]

    # ---- phi
    n_post = N - i0
    minshift = min(24, max(2, n_post // 4))
    pares = [(x, y) for ix, x in enumerate(todas) for y in todas[ix + 1:]]
    phi_rows, cp_rows = [], []
    for x, y in pares:
        xa, ya = el[x][i0:], el[y][i0:]
        obs = phi(xa, ya)
        sh = rng.integers(minshift, n_post - minshift, a.nperm)
        nul = np.array([phi(xa, np.roll(ya, s)) for s in sh])
        okn = nul[~np.isnan(nul)]
        p = (np.sum(okn >= obs) + 1.0) / (len(okn) + 1.0) if not np.isnan(obs) and len(okn) else np.nan
        tipo = {("sonda", "sonda"): "sonda-sonda", ("control", "control"): "control-control"}.get((grupo[x], grupo[y]), "sonda-control")
        phi_rows.append((x, y, tipo, obs, float(np.mean(okn)) if len(okn) else np.nan, p))
        # puntos de cambio: referencia = sonda con menos puntos en la ventana
        A, B = cps[x][cps[x] >= i0], cps[y][cps[y] >= i0]
        ref, oth, rn, on = (x, y, A, B) if len(A) <= len(B) else (y, x, B, A)
        cnt = lambda R, O: int(sum(np.any(np.abs(O - r) <= a.tol_ciclos) for r in R))
        co = cnt(rn, on) if len(rn) and len(on) else 0
        sh2 = rng.integers(1, n_post, max(1000, a.nperm // 2))
        nl = np.array([cnt(rn, (on - i0 + s) % n_post + i0) for s in sh2]) if len(rn) and len(on) else np.array([0])
        p2 = (np.sum(nl >= co) + 1.0) / (len(nl) + 1.0)
        cp_rows.append((x, y, tipo, ref, len(rn), len(on), co, float(nl.mean()), p2))
    ntest = max(1, len(pares))

    # ---- lectura automatica
    notas = []
    if cambio_i is not None and ctrl:
        pre = [v for v in vent if v[0].startswith("previa")]
        if pre:
            _, i, j = pre[0]
            fc = [vstats(c, i, j)[0] for c in ctrl]
            fs = [vstats(s, i, j)[0] for s in sondas]
            notas.append("En la ventana previa al cambio de ruta, la fraccion elevada media es %.0f%% en las sondas de interes y %.0f%% en los controles (que no cambiaron de ruta). %s" % (
                100 * np.nanmean(fs), 100 * np.nanmean(fc),
                "Los controles tambien estaban elevados: la degradacion previa no se explica por el cambio de ruta." if np.nanmean(fc) >= 0.5 else
                "Los controles estaban mayormente sin elevar: la degradacion previa seria propia de las sondas de interes."))
    for t in ("sonda-sonda", "sonda-control", "control-control"):
        v = [r[3] for r in phi_rows if r[2] == t and not np.isnan(r[3])]
        if v:
            notas.append("phi medio %s: %.2f (%d pares)." % (t, np.mean(v), len(v)))
    sig = [r for r in cp_rows if r[8] * ntest < 0.05]
    notas.append("Coincidencia de puntos de cambio significativa tras ajustar por %d pares (p*%d < 0.05): %s." % (
        ntest, ntest, ", ".join("%s-%s" % (r[0], r[1]) for r in sig) if sig else "ningun par"))
    notas.append("Hay %d episodio(s) simultaneo(s) (>= %.0f%% de las sondas elevadas durante >= %.1f h)." % (
        len(eps), 100 * a.frac_sim, a.min_ep_ciclos / cph))

    # ---- HTML
    E = html.escape
    def tabla(h, rows, cls=""):
        s = "<table class='%s'><thead><tr>%s</tr></thead><tbody>" % (cls, "".join("<th>%s</th>" % E(x) for x in h))
        for r in rows:
            s += "<tr>%s</tr>" % "".join("<td>%s</td>" % c for c in r)
        return s + "</tbody></table>"
    def pf(p):
        if p is None or np.isnan(p): return "–"
        return ("<b>%.4f</b>" if p < 0.05 else "%.4f") % p
    tf = lambda t: t.strftime("%m-%d %H:%M")

    t_res = tabla(["Sonda", "Grupo", "Segmentos", "Puntos de cambio", "Baseline (ms)", "% elevado (rango)", "% elevado (post)"],
        [[E(p), grupo[p], str(len(segs[p])), str(len(cps[p])), fmt(base[p], 2) + (" (manual)" if p in manual else ""),
          fmt(100 * np.nanmean(el[p]), 0), fmt(100 * np.nanmean(el[p][i0:]), 0)] for p in todas])
    t_vent = tabla(["Ventana"] + [("%s%s" % (p, " (ctrl)" if grupo[p] == "control" else "")) for p in todas],
        [[E("%s<br><small>%s → %s</small>" % (nm, tf(ts(max(i, 0))), tf(ts(min(j, N - 1)))))] +
         ["%s%% / %s ms" % (fmt(100 * vstats(p, i, j)[0], 0), fmt(vstats(p, i, j)[1], 1, True)) for p in todas]
         for nm, i, j in vent])
    t_eps = tabla(["#", "Inicio", "Fin", "Horas"] + [E(p) for p in todas],
        [[str(k + 1), tf(ts(i)), tf(ts(j)), fmt((j - i + 1) / cph, 1)] +
         ["%s%% / %s" % (fmt(100 * vstats(p, i, j)[0], 0), fmt(vstats(p, i, j)[1], 1, True)) for p in todas]
         for k, (i, j) in enumerate(eps)]) if eps else "<p><i>Sin episodios simultaneos con los umbrales actuales.</i></p>"
    t_phi = tabla(["A", "B", "Tipo", "phi", "phi nulo", "p", "p ajust. (x%d)" % ntest],
        [[E(x), E(y), t, fmt(o, 2), fmt(n, 2), pf(p), pf(min(1.0, p * ntest) if not np.isnan(p) else p)] for x, y, t, o, n, p in phi_rows])
    t_cp = tabla(["A", "B", "Tipo", "Referencia", "Ptos ref.", "Ptos otra", "Coinciden", "Azar", "p", "p ajust. (x%d)" % ntest],
        [[E(x), E(y), t, E(r), str(nr), str(no), str(c), fmt(m, 1), pf(p), pf(min(1.0, p * ntest))] for x, y, t, r, nr, no, c, m, p in cp_rows])

    # linea de tiempo SVG
    W, L, RH = 1000, 90, 22
    H = RH * len(todas) + 50
    cw = W / float(N)
    def color(d):
        if np.isnan(d): return "#e6e6e6"
        if d <= 0: return "#d9ead3"
        if d <= a.umbral_elev: return "#fff2cc"
        k = min(1.0, (d - a.umbral_elev) / 30.0)
        return "rgb(%d,%d,%d)" % (255, int(170 - 130 * k), int(60 - 40 * k))
    sv = ["<svg viewBox='0 0 %d %d' width='100%%' xmlns='http://www.w3.org/2000/svg' font-family='sans-serif' font-size='11'>" % (L + W + 10, H)]
    for i, j in eps:
        sv.append("<rect x='%.1f' y='14' width='%.1f' height='%d' fill='#4a86e8' opacity='.15'/>" % (L + i * cw, (j - i + 1) * cw, RH * len(todas)))
    for r, p in enumerate(todas):
        y = 14 + r * RH
        sv.append("<text x='%d' y='%d' text-anchor='end'>%s%s</text>" % (L - 6, y + 15, E(p), "*" if grupo[p] == "control" else ""))
        for i in range(N):
            sv.append("<rect x='%.2f' y='%d' width='%.2f' height='%d' fill='%s'/>" % (L + i * cw, y + 2, cw + .3, RH - 4, color(dev[p][i])))
    day = ts(0).replace(hour=0, minute=0, second=0)
    while day <= ts(N - 1):
        i = rd(day)
        if 0 <= i < N:
            sv.append("<line x1='%.1f' x2='%.1f' y1='12' y2='%d' stroke='#888' stroke-width='.4'/><text x='%.1f' y='%d' text-anchor='middle'>%s</text>" % (
                L + i * cw, L + i * cw, 14 + RH * len(todas), L + i * cw, H - 6, day.strftime("%d-%m")))
        day += timedelta(days=1)
    if cambio_i is not None and 0 <= cambio_i < N:
        sv.append("<line x1='%.1f' x2='%.1f' y1='8' y2='%d' stroke='#c00' stroke-width='1.5'/><text x='%.1f' y='9' fill='#c00' text-anchor='middle'>cambio de ruta</text>" % (
            L + cambio_i * cw, L + cambio_i * cw, 14 + RH * len(todas), L + cambio_i * cw))
    sv.append("</svg>")
    leyenda = ("<p><small>Color = nivel - baseline: gris sin dato, verde &le; 0, amarillo hasta +%.1f ms, naranja a rojo por encima (satura a +%.0f ms). "
               "Franja azul = episodio simultaneo. * = control.</small></p>" % (a.umbral_elev, a.umbral_elev + 30))

    css = ("body{font-family:Segoe UI,Arial,sans-serif;margin:24px;max-width:1150px;color:#222}h1{font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #ccc}"
           "table{border-collapse:collapse;font-size:13px;margin:8px 0}th,td{border:1px solid #ccc;padding:4px 8px;text-align:right}th{background:#f1f3f5}td:first-child,th:first-child{text-align:left}"
           ".note{background:#f7f7f2;border-left:4px solid #999;padding:8px 12px;margin:10px 0;font-size:13px}small{color:#555}")
    par = ("interval=%ds, umbral elevado=+%.1f ms sobre baseline (percentil %.0f), tolerancia puntos de cambio=±%d ciclo(s), %d permutaciones, semilla %d, frac-sim=%.2f, min-ep=%d ciclos"
           % (iv, a.umbral_elev, a.baseline_pct, a.tol_ciclos, a.nperm, a.seed, a.frac_sim, a.min_ep_ciclos))
    out = ["<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'><title>Comparativa HDP-HMM %s</title><style>%s</style></head><body>" % (E(a.measurement), css),
           "<h1>Comparativa post HDP-HMM — measurement %s</h1>" % E(a.measurement),
           "<p>Sondas de interes: %s. Controles: %s.<br>Rango comun: %s → %s (%d ciclos)%s.<br><small>%s</small></p>" % (
               E(", ".join(sondas)), E(", ".join(ctrl) or "ninguno"), ts(0).strftime("%Y-%m-%d %H:%M"), ts(N - 1).strftime("%Y-%m-%d %H:%M"), N,
               ("; cambio de ruta: " + E(a.cambio)) if a.cambio else "", E(par)),
           "<h2>Lectura automatica (orientativa)</h2><div class='note'><ul>%s</ul>"
           "<small>Es una ayuda para ordenar la lectura, no una conclusion causal. La causa (tramo, AS, destino) debe contrastarse con los AS-paths.</small></div>" % "".join("<li>%s</li>" % E(n) for n in notas),
           "<h2>1. Resumen por sonda</h2>", t_res,
           "<div class='note'><small>El baseline es un percentil de los niveles de segmento, no el P25 de referencia del HDP-HMM. Si una sonda es ruidosa o no tiene regimen_base, revisarlo y fijarlo con --baseline.</small></div>",
           "<h2>2. Linea de tiempo</h2>", "".join(sv), leyenda,
           "<h2>3. Ventanas: % de ciclos elevados / desvio medio</h2>", t_vent,
           "<h2>4. Episodios simultaneos detectados</h2>", t_eps,
           "<h2>5. Correlacion de la serie elevada (ventana post)</h2>", t_phi,
           "<p><small>phi entre series elevada/no elevada; p = fraccion de desplazamientos circulares con phi &ge; el observado. Negrita: p &lt; 0.05 sin ajustar.</small></p>",
           "<h2>6. Coincidencia de puntos de cambio (ventana post)</h2>", t_cp,
           "<p><small>Se cuenta cuantos puntos de la sonda de referencia (la de menos puntos) tienen un punto de la otra a ±%d ciclo(s); el azar sale de desplazar circularmente los puntos de la otra. Los puntos estan suavizados por min-dwell, por lo que no son independientes. El ajuste es Bonferroni sobre %d pares.</small></p>" % (a.tol_ciclos, ntest),
           "</body></html>"]
    salida = a.salida or "comparativa_hdphmm_measurement%s.html" % a.measurement
    with open(salida, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print("OK: %s (%d sondas, %d ciclos, %d episodios simultaneos)" % (salida, len(todas), N, len(eps)))
    for n in notas:
        print(" -", n)

if __name__ == "__main__":
    main()
