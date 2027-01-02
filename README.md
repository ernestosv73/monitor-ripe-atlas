# Análisis de rutas BGP. Una herramienta para un estudio comparativo de mediciones de sondas RIPE Atlas
Esta guía describe, en orden, cómo se obtienen los datos y cómo se ejecutan los tres scripts del flujo. Los ejemplos usan la **medición 216630138** (PERIODIC TRACEROUTE a `clientes.nic.cl` vía IPv6) con siete sondas: 15483, 10661, 65242, 1017158, 64447, 30192 y 60598.

La interpretación detallada de las salidas de `verifica_caminos.py` está en la guía `ayuda_verifica_caminos.md` y en el repositorio de documentación: <https://github.com/ernestosv73/docs-monitor-ripe-atlas.git>.

---

## Visión general del flujo

```
 1. pathanalysis_url.py        genera los enlaces de Path Analysis
          │
          ▼  (en el navegador)
 1.2 descarga de los .json crudos (uno por sonda)
          │
          ▼  (copiar al nodo colector: /root/script)
 2. verifica_caminos.py        análisis POR SONDA
          │                    → path_<msm>/  (CSV + un visor HTML por sonda)
          ▼
 3. comparar_caminos_sondas.py comparación ENTRE SONDAS
                               → CSV comparativos + visor HTML de la comparativa
                                 (en la misma carpeta path_<msm>/)
```

Reglas del flujo:

- Los tres pasos se ejecutan con **la misma medición y la misma lista de sondas**.
- Cada script usa como entrada la salida del anterior. `comparar_caminos_sondas.py` no lee los JSON: lee los CSV que dejó `verifica_caminos.py`.
- Todas las fechas y horas son **UTC**.

---

## 1. Script `pathanalysis_url.py`

### 1.1 Funcionalidad

Dado el ID de una medición, una lista de IDs de sondas y una ventana de tiempo, genera los **enlaces de la herramienta Path Analysis de RIPE Atlas** que permiten descargar las trazas crudas (traceroute) de cada sonda. El script no descarga ni procesa ninguna traza: solo arma las URL, una por sonda, en el orden en que se pidieron.

**Parámetros principales**

| Parámetro | Descripción |
|---|---|
| `--measurement-id`, `-m` | ID de la medición. |
| `--probe-id`, `-p` | Una o varias sondas, separadas por espacios, por comas o repitiendo `-p`. Las repetidas se ignoran con un aviso. |
| `--start-time` | Inicio de la ventana, en UTC (`"YYYY-MM-DD HH:MM"` o con segundos). |
| `--stop-time` | Fin de la ventana, en UTC. |
| `--etiquetar`, `-l` | Opcional: imprime `<sonda><TAB><url>` en lugar de solo la URL. |

**Ejemplo de ejecución**

```bash
python3 pathanalysis_url.py --measurement-id 216630138 --probe-id 15483 10661 65242 1017158 64447 30192 60598 \
--start-time "2026-09-28 00:00" --stop-time "2026-12-24 23:59"
```

La salida son siete líneas, una URL por sonda. Con `--etiquetar` cada línea se precede con el ID de su sonda, lo que facilita saber qué archivo corresponde a cada enlace.

> La ventana debe cubrir todo el período que se quiere analizar. La misma ventana se usa para todas las sondas de la lista.

### 1.2 Abrir cada enlace en un navegador y descargar las trazas

1. Abrir cada URL en el navegador. Path Analysis muestra las trazas de esa sonda en la ventana pedida.
2. Descargar **todas las trazas** (exportación en JSON) de cada sonda.
3. Cada descarga produce un archivo con este formato de nombre, que luego busca el segundo script:

```
traceroutes_msm<medición>_prb<sonda>_all_<fecha-hora>.json
```

Ejemplo: `traceroutes_msm216630138_prb30192_all_20261226T022839.json`.

Conviene comprobar que se descargó un archivo por sonda y que su tamaño es razonable (varios MB para una ventana de meses).

### 1.3 Copiar los archivos `.json` al nodo colector

Copiar los siete archivos al directorio `/root/script` del nodo colector, donde están los scripts. Es el directorio desde el que se ejecutan los pasos siguientes.

---

## 2. Script `verifica_caminos.py`

### 2.1 Funcionalidad

Para cada archivo `.json` de una sonda, encuentra los caminos que recorre desde el origen (la sonda de medición) hasta el destino (el *target* evaluado) y los analiza por separado. En concreto:

- los **caminos AS/IXP** utilizados y su rol (principal, alterno estructural, alterno temporal);
- la **persistencia** de cada camino: sostenido, transitorio o parpadeo;
- los **ciclos sin alcance**: cortes y bucles de ruteo;
- los **vacíos sin medición** (huecos) y la cobertura de datos;
- los **hops ciegos**, el **ingreso al destino** y sus firmas.

Los detalles de las salidas y su interpretación están en `ayuda_verifica_caminos.md` y en el repositorio de documentación indicado arriba.

**Ejemplo de ejecución**

```bash
python3 verifica_caminos.py -m 216630138 -p 15483 10661 65242 1017158 64447 30192 60598
```

**Parámetros**

| Parámetro | Descripción |
|---|---|
| `-m`, `--measurement` | ID de la medición (modo lote). |
| `-p`, `--probes` | Sondas a procesar (modo lote). |
| `-d`, `--dir` | Carpeta donde buscar los `.json`. Por defecto, la carpeta actual. |
| `-o`, `--salida` | Carpeta base donde se crea `path_<medición>/`. Por defecto, la carpeta actual. |
| `--intervalo-s` | Intervalo entre ciclos en segundos. Por defecto se estima de los datos. |

También acepta uno o más archivos `.json` indicados directamente, sin `-m` ni `-p`.

**Qué produce**

- **Salida por CLI**, una por sonda, con el resumen del análisis.
- **Carpeta `path_<medición>/`**, creada en el directorio de salida, con estos archivos por sonda:

| Archivo | Contenido |
|---|---|
| `tramos_msm<m>_probe<p>.csv` | Tramos de ciclos consecutivos con su persistencia. |
| `bloques_longitud_msm<m>_probe<p>.csv` | Bloques de tramos sostenidos de igual longitud, con el rol del camino. |
| `bloques_longitud_consolidado_msm<m>_probe<p>.csv` | Bloques consolidados por camino AS/IXP. |
| `huecos_msm<m>_probe<p>.csv` | Ciclos faltantes en la medición. |
| `ingreso_msm<m>_probe<p>.csv` | Firmas de ingreso al destino. |
| `visor_msm<m>_probe<p>.html` | Visor interactivo de la sonda. |

Verificar al terminar que existan los siete juegos de archivos (uno por sonda). Si falta alguna sonda, conviene repetir el paso 2 antes de pasar al 3, para que la comparativa incluya todas.

---

## 3. Script `comparar_caminos_sondas.py`

### 3.1 Funcionalidad (resumen)

Compara los resultados por sonda **entre sí** para encontrar qué cambios de camino y qué cortes son **comunes a varias sondas**. Lee los CSV de bloques que dejó `verifica_caminos.py` (no los JSON) y resume cuándo las sondas comparten camino, cuándo coinciden sus cambios y cuándo coinciden sus cortes. Sirve para distinguir un cambio propio de una sonda de un evento de red que afecta a varias.

En pocas líneas, hace lo siguiente:

- Compara los caminos en tres niveles de detalle: **N1** exacto, **N2** troncal y **N3** upstream.
- Agrupa los cambios que ocurren en el mismo momento en varias sondas como **eventos** (`E1`, `E2`…). Los de una sola sonda quedan como eventos locales (`L1`…).
- Reúne los eventos en **episodios** multisonda: un episodio es un *intervalo* en que dos o más sondas están a la vez fuera de su camino principal y contiene eventos. Es **sincrónico** (`M1`…) si las sondas salen a la vez, o **solapado** (`S1`…) si coinciden pero una ya estaba fuera.
- Detecta **parpadeos conjuntos** (`F1`…, o `FR1`… si se repiten): tramos de 1 a 3 ciclos con alcance, por un camino distinto del principal, que ocurren a la vez en varias sondas. No son episodios. El visor los muestra si participan al menos 3 sondas, si comparten el upstream N3 o si el mismo conjunto se repite 3 o más veces.
- Clasifica los cortes de alcance como **LOCAL**, **RED** o **BUCLE**.
- Marca los caminos con **RTT elevado** frente al de las otras sondas.
- Genera siete CSV comparativos y un **visor HTML** autocontenido.

> Una nota práctica: el script consulta RIPE Atlas y RIPEstat para obtener los metadatos de las sondas y los nombres de los AS, por lo que el nodo debe tener salida a internet. Guarda los nombres ya consultados en `owners_asn_cache.json` (en la carpeta de ejecución). Con `--sin-api` no hace ninguna consulta; en ese caso el ASN declarado de las sondas no se conoce y puede indicarse a mano con `--asn-origen` (ver 3.3).

El detalle completo de cada concepto se redactará en una guía propia, como se hizo con `verifica_caminos.py`.

### 3.2 Ejecución

**Ejemplo de ejecución**

```bash
python3 comparar_caminos_sondas.py -m 216630138 -p 15483 10661 65242 1017158 64447 30192 60598
```

Por defecto lee la carpeta `path_216630138/` creada en el paso 2 y deja sus resultados en esa misma carpeta.

**Parámetros más usados**

| Parámetro | Por defecto | Descripción |
|---|---|---|
| `-m`, `--measurement` | — | ID de la medición. |
| `-p`, `--probes` | — | Sondas a comparar. |
| `-d`, `--dir` | `path_<m>` si existe | Carpeta con los CSV de `verifica_caminos.py`. |
| `--salida` | la carpeta de datos | Carpeta de los CSV y del visor de la comparativa. |
| `--min-horas` | 0,5 h | Duración mínima de una ventana compartida, en horas reales (no depende del intervalo de la sonda). Solo afecta a los CSV `exacta`, `troncal` y `upstream`; con `--min-horas 1` quedan coherentes con el visor. |
| `--tolerancia-seg` | 120 s | Tolerancia para alinear ciclos entre sondas. |
| `--min-ciclos-corte` | 3 | Ciclos sin alcance mínimos para contar un corte. |
| `--gap-corte-ciclos` | 1 | Ciclos alcanzados tolerados dentro de un mismo corte. |
| `--max-saltos-local` | 2 | Un corte cuyas trazas no pasan de N hops se considera LOCAL. |
| `--lag-eventos-ciclos` | 2 | Una sonda que hace el mismo cambio hasta N ciclos después se une al evento (0 = no unir). |
| `--factor-rtt` | 2 | Se marca un camino cuyo RTT mediano supera N veces el de referencia. |
| `--min-horas-visor` | 1,0 h | El visor solo dibuja ventanas de al menos N horas (los CSV no se filtran). |
| `--min-rep-recurrente` | 3 | Repeticiones mínimas para agrupar eventos idénticos. |
| `--max-ciclos-parpadeo` | 3 | Un tramo con alcance por un camino distinto del principal es un parpadeo si dura hasta N ciclos (con intervalos de 3600 s conviene 1 o 2). |
| `--min-sondas-parpadeo` | 3 | Sondas que parpadean a la vez para mostrar el grupo en el visor por sí solas (también se muestra con destino común N3 o si es recurrente). |
| `--asn-origen` | — | ASN declarado de sondas, `PROBE=ASN` (por ejemplo `10661=27651`), para usar sin API. |
| `--incluir-sondas-destino` | desactivado | Por defecto se excluyen las sondas cuyo AS de origen es el AS del destino (sondas de referencia). |
| `--sin-html` | desactivado | No genera el visor. |
| `--sin-api` | desactivado | No consulta RIPE Atlas ni RIPEstat. |

**Qué produce** (en `path_<medición>/`, junto a los resultados del paso 2)

| Archivo | Contenido |
|---|---|
| `comparativa_exacta_msm<m>.csv` | Ventanas compartidas, nivel N1 (camino exacto). |
| `comparativa_troncal_msm<m>.csv` | Ventanas compartidas, nivel N2 (troncal). |
| `comparativa_upstream_msm<m>.csv` | Ventanas compartidas, nivel N3 (upstream). |
| `comparativa_eventos_msm<m>.csv` | Eventos de cambio de camino. |
| `comparativa_cortes_msm<m>.csv` | Cortes de alcance. |
| `comparativa_rtt_msm<m>.csv` | Caminos con RTT elevado. |
| `comparativa_parpadeos_msm<m>.csv` | Parpadeos conjuntos de 2 o más sondas; `en_visor` indica si el visor los muestra y `motivo` por qué. |
| `visor_comparativa_msm<m>.html` | Visor interactivo de la comparativa. |

### 3.3 Cuándo usar `--asn-origen` e `--incluir-sondas-destino`

Una sonda se excluye como **sonda de referencia** si su AS de origen es el AS del destino (una sonda dentro de la red del target). El origen se toma del **ASN declarado** de la sonda (API de RIPE Atlas, `asn_v4` o `asn_v6` según la familia de la medición) y, si no se conoce, del primer AS de la traza.

- **Sonda con acceso directo.** Si los hops previos al destino no tienen ASN (IP privadas o CGNAT en IPv4; ULA o link-local en IPv6), su camino queda en un solo token igual al destino, pero su ASN declarado es otro. El script la **incluye** y el visor la rotula «acceso directo (hops previos sin ASN)», con el ASN declarado en el tooltip y en la tabla de sondas.
- **Sin acceso a la API.** El ASN declarado no se conoce y esa sonda se excluiría. Se indica a mano: `--asn-origen 10661=27651 60598=27901 65242=52341`. Con `--sin-api` los ASN sin declarar se muestran con asterisco (`AS52304*`).
- **`--incluir-sondas-destino`** solo hace falta para incluir una sonda realmente dentro del AS destino (ASN declarado igual al del destino), o como recurso cuando no hay ASN declarado conocido.

**Ejemplo (medición IPv4 con tres sondas de acceso directo, sin API)**

```bash
python3 comparar_caminos_sondas.py -m 223088523 -p 1015745 64447 1017158 15483 60598 30192 65242 10661 65724 \
  --min-horas 1 --sin-api --asn-origen 10661=27651 60598=27901 65242=52341
```

Con acceso a la API se omiten `--sin-api` y `--asn-origen`. La sugerencia de `verifica_caminos.py` imprime el comando sin estas opciones, que son opcionales.

---

## Resumen: ejecución completa de punta a punta

```bash
# 1. Generar los enlaces (se ejecuta en cualquier equipo con Python)
python3 pathanalysis_url.py --measurement-id 216630138 --probe-id 15483 10661 65242 1017158 64447 30192 60598 \
  --start-time "2026-09-28 00:00" --stop-time "2026-12-24 23:59"

# 1.2 y 1.3: abrir cada enlace, descargar los .json y copiarlos a /root/script del nodo colector

# 2. Análisis por sonda
cd /root/script
python3 verifica_caminos.py -m 216630138 -p 15483 10661 65242 1017158 64447 30192 60598

# 3. Comparación entre sondas
python3 comparar_caminos_sondas.py -m 216630138 -p 15483 10661 65242 1017158 64447 30192 60598
```

**Resultado final en `/root/script`:**

```
traceroutes_msm216630138_prb<sonda>_all_<fecha>.json   (7 archivos, paso 1)
path_216630138/
  tramos_*, bloques_longitud_*, bloques_longitud_consolidado_*, huecos_*, ingreso_*   (paso 2, por sonda)
  visor_msm216630138_probe<sonda>.html                                                (paso 2, por sonda)
  comparativa_{exacta,troncal,upstream,eventos,cortes,rtt,parpadeos}_msm216630138.csv (paso 3)
  visor_comparativa_msm216630138.html                                                 (paso 3)
owners_asn_cache.json                                                                 (paso 3, caché de nombres de AS)
```

**Si hay que repetir un paso:** volver a ejecutar `verifica_caminos.py` sobrescribe los CSV de ese paso, y después hay que volver a ejecutar `comparar_caminos_sondas.py` para que la comparativa use los datos nuevos.
