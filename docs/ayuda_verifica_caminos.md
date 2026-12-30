# Guía de interpretación de la salida de `verifica_caminos.py`

**Nivel de detalle:** conceptual. Explica *qué significa* cada término que aparece en la salida por CLI y en los CSV, sin describir cómo lo calcula el script.
**Convenciones:** todas las fechas son UTC. Los ejemplos provienen de las mediciones analizadas: **msm 223088523** y **msm 223088559** (destino `a.nic.cl`, un ciclo cada 900 s) y **msm 216630138** (intervalo de 1800 s). Cuando un concepto no tiene ejemplo real en esos casos, se indica.

---

## 1. Qué hace el script

Para cada sonda, `verifica_caminos.py` lee el JSON de Path Analysis (una traza por ciclo de medición) y responde, con una sola sonda, tres preguntas:

1. ¿Por qué redes (AS e IXP) llega la sonda al destino y cuánto tiempo usa cada camino?
2. ¿Cuándo cambia de camino y esos cambios son sostenidos o ruido de medición?
3. ¿Cuándo no llega al destino y qué pasa en esos momentos?

Es la validación **por sonda** que sustenta la comparación entre sondas (`comparar_caminos_sondas.py`). Genera la salida por CLI, cinco CSV y un visor HTML, todos dentro de la carpeta `path_<msm>/`.

---

## 2. Conceptos de base

| Concepto | Definición |
|---|---|
| **Ciclo** | Una ejecución del traceroute de la sonda hacia el destino. Con intervalo de 900 s hay 96 ciclos por día. |
| **Hop (salto)** | Cada línea del traceroute. Puede responder con una IP o quedar en silencio (`*`). |
| **Token** | Etiqueta de un hop ya resuelto: `AS<n>` si el hop pertenece a un sistema autónomo, `IXP:<nombre>` si es una dirección de un punto de intercambio. Un hop sin AS ni IXP no genera token. |
| **Camino (AS/IXP path)** | Secuencia de tokens de un ciclo, sin repetir tokens consecutivos. Ejemplo: `AS14259 -> AS52304`. Es la unidad con la que el script compara rutas. |
| **Longitud** | Cantidad de hops de la traza (incluye los silenciosos). Dos ciclos pueden tener el mismo camino y longitudes distintas. |
| **Alcanzado / NO_ALCANZADO** | Un ciclo está *alcanzado* si la traza llegó al destino (o a su red). En caso contrario el ciclo se marca `NO_ALCANZADO` y no tiene camino. |

**Ejemplo (sonda 30192, msm 223088523).** El camino habitual `AS14259 -> AS52304` corresponde a una traza de 9 hops: cuatro hops privados de la red local, uno silencioso, dos de Gtd (AS14259), el router de NIC sin ASN y el destino. Los hops privados, el silencioso y el router de NIC no generan token, por eso el camino solo muestra dos.

> El token dice **qué red respondió**, no por dónde pasó el tráfico. Si un router responde con la IP de su interfaz en un IXP, el token es el IXP y el AS de ese router no aparece.

---

## 3. Mapa de la salida por CLI

La salida de cada sonda tiene estas secciones, en este orden:

| Sección | Qué contiene |
|---|---|
| Encabezado | Destino, ventana analizada, ciclos totales y alcanzados, hops modales, ciclos con hops ciegos, hops ciegos estructurales, intervalo y cobertura. |
| Distribución de tramos por persistencia | Cuántos tramos y ciclos hay de cada clase (sección 4). |
| Caminos únicos y sus tramos | Cada camino con su rol y el detalle de sus tramos. |
| Bloques consolidados (por longitud) | Tramos sostenidos unidos (sección 7). |
| Bloques consolidados por AS-path | Bloques consecutivos con el mismo camino (sección 7). |
| Target sin destino | Cortes sostenidos de alcance. |
| Caminos equivalentes | Variantes reasignadas a un camino más frecuente (sección 5). |
| Datos faltantes | Huecos de ciclos sin traza (sección 9). |
| Bucles de ruteo | Aparece solo si se detectaron. |
| Ingreso al destino | Firmas de entrada (sección 10). |

**Etiquetas en línea:**

- `[CIEGOS n/N = x%]`: de los N ciclos de ese tramo o bloque, n tuvieron algún hop ciego (sección 5).
- `[COBERTURA r/e = x%]`: ciclos registrados frente a esperados en esa ventana. Solo aparece si la cobertura es menor que 95 % (sección 9).

**Fragmento real (sonda 30192, msm 223088523; fechas abreviadas):**

```
 Total de ciclos   : 6568 (Alcanzados: 6562 [99.91%] | Fallidos: 6)
 Saltos IP modales : 9
 Hops ciegos estructurales : 2
 Intervalo estimado : 900 s | Cobertura de datos : 6568 de 7017 ciclos esperados (93.60%)

 >> CAMINO [PRINCIPAL]: AS14259 -> AS52304
      - Tramo #1   | 10-14 21:33 -> 10-19 04:33 |  413 ciclos |  9 hops | [sostenido_modal] [CIEGOS 3/413 = 0.73%]
      - Tramo #2   | 10-19 04:48 -> 10-19 04:48 |    1 ciclos | 10 hops | [parpadeo] [CIEGOS 1/1 = 100.00%]
 >> CAMINO [ALTERNA_TEMPORAL]: IXP:PIT Sant -> AS52304
      - Tramo #4   | 10-23 15:48 -> 10-24 14:33 |   92 ciclos |  5 hops | [sostenido_no_modal]
```

Se lee así: la sonda usó casi siempre `AS14259 -> AS52304` con 9 hops; un ciclo aislado tuvo 10 hops (parpadeo); y durante 22,75 h usó un camino alterno vía el IXP de PIT Santiago, con 5 hops.

---

## 4. Tramos y su persistencia

**Tramo:** secuencia de ciclos consecutivos que comparten tres cosas: el estado de alcance, el camino AS/IXP y la cantidad de hops. Cuando cambia cualquiera de las tres, empieza un tramo nuevo. Es la unidad mínima del análisis.

**Hops modales:** la cantidad de hops más frecuente en los ciclos alcanzados de esa sonda (en 30192, 9). Un tramo es *modal* si tiene esa longitud y *no modal* si tiene otra.

Cada tramo recibe una clase de persistencia según su duración y si es modal:

| Clase | Duración | Significado |
|---|---|---|
| `sostenido_modal` | 4 o más ciclos, longitud modal | Régimen normal de la sonda. |
| `sostenido_no_modal` | 4 o más ciclos, otra longitud | Régimen estable pero distinto del habitual: típicamente un camino alterno. |
| `transitorio_modal` / `transitorio` | 2 a 3 ciclos | Cambio breve; probablemente ruido o un desvío momentáneo. |
| `ciclo_unico_modal` / `parpadeo` | 1 ciclo | Un solo ciclo distinto. Se llama *parpadeo* si la longitud no es la modal. |
| `sostenido_sin_alcance` | 4 o más ciclos sin llegar al destino | Corte sostenido. |
| `transitorio_sin_alcance` | 2 a 3 ciclos sin llegar | Corte breve. |
| `parpadeo_sin_alcance` | 1 ciclo sin llegar | Falla puntual. |

**Ejemplos reales:**

- **`sostenido_no_modal`:** el tramo #4 de 30192 (92 ciclos, 5 hops) es sostenido pero no modal, porque la sonda salió por otro camino con menos hops.
- **`parpadeo`:** en la misma sonda, el tramo #2 tiene un solo ciclo de 10 hops con un hop silencioso extra, y no cambia el camino.
- **`parpadeo_sin_alcance`:** el tramo #6 de 30192 es un ciclo donde la traza no pasó del primer hop.
- **`sostenido_sin_alcance`:** el tramo #14 de 65724 (msm 223088559) dura 696 ciclos (unas 174 h). Es un bucle de ruteo (sección 6).

**Cómo usar las clases:** el régimen de una sonda está en los tramos sostenidos. Los parpadeos y transitorios se conservan en la salida para auditar, pero el análisis comparativo los ignora y no deben interpretarse como cambios de ruta.

---

## 5. Hops ciegos

**Hop ciego:** un hop que no responde (`*`) entre dos tokens distintos, por ejemplo `AS27901 -> * -> IXP:PIT Sant`. Es una zona del camino que no se puede verificar: pudo haber un AS intermedio que no aparece.

No cuentan como ciegos:

- Un silencio rodeado por el mismo token (`AS14259 -> * -> AS14259`), porque no oculta ningún AS.
- Los **hops ciegos estructurales**: posiciones que no responden en casi todos los ciclos de la sonda (por ejemplo, un CPE o gateway doméstico). Son una propiedad de la sonda y no una falla. La salida los lista como `Hops ciegos estructurales : 2`.

**Ejemplos:**

- **Estructural:** en 30192 el hop 2 nunca responde, y por eso se lista como estructural y no se cuenta.
- **Ciego real:** el tramo #2 de 30192 es el único ciclo con un hop silencioso extra en tránsito, y aparece como `[CIEGOS 1/1 = 100.00%]`.
- **Muy ciego:** en 60598 (msm 223088559), el camino `AS27901 -> AS52304` tiene 11 hops, con al menos un hop silencioso en ~98 % de los ciclos. Su AS-path podría estar incompleto, y por eso conviene tomar con cautela sus comparaciones en N2.

**Caminos equivalentes.** Cuando un camino se repite con y sin un hop silencioso (o con un token IXP que solo a veces responde), el script los trata como el mismo camino y reasigna esos ciclos a la variante más frecuente. La salida lo informa en `CAMINOS EQUIVALENTES`. El campo `ciclos_reasignados` de los tramos indica cuántos ciclos se reasignaron (571 en 60598, msm 223088559).

---

## 6. Destino no alcanzado, cortes y bucles

**Destino no alcanzado:** el ciclo no terminó en el destino. En la salida se agrupa como `>> DESTINO: NO_ALCANZADO` y no tiene camino AS/IXP.

**Corte sostenido:** un tramo `sostenido_sin_alcance`. La sección *Target sin destino* los lista aparte, porque separan bloques válidos. La **causa** no está en el CLI: hay que mirar el último hop con respuesta (en el visor, tabla *Cortes sin alcance*).

**Bucle de ruteo:** un corte donde la traza llega casi al TTL máximo (32 hops) y los últimos hops con respuesta repiten solo dos direcciones. El paquete rebota entre dos routers. Se cuenta en la columna `ciclos_bucle` y la salida lo avisa en `BUCLES DE RUTEO`. A diferencia de un corte común, el tráfico circula y no se pierde en un enlace.

**Ejemplos:**

- **Bucle prolongado:** 65724 (msm 223088559), del 2026-12-03 20:19 al 12-11 02:04. Fueron 696 ciclos (~174 h) con 32 hops y la traza rebotando entre `2800:160:3e8:a::4` y `a::1` (ambas de Gtd, AS14259).
- **Bucle breve:** la misma sonda tuvo 5 ciclos en bucle el 10-19 21:04, junto con otras tres sondas (10661, 30192, 60598), que sufrieron el mismo bucle durante 15 h.
- **Corte por falla en el acceso:** 15483 (Starlink) acumula 1599 ciclos en 89 tramos `sostenido_sin_alcance` (~400 h). La traza deja de responder siempre en el hop 5, un router de su propio AS14593. No hay bucle ni responsabilidad del destino.
- **Corte asociado a un desvío de otras sondas:** en msm 216630138, 64447 y 1017158 quedaron sin alcance 22 h (10-23 al 10-24) mientras otras sondas llegaban por `AS174 -> AS18747`.

---

## 7. Bloques y bloques consolidados

**Bloque (por longitud):** varios tramos *sostenidos* con el mismo camino y la misma longitud, unidos aunque entre ellos haya parpadeos o transitorios. Elimina el ruido de 1 a 3 ciclos y deja los regímenes estables.

**Bloque consolidado por AS-path:** bloques consecutivos con el mismo camino, aunque cambie su cantidad de hops. Es el nivel más resumido y el más útil para leer una sonda.

**Ejemplos (65724, msm 223088559):**

- Los tramos #3 y #5 (16 hops, ambos por AS6939) forman un solo bloque (5,5 h, 22 ciclos), porque entre ambos solo hubo un parpadeo sin alcance.
- Los tres tramos del camino principal entre el 10-20 y el 12-03 (con micro-cambios en noviembre) forman un único bloque de 1055 h.
- El bloque consolidado #5 abarca del 10-20 al 12-26 (1611 h) y junta dos bloques porque tienen el mismo camino. Su duración **incluye** el bucle de 174 h entre ellos. Para saber cuánto tiempo hubo tráfico efectivo hay que descontar los cortes de *Target sin destino*.

**Rol del camino** (lo asigna el script a cada camino con bloques):

| Rol | Significado |
|---|---|
| `PRINCIPAL` | El camino con más ciclos sostenidos acumulados en toda la medición. |
| `ALTERNA_ESTRUCTURAL` | Camino alterno que ocupa el último bloque y dura 48 h o más: indica un cambio permanente (de peering, por ejemplo) y no un desvío pasajero. *No aparece en los CSV de las mediciones 223088523 y 223088559; no hay un ejemplo real que mostrar.* |
| `ALTERNA_TEMPORAL` | Cualquier otro alterno: desvíos o contingencias que terminan y devuelven a la sonda a su camino habitual. |
| `SOLO_TRANSITORIO/PARPADEO` | Camino que solo aparece en tramos breves y no forma ningún bloque. Es ruido, no un camino real de la sonda. |

**Ejemplos de roles:**

- **30192 (msm 223088523):** `AS14259 -> AS52304` es PRINCIPAL (98,5 % de los ciclos) e `IXP:PIT Sant -> AS52304` es ALTERNA_TEMPORAL (22,75 h).
- **65724 (msm 223088559):** `AS271896 -> AS263702 -> AS52304` es PRINCIPAL; los caminos por AS14259 (19,5 h y 22,25 h) y AS6939 (5,5 h) son ALTERNA_TEMPORAL.

---

## 8. Resumen visual de la jerarquía

```
Ciclo        1 traza
  └─ Tramo        ciclos seguidos con mismo alcance + camino + longitud
       └─ Bloque       tramos sostenidos del mismo camino y longitud (ignora parpadeos)
            └─ Bloque consolidado   bloques seguidos del mismo camino (ignora la longitud)
```

Cada nivel agrupa al anterior y quita un tipo de ruido. Cuanto más arriba, más se parece a "el régimen de ruta" de la sonda.

---

## 9. Datos faltantes y cobertura

**Dato faltante (hueco):** ciclos que se esperaban pero que no tienen traza en el JSON (la sonda estuvo apagada, desconectada o no ejecutó la medición). **No es lo mismo que un ciclo sin alcance:** un ciclo no alcanzado tiene traza; un hueco no tiene nada.

**Cobertura:** ciclos registrados frente a los esperados en una ventana. Si es menor que 95 %, el CLI agrega la etiqueta `[COBERTURA r/e = x%]` al tramo o bloque.

**Por qué importa:** un hueco no es un cambio de ruta ni un corte. Las horas de un camino cerca de huecos grandes están subestimadas.

**Ejemplos:**

- **30192 (msm 223088523):** 70 huecos que suman 449 ciclos sin traza (cobertura global 93,6 %); el último bloque principal muestra `COBERTURA 2030/2479 = 81.89%`.
- **30192 (msm 223088559):** 62 huecos y 458 ciclos faltantes (114,5 h). El mayor fue de 58 ciclos el 12-21.

---

## 10. Ingreso al destino y firmas

**Ingreso al destino:** análisis independiente del camino AS. Mira solo la entrada final: los últimos dos hops que **respondieron** antes del destino.

**Firma de ingreso:** las IP de esos dos hops, unidas con `>`. Por ejemplo `190.196.23.148 > 200.16.114.31`. Si cambia, cambió el router o el enlace por el que el tráfico entra al destino, aunque el camino AS siga igual (por ejemplo, cuando un router sin ASN reemplaza a uno con ASN).

La salida lista cada firma con sus horas acumuladas, sus episodios, su RTT mediano y el camino AS más frecuente con esa firma. La firma más frecuente se toma como referencia, y los cambios contra ella se muestran con su variación de RTT (`dRTT`).

**Ejemplo (30192, msm 223088523):**

| Firma | Horas | RTT mediano | Lectura |
|---|---|---|---|
| `190.196.23.148 > 200.16.114.31` | 1600,75 | 12,8 ms | Entrada habitual por Gtd hacia el router de NIC. |
| `192.168.227.78 > 45.68.16.208` | 23,00 | 11,1 ms | La ventana del 23 al 24 de octubre: el segundo hop es el router de VTR en el IXP PIT Santiago (`VTR2-22047.SCL.PITChile.cl`). |
| `190.196.126.85 > 190.196.23.148` | 15,75 | 13,6 ms | El router de NIC (`200.16.114.31`) no respondió en esos ciclos, así que los dos últimos hops con respuesta son ambos de Gtd. El camino AS no cambia. |

Cada firma se registra con el camino AS modal que la acompaña. Los bloques de ingreso de menos de 4 ciclos se cuentan pero no se listan en el CLI.

**Otro ejemplo (65724, msm 223088559).** Las firmas distinguen los tres regímenes de la sonda: la habitual (`2803:2210:0:2::1 > 2803:3b80:5000:5::1`, 1,8 ms), la de Gtd (`2800:160:3e8:a::4 > 2001:1398:32:177::31`, 3,2 ms) y la de AS6939 (`2001:470:e:14f::2 > 2001:470:e:49::1`, 220 ms).

**Cuándo usarla:** para confirmar o explicar un cambio. Sirve como segunda opinión cuando el camino AS no muestra el cambio (por hops silenciosos o IXP) o cuando el RTT cambia sin que cambie el camino.

---

## 11. Archivos de salida

Todo queda en `path_<msm>/`. `<m>` es el id de la medición y `<p>` el id de la sonda.

| Archivo | Una fila por | Columnas principales |
|---|---|---|
| `tramos_msm<m>_probe<p>.csv` | tramo | `tramo_id`, `inicio`, `fin`, `ciclos`, `estado_alcance`, `as_ixp_path`, `saltos`, `saltos_modales`, `persistencia`, `ciclos_ciegos`, `frac_ciegos`, `hops_ciegos_estructurales`, `ciclos_bucle`, `ciclos_reasignados`, `rtt_mediano_ms`, `ciclos_esperados`, `cobertura` |
| `bloques_longitud_msm<m>_probe<p>.csv` | bloque | `bloque_id`, `inicio`, `fin`, `duracion_h`, `ciclos`, `tramos_sostenidos`, `longitud`, `rol_camino`, `camino`, `ciclos_ciegos`, `frac_ciegos`, `ciclos_registrados`, `ciclos_esperados`, `cobertura`, `rtt_mediano_ms` |
| `bloques_longitud_consolidado_msm<m>_probe<p>.csv` | bloque consolidado | lo mismo que el anterior, más `bloques_origen`, `longitudes_hops`, `min_hops` y `max_hops` |
| `huecos_msm<m>_probe<p>.csv` | hueco | `inicio` (último ciclo antes), `fin` (primer ciclo después), `ciclos_faltantes` |
| `ingreso_msm<m>_probe<p>.csv` | episodio de firma | `inicio`, `fin`, `ciclos`, `ingreso` (la firma), `rtt_mediano_ms`, `saltos_modal`, `as_path_modal` |
| `visor_msm<m>_probe<p>.html` | — | Visor de la sonda: línea de tiempo, grafo de caminos con saltos e IP, cortes y los dos paneles de bloques |

Los cortes sostenidos de *Target sin destino* se imprimen en el CLI y en el visor; no tienen CSV propio (están dentro de `tramos` como `sostenido_sin_alcance`).

---

## 12. Glosario rápido

| Término | En una línea |
|---|---|
| Ciclo | Una traza de la sonda. |
| Token | `AS<n>` o `IXP:<nombre>` de un hop. |
| Camino | Secuencia de tokens sin repetidos consecutivos. |
| Tramo | Ciclos seguidos con igual alcance, camino y longitud. |
| Modal | Con la longitud (hops) más frecuente de la sonda. |
| Parpadeo | Un solo ciclo distinto del tramo vecino. |
| Transitorio | 2 a 3 ciclos distintos. |
| Sostenido | 4 o más ciclos. |
| Hop ciego | Hop sin respuesta entre dos tokens distintos. |
| Ciego estructural | Hop que casi nunca responde en esa sonda; no se cuenta. |
| Bucle | Corte donde la traza rebota entre dos routers hasta el TTL. |
| Bloque | Tramos sostenidos del mismo camino y longitud. |
| Bloque consolidado | Bloques seguidos del mismo camino. |
| PRINCIPAL | El camino con más ciclos sostenidos. |
| ALTERNA_TEMPORAL | Desvío que termina y vuelve al principal. |
| ALTERNA_ESTRUCTURAL | Cambio permanente: último bloque, 48 h o más. |
| Hueco | Ciclos esperados sin traza. |
| Firma de ingreso | IP de los dos últimos hops con respuesta antes del destino. |

---

## 13. Lectura rápida: orden recomendado para interpretar una sonda

1. **Encabezado:** ¿porcentaje de ciclos alcanzados? ¿cobertura? ¿hops ciegos estructurales?
2. **Bloques consolidados por AS-path:** ¿cuántos regímenes tiene la sonda y cuál es el PRINCIPAL?
3. **Alternos:** ¿cuánto duran y cuándo empiezan y terminan? ¿Coinciden con los de otras sondas?
4. **Target sin destino:** ¿hay cortes? ¿Son bucle (ver el aviso) o corte de otra causa?
5. **Ingreso al destino:** ¿cambió la firma junto con el camino?
6. **Etiquetas `[CIEGOS]` y `[COBERTURA]`:** ¿limitan la confianza en alguno de los hallazgos anteriores?

**Cautelas generales:**

- El camino AS no es el camino físico. Es lo que los hops que respondieron permiten reconstruir.
- Un camino con muchos ciegos puede estar incompleto.
- Las horas de un bloque consolidado son tiempo de reloj y pueden incluir cortes.
- Un cambio de camino en una sola sonda no es un evento de red: para eso se compara con las demás (`comparar_caminos_sondas.py`).
