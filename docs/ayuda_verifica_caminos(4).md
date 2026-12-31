# Guía de interpretación de la salida de `verifica_caminos.py`

**Nivel de detalle:** conceptual. Explica *qué significa* cada término que aparece en la salida por CLI y en los CSV, sin describir cómo lo calcula el script.
**Convenciones:** todas las fechas son UTC. Los conceptos generales se ilustran con la **medición 216630138**. Dos casos especiales que esa medición no contiene se explican aparte, en la sección 12, con las otras dos mediciones.

---

## 1. Qué hace el script

Para cada sonda, `verifica_caminos.py` lee el JSON de Path Analysis (una traza por ciclo de medición) y responde, con una sola sonda, tres preguntas:

1. ¿Por qué redes (AS e IXP) llega la sonda al destino y cuánto tiempo usa cada camino?
2. ¿Cuándo cambia de camino y esos cambios son sostenidos o temporales?
3. ¿Cuándo no llega al destino y qué pasa en esos momentos?

Es la validación **por sonda** que sustenta la comparación entre sondas (`comparar_caminos_sondas.py`). Genera la salida por CLI, cinco CSV y un visor HTML, todos dentro de la carpeta `path_<msm>/`.

---

## 2. Mediciones y sondas usadas como ejemplo

| Medición | Descripción | Intervalo | Uso en esta guía |
|---|---|---|---|
| **216630138** | PERIODIC TRACEROUTE a `clientes.nic.cl` (`2001:1398:5::6009`) vía **IPv6**. 7 sondas: 15483, 10661, 65242, 1017158, 64447, 30192, 60598. Ventana 2026-09-28 → 2026-12-24 | 1800 s | **Base de todos los ejemplos** |
| 223088523 | PERIODIC TRACEROUTE a `a.nic.cl` vía **IPv4** | 900 s | Caso especial: sonda 30192 sin token (sección 12.1) |
| 223088559 | PERIODIC TRACEROUTE a `a.nic.cl` vía **IPv6** | 900 s | Caso especial: bucle de la sonda 65724 (sección 12.2) |

Un mismo número de sonda puede aparecer en varias mediciones (30192 está en 216630138 y en 223088523). Por eso cada ejemplo indica su medición. **Si no se indica otra, el ejemplo es de la 216630138.**

**Sonda guía: 65242.** Es la que mejor reúne los casos: tiene camino principal, alterno estructural, tres alternos temporales, parpadeos, tramos sin alcance, hops ciegos y un cambio de firma de ingreso. Su historia en la medición, de principio a fin:

| Período | Camino AS/IXP | Hops | Rol |
|---|---|---|---|
| 09-28 → 10-13 (341,5 h) | `AS52341 -> AS174 -> AS14259 -> AS27678` | 13 | ALTERNA_TEMPORAL |
| 10-13 04:03 → 19:33 (15,5 h) | `AS52341 -> AS3356 -> AS6762 -> AS14259 -> AS27678` | 11 | ALTERNA_TEMPORAL |
| 10-13 20:33 → 10-14 04:03 (7,5 h) | de vuelta por `AS174` | 13 | ALTERNA_TEMPORAL |
| 10-14 → 12-10, con interrupciones | `AS52341 -> IXP:PIT Sant -> AS14259 -> AS27678` | 9 (a veces 10) | **PRINCIPAL** |
| 10-19 15:33 → 20:33 y 10-23 16:03 → 10-24 14:33 | `AS52341 -> AS174 -> AS18747 -> AS27678` | 14 | ALTERNA_TEMPORAL |
| 12-10 05:33 → 12-24 (354 h, hasta el final) | `AS52341 -> IXP:PIT Sant -> AS18747 -> AS27678` | 9 | **ALTERNA_ESTRUCTURAL** |

---

## 3. Conceptos de base

| Concepto | Definición |
|---|---|
| **Ciclo** | Una ejecución del traceroute de la sonda hacia el destino. Con intervalo de 1800 s hay 48 ciclos por día. |
| **Hop (salto)** | Cada línea del traceroute. Puede responder con una IP o quedar en silencio (`*`). |
| **Token** | Etiqueta de un hop ya resuelto: `AS<n>` si el hop pertenece a un sistema autónomo, `IXP:<nombre>` si es una dirección de un punto de intercambio. Un hop sin AS ni IXP no genera token. |
| **Camino (AS/IXP path)** | Secuencia de tokens de un ciclo, sin repetir tokens consecutivos. Es la unidad con la que el script compara rutas. |
| **Longitud** | Cantidad de hops de la traza (incluye los silenciosos). Dos ciclos pueden tener el mismo camino y longitudes distintas. |
| **Alcanzado / NO_ALCANZADO** | Un ciclo está *alcanzado* si la traza llegó al destino. En caso contrario se marca `NO_ALCANZADO` y no tiene camino. |

**Ejemplo (sonda 64447, ciclo del 2026-11-09 13:03).** La traza tiene 8 hops:

| Hop | Respuesta | AS | Token |
|---|---|---|---|
| 1 – 2 | `2803:9c50::…` | 273148 | `AS273148` |
| 3 – 5 | `2001:1498:1:…` | 12956 | `AS12956` |
| 6 | `2800:160:3e8:b::4` | 14259 | `AS14259` |
| 7 | *(sin respuesta)* | — | — |
| 8 | `2001:1398:5::6009` (destino) | 27678 | `AS27678` |

El camino es `AS273148 -> AS12956 -> AS14259 -> AS27678`. Los hops repetidos del mismo AS se colapsan en un solo token, y el hop silencioso no genera token.

> El token dice **qué red respondió**, no por dónde pasó el tráfico. Si un router responde con la IP de su interfaz en un IXP, el token es el IXP y el AS de ese router no aparece. Un hop que responde pero no tiene ASN conocido tampoco genera token.

---

## 4. Mapa de la salida por CLI

La salida de cada sonda tiene estas secciones, en este orden:

| Sección | Qué contiene |
|---|---|
| Encabezado | Destino, ventana analizada, ciclos totales y alcanzados, hops modales, ciclos con hops ciegos, hops ciegos estructurales, intervalo y cobertura. |
| Distribución de tramos por persistencia | Cuántos tramos y ciclos hay de cada clase (sección 5). |
| Caminos únicos y sus tramos | Cada camino con su rol y el detalle de sus tramos. |
| Bloques consolidados (por longitud) | Tramos sostenidos unidos (sección 8). |
| Bloques consolidados por AS-path | Bloques consecutivos con el mismo camino (sección 8). |
| Target sin destino | Cortes sostenidos de alcance (sección 7). |
| Caminos equivalentes | Variantes reasignadas a un camino más frecuente (sección 6). |
| Datos faltantes | Huecos de ciclos sin traza (sección 10). |
| Bucles de ruteo | Aparece solo si se detectaron (sección 12.2). |
| Ingreso al destino | Firmas de entrada (sección 11). |

**Etiquetas en línea:**

- `[CIEGOS n/N = x%]`: de los N ciclos de ese tramo o bloque, n tuvieron algún hop ciego (sección 6).
- `[COBERTURA r/e = x%]`: ciclos registrados frente a esperados en esa ventana. Solo aparece si la cobertura es menor que 95 % (sección 10).

**Fragmento real (sonda 65242):**

```
 Target evaluado   : 2001:1398:5::6009 (clientes.nic.cl)
 Ventana analizada : 2026-09-28 21:33:31  -->  2026-12-24 23:33:32
 Total de ciclos   : 4170 (Alcanzados: 4168 [99.95%] | Fallidos: 2)
 Saltos IP modales : 9
 Ciclos con salto ciego : 517 de 4168 alcanzados (12.40%)
 Hops ciegos estructurales : ninguno
 Intervalo estimado : 1800 s | Cobertura de datos : 4170 de 4181 ciclos esperados (99.74%)

 >> CAMINO [PRINCIPAL]: AS52341 -> IXP:PIT Sant -> AS14259 -> AS27678
    Total: 2676 ciclos (64.17%) en 10 tramos
      - Tramo #15 | 10-14 04:33 -> 10-19 15:03 | 261 ciclos |  9 hops | [sostenido_modal] [CIEGOS 2/261 = 0.77%]
      - Tramo #20 | 10-31 03:03 -> 10-31 03:03 |   1 ciclos | 10 hops | [parpadeo] [CIEGOS 1/1 = 100.00%]
      - Tramo #22 | 11-11 04:33 -> 11-11 08:03 |   6 ciclos | 10 hops | [sostenido_no_modal] [COBERTURA 6/8 = 75.00%]
 >> CAMINO [ALTERNA_ESTRUCTURAL]: AS52341 -> IXP:PIT Sant -> AS18747 -> AS27678
    Total: 705 ciclos (16.91%) en 4 tramos
      - Tramo #28 | 12-10 05:33 -> 12-18 00:03 | 371 ciclos | 9 hops | [sostenido_modal]
```

Se lee así: la sonda usó el camino principal por PIT Santiago y AS14259 en el 64 % de sus ciclos (el resto del tiempo estuvo en otros caminos). Dentro de él hubo un ciclo aislado de 10 hops (parpadeo) y un tramo de 6 ciclos también de 10 hops, con datos incompletos. Desde el 10 de diciembre su camino pasa a ser `…AS18747…`.

---

## 5. Tramos y su persistencia

**Tramo:** secuencia de ciclos consecutivos que comparten tres cosas: el estado de alcance, el camino AS/IXP y la cantidad de hops. Cuando cambia cualquiera de las tres, empieza un tramo nuevo. Es la unidad mínima del análisis.

**Hops modales:** la cantidad de hops más frecuente en los ciclos alcanzados de esa sonda (en 65242, 9; en 1017158, 12; en 64447, 8). Un tramo es *modal* si tiene esa longitud y *no modal* si tiene otra.

Cada tramo recibe una clase de persistencia según su duración y si es modal:

| Clase | Duración | Significado |
|---|---|---|
| `sostenido_modal` | 4 o más ciclos, longitud modal | Régimen normal de la sonda. |
| `sostenido_no_modal` | 4 o más ciclos, otra longitud | Régimen estable pero distinto del habitual: típicamente un camino alterno. |
| `transitorio_modal` / `transitorio` | 2 a 3 ciclos | Cambio temporal breve. Se llama *modal* si la longitud es la habitual. |
| `ciclo_unico_modal` / `parpadeo` | 1 ciclo | Un solo ciclo distinto. Se llama *parpadeo* si la longitud no es la modal. |
| `sostenido_sin_alcance` | 4 o más ciclos sin llegar al destino | Corte sostenido. |
| `transitorio_sin_alcance` | 2 a 3 ciclos sin llegar | Corte breve. |
| `parpadeo_sin_alcance` | 1 ciclo sin llegar | Falla puntual. |

**Distribución real de la sonda 65242** (4170 ciclos, 32 tramos):

| Clase | Tramos | Ciclos |
|---|---|---|
| `sostenido_modal` | 10 | 3138 (75,25 %) |
| `sostenido_no_modal` | 12 | 1022 (24,51 %) |
| `parpadeo` | 8 | 8 (0,19 %) |
| `parpadeo_sin_alcance` | 2 | 2 (0,05 %) |

**Un ejemplo real de cada clase (msm 216630138):**

| Clase | Ejemplo |
|---|---|
| `sostenido_modal` | 65242, tramo #15: 261 ciclos del 10-14 al 10-19, 9 hops, camino principal. |
| `sostenido_no_modal` | 65242, tramo #3: 166 ciclos por `AS174`, con 13 hops. Es un camino alterno, de ahí que su longitud no sea la modal. Otro caso: el tramo #24 (235 ciclos, 10 hops) es del **mismo camino** que el principal y solo difiere en un hop más. |
| `transitorio` | 1017158, tramo #33: 2 ciclos del 12-18 con 13 hops en lugar de 12. El **10-23 a las 16:02** cinco sondas (10661, 1017158, 15483, 30192 y 60598) registran un tramo de 2 ciclos con un camino distinto: es el comienzo del desvío de 22 h descrito en la sección 7. |
| `transitorio_modal` | 15483, tramo #59: 3 ciclos del 12-13 con 10 hops, que es su longitud modal. |
| `parpadeo` | 65242, tramo #20: un solo ciclo de 10 hops el 10-31, entre dos tramos de 9 hops con el mismo camino. |
| `ciclo_unico_modal` | 1017158, tramo #28: un ciclo de 12 hops (su longitud modal) el 12-14, entre dos parpadeos de 13 hops. |
| `sostenido_sin_alcance` | 1017158, tramo #9: 28 ciclos (13,5 h) del 10-23 al 10-24 con 21 hops y sin llegar al destino. |
| `transitorio_sin_alcance` | 15483, tramo #30: 3 ciclos del 11-12 con 13 hops y sin llegar al destino. |
| `parpadeo_sin_alcance` | 65242, tramos #26 y #29: un ciclo cada uno (el 12-04 y el 12-18), con 1 y 2 hops. |

**Cómo usar las clases:** el régimen de una sonda está en los tramos sostenidos. Los parpadeos y transitorios se conservan en la salida para auditar, pero el análisis comparativo los ignora: son cambios **temporales** y no deben interpretarse como un cambio de ruta.

---

## 6. Hops ciegos

**Hop ciego:** un hop que no responde (`*`) entre dos tokens distintos, por ejemplo `AS14259 -> * -> AS27678`. Es una zona del camino que no se puede verificar: pudo haber un AS intermedio que no aparece.

No cuentan como ciegos:

- Un silencio rodeado por el mismo token (`AS14259 -> * -> AS14259`), porque no oculta ningún AS.
- Los **hops ciegos estructurales**: posiciones que no responden en casi todos los ciclos de la sonda (por ejemplo, un CPE o gateway doméstico). Son una propiedad de la sonda y no una falla. La salida los lista como `Hops ciegos estructurales`.

**Ejemplos (msm 216630138):**

- **Caso simple: un desvío con hops silenciosos (sonda 1017158, tramo #6).** Del 10-19 15:32 al 20:32 (11 ciclos) la sonda usó un camino alterno de 16 hops. En los 11 ciclos, siempre en las mismas posiciones, algunos hops no responden:

  | Hop | Respuesta | AS | Token |
  |---|---|---|---|
  | 4 – 5 | `2800:40:…` | 16814 | `AS16814` |
  | 6 – 7 | *(sin respuesta)* | — | — |
  | 8 | `2001:41a8:5000:2::99` | 6762 | `AS6762` |
  | 9 – 10 | *(sin respuesta)* | — | — |
  | 11 | `2803:2b00:fffe::247` | 52468 | `AS52468` |
  | 12 – 14 | `2802:2:4fff:…` | 18747 | `AS18747` |
  | 16 | destino | 27678 | `AS27678` |

  Entre `AS16814` y `AS6762`, y entre `AS6762` y `AS52468`, hay hops silenciosos. Podría haber otro AS intermedio que no se ve, y eso es lo que significa un ciego. Como pasa en los 11 ciclos, el CLI muestra `[CIEGOS 11/11 = 100.00%]`. En cambio, el camino principal de la misma sonda (tramo #5, 524 ciclos) casi no tiene silencios entre tokens distintos: `[CIEGOS 6/524 = 1.15%]`. (El hop 6 es el hop estructural de esta sonda y no se cuenta como ciego.)
- **Variante con el tiempo (sonda 64447).** El hop 7, el router de NIC (`2001:1398:32:177::31`, sin ASN), responde hasta el 10-20 04:33. Desde las 05:03 queda en silencio y deja un `*` entre `AS14259` y el destino `AS27678`. Sus tramos pasan de ~0 % a ~100 % de ciegos aunque el camino AS no cambia. Este caso se retoma en la sección 11.
- **Estructural:** la salida los indica por posición. 1017158 tiene el hop 6, 30192 el hop 2 y 60598 los hops 4 y 5. Las otras cuatro sondas no tienen ninguno. Un hop estructural no suma a `CIEGOS`.
- **Muy ciego:** 60598 tiene ciegos en 98,23 % de sus ciclos alcanzados. Su AS-path podría estar incompleto, y por eso conviene tomar con cautela las comparaciones que lo incluyan.
- **Ciego en un alterno:** 1017158, tramo #6: `[CIEGOS 11/11 = 100.00%]` en el camino `…AS6762 -> AS52468 -> AS18747…` del 10-19. Todo el desvío tiene al menos un hop sin respuesta.

**Caminos equivalentes.** Cuando un camino se repite con y sin un hop silencioso (o con un token IXP que solo a veces responde), el script los trata como el mismo camino y reasigna esos ciclos a la variante más frecuente. La salida lo informa en `CAMINOS EQUIVALENTES`, y el campo `ciclos_reasignados` de los tramos cuenta cuántos ciclos se reasignaron.

| Sonda | Reasignación | Ciclos |
|---|---|---|
| 1017158 | `AS52376 -> AS16814 -> AS12956 -> AS27678` ⇒ `… -> AS14259 -> AS27678` | 13 |
| 15483 | `AS14593 -> AS14259 -> AS27678` ⇒ `AS14593 -> IXP:PIT Sant -> AS14259 -> AS27678` | 4 |
| 60598 | dos variantes (con y sin el IXP o `AS14259`) | 5 + 1 |

---

## 7. Destino no alcanzado y cortes

**Destino no alcanzado:** el ciclo no terminó en el destino. En la salida se agrupa como `>> DESTINO: NO_ALCANZADO` y no tiene camino AS/IXP.

**Corte sostenido:** un tramo `sostenido_sin_alcance`. La sección *Target sin destino* los lista aparte, porque separan bloques válidos. La **causa** no está en el CLI: hay que mirar el último hop con respuesta (en el visor, tabla *Cortes sin alcance*).

**Ejemplos (msm 216630138):**

- **Corte común, dos sondas a la vez.** 64447 y 1017158 quedaron unas 22 h sin alcance (10-23 16:03 → 10-24 14:33): 64447 en un único tramo de 46 ciclos y 1017158 en dos tramos de 28 y 15 ciclos, separados por un ciclo aislado. Otras sondas, como 65242 y 10661, llegaban en ese lapso por `AS174 -> AS18747 -> AS27678`. En 64447 la traza muere en `2803:fd80:1:4::2` (AS18747, hop 10). En 1017158 llega al router de NIC (`ciscoa1i.intra.nic.cl`, hop 15) pero el destino no responde. El camino de la excursión se interrumpe en distintos puntos según la sonda.
- **Corte en el primer hop:** 64447 tiene un corte de 11 ciclos (5 h) el 11-02 donde la traza solo registró 1 hop. Con 10661 es parecido: dos cortes de 12 y 9 ciclos con 1 hop. Una traza que no sale del primer hop apunta al acceso de la sonda y no al destino.
- **Muchos cortes breves:** 15483 acumula 157 ciclos en 5 tramos `sostenido_sin_alcance` y 31 `parpadeo_sin_alcance` dispersos, la mayoría en diciembre. Tiene 95,18 % de ciclos alcanzados, el valor más bajo de la medición.

**Bucle de ruteo:** es un tipo especial de corte (sección 12.2). Ninguna sonda de la 216630138 lo presenta (`ciclos_bucle` = 0 en las siete).

---

## 8. Bloques y bloques consolidados

**Bloque (por longitud):** varios tramos *sostenidos* con el mismo camino y la misma longitud, unidos aunque entre ellos haya parpadeos o transitorios. Quita los cambios temporales de 1 a 3 ciclos y deja los regímenes estables.

**Bloque consolidado por AS-path:** bloques consecutivos con el mismo camino, aunque cambie su cantidad de hops. Es el nivel más resumido y el más útil para leer una sonda.

**Ejemplos (65242):**

- Los tramos #19 (312 ciclos) y #21 (530 ciclos), ambos de 9 hops, forman un solo bloque (con el tramo #20 de un ciclo parpadeando en medio).
- El tramo #24 (235 ciclos, 10 hops) es del mismo camino que el principal pero tiene otra longitud, por lo que queda en un bloque aparte (el #11). El **bloque consolidado #8** los une: 1118 h, 5 bloques, 7 tramos, `hops: 9,10`.

**Cuidado con la duración:** el reloj de un consolidado corre aunque haya cortes. En 1017158, el consolidado #3 dura 1586,5 h (10-19 → 12-24) e incluye unas 23,5 h del desvío y los cortes del 10-23/24 (sección 7). Para saber cuánto tiempo hubo tráfico efectivo hay que descontar los cortes de *Target sin destino*.

**Rol del camino** (lo asigna el script a cada camino con bloques):

| Rol | Significado |
|---|---|
| `PRINCIPAL` | El camino con más ciclos sostenidos acumulados en toda la medición. |
| `ALTERNA_ESTRUCTURAL` | Camino alterno que ocupa el último bloque y dura 48 h o más: indica un cambio permanente (de peering, por ejemplo) y no un desvío pasajero. |
| `ALTERNA_TEMPORAL` | Cualquier otro alterno: desvíos o contingencias que terminan y devuelven a la sonda a su camino habitual (o que antecedieron al principal). |
| `SOLO_TRANSITORIO/PARPADEO` | Camino que solo aparece en tramos breves y no forma ningún bloque. Es un camino que la sonda usó pero nunca de forma sostenida. |

**Ejemplos de roles (msm 216630138):**

- **ALTERNA_ESTRUCTURAL:** el 10 de diciembre, entre las 05:32:43 y las 05:33:32 UTC, cinco sondas dejan `AS14259` y pasan a `AS18747`: 65242, 10661, 15483, 30192 y 60598. Todas quedan en ese camino hasta el fin de la medición (14 días). En 65242 son 354 h (16,91 % de los ciclos) y en las otras cuatro, entre 353,5 y 354 h. En cambio 64447 y 1017158 siguen por `AS12956 -> AS14259`: su camino no cambió, por eso no tienen alterno estructural.
- **ALTERNA_TEMPORAL:** 65242 tiene tres caminos con este rol: `…AS174 -> AS14259…` (341,5 h al inicio de la medición, antes de pasar al principal), `…AS3356 -> AS6762 -> AS14259…` (15,5 h) y `…AS174 -> AS18747…` (los desvíos de 5 h y de 22,5 h del 10-19 y 10-23). Ninguno ocupa el último bloque. Un alterno temporal puede ser anterior o posterior al principal, y es temporal porque la sonda lo abandona.
- **SOLO_TRANSITORIO/PARPADEO:** 15483 tiene tres caminos así, por ejemplo `AS14593 -> IXP:PIT Sant -> AS14259 -> AS14593 -> AS27678` (cuatro tramos de un ciclo `ciclo_unico_modal`, entre el 10-06 y el 10-13). Es un camino que reaparece pero nunca dura más de un ciclo.

---

## 9. Resumen visual de la jerarquía

```
Ciclo        1 traza
  └─ Tramo        ciclos seguidos con mismo alcance + camino + longitud
       └─ Bloque       tramos sostenidos del mismo camino y longitud (ignora parpadeos)
            └─ Bloque consolidado   bloques seguidos del mismo camino (ignora la longitud)
```

Cada nivel agrupa al anterior y quita un tipo de cambio temporal. Cuanto más arriba, más se parece a "el régimen de ruta" de la sonda. Ejemplo con 65242: 32 tramos → 13 bloques → 9 consolidados.

---

## 10. Datos faltantes y cobertura

**Dato faltante (hueco):** ciclos que se esperaban pero que no tienen traza en el JSON (la sonda estuvo apagada, desconectada o no ejecutó la medición). **No es lo mismo que un ciclo sin alcance:** un ciclo no alcanzado tiene traza; un hueco no tiene nada.

**Cobertura:** ciclos registrados frente a los esperados en una ventana. Si es menor que 95 %, el CLI agrega la etiqueta `[COBERTURA r/e = x%]` al tramo o bloque.

**Por qué importa:** un hueco no es un cambio de ruta ni un corte. Las horas de un camino cerca de huecos grandes están subestimadas.

**Ejemplos (msm 216630138):**

| Sonda | Huecos | Ciclos faltantes | Comentario |
|---|---|---|---|
| 30192 | 18 | 145 | Cobertura global 96,42 %. El último tramo, #29, tiene `COBERTURA 563/708 = 79.52%`. El hueco mayor son 25 ciclos del 12-21 21:33 al 12-22 10:33. |
| 15483 | 3 | 39 | El tramo #195 tiene `COBERTURA 7/42 = 16.67%`: casi no hay datos en ese tramo, y no hay que leer su duración como tiempo de uso. |
| 65242 | 6 | 11 | El tramo #22 (6 ciclos, 10 hops) tiene `COBERTURA 6/8 = 75.00%`. |
| 60598 y 64447 | 0 | 0 | Cobertura 100 %. |

Un hueco en el CSV se escribe con `inicio` = último ciclo registrado antes y `fin` = primer ciclo registrado después. Por ejemplo, de 21:33 a 10:33 hay 26 intervalos de 30 minutos, de los que 25 son ciclos faltantes.

---

## 11. Ingreso al destino y firmas

**Ingreso al destino:** análisis independiente del camino AS. Mira solo la entrada final: los últimos dos hops que **respondieron** antes del destino.

**Firma de ingreso:** las IP de esos dos hops, unidas con `>`. Si cambia, cambió el router o el enlace por el que el tráfico entra al destino, aunque el camino AS siga igual.

La salida lista cada firma con sus horas acumuladas, sus episodios, su RTT mediano y el camino AS más frecuente con esa firma. La firma más frecuente se toma como referencia, y los cambios contra ella se muestran con su variación de RTT (`dRTT`).

**Ejemplo (65242):**

| Firma | Horas | RTT mediano | Lectura |
|---|---|---|---|
| `2800:160:3e8:a::4 > 2001:1398:32:177::31` | 1682,0 | 6,2 ms | Entrada habitual por Gtd (AS14259). |
| `2803:fd80:1:6::2 > 2001:1398:32:177::31` | 351,5 | 8,6 ms | Desde el 12-10: el penúltimo hop pasa a ser del AS18747. Cambia el router, y `dRTT` es +2,4 ms. |
| `2803:fd80:1:4::2 > 2001:1398:32:177::31` | 28,0 | 94,2 ms | La excursión por `AS174 -> AS18747` de octubre: `dRTT` ≈ +88 a +97 ms. |
| `2800:160:3e8:a::4 > 2001:1398:32:177::41` | 11,5 | 6,2 ms | El 11-28 el último hop es otro router de NIC (`::41` en lugar de `::31`). El camino AS no cambia y `dRTT` es +0,0 ms. Se ve solo en las firmas. |

**Otro ejemplo (64447): la firma depende de quién responde.** Con el router de NIC en silencio, los últimos dos hops que responden son los anteriores (`2001:1498:1:2d2::2 > 2800:160:3e8:b::4`, 1530 h). Cuando responde, la firma incluye al router de NIC (`2800:160:3e8:b::4 > 2001:1398:32:177::31`, 507 h). La firma cambia sin que haya cambiado la ruta, y coincide con el cambio de ciego descrito en la sección 6.

**Cuándo usarla:** para confirmar o explicar un cambio. Sirve como segunda opinión cuando el camino AS no muestra el cambio (hops silenciosos, IXP, routers de NIC distintos) o cuando el RTT cambia sin que cambie el camino. Los bloques de ingreso de menos de 4 ciclos se cuentan pero no se listan en el CLI.

---

## 12. Casos especiales

Dos situaciones que aparecen en otras mediciones y que conviene conocer porque llevan a conclusiones engañosas si se leen sin contexto.

### 12.1 Sonda 30192 sin token propio (msm 223088523, destino `a.nic.cl`, IPv4)

**Qué se observa.** En el camino de esta sonda, el primer token es `AS14259` (el tránsito) y no el AS de la propia sonda: la red local usa direcciones privadas, que no generan token. Entre el 10-23 15:48 y el 10-24 14:33 (92 ciclos, 5 hops) la traza cambia a:

```
192.168.2.1 → * → 192.168.227.78 → 45.68.16.208 (VTR2-22047.SCL.PITChile.cl, IXP PIT Sant) → destino
```

Su camino es `IXP:PIT Sant -> AS52304`. Antes y después (9 hops) era `AS14259 -> AS52304`, por Gtd. El RTT mediano baja de 12,1–12,8 ms a 11,1 ms.

**Por qué es un caso especial.** El camino **no tiene ningún token de AS propio**. Los hops privados no aportan token, y el primer hop público que responde es una IP del IXP. El camino arranca entonces con `IXP:PIT Sant`, y se podría pensar que el IXP es el origen.

**Cómo leerlo.**

- Es un cambio real de salida (de Gtd al IXP de PIT Santiago, vía el router de VTR), pero el origen de la traza sigue siendo la sonda, no el IXP.
- El visor por sonda marca esos tramos con la etiqueta **"sin AS propio"** y muestra el hostname del hop del IXP al pasar el mouse.
- El grafo de caminos del visor parte de un nodo **"Sonda"** (origen de la traza). Una arista punteada gris lleva hasta el primer AS/IXP (el acceso, con hops privados o silenciosos), de modo que `AS14259` y `IXP:PIT Sant` aparecen como dos salidas alternativas de la misma sonda. Al elegir un bloque, una tira debajo del grafo muestra la **traza hop por hop** del camino: para el del IXP, `192.168.2.1`, un hop sin respuesta, `192.168.227.78`, `45.68.16.208` (IXP) y el destino.
- En la comparación entre sondas, el origen se dibuja con el AS real de la sonda y el acceso hacia el primer token se muestra con una arista punteada gris. Además, el nivel N3 (que ignora los IXP) ve esta ventana como `DIRECTO` antes, durante y después: el cambio solo se distingue en N2.
- La firma de ingreso también lo confirma (`192.168.227.78 > 45.68.16.208`, 23 h, 11,1 ms; sección 11).

### 12.2 Bucle de ruteo de la sonda 65724 (msm 223088559, destino `a.nic.cl`, IPv6)

**Qué se observa.** Del 2026-12-03 20:19 al 12-11 02:04, la sonda 65724 tiene 696 ciclos consecutivos (unas 174 h) con la traza llegando a **32 hops**, que es el TTL máximo. Los últimos hops que responden alternan siempre entre dos direcciones: `2800:160:3e8:a::4` y `a::1`, ambas de Gtd (AS14259). Es el tramo #14 de esa sonda, clasificado como `sostenido_sin_alcance`, y su columna `ciclos_bucle` vale 696.

**Qué es un bucle y en qué se diferencia de un corte común.** En un bucle el paquete rebota entre dos routers hasta agotar el TTL: el tráfico circula, no se pierde en un enlace. En un corte común la traza deja de responder en algún punto y los hops siguientes quedan en silencio (por ejemplo, los 21 hops de 1017158 en la sección 7, que el script no marca como bucle). El destino no se alcanza en ambos casos, pero la causa es distinta.

**Cómo aparece en la salida.**

- Como un tramo `sostenido_sin_alcance` de 32 hops, que además se anota en `BUCLES DE RUTEO` y en la columna `ciclos_bucle` de `tramos_*.csv`.
- Aparece en el bloque *Target sin destino*, como un corte más. Hay que mirar si el tramo tiene `ciclos_bucle > 0` para saber si fue bucle.
- El consolidado #5 de 65724 abarca 1611 h y junta dos bloques de igual camino, con el bucle de 174 h entre ellos: la duración incluye el bucle.

**Un mismo bucle en varias sondas.** El 10-19 21:04 el mismo bucle afectó a otras sondas en la 223088559. 65724 lo sufrió durante 5 ciclos (1 h), y 10661, 30192 y 60598 durante 60 ciclos (15 h), todos con 32 hops. El inicio coincide al minuto en las cuatro sondas, lo que apunta a una causa en la red y no en una sonda en particular.

---

## 13. Archivos de salida

Todo queda en `path_<msm>/`. `<m>` es el id de la medición y `<p>` el id de la sonda.

| Archivo | Una fila por | Columnas principales |
|---|---|---|
| `tramos_msm<m>_probe<p>.csv` | tramo | `tramo_id`, `inicio`, `fin`, `ciclos`, `estado_alcance`, `as_ixp_path`, `saltos`, `saltos_modales`, `persistencia`, `ciclos_ciegos`, `frac_ciegos`, `hops_ciegos_estructurales`, `ciclos_bucle`, `ciclos_reasignados`, `rtt_mediano_ms`, `ciclos_esperados`, `cobertura` |
| `bloques_longitud_msm<m>_probe<p>.csv` | bloque | `bloque_id`, `inicio`, `fin`, `duracion_h`, `ciclos`, `tramos_sostenidos`, `longitud`, `rol_camino`, `camino`, `ciclos_ciegos`, `frac_ciegos`, `ciclos_registrados`, `ciclos_esperados`, `cobertura`, `rtt_mediano_ms` |
| `bloques_longitud_consolidado_msm<m>_probe<p>.csv` | bloque consolidado | lo mismo que el anterior, más `bloques_origen`, `tramos_sostenidos`, `longitudes_hops`, `min_hops` y `max_hops` |
| `huecos_msm<m>_probe<p>.csv` | hueco | `inicio` (último ciclo antes), `fin` (primer ciclo después), `ciclos_faltantes` |
| `ingreso_msm<m>_probe<p>.csv` | episodio de firma | `inicio`, `fin`, `ciclos`, `ingreso` (la firma), `rtt_mediano_ms`, `saltos_modal`, `as_path_modal` |
| `visor_msm<m>_probe<p>.html` | — | Visor de la sonda: línea de tiempo, grafo de caminos con saltos e IP, cortes y los dos paneles de bloques |

Los cortes sostenidos de *Target sin destino* se imprimen en el CLI y en el visor; no tienen CSV propio (están dentro de `tramos` como `sostenido_sin_alcance`).

**Ejemplo de una fila de `tramos` (65242, tramo #1):** del 09-28 21:33 al 09-29 02:33, 11 ciclos, `ALCANZADO`, camino `AS52341 -> AS174 -> AS14259 -> AS27678`, 13 hops (9 modales), `sostenido_no_modal`, 1 ciclo con ciego (`frac_ciegos` 0,0909), RTT mediano 132,9 ms. La alterna por `AS174` tiene RTT de 110–133 ms, frente a unos 6 ms del principal.

---

## 14. Glosario rápido

| Término | En una línea |
|---|---|
| Ciclo | Una traza de la sonda. |
| Token | `AS<n>` o `IXP:<nombre>` de un hop. |
| Camino | Secuencia de tokens sin repetidos consecutivos. |
| Tramo | Ciclos seguidos con igual alcance, camino y longitud. |
| Modal | Con la longitud (hops) más frecuente de la sonda. |
| Parpadeo | Un solo ciclo con longitud no modal. |
| `ciclo_unico_modal` | Un solo ciclo con longitud modal. |
| Transitorio | 2 a 3 ciclos distintos. |
| Sostenido | 4 o más ciclos. |
| Hop ciego | Hop sin respuesta entre dos tokens distintos. |
| Ciego estructural | Hop que casi nunca responde en esa sonda; no se cuenta. |
| Camino equivalente | Variante con y sin un hop silencioso o IXP, tratada como el mismo camino. |
| Bucle | Corte donde la traza rebota entre dos routers hasta el TTL. |
| Bloque | Tramos sostenidos del mismo camino y longitud. |
| Bloque consolidado | Bloques seguidos del mismo camino. |
| PRINCIPAL | El camino con más ciclos sostenidos. |
| ALTERNA_TEMPORAL | Camino alterno que no queda en el último bloque. |
| ALTERNA_ESTRUCTURAL | Cambio permanente: último bloque, 48 h o más. |
| SOLO_TRANSITORIO/PARPADEO | Camino que nunca forma un régimen sostenido. |
| Hueco | Ciclos esperados sin traza. |
| Firma de ingreso | IP de los dos últimos hops con respuesta antes del destino. |

---

## 15. Lectura rápida: orden recomendado para interpretar una sonda

1. **Encabezado:** ¿porcentaje de ciclos alcanzados? ¿cobertura? ¿hops ciegos estructurales?
2. **Bloques consolidados por AS-path:** ¿cuántos regímenes tiene la sonda y cuál es el PRINCIPAL?
3. **Alternos:** ¿cuánto duran y cuándo empiezan y terminan? ¿Hay un ALTERNA_ESTRUCTURAL? ¿Coinciden con los de otras sondas?
4. **Target sin destino:** ¿hay cortes? ¿Son bucle (`ciclos_bucle`) o corte de otra causa?
5. **Ingreso al destino:** ¿cambió la firma junto con el camino?
6. **Etiquetas `[CIEGOS]` y `[COBERTURA]`:** ¿limitan la confianza en alguno de los hallazgos anteriores?

**Cautelas generales:**

- El camino AS no es el camino físico. Es lo que los hops que respondieron permiten reconstruir.
- Un camino con muchos ciegos puede estar incompleto.
- Las horas de un bloque consolidado son tiempo de reloj y pueden incluir cortes.
- Un camino sin AS propio (sección 12.1) no significa que el IXP sea el origen.
- Un cambio de camino en una sola sonda no es un evento de red: para eso se compara con las demás (`comparar_caminos_sondas.py`).
