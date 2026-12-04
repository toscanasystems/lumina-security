# Modelo de riesgo de Lúmina

Este documento describe la puntuación que ya calcula `RiskScoreCalculator`. No añade comprobaciones. Los pesos de impacto, exposición y confianza viven en `ScorePolicy` y se revisaron el 2026-12-03. El techo de cada regla vive en la propia regla: peor severidad y exposición máxima, juntas.

La puntuación resume ajustes locales. No mide malware ni confirma una infección.

## Severidad e impacto

La severidad la elige cada regla según lo que leyó. El impacto es el peso entero de esa severidad. No se calcula aparte.

| Severidad | Impacto | Cuándo la usa una regla |
| --- | --- | --- |
| Sin hallazgo (`OK`) | 0 | La lectura salió y el ajuste está en el estado que la regla trata como habitual. |
| Informativo (`INFO`) | 4 | Hay un dato que conviene ver, o la lectura no alcanzó para afirmar el estado. No es por sí solo un ajuste que haya que corregir. |
| Bajo (`LOW`) | 12 | El ajuste amplía la superficie, y a la vez es habitual o ambiguo. |
| Medio (`MEDIUM`) | 22 | El ajuste deja un canal o una capacidad que una persona con acceso podría usar. |
| Alto (`HIGH`) | 28 | El ajuste, tal como lo informa el sistema, deja el dispositivo abierto de forma inmediata. Hoy solo el bloqueo ausente y las versiones o parches muy viejos llegan aquí. |

En la lista, Alto, Medio y Bajo van con lo que pide atención. Los informativos tienen bloque propio, con el texto de que conviene ver el dato y de que por sí solo no es un ajuste que haya que cambiar. Sin hallazgo queda en el suyo.

## Exposición

La exposición no sale de la severidad. Responde a esta pregunta: si el hecho fuera aprovechable, ¿hasta dónde llega?

Cada regla declara juntas la peor severidad que puede emitir y la exposición máxima que puede asignar. Esas dos son su techo. El hallazgo puede traer una exposición menor, calculada de lo observado. No puede traer una mayor: se saldría del máximo teórico y la puntuación visible pasaría de 100, que es el síntoma de un error de escala.

Las doce reglas de hoy no calculan la exposición. En todas sus ramas copian la máxima declarada. La regla de inventario, cuando exista, no podrá hacer eso. Una aplicación sin privilegios y una con accesibilidad e instalación de paquetes no tienen el mismo alcance. Esa regla declarará exposición máxima alta, el peor alcance que sepa reconocer, y pondrá en el hallazgo la exposición de lo que encontró. El techo no baja porque el hallazgo de ese día sea más chico.

| Valor | Peso |
| --- | --- |
| Baja | 1 |
| Media | 2 |
| Alta | 3 |

Exposición máxima declarada hoy. En estas doce reglas el hallazgo usa siempre este valor:

| Regla | Id | Exposición | De dónde sale | Por qué ese valor |
| --- | --- | --- | --- | --- |
| Versión de Android | `android.version` | Media | `DeviceSnapshot.sdkInt` | Es un dato de todo el sistema, pero la comprobación no abre un canal ni la pantalla. |
| Parche de seguridad | `android.security_patch` | Alta | `DeviceSnapshot.securityPatch` | La fecha cubre los componentes del sistema incluidos en ese parche, no un solo menú. |
| Bloqueo seguro | `device.secure_lock` | Alta | `DeviceSnapshot.deviceSecure` (`KeyguardManager.isDeviceSecure`) | Quien tiene el teléfono en la mano llega a lo que el bloqueo estaba cerrando. |
| Opciones de desarrollador | `device.developer_options` | Baja | Solo `DEVELOPMENT_SETTINGS_ENABLED` | El interruptor abre un menú. No acepta conexiones. |
| Depuración ADB | `device.adb_debugging` | Media | `ADB_ENABLED` y, si existe, `adb_wifi_enabled` | Ver el desglose USB / inalámbrico debajo. Esta regla no cambia de peso entre los dos casos. |
| VPN activa | `network.vpn` | Baja | `DeviceSnapshot.vpnActive`, transporte de la red activa | Ver una VPN no abre el teléfono. Solo describe una ruta. |
| Certificados de usuario | `crypto.user_certificates` | Alta | Alias `user:` de `AndroidCAStore` | Si una aplicación confía en ese almacén, el certificado alcanza su TLS. La severidad es baja porque un certificado solo suele ser legítimo; el alcance del almacén no lo es. |
| VPN con certificado de usuario | `privacy.vpn_with_user_certificate` | Alta | VPN activa y al menos un certificado de usuario | La combinación puede interceptar tráfico si el certificado es de quien opera la VPN. Solo pide atención cuando las dos lecturas lo confirman. |
| Servicios de accesibilidad | `access.accessibility_services` | Alta | `ACCESSIBILITY_ENABLED` y `ENABLED_ACCESSIBILITY_SERVICES` | Un servicio activo puede ver la interfaz y hacer toques en otras aplicaciones. La severidad se queda en media porque muchos son legítimos. |
| Desarrollador y depuración inalámbrica | `device.developer_wireless_debug` | Alta | Las dos lecturas a la vez: interruptor de desarrollador y `adb_wifi_enabled` | Solo la conjunción confirmada deja un canal inalámbrico con el menú abierto. No repite la depuración USB. |

### USB e inalámbrico dentro de `device.adb_debugging`

La regla usa exposición media en todas sus ramas. Los dos casos no son el mismo alcance, y por eso no comparten el peso alto:

- USB activa, inalámbrica apagada o no leída. Hace falta un cable y un equipo ya autorizado. Ese es el alcance que justifica la exposición media de esta regla.
- Inalámbrica activa. Esta regla solo informa el canal y lo deja en exposición media. El alcance de red, con el menú de desarrollador abierto, lo puntúa `device.developer_wireless_debug` con exposición alta. Si se subiera también aquí, el mismo ajuste pesaría dos veces como canal de red.

## Confianza

La confianza reduce el aporte cuando la lectura no está completa. No sube la severidad.

| Confianza | Porcentaje | Cuándo es válida |
| --- | --- | --- |
| Alta | 100 | La API devolvió un valor definitivo y la regla no tuvo que suponer un campo ausente. Ejemplos: un booleano leído, una fecha `aaaa-mm-dd` interpretable, una lista de certificados o de servicios que sí se abrió. |
| Media | 70 | Hubo lectura, pero una parte se asumió. Hoy ocurre con el parche de seguridad: si el sistema solo da `aaaa-mm`, el día se toma como 01. También cuando la fecha del parche es posterior a la del teléfono y el reloj puede estar desfasado. |
| Baja | 40 | La lectura falló, el ajuste no está, o falta una mitad imprescindible de una combinación. La regla no rellena ese hueco con «apagado». |

Un resultado `OK` con confianza alta aporta 0, porque su impacto es 0. Un resultado informativo con confianza baja aporta poco: el hueco no se convierte en un hallazgo alto.

Un hallazgo alto con confianza baja puede aportar más que uno bajo con confianza alta. Es intencional. La confianza no reordena la severidad: solo achica el aporte.

- Alto, exposición alta, confianza baja: `28 × 3 × 40 / 100 = 33` puntos internos.
- Bajo, exposición baja, confianza alta: `12 × 1 × 100 / 100 = 12` puntos internos.

33 es mayor que 12. En la escala visible, 33 pasa a 7 y 12 pasa a 3. La desigualdad se mantiene.

## Fórmula

Para cada hallazgo, con división entera:

```text
puntos = impacto × peso de exposición × porcentaje de confianza / 100
```

La suma interna es la suma de esos puntos. Cada fila del desglose muestra los suyos. La pantalla principal muestra el hecho, la puntuación y una frase de qué depende. Cada hallazgo muestra el valor leído y un estado en palabras: «Pide atención», «Conviene revisar», «Sin problema» o «No se pudo leer». La suma interna, el máximo teórico y la fórmula están en Detalle del análisis.

La comparación con indicadores conocidos es informativa. No es una regla, no entra en la suma interna y no cambia el máximo teórico. Una coincidencia no suma puntos.

El máximo teórico es la suma, sobre las reglas declaradas, del techo de cada una. Ese techo sale de `worstSeverity` y `maxExposure` en la propia regla, con confianza alta. No hay una segunda lista.

```text
techo de la regla = impacto máximo de esa regla × peso de exposición × 100 / 100
máximo teórico = suma de los doce techos
```

| Regla | Peor severidad | Exposición | Techo |
| --- | --- | --- | --- |
| Lectura de notificaciones | Media (22) | Alta (3) | 66 |
| Administradores del dispositivo | Alta (28) | Alta (3) | 84 |
| Versión de Android | Alta (28) | Media (2) | 56 |
| Parche de seguridad | Alta (28) | Alta (3) | 84 |
| Bloqueo seguro | Alta (28) | Alta (3) | 84 |
| Opciones de desarrollador | Baja (12) | Baja (1) | 12 |
| Depuración ADB | Media (22) | Media (2) | 44 |
| VPN activa | Informativa (4) | Baja (1) | 4 |
| Certificados de usuario | Baja (12) | Alta (3) | 36 |
| Servicios de accesibilidad | Media (22) | Alta (3) | 66 |
| Desarrollador y depuración inalámbrica | Media (22) | Alta (3) | 66 |
| VPN con certificado de usuario | Media (22) | Alta (3) | 66 |
| Total | | | 668 |

El impacto máximo no es 28 en todas. Opciones de desarrollador no pasa de baja, la VPN no pasa de informativa, el certificado de usuario no pasa de baja, y la lectura de notificaciones no pasa de media. Usar 28 en esas reglas haría inalcanzable el 100.

La lectura de notificaciones mira solo el registro de paquetes suscritos. Si hay uno o más, el hallazgo es medio. Si la lista no se puede leer, no se dice que no haya ninguno. Los administradores activos que no son de sistema, o cuya marca de sistema no se pudo leer, son hallazgo alto. Los que el sistema marca como de sistema no lo son. Las dos reglas declaran exposición alta.

La puntuación visible es el porcentaje de ese máximo, redondeado al entero más cercano, con el .5 hacia arriba. La mitad se divide del máximo. No está escrita como constante:

```text
visible = (suma interna × 100 + máximo teórico / 2) / máximo teórico
```

Con el máximo de hoy, 668, esa mitad es 334. Si mañana hay otra regla, cambian el máximo y la mitad juntos. Un término fijo en 334 dejaría la escala sesgada.

No se recorta el resultado a 100. Si el visible pasa de 100, la suma interna superó el máximo teórico y el cálculo está mal: faltó techo, la exposición del hallazgo superó la máxima declarada, o entró un aporte de más. La pantalla lo dice como error de la escala.

100 significa que las doce comprobaciones están en ese peor estado a la vez. No significa que haya varios hallazgos medios.

El orden de los hallazgos no cambia la suma. La lista de aportes se ordena por id. Los aportes de `OK` se incluyen y valen 0.

## Comparación entre análisis

El denominador de la puntuación visible es el máximo teórico, y ese máximo depende del conjunto de reglas. Dos análisis hechos con reglas distintas no comparten escala: una diferencia de puntos visibles puede venir del denominador, no del teléfono. Por eso la comparación exige el mismo máximo.

Si el máximo coincide, se resta la puntuación visible del análisis reciente menos la del anterior, y se listan los hallazgos que aparecieron, los que se resolvieron y los que cambiaron de severidad.

Si el máximo difiere, las puntuaciones no se comparan. La pantalla lo dice. Solo se contrastan los hallazgos cuyo identificador existe en los dos análisis.

Si las versiones de la app son distintas, la pantalla lo dice aunque el máximo coincida. No bloquea la comparación: dos análisis con el mismo máximo pueden venir de pesos distintos si un techo cambió sin mover el total.

El historial guarda fecha, versión de la app, puntuación visible, suma interna, máximo teórico y, por hallazgo, identificador, severidad, confianza, exposición, aporte y el valor leído. Ese valor no lleva nombres de paquete ni sujetos de certificados. El texto interno `LUMINA1` no tiene el valor leído y se sigue leyendo; los guardados nuevos usan `LUMINA2`. El archivo va cifrado en el almacenamiento privado de la app. El primer byte dice la versión del sobre; hoy es 1 y el resto es el IV seguido del texto cifrado. Un archivo anterior, sin ese byte, se lee igual y se reescribe con él en el siguiente guardado.

Se conservan los últimos 30 análisis. Ese tope está en `HistoryPolicy.MAX_RECORDS`. Al superarlo se elimina el más antiguo, no el más reciente.

Si el archivo no se puede descifrar o la clave no está disponible, el análisis nuevo no lo reescribe. La pantalla ofrece dos caminos, y ninguno borra sin consentimiento: dejar el archivo ilegible intacto, o iniciar un historial nuevo. En ese segundo caso el anterior se renombra y se avisa que ya no se puede leer.

## Ámbitos que no se duplican

Tres comprobaciones leen ajustes vecinos y no dicen lo mismo:

- `device.developer_options` solo mira el interruptor del menú.
- `device.adb_debugging` solo mira los canales USB e inalámbrico.
- `device.developer_wireless_debug` solo mira la combinación de interruptor activo y depuración inalámbrica activa.

## Falsos positivos reconocidos

Un certificado de usuario, como único hallazgo, queda en severidad baja. Es habitual en el trabajo o al depurar, y no demuestra intercepción. La exposición sigue alta por el alcance del almacén TLS. Aporta `12 × 3 × 100 / 100 = 36` puntos internos. Visible: `(36 × 100 + 668 / 2) / 668 = 5`.

Una VPN activa se queda en informativo. Aporta `4 × 1 × 100 / 100 = 4` puntos internos. Visible: `(4 × 100 + 668 / 2) / 668 = 1`.

`privacy.vpn_with_user_certificate` es la comprobación conjunta. Solo pide atención si la VPN está activa y hay al menos un certificado de usuario. Las reglas de VPN y de certificados no suben de nivel porque la otra también esté presente: el cruce vive en la regla nueva. Su techo es 66 y entra en la suma de 668.

La VPN solo mira la red activa. Una VPN que no sea esa red no aparece. Esa frase está en el hallazgo y en la pantalla de resultados.

## Ejemplo paso a paso

Tres hallazgos medios. El resto de comprobaciones no entra en la suma. El máximo teórico sigue siendo 668, el de las doce.

1. Versión de Android, API 31. Severidad media, exposición media, confianza alta.
   `22 × 2 × 100 / 100 = 44`.
2. Depuración ADB con la USB activa y la inalámbrica apagada. Severidad media, exposición media, confianza alta.
   `22 × 2 × 100 / 100 = 44`.
3. Servicios de accesibilidad con el interruptor activo y un servicio en la lista. Severidad media, exposición alta, confianza alta.
   `22 × 3 × 100 / 100 = 66`.

Suma interna: `44 + 44 + 66 = 154`.

Visible: `(154 × 100 + 668 / 2) / 668 = 15734 / 668 = 23`.

Eso no es 100. 100 solo aparece cuando la suma interna es 668, es decir, las doce reglas en su peor estado.

En pantalla: `23 de 100`. Debajo: `Suma interna 154 de 668.`

Tres hallazgos sintéticos de severidad media, exposición media y confianza alta suman `44 × 3 = 132`. Visible: `(132 × 100 + 668 / 2) / 668 = 20`. Tampoco es 100.

Un solo hallazgo alto, exposición alta y confianza alta —el bloqueo ausente, o un administrador que no es de sistema— suma 84. Visible: `(84 × 100 + 668 / 2) / 668 = 13`. Tampoco llena la escala.

La lectura de notificaciones, en su peor estado, suma `22 × 3 = 66`. Un administrador que no es de sistema suma `28 × 3 = 84`. Las dos declaran exposición alta porque el alcance es todo el dispositivo. Esos techos entran en la suma de 668; no hay un segundo máximo escrito a mano.

El informe exportable imprime esa misma puntuación visible, la suma interna y el máximo teórico. No define otra escala. Antes del número, la pantalla y el informe dicen el hecho con los conteos ya guardados: cuántas aplicaciones pueden leer notificaciones y cuántas pueden administrar el teléfono. Si las dos lecturas están en cero, lo dice. Si una no se pudo hacer, no afirma que no haya ninguna. También deja escrito que Lúmina no confirma infecciones ni detecta Pegasus, y que no sustituye una revisión profesional.
