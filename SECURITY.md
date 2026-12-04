# Seguridad de Lúmina

Lúmina es un cliente local. No hay servidor, cuentas ni canal de telemetría. Un problema de seguridad aquí es un fallo de la propia aplicación: que lea de más, que filtre resultados o que afirme algo que no comprobó.

## Alcance

Dentro de alcance:

- La aplicación lee datos para los que no hace falta un permiso peligroso.
- Un hallazgo presenta como hecho algo que el código no leyó.
- La aplicación pide red, identificadores o permisos peligrosos. Hay dos permisos, `ACCESS_NETWORK_STATE` (normal) y `PACKAGE_USAGE_STATS` (acceso de uso, opcional), justificados abajo.
- Se puede hacer creer al usuario que Lúmina detectó malware o confirmó una infección.

Fuera de alcance:

- Detectar spyware, Pegasus u otros implantes por su comportamiento. Lúmina solo compara contra listas públicas citadas (MVT y Echap) y no confirma infecciones; un informe que pida más se rechaza.
- Vulnerabilidades del sistema operativo o del fabricante. La app solo muestra ajustes que el sistema ya expone.
- El estado de seguridad del teléfono de quien reporta. Eso no es un defecto de Lúmina.

## ACCESS_NETWORK_STATE

Lúmina declara dos permisos. El primero es `android.permission.ACCESS_NETWORK_STATE`; el segundo, `PACKAGE_USAGE_STATS`, se explica en su sección.

Es de nivel de protección normal. Se concede al instalar y no muestra un diálogo en tiempo de ejecución. No es un permiso peligroso y no otorga `INTERNET`.

Lo usa una sola función, `AndroidDeviceSnapshotSource.readVpnActive`. Lee `ConnectivityManager.activeNetwork` y, si hay una red, `getNetworkCapabilities(network).hasTransport(TRANSPORT_VPN)`.

Sin ese permiso, esas llamadas pueden lanzar `SecurityException` o no devolver la red. El hallazgo tendría que publicarse como no leído. El permiso existe para no tratar un fallo de lectura como «no hay VPN».

No lee paquetes, DNS, el contenido del túnel ni el nombre de la aplicación que creó la VPN. Esa lectura no lista aplicaciones instaladas.

La interfaz muestra esta limitación en los resultados y en Acerca de: la revisión solo mira la red activa. Una VPN que no sea esa red no aparece.

## PACKAGE_USAGE_STATS

Es el acceso de uso. No se concede al instalar: el usuario lo activa a mano en Ajustes y la aplicación funciona sin él. Lo usa solo la pantalla Actividad reciente (`AndroidAppActivitySource`), que lee `UsageStatsManager` y `NetworkStatsManager`: tiempo en primer plano y datos móviles y Wi-Fi por aplicación de los últimos 7 días.

No ejecuta ni intercepta otras aplicaciones, no ve su tráfico ni los dominios a los que se conectan, y no lee mensajes, cámara, micrófono, contactos ni ubicación. Sin el acceso, la pantalla solo explica cómo concederlo. No puntúa y no entra al historial.

## Historial local

Cada análisis se escribe en `scan-history.bin`, dentro del almacenamiento privado de la app. El archivo va cifrado con AES-GCM. La clave se crea en Android Keystore, alias `lumina.scan_history`, con AES, modo GCM, sin relleno y `setRandomizedEncryptionRequired(true)`. No hay clave en el código ni en el archivo.

Ese último parámetro hace que Keystore rechace un IV elegido por la app al cifrar (`Caller-provided IV not permitted`). En un SM-A566E con Android 17 la clave se creó y la carpeta privada era escribible, pero el archivo no apareció porque el cifrado pasaba su propio IV. Al cifrar, Lúmina deja que Keystore genere el IV y lo antepone al texto cifrado. Al descifrar sí se lo entrega. El fallo de clave, de cifrado, de escritura y de serialización se muestran con textos distintos.

El primer byte del archivo es la versión del sobre (`HistoryFileFormat.CURRENT`, hoy 1). El resto es el IV y el texto cifrado. Dentro del texto, `LUMINA1` es el registro sin valor leído y `LUMINA2` añade ese campo. Los dos se leen. Un archivo escrito antes de ese byte —el del SM-A566E en la prueba del 2026-12-03— se sigue leyendo: el archivo entero es IV y texto cifrado. El siguiente guardado lo reescribe con el byte 1. Un byte futuro que esta versión no conoce no se reescribe.

El texto cifrado contiene fecha, versión de la app, puntuación visible, suma interna, máximo teórico y, por hallazgo, identificador, severidad, confianza, exposición, aporte y el valor leído. Ese valor no contiene nombres de paquete, sujetos de certificados ni nombres de servicios de accesibilidad. La explicación y la corrección de la pantalla no se guardan.

No hay red en ese camino. La copia de seguridad y la extracción siguen excluyendo los archivos de la app.

Se conservan los últimos 30 análisis (`HistoryPolicy.MAX_RECORDS`). Al superar el tope se elimina el registro más antiguo.

Si el descifrado falla o Android Keystore no entrega la clave, la app sigue abriendo y el análisis nuevo no reescribe el archivo. Hay dos salidas, ambas con consentimiento: dejar el archivo ilegible intacto, o iniciar un historial nuevo. La segunda renombra el archivo anterior (`scan-history.bin.unread-<fecha>`) y avisa que ya no se puede leer. Ninguna de las dos lo borra por su cuenta.

Acerca de tiene una acción aparte, «Borrar historial», solo cuando hay archivo activo o archivado. Pide confirmación y entonces borra `scan-history.bin` y los `scan-history.bin.unread-*`. Si un archivo no se puede borrar, la pantalla lo nombra y no dice que el borrado terminó bien. El recorte a 30 análisis sigue siendo automático y no sustituye a esa acción.

## Cómo reportar

Cuando el código viva en un repositorio con avisos privados, usa ese canal. Hasta entonces, no publiques un informe con detalles de explotación en un issue abierto. Describe el impacto, la versión (`versionName` en `app/build.gradle.kts`) y los pasos, y espera una corrección antes de dar difusión.

No hace falta demostrar un compromiso real de un dispositivo. Basta con un comportamiento de la app que rompa las garantías de arriba.

## Qué se espera de un cambio

- El análisis sigue siendo local.
- No se añaden permisos, red, analítica ni identificadores publicitarios para “mejorar el informe”.
- Si una lectura falla, el hallazgo lo dice con confianza baja. No se rellena el hueco con un valor supuesto.
- Las limitaciones del hallazgo se mantienen: un ajuste sano no es una prueba de que no hay malware.
