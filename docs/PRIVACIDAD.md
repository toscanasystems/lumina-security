# Privacidad de Lúmina

Lúmina 0.10.0 revisa ajustes del teléfono donde está instalada. Esta nota dice qué lee, qué deja fuera y dónde se queda el resultado.

La desarrolla Toscana Systems, S.A., Edificio Santa María, Apt 9D, Zona 10, Guatemala, 01010. Sitio: https://www.toscanasystems.com/. Política de Privacidad: https://www.toscanasystems.com/privacidad.php. Términos de Servicio: https://www.toscanasystems.com/terminos.php. Eliminación de Datos: https://www.toscanasystems.com/eliminacion.php.

## Qué lee

En cada análisis, Lúmina lee estos datos del sistema:

- Qué paquetes están registrados para leer notificaciones. No lee el contenido de esas notificaciones.
- Qué paquetes son administradores activos del dispositivo y, si el sistema lo muestra, si son de sistema.
- Si la red activa es una VPN y, a la vez, hay al menos un certificado de usuario. Esa comprobación usa las dos lecturas que ya existían. No identifica la aplicación de la VPN.
- Versión de Android.
- Nivel del parche de seguridad.
- Estado del bloqueo de pantalla.
- Opciones de desarrollador.
- Depuración USB y, si el sistema la expone, depuración inalámbrica.
- Si la red activa es una VPN.
- Certificados de usuario instalados, como alias `user:` de `AndroidCAStore`.
- Servicios de accesibilidad habilitados.
- La combinación de opciones de desarrollador con depuración inalámbrica.

La pantalla Aplicaciones, aparte del análisis, lee los paquetes que la visibilidad del sistema devuelve. `<queries>` concede ver las aplicaciones que responden a `MAIN` con categoría `LAUNCHER`: las que tienen icono de inicio, incluidas las que instaló el usuario. No concede el inventario completo y no es `QUERY_ALL_PACKAGES`. Lúmina ve las aplicaciones con icono de inicio. Una aplicación oculta no aparece aquí. Administradores y accesibilidad no usan esa visibilidad: se leen de `DevicePolicyManager` y de `Settings`. De cada paquete visible toma el nombre, la etiqueta, la versión (`versionName` y `versionCode`), el instalador (`getInstallSourceInfo` o `getInstallerPackageName`), la primera instalación, la última actualización, si es de sistema y los permisos ya concedidos de cámara, micrófono, ubicación, contactos, SMS, teléfono y notificaciones. En la fila, cada permiso sale por grupo, no como un recuento. No abre sus datos ni su contenido. Esa lista no puntúa. Esos nombres no entran al historial. La lista se calcula en el teléfono y no se envía a ningún sitio.

La comparación contra indicadores conocidos usa una lista versionada en el proyecto, no una descarga. Son los nombres de paquete copiados de los archivos `package_names.txt` del índice público de MVT y del repositorio de investigaciones de Amnesty International. La procedencia de cada uno está en `docs/INDICADORES.md`. Una coincidencia muestra el nombre, la familia y la fuente, y el texto «Coincide con un indicador conocido. Esto no confirma una infección: requiere análisis externo.» Si no hay coincidencias, se dice eso contra la lista cargada, sin afirmar que el teléfono esté limpio. Esas coincidencias no puntúan y no entran al historial.

La comparación contra SDKs de rastreo usa otra lista versionada, tampoco una descarga. Son firmas de código copiadas de la API pública de Exodus Privacy (`https://reports.exodus-privacy.eu.org/api/trackers`). La procedencia está en `docs/INDICADORES.md`. Sin que lo pidas, Lúmina solo contrasta el nombre de paquete que el sistema ya deja ver. El APK se abre únicamente con «Buscar SDKs en las apps de usuario» o «Analizar esta aplicación» (ver más abajo). Si hay coincidencia, el detalle muestra el SDK, la categoría y la fuente. Si no hay coincidencias, se dice eso contra la lista cargada, sin afirmar que la aplicación esté limpia. Esas coincidencias no puntúan y no entran al historial.

El historial guarda la fecha, la versión de la app, la puntuación visible, la suma interna, el máximo teórico y, por hallazgo, el identificador, la severidad, la confianza, la exposición, el aporte y el valor leído. Ese valor es el dato de la comprobación, por ejemplo el interruptor de desarrollador o la fecha del parche. No incluye nombres de paquete ni sujetos de certificados. En las comprobaciones de notificaciones y de administradores guarda solo el conteo. Un registro anterior, sin ese campo, se sigue leyendo.

## Stalkerware

Lúmina compara el nombre de paquete de cada aplicación visible, y la huella SHA-1 del certificado cuando analizas una aplicación, contra la lista pública de Echap (Coalition Against Stalkerware, CC BY 4.0), copiada en el código y citada en `docs/INDICADORES.md`. Es una coincidencia exacta. Echap avisa de que no garantiza que la lista sea exacta, así que una coincidencia no confirma stalkerware, y no coincidir no significa que no haya. El stalkerware suele ocultar su icono y Lúmina solo ve las aplicaciones con icono de inicio. No puntúa y no entra al historial.

## Análisis de una aplicación

Es una acción que tú inicias. Hay dos entradas: una aplicación instalada y visible, o un archivo APK que eliges con el selector de archivos del sistema (no se pide ningún permiso). Para una aplicación instalada, Lúmina lee con `PackageManager` su manifiesto (permisos pedidos, servicios, receptores, proveedores, marcas como depurable o copias de seguridad, versión de destino y certificado del firmante) y abre sus archivos `classes*.dex` solo para leer los nombres de las clases que define. No ejecuta la aplicación, no lee sus datos y no mira su tráfico. Un APK elegido se copia a la caché privada de Lúmina, se analiza y se borra al terminar. Las reglas son heurísticas de Lúmina con nivel Alto, Medio, Bajo o Informativo; no son un estándar y no confirman una vulnerabilidad. «Buscar SDKs en las apps de usuario» hace solo la parte de clases, sobre las aplicaciones de usuario visibles. Nada de esto puntúa, entra al historial cifrado o se envía a ningún sitio. El informe HTML o JSON solo se crea si lo exportas, en la caché privada, y se comparte con el selector del sistema. No incluye rutas del teléfono.

## Qué no lee

Lúmina no lee mensajes, contactos, cámara, micrófono ni ubicación. No lee el contenido de las notificaciones ni de otras aplicaciones y no mira el tráfico de red. No pide `QUERY_ALL_PACKAGES`: la pantalla Aplicaciones muestra los paquetes que `<queries>` deja ver, no el inventario completo del teléfono. Los nombres de paquete de notificaciones, de administradores y de esa lista se ven en la pantalla y no entran al historial.

## Dónde ocurre el análisis

El análisis ocurre en el dispositivo. Lúmina no tiene servidores propios para recibir resultados. No incluye telemetría, publicidad ni rastreadores. La aplicación no declara el permiso `INTERNET`.

## Permiso

Hay dos permisos. El primero es `ACCESS_NETWORK_STATE`. Es de tipo normal: se concede al instalar y no pide un diálogo en el momento de usarlo.

Sirve para una sola lectura: saber si la red activa usa transporte VPN. No muestra el tráfico, no lee paquetes ni DNS, y no identifica la aplicación que creó el túnel.

El segundo es `PACKAGE_USAGE_STATS`, el acceso de uso. No se concede al instalar: lo activas tú en Ajustes y la app funciona sin él. Solo sirve para la pantalla Actividad reciente, que muestra el tiempo en primer plano y los datos móviles y Wi-Fi de cada aplicación en los últimos 7 días, a partir de las estadísticas que Android ya guarda. No ejecuta ni intercepta ninguna aplicación, no ve su tráfico ni a qué dominios se conecta, no puntúa y no entra al historial. También compara los nombres de paquete con activación reciente contra la lista de stalkerware, incluidos los que Lúmina no ve en su lista.

## Historial

Cada análisis se escribe en el almacenamiento privado de la app, en `scan-history.bin`. El archivo va cifrado con AES-GCM. La clave vive en Android Keystore, alias `lumina.scan_history`. No está en el código ni dentro del archivo.

Se conservan los últimos 30 análisis. Al superar ese número se elimina el registro más antiguo.

Acerca de permite borrar el historial. Antes de hacerlo muestra cuántos análisis hay guardados, cuántos archivos archivados hay y su tamaño total aproximado, y pide confirmación. El borrado elimina `scan-history.bin` y los archivos archivados `scan-history.bin.unread-<fecha>`. La pantalla dice cuántos archivos se borraron y, si alguno no se pudo borrar, lo dice con su nombre. Si no hay historial, la acción no aparece. El archivo también sale del teléfono al desinstalar Lúmina o al borrar los datos de la app en los ajustes del sistema. Si un archivo no se puede descifrar, Lúmina no lo borra por su cuenta al guardar un análisis nuevo: se puede dejar intacto o iniciar un historial nuevo, y en ese caso el anterior se renombra.

## Informe

El informe se arma desde el análisis abierto o desde un registro del historial. Si el registro tiene el valor leído, el informe lo usa. Si es un registro anterior y no lo tiene, esa línea dice: «Análisis guardado sin evidencia. Vuelve a analizar para incluir el valor leído.» No se rellena con un valor supuesto. Los nombres de paquete siguen solo en la pantalla del análisis abierto.

El informe en texto, Markdown y PDF repite, para cada hallazgo, el mismo valor leído y la misma acción que la pantalla. Si hay una pantalla de ajustes del sistema para ese hallazgo, un botón la abre. Lúmina no cambia el ajuste. El archivo lleva la fecha en UTC, la versión de la app, la puntuación visible, la suma interna y el máximo teórico. Después van los dos bloques, «Quién puede verte» y «Salud del dispositivo», con las doce entradas. Las que no pidieron atención figuran como «Sin hallazgo». Cada entrada trae identificador, título, severidad, confianza, evidencia, explicación y corrección.

Los nombres de paquete van solo en la evidencia del hallazgo que los produjo. El informe no lleva rutas del almacenamiento, ni identificadores del teléfono, ni de la persona. El propio texto dice que Lúmina no confirma infecciones ni detecta Pegasus, y que no sustituye una revisión profesional.

Hay tres formatos, todos generados en el dispositivo: texto plano, Markdown y PDF. El PDF lo dibuja la plataforma con `PdfDocument`. No se añade una librería. La acción está en la pantalla del análisis. Lúmina escribe el archivo en su caché para entregarlo al diálogo de compartir del sistema y no lo sube. La caché se reemplaza en la exportación siguiente.

## Informe forense

Acerca de tiene «Exportar para análisis forense». El archivo se llama `lumina-forense-AAAA-MM-DD.json`, se escribe en la caché de la app y se entrega al diálogo de compartir del sistema. No sale del teléfono por sí solo y no se sube a ningún servicio, incluido VirusTotal.

La cabecera del archivo dice: «Este informe sirve para el análisis forense externo con herramientas como MVT de Amnesty International. No confirma ni descarta una infección.»

Qué lleva:

- Las aplicaciones de usuario que `<queries>` deja ver: nombre de paquete, `version_name`, `version_code`, instalador, fechas y los grupos de permisos ya concedidos. El arreglo `packages` usa los campos que MVT lee en `packages.json`: `name`, `installer`, `system` y `third_party`. Si no hay instalador, `installer` es la cadena `null`, que es lo que MVT compara. Para usarlo, ese arreglo se guarda como `packages.json` y se pasa a `mvt-android check-androidqf`. No es una adquisición AndroidQF: no trae hashes, rutas ni copias de APK.
- Los ajustes que el análisis ya lee: parche de seguridad, bloqueo, opciones de desarrollador, depuración USB e inalámbrica, accesibilidad, administradores y sujetos de certificados de usuario.
- La fecha de la exportación y la versión de Lúmina.
- La misma advertencia de alcance: «Lúmina ve las aplicaciones con icono de inicio. Una aplicación oculta no aparece aquí.»

Qué no lleva: contenido de mensajes, contactos ni ubicación, rutas del almacenamiento, identificadores del teléfono, ni los nombres que el historial ya deja fuera. No integra Drozer, Frida ni Nmap. MobSF no corre dentro de la app. La pantalla Aplicaciones cubre el listado; no sustituye a esas herramientas.

## Puntuación

La puntuación resume el estado de estas comprobaciones frente a su peor caso conjunto. No mide malware y no confirma una infección. Lúmina no afirmará detectar Pegasus ni otra herramienta de vigilancia.

## Limitaciones conocidas

- Una VPN que no sea la red activa no aparece.
- Los certificados de otro perfil no se ven. La lectura usa el `AndroidCAStore` del perfil donde está instalada la app.
- La depuración inalámbrica existe desde Android 11. Si no se puede leer, el hallazgo lo dice y no afirma que esté apagada.
- El denominador de la puntuación depende del conjunto de reglas. Dos análisis con reglas distintas no comparten la misma escala.

Esta nota describe el comportamiento de la versión 0.10.0. No sustituye una revisión profesional del dispositivo.
