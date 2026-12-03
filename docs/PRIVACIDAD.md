# Privacidad de Lúmina

Lúmina 0.3.0 revisa ajustes del teléfono donde está instalada. Esta nota dice qué lee, qué deja fuera y dónde se queda el resultado.

## Qué lee

En cada análisis, Lúmina lee estos datos del sistema:

- Qué paquetes están registrados para leer notificaciones. No lee el contenido de esas notificaciones.
- Qué paquetes son administradores activos del dispositivo y, si el sistema lo muestra, si son de sistema.
- Versión de Android.
- Nivel del parche de seguridad.
- Estado del bloqueo de pantalla.
- Opciones de desarrollador.
- Depuración USB y, si el sistema la expone, depuración inalámbrica.
- Si la red activa es una VPN.
- Certificados de usuario instalados, como alias `user:` de `AndroidCAStore`.
- Servicios de accesibilidad habilitados.
- La combinación de opciones de desarrollador con depuración inalámbrica.

El historial guarda la fecha, la versión de la app, la puntuación visible, la suma interna, el máximo teórico y, por hallazgo, el identificador, la severidad, la confianza, la exposición, el aporte y el valor leído. Ese valor es el dato de la comprobación, por ejemplo el interruptor de desarrollador o la fecha del parche. No incluye nombres de paquete ni sujetos de certificados. En las comprobaciones de notificaciones y de administradores guarda solo el conteo. Un registro anterior, sin ese campo, se sigue leyendo.

## Qué no lee

Lúmina no lee mensajes, contactos, cámara, micrófono ni ubicación. No lee el contenido de las notificaciones ni de otras aplicaciones, no mira el tráfico de red y no enumera las aplicaciones instaladas. Los nombres de paquete que muestra son solo los que ya figuran como oyentes de notificaciones o como administradores del dispositivo. Esos nombres se ven en el detalle del análisis y no entran al historial.

## Dónde ocurre el análisis

El análisis ocurre en el dispositivo. Lúmina no tiene servidores propios para recibir resultados. No incluye telemetría, publicidad ni rastreadores. La aplicación no declara el permiso `INTERNET`.

## Permiso

El único permiso es `ACCESS_NETWORK_STATE`. Es de tipo normal: se concede al instalar y no pide un diálogo en el momento de usarlo.

Sirve para una sola lectura: saber si la red activa usa transporte VPN. No muestra el tráfico, no lee paquetes ni DNS, y no identifica la aplicación que creó el túnel.

## Historial

Cada análisis se escribe en el almacenamiento privado de la app, en `scan-history.bin`. El archivo va cifrado con AES-GCM. La clave vive en Android Keystore, alias `lumina.scan_history`. No está en el código ni dentro del archivo.

Se conservan los últimos 30 análisis. Al superar ese número se elimina el registro más antiguo.

Acerca de permite borrar el historial. Antes de hacerlo muestra cuántos análisis hay guardados y pide confirmación. El borrado elimina `scan-history.bin` y los archivos archivados `scan-history.bin.unread-<fecha>`. La pantalla dice cuántos archivos se borraron y, si alguno no se pudo borrar, lo dice con su nombre. Si no hay historial, la acción no aparece. El archivo también sale del teléfono al desinstalar Lúmina o al borrar los datos de la app en los ajustes del sistema. Si un archivo no se puede descifrar, Lúmina no lo borra por su cuenta al guardar un análisis nuevo: se puede dejar intacto o iniciar un historial nuevo, y en ese caso el anterior se renombra.

## Informe

El informe se arma desde el análisis abierto o desde un registro del historial. Si el registro tiene el valor leído, el informe lo usa. Si es un registro anterior y no lo tiene, esa línea dice: «Análisis guardado sin evidencia. Vuelve a analizar para incluir el valor leído.» No se rellena con un valor supuesto. Los nombres de paquete siguen solo en la pantalla del análisis abierto.

El archivo lleva la fecha en UTC, la versión de la app, la puntuación visible, la suma interna y el máximo teórico. Después van los dos bloques, «Quién puede verte» y «Salud del dispositivo», con las once entradas. Las que no pidieron atención figuran como «Sin hallazgo». Cada entrada trae identificador, título, severidad, confianza, evidencia, explicación y corrección.

Los nombres de paquete van solo en la evidencia del hallazgo que los produjo. El informe no lleva rutas del almacenamiento, ni identificadores del teléfono, ni de la persona. El propio texto dice que Lúmina no confirma infecciones ni detecta Pegasus, y que no sustituye una revisión profesional.

Hay tres formatos, todos generados en el dispositivo: texto plano, Markdown y PDF. El PDF lo dibuja la plataforma con `PdfDocument`. No se añade una librería. La acción está en la pantalla del análisis. Lúmina escribe el archivo en su caché para entregarlo al diálogo de compartir del sistema y no lo sube. La caché se reemplaza en la exportación siguiente.

## Puntuación

La puntuación resume el estado de estas comprobaciones frente a su peor caso conjunto. No mide malware y no confirma una infección. Lúmina no afirmará detectar Pegasus ni otra herramienta de vigilancia.

## Limitaciones conocidas

- Una VPN que no sea la red activa no aparece.
- Los certificados de otro perfil no se ven. La lectura usa el `AndroidCAStore` del perfil donde está instalada la app.
- La depuración inalámbrica existe desde Android 11. Si no se puede leer, el hallazgo lo dice y no afirma que esté apagada.
- El denominador de la puntuación depende del conjunto de reglas. Dos análisis con reglas distintas no comparten la misma escala.

Esta nota describe el comportamiento de la versión 0.3.0. No sustituye una revisión profesional del dispositivo.
