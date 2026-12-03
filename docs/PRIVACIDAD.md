# Privacidad de Lúmina

Lúmina 0.2.0 revisa ajustes del teléfono donde está instalada. Esta nota dice qué lee, qué deja fuera y dónde se queda el resultado.

## Qué lee

En cada análisis, Lúmina lee estos nueve datos del sistema:

- Versión de Android.
- Nivel del parche de seguridad.
- Estado del bloqueo de pantalla.
- Opciones de desarrollador.
- Depuración USB y, si el sistema la expone, depuración inalámbrica.
- Si la red activa es una VPN.
- Certificados de usuario instalados, como alias `user:` de `AndroidCAStore`.
- Servicios de accesibilidad habilitados.
- La combinación de opciones de desarrollador con depuración inalámbrica.

El historial guardado no conserva la evidencia ni otros textos leídos del teléfono. Guarda la fecha, la versión de la app, la puntuación visible, la suma interna, el máximo teórico y, por hallazgo, el identificador, la severidad, la confianza, la exposición y el aporte.

## Qué no lee

Lúmina no lee mensajes, contactos, cámara, micrófono ni ubicación. No lee el contenido de otras aplicaciones, no mira el tráfico de red y no enumera las aplicaciones instaladas.

## Dónde ocurre el análisis

El análisis ocurre en el dispositivo. Lúmina no tiene servidores propios para recibir resultados. No incluye telemetría, publicidad ni rastreadores. La aplicación no declara el permiso `INTERNET`.

## Permiso

El único permiso es `ACCESS_NETWORK_STATE`. Es de tipo normal: se concede al instalar y no pide un diálogo en el momento de usarlo.

Sirve para una sola lectura: saber si la red activa usa transporte VPN. No muestra el tráfico, no lee paquetes ni DNS, y no identifica la aplicación que creó el túnel.

## Historial

Cada análisis se escribe en el almacenamiento privado de la app, en `scan-history.bin`. El archivo va cifrado con AES-GCM. La clave vive en Android Keystore, alias `lumina.scan_history`. No está en el código ni dentro del archivo.

Se conservan los últimos 30 análisis. Al superar ese número se elimina el registro más antiguo.

Acerca de permite borrar el historial. Antes de hacerlo muestra cuántos análisis hay guardados y pide confirmación. El borrado elimina `scan-history.bin` y los archivos archivados `scan-history.bin.unread-<fecha>`. La pantalla dice cuántos archivos se borraron y, si alguno no se pudo borrar, lo dice con su nombre. Si no hay historial, la acción no aparece. El archivo también sale del teléfono al desinstalar Lúmina o al borrar los datos de la app en los ajustes del sistema. Si un archivo no se puede descifrar, Lúmina no lo borra por su cuenta al guardar un análisis nuevo: se puede dejar intacto o iniciar un historial nuevo, y en ese caso el anterior se renombra.

## Puntuación

La puntuación resume el estado de estas comprobaciones frente a su peor caso conjunto. No mide malware y no confirma una infección. Lúmina no afirmará detectar Pegasus ni otra herramienta de vigilancia.

## Limitaciones conocidas

- Una VPN que no sea la red activa no aparece.
- Los certificados de otro perfil no se ven. La lectura usa el `AndroidCAStore` del perfil donde está instalada la app.
- La depuración inalámbrica existe desde Android 11. Si no se puede leer, el hallazgo lo dice y no afirma que esté apagada.
- El denominador de la puntuación depende del conjunto de reglas. Dos análisis con reglas distintas no comparten la misma escala.

Esta nota describe el comportamiento de la versión 0.2.0. No sustituye una revisión profesional del dispositivo.
