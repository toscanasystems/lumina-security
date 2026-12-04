# Lúmina

[![Android](https://github.com/toscanasystems/lumina-security/actions/workflows/android.yml/badge.svg)](https://github.com/toscanasystems/lumina-security/actions/workflows/android.yml)

Auditoría local de la configuración de seguridad de un dispositivo Android.

**Detecta riesgos. Protege tu privacidad. Recupera el control.**

Lúmina es una aplicación defensiva y de código abierto. La versión 0.10.1 lee doce ajustes del propio teléfono —quién puede verte y la salud del dispositivo— y los expresa como porcentaje de su peor estado conjunto. No es un antivirus y no certifica que el dispositivo esté limpio.

Copyright 2026 The Lúmina Authors. Licencia [Apache-2.0](LICENSE).

Desarrollado por [Toscana Systems, S.A.](https://www.toscanasystems.com/). Edificio Santa María, Apt 9D, Zona 10, Guatemala, 01010. [Política de Privacidad](https://www.toscanasystems.com/privacidad.php), [Términos de Servicio](https://www.toscanasystems.com/terminos.php) y [Eliminación de Datos](https://www.toscanasystems.com/eliminacion.php).

## Estado de esta copia

Revisado el 2026-12-04 en `C:\lumina`.

- Doce comprobaciones: tres de vigilancia y nueve de salud del dispositivo. La tercera es VPN activa junto con un certificado de usuario. El máximo teórico es la suma de los techos. La escala no se recorta a 100.
- `assembleDebug test`: 177 pruebas, 0 fallos. Además, 5 pruebas de Python en `tools/api-check`.
- Historial cifrado. El sobre sigue en el byte 1. El texto nuevo es `LUMINA2` y guarda el valor leído. `LUMINA1` se sigue leyendo; su informe dice que no tiene ese valor.
- `historyFileBytesDoNotContainPackageNames` arma el registro con `com.ejemplo.oyente`, `com.otro.oyente`, `com.ejemplo.admin` y `com.ejemplo/.Servicio`. Ninguno aparece en el texto que se cifra ni en los bytes de `scan-history.bin`. El archivo sí conserva «2 oyentes» y «1 administrador no de sistema». `CN=NO-DEBE-APARECER` tampoco entra.
- Informe en texto, Markdown y PDF, desde el análisis abierto y desde Acerca de.
- Dos permisos: `ACCESS_NETWORK_STATE` (normal) y `PACKAGE_USAGE_STATS` (acceso de uso, opcional, lo concede el usuario). Hay `<queries>` para `MAIN`/`LAUNCHER`. No hay `QUERY_ALL_PACKAGES`.
- Esta copia es 0.10.1, versionCode 14, para instalarse encima de la 0.10.0.

## Qué revisa

Quién puede verte:

1. Paquetes suscritos a las notificaciones. El historial guarda el conteo, no los nombres.
2. Administradores activos del dispositivo. El historial guarda cuántos no son de sistema, no los nombres.
3. VPN activa junto con al menos un certificado de usuario. El historial guarda el conteo de certificados de esa combinación, no sujetos ni nombres de paquete.

Salud del dispositivo:

1. Versión de Android.
2. Nivel del parche de seguridad.
3. Estado de bloqueo seguro del dispositivo.
4. Estado de opciones de desarrollador.
5. Estado de depuración ADB (USB y, si el sistema lo expone, inalámbrica).
6. VPN activa, mirando si la red activa usa transporte VPN. Una VPN que no sea esa red no aparece.
7. Certificados de usuario en `AndroidCAStore` (alias `user:`).
8. Servicios de accesibilidad habilitados.
9. Opciones de desarrollador junto con depuración inalámbrica. Ese ajuste existe desde Android 11; si no se puede leer, el hallazgo lo dice y no afirma que esté apagado.

Cada hallazgo incluye identificador, título, severidad, confianza, exposición, evidencia, explicación, corrección y limitaciones.

Cada hallazgo aporta `impacto × exposición × confianza% / 100`. La puntuación visible es esa suma dividida por el máximo teórico, la suma de los techos de las doce reglas, redondeada a entero. La mitad del redondeo sale de ese máximo (`máximo / 2`), no de una constante fija. Cada regla declara juntas su peor severidad y su exposición máxima; el hallazgo puede usar una exposición menor. 100 significa ese peor estado conjunto, no varios hallazgos medios. La suma interna se conserva en el desglose. El detalle está en [docs/MODELO-DE-RIESGO.md](docs/MODELO-DE-RIESGO.md). Una puntuación alta describe estos ajustes; no mide malware.

Los umbrales de versión y de antigüedad del parche son una heurística local, revisada el 2026-12-03. Están en `SecurityPolicy` y no son el calendario oficial de Google ni del fabricante.

## Qué no hace

- No detecta malware ni spyware.
- No confirma infecciones.
- No identifica herramientas de vigilancia, incluido Pegasus.
- No lee mensajes, cámara, micrófono, contactos ni ubicación.
- No enumera el teléfono entero. La pantalla Aplicaciones lista los paquetes que `<queries>` deja ver, con instalador, fechas y permisos concedidos por grupo. No lee su contenido, no puntúa y esos nombres no entran al historial. Lúmina ve las aplicaciones con icono de inicio. Una aplicación oculta no aparece aquí. La comparación contra indicadores conocidos usa la lista versionada en `docs/INDICADORES.md`, copiada de los `package_names.txt` de MVT y de Amnesty International. No se descarga al ejecutar. Una coincidencia no suma puntos y no entra al historial. El nombre de paquete visible también se contrasta con SDKs de rastreo conocidos, copiados de Exodus Privacy y citados en `docs/INDICADORES.md`. El APK solo se abre cuando lo pides (ver Análisis de una aplicación). Esa coincidencia no suma puntos y no entra al historial.
- No integra Drozer, Frida ni Nmap, y no envía archivos a VirusTotal ni a ningún otro servicio. MobSF no corre dentro de la app. El análisis de una aplicación toma de MobSF solo la idea de un informe por niveles; es estático y local, sin análisis dinámico, sin API ni detección de malware. No sustituye a esas herramientas.
- No pide permisos peligrosos. `ACCESS_NETWORK_STATE` es normal y se concede al instalar: sirve para ver el transporte VPN y no muestra el tráfico. `PACKAGE_USAGE_STATS` es el acceso de uso: lo activa el usuario en Ajustes, la app funciona sin él y solo sirve para Actividad reciente.
- No incluye telemetría, publicidad ni rastreadores.
- No envía el análisis fuera del dispositivo. Cada análisis se guarda cifrado en el almacenamiento privado: fecha, versión, puntuación, suma interna, máximo teórico y, por hallazgo, identificador, severidad, confianza, exposición, aporte y el valor leído. Ese valor no incluye nombres de paquete ni sujetos de certificados. Un registro anterior, sin el valor, se sigue leyendo. Se conservan los últimos 30. Si el archivo no se puede descifrar, no se reescribe ni se borra: se puede dejar intacto o iniciar otro, y el anterior se renombra. La pantalla del análisis actual sigue en memoria.

## Informe

La pantalla pone primero el hecho y la puntuación, con una frase de qué depende ese número. Cada hallazgo dice el valor leído, por qué importa y qué hacer. Si el sistema tiene una pantalla para ese ajuste, un botón la abre. El informe repite ese valor y esa acción. La fórmula queda en Detalle del análisis. La pantalla y el informe ponen primero el hecho, con los conteos del historial: cuántas aplicaciones pueden leer notificaciones y cuántas pueden administrar el teléfono. La puntuación va después. Desde la pantalla del análisis, y desde Acerca de para un análisis ya guardado, se exporta un informe en texto, Markdown o PDF. El PDF lo dibuja Android con `PdfDocument`, sin librería nueva. El archivo se crea en el teléfono y se entrega al diálogo de compartir del sistema. Lúmina no lo sube. Lleva fecha, versión, puntuación visible, suma interna, máximo teórico y las doce entradas en los dos bloques, incluidas las que quedan en «Sin hallazgo». El informe de un registro guardado usa el valor leído. Si ese registro no lo tiene, la línea lo dice y no inventa el dato.

Acerca de tiene además «Exportar para análisis forense». Genera `lumina-forense-AAAA-MM-DD.json` en el teléfono y lo entrega al mismo diálogo de compartir. Lleva las aplicaciones de usuario que `<queries>` deja ver, con nombre de paquete y versión, y los ajustes ya leídos: parche, bloqueo, depuración, accesibilidad, administradores y certificados. El arreglo `packages` usa los campos que MVT lee (`name`, `installer`, `system`, `third_party`). No lleva mensajes, contactos, ubicación, rutas ni identificadores del teléfono. No confirma ni descarta una infección.

## Análisis de una aplicación

Desde Aplicaciones, «Analizar esta aplicación» o «Analizar un APK» (el archivo se elige con el selector del sistema; no hay permiso nuevo) abre un informe estático con niveles Alto, Medio, Bajo e Informativo. Lee el manifiesto con `PackageManager` (permisos pedidos, servicios, receptores y proveedores exportados sin permiso, depurable, copias de seguridad, tráfico sin cifrar, versión de destino, certificado del firmante) y los nombres de clase de `classes*.dex` para buscar las firmas de SDKs de Exodus Privacy. Cada hallazgo dice qué se leyó y qué hacer. Son heurísticas de Lúmina: no confirman una vulnerabilidad y que no haya hallazgos no significa que la aplicación sea segura. No ejecuta la aplicación, no mira tráfico y no puntúa. El informe se exporta en HTML (un solo archivo, sin scripts ni recursos externos) o JSON al diálogo de compartir. «Buscar SDKs en las apps de usuario» hace solo la parte de clases sobre las aplicaciones de usuario visibles.

## Stalkerware y actividad reciente

**Stalkerware.** Lúmina compara los nombres de paquete (y, al analizar una aplicación, la huella SHA-1 del certificado) con los indicadores públicos de Echap (CC BY 4.0), copiados y citados en `docs/INDICADORES.md`. Es una coincidencia exacta y no confirma stalkerware. El stalkerware suele ocultar su icono y Lúmina solo ve las aplicaciones con icono de inicio.

**Actividad reciente.** Con el acceso de uso concedido, muestra tiempo en primer plano y datos móviles y Wi-Fi por aplicación en los últimos 7 días, de las estadísticas que Android ya guarda. Es observación: no ejecuta ni intercepta nada, no ve el tráfico ni los dominios, y que una aplicación use datos sin estar a la vista es normal en sincronizaciones. No puntúa.

**Herramienta aparte.** `tools/api-check` hace una revisión pasiva de una API propia (TLS, cabeceras, CORS, acceso sin credenciales). No es parte de la app, que no tiene permiso de internet.

## Privacidad

El detalle de qué se lee, qué no, el permiso y el historial está en [docs/PRIVACIDAD.md](docs/PRIVACIDAD.md).

La copia de seguridad y la extracción a la nube están desactivadas. No hay dependencia de red ni SDK de analítica.

`AndroidDeviceSnapshotSource` lee el análisis (`Build`, `Settings`, `KeyguardManager`, `ConnectivityManager` y `AndroidCAStore`). `AndroidLaunchableAppsSource` lee aparte los paquetes visibles. Las reglas reciben un `DeviceSnapshot` y se pueden ejecutar sin dispositivo.

## Estructura

Un solo módulo Gradle `:app`, paquete `com.lumina.security`. Los paquetes marcan el límite para extraer módulos más adelante, sin el costo de varios proyectos en la primera versión.

| Paquete | Rol |
| --- | --- |
| `core/model` | `Finding`, `DeviceSnapshot`, severidad, confianza y exposición |
| `core/rules` | Las doce comprobaciones, Kotlin puro |
| `core/indicators` | Indicadores citados de MVT y Amnesty, y firmas de SDKs citadas de Exodus Privacy. No puntúan |
| `core/apps` | Lista informativa de paquetes visibles. No puntúa |
| `core/appscan` | Hechos del manifiesto, reglas estáticas por nivel y lector de `classes*.dex`. No puntúa |
| `core/report` | Informe en texto y Markdown del análisis, y el JSON forense |
| `core/security` | Umbrales, límites del producto y puntuación |
| `ui` | Actividad, tema y navegación. No es una comprobación |
| `core/history` | Registro comparable y diferencia entre análisis |
| `data/local` | Lectura local del dispositivo e historial cifrado |
| `domain` | Caso de uso del análisis y contrato del historial |
| `feature/dashboard` | Pantalla inicial |
| `feature/scan` | Estado MVVM del análisis |
| `feature/findings` | Lista y detalle |
| `feature/appreport` | Informe estático de una aplicación |
| `core/activity` y `feature/activity` | Actividad reciente (acceso de uso). No puntúa |
| `tools/api-check` | Revisión pasiva de una API propia. No es parte de la app |
| `feature/settings` | Qué hace y qué no hace |

Hay un solo `ScanViewModel`: el estado de la aplicación es el resultado de la revisión. El resto de pantallas son navegación sobre ese estado.

## Compilar y probar

Requisitos: JDK 17, Android SDK con la plataforma 37.0 y Build-Tools 36 o superior.

```bash
# Windows (PowerShell)
$env:JAVA_HOME = "C:\Java\jdk-17.0.12+7"
$env:ANDROID_HOME = "C:\Android"
.\gradlew.bat assembleDebug
.\gradlew.bat test
```

`assembleDebug` compila la aplicación. `test` ejecuta las pruebas de las reglas, del caso de uso y de la puntuación en la JVM. No hace falta un emulador: las reglas no dependen de Android.

La aplicación no declara `INTERNET`. Gradle sí necesita red la primera vez, para descargar dependencias de compilación.

## Aviso

Orientación informativa. No sustituye una revisión profesional del dispositivo.
