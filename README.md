# Lúmina

[![Android](https://github.com/toscanasystems/lumina-security/actions/workflows/android.yml/badge.svg)](https://github.com/toscanasystems/lumina-security/actions/workflows/android.yml)

Auditoría local de la configuración de seguridad de un dispositivo Android.

**Detecta riesgos. Protege tu privacidad. Recupera el control.**

Lúmina es una aplicación defensiva y de código abierto. La versión 0.2.0 lee nueve ajustes del propio teléfono y los expresa como porcentaje de su peor estado conjunto. No es un antivirus y no certifica que el dispositivo esté limpio.

Copyright 2026 The Lúmina Authors. Licencia [Apache-2.0](LICENSE).

## Qué revisa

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

Cada hallazgo aporta `impacto × exposición × confianza% / 100`. La puntuación visible es esa suma dividida por 452, el máximo si las nueve estuvieran en su peor estado, redondeada a entero. La mitad del redondeo sale de ese máximo (`máximo / 2`), no de una constante fija. Cada regla declara juntas su peor severidad y su exposición máxima; el hallazgo puede usar una exposición menor. 100 significa ese peor estado conjunto, no varios hallazgos medios. La suma interna se conserva en el desglose. El detalle está en [docs/MODELO-DE-RIESGO.md](docs/MODELO-DE-RIESGO.md). Una puntuación alta describe estos ajustes; no mide malware.

Los umbrales de versión y de antigüedad del parche son una heurística local, revisada el 2026-12-03. Están en `SecurityPolicy` y no son el calendario oficial de Google ni del fabricante.

## Qué no hace

- No detecta malware ni spyware.
- No confirma infecciones.
- No identifica herramientas de vigilancia, incluido Pegasus.
- No lee mensajes, cámara, micrófono, contactos ni ubicación.
- No enumera las aplicaciones instaladas.
- No pide permisos sensibles. El único permiso es `ACCESS_NETWORK_STATE`, de tipo normal y concedido al instalar: sirve para ver el transporte VPN y no muestra el tráfico.
- No incluye telemetría, publicidad ni rastreadores.
- No envía el análisis fuera del dispositivo. Cada análisis se guarda cifrado en el almacenamiento privado: fecha, versión, puntuación, suma interna, máximo teórico y, por hallazgo, identificador, severidad, confianza, exposición y aporte. La evidencia no se guarda. Se conservan los últimos 30. Si el archivo no se puede descifrar, no se reescribe ni se borra: se puede dejar intacto o iniciar otro, y el anterior se renombra. La pantalla del análisis actual sigue en memoria.

## Privacidad

El detalle de qué se lee, qué no, el permiso y el historial está en [docs/PRIVACIDAD.md](docs/PRIVACIDAD.md).

La copia de seguridad y la extracción a la nube están desactivadas. No hay dependencia de red ni SDK de analítica.

`AndroidDeviceSnapshotSource` es el único punto que toca APIs de Android (`Build`, `Settings`, `KeyguardManager`, `ConnectivityManager` y `AndroidCAStore`). Las reglas reciben un `DeviceSnapshot` y se pueden ejecutar sin dispositivo.

## Estructura

Un solo módulo Gradle `:app`, paquete `com.lumina.security`. Los paquetes marcan el límite para extraer módulos más adelante, sin el costo de varios proyectos en la primera versión.

| Paquete | Rol |
| --- | --- |
| `core/model` | `Finding`, `DeviceSnapshot`, severidad, confianza y exposición |
| `core/rules` | Las nueve comprobaciones, Kotlin puro |
| `core/security` | Umbrales, límites del producto y puntuación |
| `ui` | Actividad, tema y navegación. No es una comprobación |
| `core/history` | Registro comparable y diferencia entre análisis |
| `data/local` | Lectura local del dispositivo e historial cifrado |
| `domain` | Caso de uso del análisis y contrato del historial |
| `feature/dashboard` | Pantalla inicial |
| `feature/scan` | Estado MVVM del análisis |
| `feature/findings` | Lista y detalle |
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
