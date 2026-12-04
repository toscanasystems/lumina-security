# Indicadores cargados

Fecha de incorporación a Lúmina: 2026-12-03.

La lista vive en `KnownIndicators.entries`. No se descarga al abrir la aplicación. Cada línea de abajo se copió de un `package_names.txt` publicado. Si el archivo no traía un nombre de paquete, no se inventó.

La coincidencia es el paquete completo. Si el nombre publicado tiene al menos tres segmentos, también coincide un paquete que empiece por ese nombre seguido de un punto. Un nombre de dos segmentos solo coincide entero. No hay comodines.

Una coincidencia no suma puntos y no entra al historial cifrado. No confirma una infección.

## Entradas

| Paquete | Familia | Fecha de la lista | Fuente |
| --- | --- | --- | --- |
| `com.serv.services` | NoviSpy | 2024-12-16 | Amnesty International, Security Lab. [package_names.txt](https://github.com/AmnestyTech/investigations/blob/master/2024-12-16_serbia_novispy/package_names.txt). Informe: [A Digital Prison](https://securitylab.amnesty.org/latest/2024/12/serbia-a-digital-prison-spyware-and-cellebrite-used-on-journalists-and-activists/). Índice MVT: `2024-12-16_serbia_novispy/novispy.stix2`. |
| `com.accesibilityservice` | NoviSpy | 2024-12-16 | La misma lista. |
| `com.li.activity` | NoviSpy | 2024-12-16 | La misma lista. |
| `com.gu.activity` | NoviSpy | 2024-12-16 | La misma lista. |
| `com.androidservices.support` | RCS Lab | 2022-06-23 | Google y Lookout, índice MVT. [package_names.txt](https://github.com/mvt-project/mvt-indicators/blob/main/2022-06-23_rcs_lab/package_names.txt). Referencia: [Google TAG](https://blog.google/threat-analysis-group/italian-spyware-vendor-targets-users-in-italy-and-kazakhstan/). |
| `com.vodaservices` | RCS Lab | 2022-06-23 | La misma lista. Coincide solo el paquete entero: tiene dos segmentos. |
| `com.fintur.support` | RCS Lab | 2022-06-23 | La misma lista. |
| `com.xdja.safekeyservice` | RCS Lab | 2022-06-23 | La misma lista. |
| `com.xdja.jxclient` | RCS Lab | 2022-06-23 | La misma lista. |
| `com.android.system.configs.service` | WyrmSpy / DragonEgg | 2023-07-25 | Lookout, índice MVT. [package_names.txt](https://github.com/mvt-project/mvt-indicators/blob/main/2023-07-25_wyrmspy_dragonegg/package_names.txt). Referencia: [Lookout](https://www.lookout.com/threat-intelligence/article/wyrmspy-dragonegg-surveillanceware-apt41). |
| `com.hx.rootwifi` | WyrmSpy / DragonEgg | 2023-07-25 | La misma lista. |
| `com.adobe.flash.listen.beta` | WyrmSpy / DragonEgg | 2023-07-25 | La misma lista. |
| `com.adobe.flash.jni` | WyrmSpy / DragonEgg | 2023-07-25 | La misma lista. |
| `com.adobe.flash.dex` | WyrmSpy / DragonEgg | 2023-07-25 | La misma lista. |
| `remote.google.rt.googleservice` | WyrmSpy / DragonEgg | 2023-07-25 | La misma lista. |
| `com.elysium.core` | Spyrtacus | 2026-04-09 | Osservatorio Nessuno, índice MVT. [package_names.txt](https://github.com/mvt-project/mvt-indicators/blob/main/2026-04-09_sio_spyrtacus/package_names.txt). Referencia: [Osservatorio Nessuno](https://osservatorionessuno.org/blog/2026/04/italian-spyware-maker-sio-still-developing-and-distributing-spyrtacus/). |
| `org.util.carriersvc` | Spyrtacus | 2026-04-09 | La misma lista. |
| `sys.base.service` | Spyrtacus | 2026-04-09 | La misma lista. |
| `com.android.core` | Morpheus | 2026-04-23 | Osservatorio Nessuno, índice MVT. [package_names.txt](https://github.com/mvt-project/mvt-indicators/blob/main/2026-04-23_ips_morpheus/package_names.txt). Referencia: [Osservatorio Nessuno](https://osservatorionessuno.org/blog/2026/04/morpheus-a-new-spyware-linked-to-ips-intelligence). |
| `com.android.cored` | Morpheus | 2026-04-23 | La misma lista. No coincide con `com.android.core`: el siguiente carácter no es un punto. |
| `com.android.corew` | Morpheus | 2026-04-23 | La misma lista. |
| `com.google.android.service` | ResidentBat | 2025-12-17 | Reporteros sin Fronteras y RESIDENT.NGO, índice MVT. [package_names.txt](https://github.com/mvt-project/mvt-indicators/blob/main/ResidentBat/package_names.txt). La fecha es la del commit que publicó ese archivo. Referencia: [RSF](https://rsf.org/en/exclusive-rsf-uncovers-new-spyware-belarus). |
| `com.google.bat` | ResidentBat | 2025-12-17 | La misma lista. |
| `com.huaweisettingsapp.mkz` | ResidentBat | 2025-12-17 | La misma lista. |
| `com.linkedln.service` | ResidentBat | 2025-12-17 | La misma lista. |
| `com.oneplussync.bat` | ResidentBat | 2025-12-17 | La misma lista. |
| `cm.google.android.apps.assistant` | ResidentBat | 2025-12-17 | La misma lista. No es `com.google.android.apps.assistant`. |
| `com.android.framework.safety` | ResidentBat | 2025-12-17 | La misma lista. |
| `com.hihonor.core.service` | ResidentBat | 2025-12-17 | La misma lista. |
| `com.client.appA` | Cellebrite | 2026-01-22 | Citizen Lab, índice MVT. [package_names.txt](https://github.com/mvt-project/mvt-indicators/blob/main/cellebrite/package_names.txt). La fecha es la del commit que publicó ese archivo. Referencia: [Citizen Lab](https://citizenlab.ca/research/from-protest-to-peril-cellebrite-used-against-jordanian-civil-society/). |

Son 30 paquetes. Siete familias: NoviSpy, RCS Lab, WyrmSpy / DragonEgg, Spyrtacus, Morpheus, ResidentBat y Cellebrite.

## Revisados y no cargados

Estos estaban en un `package_names.txt` y no entran, porque un prefijo tan corto marcaría nombres que no son ese paquete:

- `xx.an`, WyrmSpy / DragonEgg, el mismo archivo del 2023-07-25.
- `it.taog`, Spyrtacus, el mismo archivo del 2026-04-09.

Estos conjuntos están en el índice de MVT y no traen `package_names.txt`. No se convirtieron dominios, rutas, procesos ni hashes en nombres de paquete:

- Pegasus, Amnesty International, `2021-07-18_nso/pegasus.stix2`. El STIX no tiene `app:id`.
- Predator / Cytrox, `intellexa_predator`. Solo dominios, perfiles y rutas.
- Campaña Android de marzo de 2023, Amnesty International, `2023-03-29_android_campaign`. Solo dominios, propiedades y una ruta.
- Wintego Helios, Amnesty International, `2024-05-02_wintego_helios`. Solo dominios.
- Quadream, Operation Triangulation, Candiru, EagleMsgSpy, DarkSword, Coruna, BTMOB. Sin `package_names.txt` en el índice.

El índice también apunta a la lista de stalkerware de ECHAP, en otro repositorio. Ese archivo no está dentro del repositorio de MVT ni del de Amnesty, y no se copió.
