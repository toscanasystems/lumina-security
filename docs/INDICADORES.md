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

## SDKs de rastreo

Fecha de incorporación a Lúmina: 2026-12-03.

La lista vive en `KnownTrackers.entries`. No se descarga al abrir la aplicación. Cada firma se copió del campo `code_signature` de `https://reports.exodus-privacy.eu.org/api/trackers`, leído ese día. El nombre, la categoría y la fecha son los campos `name`, `categories` y `creation_date` de esa misma respuesta. La categoría queda como la publica Exodus, sin traducir. `network_signature` no se copió: un dominio no es un nombre de clase.

Si la firma venía partida por `|`, cada alternativa es una entrada. Si terminaba en punto, ese punto marca prefijo en Exodus y no forma parte del nombre guardado. No entró una firma que empieza por punto, trae comodín, tiene menos de tres segmentos, mide menos de 12 caracteres o no tiene categoría o fecha. La coincidencia es el nombre completo, o un nombre que empiece por la firma seguida de un punto. No hay `contains`.

Sin que lo pidas, Lúmina solo compara el nombre de paquete que el sistema ya deja ver. Cuando lo pides («Buscar SDKs» o «Analizar»), también compara con las clases que el APK define en sus archivos `classes*.dex`: una clase coincide si su nombre es la firma o empieza por ella más un punto. Un SDK ofuscado o cargado en tiempo de ejecución puede no verse. Una coincidencia no suma puntos y no entra al historial cifrado. No dice que la aplicación esté limpia.

Son 316 firmas, de 214 SDKs. Una sola fuente: Exodus Privacy, `https://reports.exodus-privacy.eu.org/api/trackers`.

| Firma | SDK | Categoría | Fecha en Exodus |
| --- | --- | --- | --- |
| `com.krux.androidsdk` | Audience Studio (Krux) | Analytics, Profiling | 2017-09-24 |
| `com.ad4screen.sdk` | Ad4Screen | Advertisement | 2017-09-24 |
| `com.github.tony19.timber.loggly` | Loggly | Analytics | 2017-09-24 |
| `com.github.tony19.loggly` | Loggly | Analytics | 2017-09-24 |
| `com.visiware.sync2ad.logger.loggly` | Loggly | Analytics | 2017-09-24 |
| `com.localytics.android` | Localytics | Analytics, Profiling | 2017-09-24 |
| `com.localytics.androidx` | Localytics | Analytics, Profiling | 2017-09-24 |
| `com.localytics.react` | Localytics | Analytics, Profiling | 2017-09-24 |
| `com.batch.android` | Batch | Analytics, Profiling | 2017-09-24 |
| `com.visiware.sync2ad.dmp` | Sync2Ad | Analytics | 2017-09-24 |
| `com.google.firebase.crashlytics` | Google CrashLytics | Crash reporting | 2017-09-24 |
| `com.google.firebase.crash` | Google CrashLytics | Crash reporting | 2017-09-24 |
| `io.invertase.firebase.crashlytics` | Google CrashLytics | Crash reporting | 2017-09-24 |
| `com.tinder.analytics` | Tinder Analytics | Analytics | 2017-09-24 |
| `com.tinder.ads` | Tinder Analytics | Analytics | 2017-09-24 |
| `com.adobe.mobile.Analytics` | Demdex | Analytics | 2017-11-15 |
| `com.adobe.mobile.Config` | Demdex | Analytics | 2017-11-15 |
| `com.adobe.adms.measurement` | Omniture | Analytics, Profiling | 2017-11-16 |
| `com.facebook.audiencenetwork` | Facebook Audience | Analytics | 2017-12-03 |
| `com.google.android.apps.analytics` | Google Analytics | Analytics | 2017-12-03 |
| `com.google.android.gms.analytics` | Google Analytics | Analytics | 2017-12-03 |
| `com.google.analytics` | Google Analytics | Analytics | 2017-12-03 |
| `com.google.firebase.analytics.FirebaseAnalytics` | Google Firebase Analytics | Analytics | 2017-12-03 |
| `com.google.android.gms.measurement` | Google Firebase Analytics | Analytics | 2017-12-03 |
| `com.google.firebase.firebase_analytics` | Google Firebase Analytics | Analytics | 2017-12-03 |
| `com.eulerian.android.sdk` | Eulerian | Analytics | 2017-12-03 |
| `com.adjust.sdk` | Adjust | Analytics | 2017-12-03 |
| `com.adjust.android.sdk` | Adjust | Analytics | 2017-12-03 |
| `com.backelite.android` | Backelite | Analytics | 2017-12-03 |
| `com.backelite.bkdroid` | Backelite | Analytics | 2017-12-03 |
| `com.areametrics.areametricssdk` | Areametrics | Analytics | 2017-12-03 |
| `com.areametrics.nosdkandroid` | Areametrics | Analytics | 2017-12-03 |
| `com.cuebiq.cuebiqsdk.model.Collector` | Cuebiq | Analytics, Location | 2017-12-03 |
| `com.cuebiq.cuebiqsdk.receiver.CoverageReceiver` | Cuebiq | Analytics, Location | 2017-12-03 |
| `com.kontakt.sdk.android` | Kontakt | Analytics | 2017-12-03 |
| `com.moat.analytics.mobile` | Moat | Analytics, Advertisement | 2017-12-03 |
| `com.segment.analytics` | Segment | Analytics, Profiling | 2017-12-03 |
| `com.ubikod.capptain` | Mobile Engagement | Analytics | 2017-12-04 |
| `com.microsoft.azure.engagement` | Mobile Engagement | Analytics | 2017-12-04 |
| `net.crowdconnected.androidcolocator` | Colocator | Analytics | 2017-12-04 |
| `com.facebook.ads` | Facebook Ads | Advertisement | 2017-12-05 |
| `com.facebook.appevents` | Facebook Analytics | Analytics | 2017-12-05 |
| `com.facebook.marketing` | Facebook Analytics | Analytics | 2017-12-05 |
| `com.facebook.CampaignTrackingReceiver` | Facebook Analytics | Analytics | 2017-12-05 |
| `com.facebook.login` | Facebook Login | Identification | 2017-12-05 |
| `com.ubercab.analytics` | Uber Analytics | Analytics | 2018-01-05 |
| `com.ubercab.library.metrics.analytics` | Uber Analytics | Analytics | 2018-01-05 |
| `com.ubercab.client.core.analytics` | Uber Analytics | Analytics | 2018-01-05 |
| `com.shopkick.sdk.api` | Shopkick | Analytics | 2018-01-05 |
| `com.shopkick.fetchers` | Shopkick | Analytics | 2018-01-05 |
| `tv.alphonso.service` | Alphonso | Analytics | 2018-01-05 |
| `com.signal360.sdk.core` | Signal360 | Analytics | 2018-01-13 |
| `com.sonicnotify.sdk.core` | Signal360 | Analytics | 2018-01-13 |
| `com.retency.sdk.android` | Retency | Analytics | 2018-03-04 |
| `com.jirbo.adcolony` | AdColony | Advertisement | 2018-03-04 |
| `com.facebook.accountkit` | AccountKit | Identification | 2018-03-04 |
| `com.amazon.insights` | Amazon Analytics (Amazon insights) | Analytics | 2018-03-04 |
| `com.amazonaws.mobileconnectors.pinpoint.analytics` | Amazon Analytics (Amazon insights) | Analytics | 2018-03-04 |
| `com.amazonaws.mobileconnectors.amazonmobileanalytics` | Amazon Analytics (Amazon insights) | Analytics | 2018-03-04 |
| `com.baidu.mobstat` | Baidu Mobile Stat | Analytics | 2018-03-04 |
| `com.google.tagmanager` | Google Tag Manager | Analytics | 2018-03-04 |
| `com.google.android.gms.tagmanager` | Google Tag Manager | Analytics | 2018-03-04 |
| `com.carnival.sdk` | Carnival | Analytics | 2018-03-04 |
| `com.tencent.mta` | Tencent MTA | Analytics | 2018-03-04 |
| `com.tencent.stat` | Tencent Stats | Analytics | 2018-03-04 |
| `com.tencent.wxop.stat` | Tencent Stats | Analytics | 2018-03-04 |
| `com.unity3d.services` | Unity3d Ads | Advertisement | 2018-03-04 |
| `com.unity3d.ads` | Unity3d Ads | Advertisement | 2018-03-04 |
| `ly.count.android` | Countly | Analytics, Profiling | 2018-03-04 |
| `com.yandex.mobile.ads` | Yandex Ad | Advertisement | 2018-03-04 |
| `com.kochava.base` | Kochava | Analytics, Profiling, Advertisement | 2018-03-04 |
| `com.kochava.android.tracker` | Kochava | Analytics, Profiling, Advertisement | 2018-03-04 |
| `com.webtrends.mobile.analytics` | Webtrends | Analytics | 2018-03-04 |
| `com.webtrends.mobile.android` | Webtrends | Analytics | 2018-03-04 |
| `com.newrelic.agent` | New Relic | Analytics | 2018-03-04 |
| `com.newrelic.mobile` | New Relic | Analytics | 2018-03-04 |
| `io.appanalytics.sdk` | AppAnalytics | Analytics | 2018-03-04 |
| `com.applause.android` | Applause | Crash reporting, Analytics | 2018-03-04 |
| `com.quantcast.measurement.service` | Quantcast | Analytics, Profiling | 2018-03-04 |
| `com.dynatrace.android.app` | Dynatrace | Analytics | 2018-03-04 |
| `com.dynatrace.agent` | Dynatrace | Analytics | 2018-03-04 |
| `com.dynatrace.tools` | Dynatrace | Analytics | 2018-03-04 |
| `org.piwik.mobile` | Matomo (Piwik) | Analytics | 2018-03-04 |
| `com.sense360.android` | Sense360 | Analytics, Location | 2018-08-16 |
| `com.foresee.sdk.ForeSee` | Foresee | Analytics | 2018-08-16 |
| `com.bluekai.sdk` | BlueKai (acquired by Oracle) | Analytics | 2018-08-16 |
| `jp.tjkapp.adfurikunsdk` | Adfurikun | Advertisement | 2018-08-16 |
| `com.glossomads.sdk` | Adfurikun | Advertisement | 2018-08-16 |
| `com.vungle.publisher` | Vungle | Advertisement | 2019-03-10 |
| `com.vungle.warren` | Vungle | Advertisement | 2019-03-10 |
| `com.dv.DVSDK` | DOV-E | Advertisement | 2019-03-19 |
| `com.foursquare.pilgrim` | Pilgrim by Foursquare | Location | 2019-03-19 |
| `com.foursquare.pilgrimsdk.android` | Pilgrim by Foursquare | Location | 2019-03-19 |
| `com.adsdk.sdk` | MobFox | Analytics, Profiling, Advertisement | 2019-03-19 |
| `com.hyprmx.android.sdk` | HyprMX | Advertisement | 2019-04-15 |
| `com.swrve.sdk` | Swrve | Analytics, Profiling, Location | 2019-04-15 |
| `com.aerserv.sdk` | AerServ | Advertisement | 2019-04-15 |
| `com.my.target` | myTarget | Advertisement | 2019-04-15 |
| `com.mbridge.msdk` | Mintegral | Analytics, Advertisement | 2019-04-15 |
| `com.gameanalytics.sdk` | GameAnalytics | Analytics, Profiling | 2019-06-12 |
| `com.openx.view.plugplay` | OpenX | Analytics, Advertisement, Location | 2019-06-20 |
| `com.openx.android_sdk_openx` | OpenX | Analytics, Advertisement, Location | 2019-06-20 |
| `com.taplytics.sdk` | Taplytics | Analytics, Advertisement | 2019-06-20 |
| `com.yinzcam.sobek` | Yinzcam Sobek | Analytics, Advertisement, Location | 2019-06-20 |
| `com.purplebrain.adbuddiz.sdk` | AdBuddiz | Advertisement | 2019-08-20 |
| `net.nend.android` | nend | Advertisement | 2019-10-26 |
| `net.nend.unity` | nend | Advertisement | 2019-10-26 |
| `tv.freewheel.ad` | FreeWheel | Advertisement | 2019-10-26 |
| `com.tnkfactory.ad` | TNK Factory | Advertisement | 2019-10-26 |
| `com.bugfender.sdk` | Bugfender | Crash reporting, Analytics | 2019-10-26 |
| `com.wootric.androidsdk` | Wootric | Analytics | 2019-10-26 |
| `com.kidoz.sdk` | KIDOZ | Advertisement | 2019-10-26 |
| `com.pubmatic.sdk` | PubMatic | Advertisement | 2019-10-26 |
| `com.microsoft.appcenter.crashes` | Microsoft Visual Studio App Center Crashes | Crash reporting | 2019-11-09 |
| `com.webtrekk.webtrekksdk` | Webtrekk | Analytics | 2019-11-09 |
| `com.danielcwilson.plugins.analytics` | Google Analytics Plugin (Cordova) | Analytics | 2019-11-09 |
| `com.bugsee.library.Bugsee` | Bugsee | Crash reporting | 2019-11-09 |
| `com.splunk.mint` | Splunk MINT | Analytics | 2019-11-09 |
| `com.microsoft.appcenter.analytics` | Microsoft Visual Studio App Center Analytics | Analytics | 2019-11-09 |
| `com.microsoft.azure.mobile.analytics` | Microsoft Visual Studio App Center Analytics | Analytics | 2019-11-09 |
| `com.nielsen.app` | Nielsen | Analytics | 2019-11-09 |
| `com.stepleaderdigital.reveal` | Reveal Mobile | Analytics, Location | 2019-11-09 |
| `com.codahale.metrics` | Metrics | Analytics | 2019-11-09 |
| `io.repro.android` | Repro | Analytics | 2019-11-09 |
| `com.sensorsdata.analytics.android.sdk` | Sensors Analytics | Analytics | 2019-11-09 |
| `com.tenjin.android` | Tenjin | Analytics | 2019-11-09 |
| `com.tapstream.sdk` | Tapstream | Analytics | 2019-11-09 |
| `com.singular.sdk` | Singular | Analytics | 2019-11-09 |
| `com.calldorado.android` | CallDorado | Advertisement | 2019-11-09 |
| `com.upsight.android` | Upsight | Analytics, Profiling, Advertisement | 2019-11-09 |
| `com.appcelerator.aps` | Appcelerator Analytics | Analytics | 2019-11-09 |
| `org.appcelerator.titanium.analytics` | Appcelerator Analytics | Analytics | 2019-11-09 |
| `com.igaworks.adbrix` | Adbrix | Analytics, Profiling | 2019-11-09 |
| `com.fsn.cauly` | Cauly | Advertisement | 2019-11-09 |
| `com.trid.tridad` | Cauly | Advertisement | 2019-11-09 |
| `com.cauly.android.ad` | Cauly | Advertisement | 2019-11-09 |
| `com.tapdaq.sdk` | Tapdaq | Advertisement | 2019-11-09 |
| `com.tapdaq.adapters` | Tapdaq | Advertisement | 2019-11-09 |
| `com.vervewireless.advert` | Verve | Advertisement | 2019-11-09 |
| `com.apsalar.sdk` | Apsalar | Analytics, Profiling, Advertisement | 2019-11-09 |
| `com.pingstart.adsdk` | PingStart | Advertisement | 2019-11-09 |
| `io.keen.client` | Keen | Analytics | 2019-11-09 |
| `com.revmob.ads` | Revmob | Advertisement | 2020-01-02 |
| `com.chartbeat.androidsdk` | Chartbeat | Analytics | 2020-01-02 |
| `com.altamob.sdk` | Altamob | Advertisement | 2020-01-02 |
| `com.tl.uic.Tealeaf` | Tealeaf | Analytics | 2020-02-25 |
| `com.adadapted.android.sdk` | AdAdapted | Analytics, Advertisement | 2020-02-25 |
| `com.admuing.danmaku` | AdMuing | Advertisement | 2020-02-25 |
| `com.adcash.mobileads` | Adcash | Advertisement | 2020-02-25 |
| `net.admixer.sdk` | Admixer | Advertisement | 2020-02-25 |
| `com.anagog.jedai` | Anagog | Analytics, Location | 2020-02-25 |
| `com.bazaarvoice.bvandroidsdk` | Bazaarvoice | Analytics, Location | 2020-02-25 |
| `com.beaconsinspace.android.beacon.detector` | BeaconsInSpace (Fysical) | Location | 2020-02-25 |
| `com.glympse.android` | Glympse | Location | 2020-02-25 |
| `com.connecthings.herow` | Herow | Analytics, Profiling, Location | 2020-02-25 |
| `com.placer.client.Placer` | Placer | Analytics, Profiling, Location | 2020-02-25 |
| `com.roximity.sdk` | Roximity | Location | 2020-02-25 |
| `com.smartlook.sdk.smartlook` | SmartLook | Profiling, Location | 2020-02-25 |
| `com.talkingdata.sdk` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.tendcloud.tenddata` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.talkingdata.appanalytics` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.talkingdata.adtracking` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.tendcloud.appcpa` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.apptalkingdata.push` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.gametalkingdata.push` | TalkingData | Analytics, Advertisement | 2020-02-25 |
| `com.noqoush.adfalcon.android.sdk` | AdFalcon | Advertisement | 2020-06-08 |
| `com.esri.arcgisruntime` | Esri ArcGIS | Location | 2020-06-08 |
| `com.giphy.sdk.analytics` | GIPHY Analytics | Analytics | 2020-06-08 |
| `com.giphy.sdk.tracking` | GIPHY Analytics | Analytics | 2020-06-08 |
| `com.inneractive.api.ads` | Inneractive | Advertisement | 2020-06-08 |
| `com.mdotm.android` | MDOTM | Advertisement | 2020-06-08 |
| `com.parsely.parselyandroid` | Parse.ly | Analytics | 2020-06-08 |
| `com.tamoco.sdk` | Tamoco | Location, Analytics | 2020-06-08 |
| `com.vpon.ads` | Vpon | Analytics, Profiling, Advertisement | 2020-06-08 |
| `com.vpadn.analytics` | Vpon | Analytics, Profiling, Advertisement | 2020-06-08 |
| `com.vpadn.ads` | Vpon | Analytics, Profiling, Advertisement | 2020-06-08 |
| `com.vpadn.widget` | Vpon | Analytics, Profiling, Advertisement | 2020-06-08 |
| `com.yume.android` | YuMe | Advertisement | 2020-06-08 |
| `com.redbricklane.zapr` | Zapr | Analytics, Advertisement, Location | 2020-06-08 |
| `com.mediba.jp` | mediba | Advertisement | 2020-06-08 |
| `mediba.ad.sdk.android.openx` | mediba | Advertisement | 2020-06-08 |
| `com.google.ads` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.gms.ads.AdView` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.gms.ads.AdActivity` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.gms.ads.AdRequest` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.gms.ads.mediation` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.gms.ads.doubleclick` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.ads` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.unity.ads` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.android.gms.admob` | Google AdMob | Advertisement | 2020-06-24 |
| `com.google.firebase.firebase_ads` | Google AdMob | Advertisement | 2020-06-24 |
| `com.pure.internal` | Unacast Pure | Location | 2020-07-13 |
| `com.pure.sdk` | Unacast Pure | Location | 2020-07-13 |
| `com.footmarks.footmarkssdkm2` | Footmarks | Location | 2020-09-19 |
| `au.com.oztam` | OzTAM | Analytics | 2020-09-19 |
| `com.mediabrix.android` | Receptiv (formerly Mediabrix) | Advertisement | 2020-09-19 |
| `com.verizon.ads` | Verizon Ads | Analytics, Profiling, Identification, Advertisement, Location | 2020-09-19 |
| `com.verizondigitalmedia.mobile` | Verizon Ads | Analytics, Profiling, Identification, Advertisement, Location | 2020-09-19 |
| `com.oath.mobile` | Verizon Ads | Analytics, Profiling, Identification, Advertisement, Location | 2020-09-19 |
| `com.igaworks.adpopcorn` | adPOPcorn | Advertisement | 2020-09-19 |
| `com.igaworks.ssp` | adPOPcorn | Advertisement | 2020-09-19 |
| `com.threesixtydialog.sdk` | 360Dialog | Analytics, Profiling, Identification, Advertisement, Location | 2020-09-19 |
| `com.iab.omid.library` | IAB Open Measurement | Identification, Advertisement | 2020-09-19 |
| `com.prime31.util.IabHelperImpl` | IAB Open Measurement | Identification, Advertisement | 2020-09-19 |
| `com.prime31.IAB` | IAB Open Measurement | Identification, Advertisement | 2020-09-19 |
| `com.huawei.hms.analytics` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.hms.location` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.hms.plugin.analytics` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.hms.plugin.ads` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.updatesdk` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.agconnect` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.hms.support.api.push` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.huawei.hms.flutter.analytics` | Huawei Mobile Services (HMS) Core | Analytics, Advertisement, Location | 2020-11-25 |
| `com.akamai.android.sdk.AkaMap` | Akamai MAP | Analytics | 2020-11-27 |
| `com.anysdk.framework.AnalyticsWrapper` | AnySDK | Analytics, Advertisement | 2020-12-13 |
| `com.anysdk.framework.AdsWrapper` | AnySDK | Analytics, Advertisement | 2020-12-13 |
| `com.usebutton.sdk` | Button | Analytics, Profiling, Identification | 2020-12-13 |
| `io.didomi.sdk` | Didomi | Analytics | 2020-12-13 |
| `cn.jpush.android` | JiGuang Aurora Mobile JPush | Analytics | 2020-12-13 |
| `com.jumio.MobileSDK` | Jumio | Identification | 2020-12-13 |
| `com.lenddo.mobile` | Lenddo | Analytics, Identification, Location | 2020-12-13 |
| `com.pokkt.sdk` | POKKT | Advertisement | 2020-12-13 |
| `org.prebid.mobile` | Prebid Mobile | Advertisement | 2020-12-13 |
| `com.skplanet.tad` | SK planet Tad | Advertisement | 2020-12-13 |
| `io.split.android` | Split | Analytics | 2020-12-13 |
| `com.infinario.android.infinariosdk` | Exponea | Analytics | 2021-01-24 |
| `com.exponea.sdk` | Exponea | Analytics | 2021-01-24 |
| `com.sygic.aura` | Exponea | Analytics | 2021-01-24 |
| `com.opensignal.datacollection` | Opensignal | Analytics, Location | 2021-01-24 |
| `com.wirelessregistry.observersdk` | SignalFrame | Location | 2021-01-24 |
| `io.xmode.BcnConfig` | X-Mode | Analytics, Location | 2021-01-24 |
| `io.xmode.locationsdk` | X-Mode | Analytics, Location | 2021-01-24 |
| `com.oneaudience.sdk` | OneAudience | Analytics, Profiling | 2021-02-14 |
| `com.telescope.android` | PredicIO | Identification, Location, Analytics, Advertisement | 2021-02-14 |
| `io.predic.tracker` | PredicIO | Identification, Location, Analytics, Advertisement | 2021-02-14 |
| `ru.tachos.admitadstatisticsdk` | Admitad | Advertisement | 2021-02-28 |
| `com.amap.api` | AutoNavi / Amap | Location | 2021-02-28 |
| `com.pangle.global` | Pangle | Advertisement | 2021-02-28 |
| `com.yoc.visx` | YOC VIS.X | Advertisement | 2021-02-28 |
| `io.adjoe.sdk` | Adjoe | Advertisement | 2021-03-01 |
| `io.adjoe.protection` | Adjoe | Advertisement | 2021-03-01 |
| `com.appvador.ads` | AppVador | Advertisement | 2021-03-01 |
| `com.appsgeyser.sdk` | AppsGeyser | Advertisement | 2021-03-01 |
| `com.appsgeyser.multiTabApp.VideoPlayerActivity` | AppsGeyser | Advertisement | 2021-03-01 |
| `com.bugsense.trace` | BugSense | Crash reporting | 2021-03-01 |
| `com.gomfactory.adpie` | GOM Factory AdPie | Advertisement | 2021-03-01 |
| `com.jumptap.adtag` | JumpTap | Advertisement | 2021-03-01 |
| `com.mindscapehq.android.raygun4android` | Raygun | Crash reporting, Analytics | 2021-03-01 |
| `com.rjfun.cordova.ad` | RjFun | Advertisement | 2021-03-01 |
| `com.rjfun.cordova.admob` | RjFun | Advertisement | 2021-03-01 |
| `tv.superawesome.sdk` | SuperAwesome | Advertisement | 2021-03-01 |
| `tv.superawesome.lib` | SuperAwesome | Advertisement | 2021-03-01 |
| `com.tapr.sdk` | TapResearch | Analytics, Profiling | 2021-03-01 |
| `com.tapr.internal` | TapResearch | Analytics, Profiling | 2021-03-01 |
| `com.tapr.helpers` | TapResearch | Analytics, Profiling | 2021-03-01 |
| `com.tappx.sdk.android` | Tappx | Advertisement | 2021-03-01 |
| `com.vk.api.sdk` | VKontakte SDK | Identification | 2021-03-01 |
| `com.virgo.ads` | Virgo Mobile | Advertisement | 2021-03-01 |
| `com.zoho.zanalytics` | Zoho Analytics | Analytics | 2021-03-01 |
| `com.acuant.acuantcamera` | Acuant | Profiling | 2021-03-12 |
| `com.anvato.androidsdk` | Anvato (A Google Company) | Analytics, Profiling, Identification, Advertisement, Location | 2021-03-12 |
| `com.blesh.sdk` | Blesh | Location | 2021-03-12 |
| `com.bluecats.sdk` | Bluecats | Location | 2021-03-12 |
| `com.cooladata.android` | CoolaData | Analytics, Profiling | 2021-03-12 |
| `com.fluzo.sdk` | FLUZO | Analytics | 2021-03-12 |
| `com.facebook.flipper` | Facebook Flipper | Analytics | 2021-03-12 |
| `com.indooratlas.android.sdk` | IndoorAtlas | Analytics, Location | 2021-03-12 |
| `com.janrain.android` | Janrain | Identification | 2021-03-12 |
| `com.janrain.android.engage` | Janrain | Identification | 2021-03-12 |
| `com.janrain.android.capture` | Janrain | Identification | 2021-03-12 |
| `com.innoquant.moca` | MOCA | Analytics, Profiling, Location | 2021-03-12 |
| `io.proximi.proximiiolibrary` | Proximi.io | Analytics, Location | 2021-03-12 |
| `com.github.aloomaio.androidsdk` | Alooma | Analytics | 2021-05-07 |
| `com.npaw.youbora` | Analytics by NPAW (Youbora Suite) | Analytics, Profiling, Location | 2021-05-07 |
| `com.beintoo.nucleon` | Beintoo | Analytics, Profiling, Advertisement, Location | 2021-05-07 |
| `com.parse.bolts` | Bolts | Analytics | 2021-05-07 |
| `com.flowsense.flowsensesdk` | Flowsense | Analytics, Profiling, Location | 2021-05-07 |
| `jp.co.geniee.gnadsdk` | Geniee | Advertisement | 2021-05-07 |
| `io.huq.sourcekit` | Huq Sourcekit | Analytics, Location | 2021-05-07 |
| `com.useinsider.insider` | Insider | Analytics | 2021-05-07 |
| `com.mopinion.mopinionsdk` | Mopinion | Analytics, Profiling | 2021-05-07 |
| `com.offertoro.sdk` | OfferToro | Advertisement | 2021-05-07 |
| `com.snapchat.kit.sdk.SnapLogin` | Snapchat Login Kit | Identification | 2021-05-07 |
| `com.zendrive.sdk` | Zendrive | Analytics, Profiling, Location | 2021-05-07 |
| `com.fullstory.instrumentation` | fullstory | Analytics | 2021-05-07 |
| `com.fullstory.util` | fullstory | Analytics | 2021-05-07 |
| `com.fullstory.jni` | fullstory | Analytics | 2021-05-07 |
| `com.fullstory.FS` | fullstory | Analytics | 2021-05-07 |
| `com.fullstory.rust` | fullstory | Analytics | 2021-05-07 |
| `com.fullstory.FSSessionData` | fullstory | Analytics | 2021-05-07 |
| `sdk.insert.io` | Pendo | Analytics | 2021-05-16 |
| `sdk.pendo.io` | Pendo | Analytics | 2021-05-16 |
| `com.ibm.mce.sdk` | IBM Mobile Marketing (Acoustic) | Analytics, Advertisement | 2021-10-09 |
| `co.acoustic.mobile.push.sdk` | IBM Mobile Marketing (Acoustic) | Analytics, Advertisement | 2021-10-09 |
| `com.xtify.mce.sdk` | IBM Mobile Marketing (Acoustic) | Analytics, Advertisement | 2021-10-09 |
| `com.xtify.android.sdk` | IBM Mobile Marketing (Acoustic) | Analytics, Advertisement | 2021-10-09 |
| `com.ansca.corona` | Solar2D (Corona) | Analytics, Advertisement | 2021-10-09 |
| `com.amplifyframework.analytics` | Amazon Mobile Analytics (Amplify) | Analytics | 2022-02-01 |
| `com.adxcorp.ads` | AD(X) | Advertisement | 2022-02-10 |
| `com.adxcorp.nativead` | AD(X) | Advertisement | 2022-02-10 |
| `com.aiming.mdt` | AdTiming | Advertisement | 2022-02-10 |
| `com.unbotify.mobile.sdk` | Adjust Unbotify | Analytics | 2022-02-10 |
| `com.lotadata.moments` | LotaData | Analytics, Profiling, Location | 2022-02-10 |
| `com.playtestcloud.Analytics` | PlaytestCloud Event Tracking | Analytics | 2022-02-10 |
| `com.rollbar.android` | Rollbar | Crash reporting | 2022-02-10 |
| `com.snap.adkit` | Snap Ad Kit | Advertisement | 2022-02-10 |
| `com.snap.appadskit` | Snap Ad Kit | Advertisement | 2022-02-10 |
| `com.synerise.sdk` | Synerise | Profiling, Identification, Advertisement | 2022-02-10 |
| `com.vdopia.client.android` | Vdopia | Advertisement | 2022-02-10 |
| `com.vdopia.ads` | Vdopia | Advertisement | 2022-02-10 |
| `com.adgem.android` | AdGem | Advertisement | 2022-03-27 |
| `com.adtrial.sdk` | AdTrial | Advertisement | 2022-03-27 |
| `com.yoadx.yoadx` | Yoadx | Advertisement | 2022-03-27 |
| `com.joshdholtz.sentry` | Sentry | Crash reporting | 2023-12-05 |
| `com.uc.crashsdk` | Yueying Crash SDK | Crash reporting, Analytics | 2023-12-05 |
| `com.uc2.crashsdk` | Yueying Crash SDK | Crash reporting, Analytics | 2023-12-05 |


## Stalkerware (Echap)

Lúmina compara el nombre de paquete de cada aplicación visible, y la huella SHA-1 del certificado al analizar una aplicación, con los indicadores públicos de stalkerware de Echap (Coalition Against Stalkerware).

- Fuente: https://github.com/AssoEchap/stalkerware-indicators, archivo `ioc.yaml`. Último cambio del repositorio al copiar: 2026-10-20. Copiado el 2026-12-04.
- Licencia de los datos: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Atribución: Echap, Coalition Against Stalkerware.
- Se copian 616 nombres de paquete y 473 huellas SHA-1 de certificado, de 118 familias. Se omiten 15 entradas que en la fuente solo traen dominios. No se copian dominios.
- La coincidencia es exacta. Un prefijo o un nombre parecido no cuenta.
- Echap avisa de que no garantiza que la lista sea exacta. Una coincidencia no confirma stalkerware y no coincidir no significa que no haya. El stalkerware suele ocultar su icono y Lúmina solo ve las aplicaciones con icono de inicio.
- No puntúa y no entra al historial cifrado. Los datos están en `KnownStalkerware.kt`.

| Familia | Paquetes | Certificados |
| --- | ---: | ---: |
| TheTruthSpy | 10 | 16 |
| HelloSpy | 19 | 9 |
| SpyAdvice | 1 | 1 |
| Reptilicus | 10 | 8 |
| PhoneSheriff | 12 | 2 |
| OwnSpy | 2 | 2 |
| Cocospy | 28 | 6 |
| VIPTrack | 3 | 3 |
| EasyLogger | 5 | 7 |
| Hoverwatch | 32 | 10 |
| LetMeSpy | 10 | 4 |
| Snoopza | 17 | 5 |
| TrackMyPhones | 21 | 10 |
| FlexiSpy | 4 | 9 |
| Cerberus | 10 | 8 |
| mSpy | 11 | 8 |
| MeuSpy | 21 | 20 |
| AppSpy | 5 | 6 |
| MobileTrackerFree | 39 | 43 |
| iKeyMonitor | 8 | 9 |
| PanSpy | 1 | 1 |
| AndroidLost | 2 | 1 |
| Metasploit | 1 | 0 |
| Spy24 | 6 | 2 |
| CatWatchful | 3 | 13 |
| HighsterMobile | 4 | 2 |
| iMonitorSpy | 2 | 3 |
| MobileTool | 3 | 2 |
| ShadowSpy | 3 | 3 |
| SpyHuman | 7 | 6 |
| uMobix | 3 | 3 |
| Spymie | 1 | 1 |
| TheOneSpy | 2 | 3 |
| ClevGuard | 2 | 2 |
| EasyPhoneTrack | 5 | 4 |
| bark | 1 | 1 |
| SpyLive360 | 5 | 2 |
| XNSpy | 3 | 1 |
| MobiSpy | 1 | 1 |
| NeoSpy | 2 | 1 |
| AllTracker | 4 | 7 |
| SpyPhoneApp | 3 | 3 |
| AndroidMonitor | 1 | 2 |
| TalkLog | 3 | 2 |
| SpyMasterPro | 2 | 3 |
| FreeAndroidSpy | 2 | 1 |
| NetSpy | 1 | 1 |
| Spyier | 1 | 0 |
| CouplerTracker | 2 | 2 |
| GPSTrackerLoki | 2 | 1 |
| SpyApp247 | 1 | 0 |
| SpyMug | 1 | 1 |
| WtSpy | 2 | 1 |
| Xnore | 1 | 1 |
| EspiaoAndroid | 1 | 1 |
| pcTattletale | 1 | 2 |
| SpyEra | 1 | 1 |
| AntiFurtoDroid | 1 | 1 |
| CallSMSTracker | 2 | 2 |
| AiSpyer | 1 | 2 |
| SpyToApp | 1 | 1 |
| BlurSpy | 1 | 1 |
| AppMia | 1 | 1 |
| SecretCamRecorder | 1 | 0 |
| Unisafe | 4 | 5 |
| TrackView | 38 | 3 |
| TrackingSmartphone | 3 | 4 |
| SpyphoneMobileTracker | 2 | 1 |
| OneLocator | 1 | 1 |
| RealtimeSpy | 14 | 18 |
| AndroidPolice | 104 | 101 |
| MonitorUltra | 1 | 1 |
| TheWiSpy | 1 | 1 |
| Observer | 2 | 5 |
| Mrecorder | 4 | 2 |
| PhoneSpy | 2 | 2 |
| ShadySpy | 1 | 2 |
| AbsoluTrack | 10 | 7 |
| SmartKeylogger | 1 | 1 |
| Traccar | 2 | 4 |
| SpyNote | 2 | 1 |
| FlashKeylogger | 3 | 1 |
| MobiStealth | 5 | 2 |
| SMSForward | 1 | 1 |
| Ahmyth | 2 | 1 |
| xHunter | 1 | 0 |
| BosSpy | 1 | 1 |
| Fenced | 2 | 1 |
| RastreadorDeNamorado | 1 | 0 |
| SwiftMobileSpy | 0 | 1 |
| Trackji | 1 | 1 |
| XDSpy | 1 | 2 |
| XploitSPY | 1 | 0 |
| SpySMS | 1 | 0 |
| DroidWatcher | 1 | 0 |
| Spyzier | 1 | 0 |
| AndroidSpyApp | 1 | 0 |
| SpyDroid | 1 | 0 |
| SpyAppGhazi | 1 | 0 |
| Curiosus | 1 | 0 |
| LoveSpy | 1 | 0 |
| ISpy | 1 | 0 |
| PatanSpyApp | 1 | 0 |
| Dash | 1 | 0 |
| SpyApp | 1 | 3 |
| MySpyApps | 1 | 1 |
| OneSpy | 4 | 3 |
| WheresMyDroid | 1 | 1 |
| WiseMo | 2 | 1 |
| FindMyKids | 2 | 1 |
| BrunoEspiao | 4 | 4 |
| Spyone | 10 | 7 |
| eagleSPY | 1 | 1 |
| PhoneMonitor | 2 | 0 |
| Buhsam | 1 | 1 |
| AndroRat | 1 | 0 |
| Msafely | 1 | 4 |
| Stalkerware | 1 | 1 |
