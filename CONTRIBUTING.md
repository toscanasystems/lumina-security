# Contribuir a Lúmina

Lúmina audita la configuración del dispositivo donde está instalada. Los cambios tienen que poder explicarse con esa frase.

## Entorno

JDK 17 y Android SDK. Desde la raíz del proyecto:

```bash
./gradlew :app:testDebugUnitTest
```

En Windows: `gradlew.bat`. Las pruebas de reglas corren en la JVM y no necesitan emulador.

## Qué se acepta en la v1

- Correcciones de las comprobaciones actuales, con prueba unitaria.
- Texto más claro, en español, sin prometer detección de malware.
- Ajustes de interfaz que no pidan permisos nuevos.

## Qué no entra sin una discusión previa

- Permisos sensibles, o cualquier acceso a mensajes, cámara, micrófono, contactos o ubicación.
- `INTERNET` u otro canal de salida. No hay telemetría, publicidad ni rastreadores, y un parche no los introduce “apagados por defecto”.
- Enumerar aplicaciones instaladas. Eso necesita un diseño aparte de permisos, privacidad y política de Google Play.
- Afirmar que un resultado detecta Pegasus, spyware o una infección.
- Inventar evidencia cuando la API no respondió. El modelo ya tiene `null` y confianza baja para ese caso.

## Cómo cambiar una regla

1. La regla vive en `core/rules` y solo recibe un `DeviceSnapshot`.
2. El umbral nuevo queda en `SecurityPolicy`, con la fecha de revisión si cambia el criterio.
3. El hallazgo sigue trayendo id, título, severidad, confianza, exposición, evidencia, explicación, corrección y limitaciones. Si cambia un peso de `ScorePolicy`, actualiza las pruebas del motor.
4. Añade una prueba en `app/src/test` que cubra el caso sano, el caso de riesgo y el caso ilegible.
5. Ejecuta `:app:testDebugUnitTest` antes de proponer el cambio.

## Idioma

La interfaz y los hallazgos van en español. Los identificadores de código y de hallazgos se quedan en inglés (`android.security_patch`), para que no cambien con el texto.
