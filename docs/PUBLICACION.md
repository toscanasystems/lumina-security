# Publicar Lúmina 0.6.1

Estos pasos los hace el titular de las cuentas. No registran el dominio ni suben la clave.

La contraseña de firma está solo en `keystore.properties`, que Git ignora. Cópiala a un gestor de contraseñas o a un medio físico fuera de esta máquina. No la pegues en un chat ni la subas al repositorio. Si se pierden `C:\lumina-keys\lumina-release-v2.jks` y esa contraseña, no hay forma de publicar una actualización que reemplace esta instalación.

La clave anterior quedó invalidada. El APK que se publica es el firmado con `lumina-release-v2.jks`:

`app\build\outputs\apk\release\lumina.apk`

El certificado es `CN=Lumina, O=Toscana Systems, C=GT`, RSA 2048. SHA-256: `53d5a3914bb18f600c9b8ca067e6610564e6ee836880b27cae2e0d2b214aeec3`.

## 1. Repositorio vacío

En la cuenta `toscanasystems`, crea un repositorio público llamado `lumina-security`. Sin README, sin licencia y sin `.gitignore`.

## 2. Commits locales

En `C:\lumina`, `main` ya tiene dos commits: la aplicación y el flujo de integración continua. Lo que falta no cabe en un solo mensaje de «borrar historial». Haz tres commits, con rutas explícitas.

```bash
git add -- app/src/main/java/com/lumina/security/data/local/FileScanHistoryStore.kt app/src/main/java/com/lumina/security/domain/ScanHistoryStore.kt app/src/main/java/com/lumina/security/feature/scan/ScanUiState.kt app/src/main/java/com/lumina/security/feature/scan/ScanViewModel.kt app/src/main/java/com/lumina/security/feature/settings/SettingsScreen.kt app/src/main/java/com/lumina/security/ui/LuminaHost.kt app/src/test/java/com/lumina/security/data/local/FileScanHistoryStoreTest.kt docs/PRIVACIDAD.md SECURITY.md
git commit -m "Permitir borrar el historial desde Acerca de"

git add -- landing
git commit -m "Añadir la landing estática para luminagt.app"

git add -- app/build.gradle.kts keystore.properties.example
git commit -m "Firmar el APK de release cuando existe la clave local"
```

`keystore.properties`, `C:\lumina-keys\` y `lumina.apk` no entran. Están ignorados. Antes del push, `git ls-files` no debe mostrar `.jks`, `.keystore`, `.apk`, `keystore.properties` ni `local.properties`.

## 3. Push

```bash
git remote add origin https://github.com/toscanasystems/lumina-security.git
git push -u origin main
```

Si el remoto ya existe, no repitas `git remote add`.

## 4. Release del APK

En GitHub, crea una release publicada, no un borrador. Etiqueta `v0.6.1`. Adjunta el archivo con el nombre exacto `lumina.apk`.

Ese nombre hace que el botón de la landing apunte a:

`https://github.com/toscanasystems/lumina-security/releases/latest/download/lumina.apk`

Una release en borrador no alimenta `releases/latest`.

## 5. Cloudflare Pages

En [https://dash.cloudflare.com](https://dash.cloudflare.com), el titular:

1. Conecta Cloudflare Pages con `toscanasystems/lumina-security`.
2. Rama de producción: `main`.
3. Directorio de compilación: `landing`.
4. Comando de compilación: ninguno.
5. En Custom domains, añade `luminagt.app`.
6. Comprueba que el certificado HTTPS se emite y que [https://luminagt.app/](https://luminagt.app/) abre la landing.

El registro y el pago del dominio `.app` también los hace el titular. Los dominios `.app` exigen HTTPS. Cloudflare emite el certificado. La landing no usa enlaces `http://`.
