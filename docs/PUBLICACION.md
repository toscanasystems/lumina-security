# Publicar Lúmina 0.10.1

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

En GitHub, crea una release publicada, no un borrador. Etiqueta `v0.10.1`. Adjunta el archivo con el nombre exacto `lumina.apk`.

Ese nombre hace que el botón de la landing apunte a:

`https://github.com/toscanasystems/lumina-security/releases/latest/download/lumina.apk`

Una release en borrador no alimenta `releases/latest`.

## 5. Cloudflare Pages

El proyecto se llama `luminagt` y sirve [https://luminagt.pages.dev/](https://luminagt.pages.dev/). Es de subida directa. Cloudflare no deja cambiarle el origen a GitHub: la API responde que no se puede actualizar `source` en un proyecto Direct Upload. Por eso un push a `main` no publica solo.

La rama de producción es `main`. El sitio está en `landing/`. No hay comando de compilación. `wrangler.jsonc` apunta la salida a esa carpeta.

Desde `C:\lumina`, con Wrangler ya autenticado:

```bash
npx wrangler pages deploy landing --project-name=luminagt --branch=main --commit-hash=$(git rev-parse HEAD) --commit-dirty=false
```

No crea otro proyecto. `.wrangler/` no se sube.

El flujo `.github/workflows/landing.yml` hace el mismo despliegue cuando cambia `landing/`. Usa los secretos `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID`. Esos valores no van en el repositorio. Sin ellos, el flujo no puede publicar.

`luminagt.app` y `www.luminagt.app` ya están añadidos al proyecto y siguen pendientes: Pages dice que falta el CNAME. La sesión actual puede leer la zona y no puede crear registros DNS ni reglas de redirección. El canónico del HTML es [https://luminagt.app/](https://luminagt.app/). HTTPS lo termina Cloudflare cuando el dominio resuelva.

Para comprobar un despliegue: [https://luminagt.pages.dev/](https://luminagt.pages.dev/) responde 200, el símbolo es la lámpara, el color de tema es `#1A6B6B` y el pie dice «Desarrollado por Toscana Systems, S.A.». El botón de Android sigue en `https://github.com/toscanasystems/lumina-security/releases/latest/download/lumina.apk`.
