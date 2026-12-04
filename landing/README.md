# Landing de Lúmina

El orden completo de publicación, incluida la release del APK, está en [docs/PUBLICACION.md](../docs/PUBLICACION.md).

Sitio estático de una sola página. No tiene dependencias ni paso de compilación. Los archivos son `index.html`, `styles.css`, `script.js` y `logo.svg`. La marca es la lámpara en verde azulado `#1A6B6B`. La comparación contra indicadores de MVT y contra firmas de Exodus Privacy se menciona en la página y no se descarga al abrirla. La página sigue la estructura de una guía de producto: qué es, funciones, cómo funciona, qué no hace, instalar y verificar, por qué, preguntas frecuentes (con `details`), privacidad y descarga. Solo describe funciones que la aplicación ya trae.

La URL canónica es [https://luminagt.app/](https://luminagt.app/). El HTML ya lleva `<link rel="canonical" href="https://luminagt.app/">`. Esta página solo usa enlaces `https://`. El espacio de nombres de SVG no es un enlace.

El botón de Android toma la dirección del APK de la constante `APK_URL`, al inicio de `script.js`. El `href` inicial de `index.html` debe coincidir con esa constante para que el enlace funcione si el navegador no ejecuta JavaScript. Hoy apunta al archivo `lumina.apk` de la última release de [https://github.com/toscanasystems/lumina-security](https://github.com/toscanasystems/lumina-security).

## Publicar

El proyecto de Cloudflare Pages se llama `luminagt`. Es de subida directa: un push a `main` no lo despliega. La rama de producción es `main` y el directorio es `landing`. No hay comando de compilación.

Con Wrangler autenticado, desde la raíz del repositorio:

```bash
npx wrangler pages deploy landing --project-name=luminagt --branch=main --commit-hash=$(git rev-parse HEAD) --commit-dirty=false
```

`.github/workflows/landing.yml` ejecuta ese despliegue cuando cambia `landing/`. Necesita los secretos `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID` en el repositorio. No se escriben en el código.

## Dominio

`luminagt.app` y `www.luminagt.app` están asociados al proyecto y Pages los marca pendientes hasta que exista el CNAME. El canónico es el dominio raíz. `www` debe redirigir ahí, con HTTPS. Crear ese registro y la redirección exige permiso de escritura DNS en la zona; la sesión de lectura no basta.

## Comprobar

1. [https://luminagt.pages.dev/](https://luminagt.pages.dev/) responde 200.
2. La cabecera muestra la lámpara, no el disco con la llama.
3. El tema es `#1A6B6B` y el pie dice «Desarrollado por Toscana Systems, S.A.».
4. El botón de Android apunta a `releases/latest/download/lumina.apk` y esa descarga responde 200.
5. Cuando el DNS exista, [https://luminagt.app/](https://luminagt.app/) responde 200 con certificado válido y el mismo contenido.
