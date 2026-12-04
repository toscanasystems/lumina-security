# Landing de Lúmina

El orden completo de publicación, incluida la release del APK, está en [docs/PUBLICACION.md](../docs/PUBLICACION.md).

Sitio estático de una sola página. No tiene dependencias ni paso de compilación. Los archivos son `index.html`, `styles.css`, `script.js` y `logo.svg`. La marca es la lámpara en verde azulado `#1A6B6B`. Los colores salen de las variables de `styles.css` (`colorMarca`, `textoPrincipal`, `estadoAtencion` y las demás); no hay tema oscuro y no se añaden colores nuevos.

## Estructura de la página

El orden de las secciones, de arriba abajo, es este. Cada una tiene su `id` para los enlaces.

1. Cabecera y hero (`#inicio`): título, eslogan, lámpara, etiquetas, contribución y botón de Android.
2. `#que-es`: tres frases (sabes quién puede verte, sabes qué lleva tu teléfono, puedes llevarlo a un perito).
3. `#que-revisa`: tres bloques, «Quién puede verte» (`#quien-puede-verte`), «Qué lleva dentro tu teléfono» (`#que-lleva`) y «Cómo está configurado» (`#como-esta-configurado`).
4. `#que-puedes-hacer`: cuatro tarjetas con enlace «Ver más» a `#quien-puede-verte`, `#faq-actividad`, `#faq-informes` y `#faq-forense`.
5. `#como-funciona`: cuatro pasos.
6. `#que-no-hace`: cuatro garantías y el titular (Toscana Systems, S.A.).
7. `#a-donde-va`: lo que viene, en condicional y sin fechas.
8. `#instalar`: instalar y verificar la firma.
9. `#preguntas`: preguntas frecuentes con `details`. Los `details` con `id` se abren solos cuando el enlace apunta a ellos (`script.js`).
10. `#privacidad`, `#descarga` y el pie.

Los números de la página salen del código de la aplicación y hay que revisarlos cuando cambien las listas: 30 indicadores (`KnownIndicators`), 118 familias de stalkerware (`KnownStalkerware`) y 316 SDKs de rastreo (`KnownTrackers`). Las listas viajan dentro de la aplicación y no se descargan; la página no debe decir que se actualizan solas. La página solo describe funciones que la aplicación ya trae; lo que no existe (iOS, HarmonyOS) se dice en condicional y sin plazos.

Los enlaces «Ver más» y los de repositorio solo deben apuntar a rutas que existen. Antes de publicar, comprueba que responden 200.
La URL canónica es [https://luminagt.app/](https://luminagt.app/). El HTML ya lleva `<link rel="canonical" href="https://luminagt.app/">`. Esta página solo usa enlaces `https://`. El espacio de nombres de SVG no es un enlace.

El botón de Android toma la dirección del APK de la constante `APK_URL`, al inicio de `script.js`. El `href` inicial de `index.html` debe coincidir con esa constante para que el enlace funcione si el navegador no ejecuta JavaScript. Hoy apunta al archivo `lumina.apk` de la última release de [https://github.com/toscanasystems/lumina-security](https://github.com/toscanasystems/lumina-security).

## Publicar

El proyecto de Cloudflare Pages se llama `luminagt`. Es de subida directa: un push a `main` no lo despliega. La rama de producción es `main` y el directorio es `landing`. No hay comando de compilación.

Con Wrangler autenticado, desde la raíz del repositorio:

```bash
npx wrangler pages deploy landing --project-name=luminagt --branch=main --commit-hash=$(git rev-parse HEAD) --commit-dirty=false
```

Hoy el despliegue es manual, con la sesión de Wrangler de quien publica. `.github/workflows/landing.yml` haría el mismo despliegue cuando cambia `landing/`, pero necesita los secretos `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID` en el repositorio, y hoy no están definidos. No se escriben en el código.

## Dominio

`luminagt.app` y `www.luminagt.app` están asociados al proyecto. El canónico es el dominio raíz. `www` redirige ahí con un 301 que conserva la ruta y los parámetros.

## Comprobar

1. [https://luminagt.pages.dev/](https://luminagt.pages.dev/) responde 200.
2. La cabecera muestra la lámpara, no el disco con la llama.
3. El tema es `#1A6B6B` y el pie dice «Desarrollado por Toscana Systems, S.A.».
4. El botón de Android apunta a `releases/latest/download/lumina.apk` y esa descarga responde 200.
5. [https://luminagt.app/](https://luminagt.app/) responde 200 con certificado válido y el mismo contenido, y `https://www.luminagt.app/` responde 301 a `https://luminagt.app/`.
