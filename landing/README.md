# Landing de Lúmina

El orden completo de publicación, incluida la release del APK, está en [docs/PUBLICACION.md](../docs/PUBLICACION.md).

Sitio estático de una sola página. No tiene dependencias ni paso de compilación. El texto describe dos capas: quién puede verte (notificaciones, administradores del dispositivo y VPN con certificado de usuario) y la salud del dispositivo (nueve comprobaciones). Una sola puntuación cubre las doce. La comparación contra indicadores va aparte y, en esta versión, la lista está vacía. Los archivos son `index.html`, `styles.css`, `script.js` y `logo.svg`. La marca es un disco verde `#0E6B62` con la misma llama de luz del icono de la aplicación.

La URL canónica es [https://luminagt.app/](https://luminagt.app/). El dominio `luminagt.app` está previsto en Cloudflare. Los dominios `.app` exigen HTTPS. Esta página solo usa enlaces `https://`.

El botón de Android toma la dirección del APK de la constante `APK_URL`, al inicio de `script.js`. El `href` inicial de `index.html` debe coincidir con esa constante para que el enlace funcione si el navegador no ejecuta JavaScript. Hoy apunta al archivo `lumina.apk` de la última release de [https://github.com/toscanasystems/lumina-security](https://github.com/toscanasystems/lumina-security). Cámbiala cuando el archivo publicado tenga otro nombre.

## Publicar en Cloudflare Pages

El registro del dominio, el pago y la conexión de la cuenta los hace el titular en [https://dash.cloudflare.com](https://dash.cloudflare.com). Esta carpeta no registra ni compra el dominio.

1. Conectar Cloudflare Pages con el repositorio `toscanasystems/lumina-security`. Este paso lo ejecuta el titular en Cloudflare.
2. Directorio de compilación: `landing`.
3. Comando de compilación: ninguno. Es un sitio estático.
4. En Custom domains, añadir `luminagt.app`. Este paso lo ejecuta el titular en Cloudflare.
5. Verificar que el certificado HTTPS se emite y que [https://luminagt.app/](https://luminagt.app/) responde por HTTPS. Este paso lo ejecuta el titular en Cloudflare.

Cloudflare emite el certificado. No hace falta configurar uno a mano para que el dominio `.app` cumpla la política de HTTPS.
