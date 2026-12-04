# api-check

Revisión pasiva de una API **que es tuya**. No forma parte de la app Lúmina: la app no tiene permiso de internet y no usa esta herramienta.

## Qué hace

- Solo `GET`, `HEAD` y `OPTIONS`. Máximo 40 peticiones, con una pausa de 0,2 s entre ellas.
- Comprueba TLS y vencimiento del certificado, redirección de HTTP a HTTPS, cabeceras (`Strict-Transport-Security`, `X-Content-Type-Options`, `Server`, `X-Powered-By`), CORS con un origen ajeno, métodos anunciados y si un endpoint que declaraste protegido contesta sin credenciales.
- Los niveles son los de la app: alto, medio, bajo e informativo.

## Qué no hace

No prueba contraseñas, no intenta saltarse la autenticación, no envía cuerpos, no explota nada y no mide límites de peticiones. Que no haya hallazgos no significa que la API sea segura. No sustituye una revisión profesional.

## Uso

Copia `ejemplo.config.json`, pon tu `base_url`, escribe tu `owner_declaration` y lista tus endpoints. Sin la bandera de confirmación no hace nada:

```bash
python api_check.py mi.config.json --confirmo-que-es-mio --out informe.json
```

Solo para servicios de los que eres responsable o tienes autorización escrita. Probar servicios ajenos puede ser un delito.

## Probar la herramienta

```bash
python -m unittest -v
```

Usa un servidor local en `127.0.0.1`; no sale a internet. Solo usa la biblioteca estándar de Python.
