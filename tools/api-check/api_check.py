#!/usr/bin/env python3
"""Revisión pasiva de una API que es tuya. No es parte de la app Lúmina.

Solo hace GET, HEAD y OPTIONS, con un tope de peticiones y una pausa entre ellas.
No prueba contraseñas, no intenta saltarse la autenticación y no envía cuerpos.
Si no declaras que el servicio es tuyo, no hace nada.
"""

import argparse
import datetime
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_REQUESTS = 40
PAUSE_SECONDS = 0.2
TIMEOUT_SECONDS = 8
CONFIRM_FLAG = "--confirmo-que-es-mio"
USER_AGENT = "Lumina-api-check/0.1 (+https://luminagt.app)"
FOREIGN_ORIGIN = "https://origen-no-autorizado.example"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}

LIMITS = (
    "Revisión pasiva de cabeceras, TLS, CORS y acceso sin credenciales. "
    "No prueba contraseñas, no explota nada y no mide límites de peticiones. "
    "Que no haya hallazgos no significa que la API sea segura. "
    "Orientación informativa; no sustituye una revisión profesional."
)

SEVERITIES = ("alto", "medio", "bajo", "informativo")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Budget(Exception):
    pass


class Client:
    def __init__(self, base_url, pause=PAUSE_SECONDS):
        self.base = base_url.rstrip("/")
        self.pause = pause
        self.count = 0
        self.opener = urllib.request.build_opener(_NoRedirect)

    def request(self, method, path_or_url, headers=None):
        if self.count >= MAX_REQUESTS:
            raise Budget()
        self.count += 1
        if self.count > 1:
            time.sleep(self.pause)
        url = path_or_url if "://" in path_or_url else self.base + path_or_url
        request = urllib.request.Request(url, method=method)
        request.add_header("User-Agent", USER_AGENT)
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with self.opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                return response.status, {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as error:
            return error.code, {k.lower(): v for k, v in error.headers.items()}
        except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError):
            return None, {}


def finding(id_, severity, title, detail, recommendation):
    assert severity in SEVERITIES
    return {"id": id_, "severity": severity, "title": title, "detail": detail, "recommendation": recommendation}


def _has_version(value):
    return any(ch.isdigit() for ch in value) and "." in value


def check_transport(client, parsed):
    findings = []
    host = parsed.hostname or ""
    if host in LOOPBACK:
        return findings
    if parsed.scheme != "https":
        findings.append(finding(
            "sin-tls", "alto", "El servicio responde sin TLS",
            "La dirección declarada usa HTTP. Lo que viaje por ahí se puede leer o cambiar en el camino.",
            "Sirve la API solo por HTTPS.",
        ))
        return findings
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, parsed.port or 443), timeout=TIMEOUT_SECONDS) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
        expires = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc)
        days = (expires - datetime.datetime.now(datetime.timezone.utc)).days
        if days < 0:
            findings.append(finding("cert-vencido", "alto", "El certificado está vencido",
                                    f"Venció hace {-days} días.", "Renueva el certificado."))
        elif days < 14:
            findings.append(finding("cert-por-vencer", "medio", "El certificado vence pronto",
                                    f"Quedan {days} días.", "Renueva el certificado antes de que venza."))
    except ssl.SSLCertVerificationError as error:
        findings.append(finding("cert-invalido", "alto", "El certificado no se pudo verificar",
                                str(error.verify_message), "Usa un certificado válido para ese nombre."))
    except (OSError, ValueError, KeyError):
        findings.append(finding("tls-sin-lectura", "informativo", "No se pudo leer el certificado",
                                "La conexión TLS no se completó. No se afirma nada del certificado.",
                                "Compruébalo con otra herramienta."))
    status, headers = client.request("GET", f"http://{host}/")
    if status == 200:
        findings.append(finding("http-sin-redirigir", "medio", "Responde por HTTP sin redirigir a HTTPS",
                                "La versión sin cifrar del servicio contesta 200.",
                                "Redirige todo HTTP a HTTPS o ciérralo."))
    return findings


def check_headers(client, parsed, first_path):
    findings = []
    status, headers = client.request("GET", first_path)
    if status is None:
        return [finding("sin-respuesta", "informativo", "El servicio no respondió",
                        "No se pudo hacer la primera petición. No se afirma nada.", "Revisa la dirección declarada.")]
    if parsed.scheme == "https" and "strict-transport-security" not in headers:
        findings.append(finding("sin-hsts", "bajo", "Falta Strict-Transport-Security",
                                "La respuesta no trae HSTS.", "Añade la cabecera con un max-age largo."))
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(finding("sin-nosniff", "bajo", "Falta X-Content-Type-Options: nosniff",
                                "El navegador podría adivinar el tipo de contenido.", "Añade la cabecera."))
    server = headers.get("server", "")
    if server and _has_version(server):
        findings.append(finding("server-version", "bajo", "La cabecera Server muestra una versión",
                                f"Valor: {server}", "Quita el número de versión."))
    if "x-powered-by" in headers:
        findings.append(finding("x-powered-by", "bajo", "La cabecera X-Powered-By revela la tecnología",
                                f"Valor: {headers['x-powered-by']}", "Quita la cabecera."))
    return findings


def check_cors(client, first_path):
    status, headers = client.request("GET", first_path, {"Origin": FOREIGN_ORIGIN})
    if status is None:
        return []
    allow = headers.get("access-control-allow-origin", "")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allow == FOREIGN_ORIGIN and credentials:
        return [finding("cors-refleja-con-credenciales", "alto", "CORS acepta cualquier origen con credenciales",
                        "Devuelve el origen enviado y permite credenciales.",
                        "Usa una lista cerrada de orígenes propios.")]
    if allow == FOREIGN_ORIGIN:
        return [finding("cors-refleja-origen", "medio", "CORS devuelve el origen que recibe",
                        "Un sitio ajeno puede leer las respuestas.", "Usa una lista cerrada de orígenes.")]
    if allow == "*":
        return [finding("cors-comodin", "bajo", "CORS permite cualquier origen (*)",
                        "Aceptable solo si la API es pública y no usa cookies.", "Confirma que esa API es pública.")]
    return []


def check_auth(client, endpoints):
    findings = []
    for endpoint in endpoints:
        if not endpoint.get("requires_auth"):
            continue
        status, _ = client.request("GET", endpoint["path"])
        if status == 200:
            findings.append(finding(
                f"sin-credenciales:{endpoint['path']}", "alto", f"{endpoint['path']} responde 200 sin credenciales",
                "Declaraste que ese endpoint exige autenticación y contestó sin ella.",
                "Exige autenticación en el servidor, no solo en el cliente."))
        elif status in (401, 403):
            continue
        elif status is not None:
            findings.append(finding(
                f"auth-inesperada:{endpoint['path']}", "informativo", f"{endpoint['path']} respondió {status} sin credenciales",
                "No es 401 ni 403. Revisa si es lo esperado.", "Confirma el código de respuesta."))
    return findings


def check_methods(client, first_path):
    status, headers = client.request("OPTIONS", first_path)
    allow = headers.get("allow", "").upper()
    if "TRACE" in allow or "CONNECT" in allow:
        return [finding("metodos-peligrosos", "medio", "El servicio anuncia TRACE o CONNECT",
                        f"Allow: {allow}", "Desactiva esos métodos.")]
    return []


def run(config):
    base = config["base_url"]
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("base_url debe ser http o https")
    endpoints = config.get("endpoints") or [{"path": "/", "requires_auth": False}]
    for endpoint in endpoints:
        if not str(endpoint.get("path", "")).startswith("/"):
            raise ValueError("cada path debe empezar con /")
    client = Client(base, pause=config.get("pause_seconds", PAUSE_SECONDS))
    first = endpoints[0]["path"]
    findings = []
    try:
        findings += check_transport(client, parsed)
        findings += check_headers(client, parsed, first)
        findings += check_cors(client, first)
        findings += check_auth(client, endpoints)
        findings += check_methods(client, first)
    except Budget:
        findings.append(finding("tope", "informativo", "Se llegó al tope de peticiones",
                                f"Máximo {MAX_REQUESTS}. La revisión quedó incompleta.", "Reduce los endpoints."))
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))
    return {
        "limits": LIMITS,
        "base_url": base,
        "requests_made": client.count,
        "summary": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
        "findings": findings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Revisión pasiva de una API propia.")
    parser.add_argument("config", help="Archivo JSON con base_url, owner_declaration y endpoints")
    parser.add_argument(CONFIRM_FLAG, dest="confirmed", action="store_true",
                        help="Confirma que eres responsable del servicio")
    parser.add_argument("--out", help="Archivo JSON de salida")
    args = parser.parse_args(argv)
    if not args.confirmed:
        print(f"No se hace nada sin {CONFIRM_FLAG}. Solo revisa servicios que son tuyos.", file=sys.stderr)
        return 2
    with open(args.config, encoding="utf-8") as handle:
        config = json.load(handle)
    if not str(config.get("owner_declaration", "")).strip():
        print("Falta owner_declaration en el archivo de configuración.", file=sys.stderr)
        return 2
    try:
        report = run(config)
    except (ValueError, KeyError) as error:
        print(f"Configuración inválida: {error}", file=sys.stderr)
        return 2
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
