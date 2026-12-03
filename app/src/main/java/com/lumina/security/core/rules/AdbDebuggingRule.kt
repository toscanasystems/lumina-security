package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

/**
 * Exposición media. Origen: ADB_ENABLED y, si existe, la clave adb_wifi_enabled.
 * El alcance es un canal de depuración hacia un equipo ya autorizado, no la red entera.
 * La combinación con el interruptor de desarrollador la evalúa otra regla.
 */
object AdbDebuggingRule : SecurityRule {
    override val id = CheckId.ADB_DEBUGGING
    override val worstSeverity = Severity.MEDIUM
    override val maxExposure = Exposure.MEDIUM

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val usb = snapshot.adbEnabled
        val wifi = snapshot.adbWifiEnabled
        val evidence = "Depuración USB (ADB_ENABLED): ${flag(usb)}. " +
            "Depuración inalámbrica (ADB_WIFI_ENABLED): ${flag(wifi)}."
        val anyOn = usb == true || wifi == true
        val bothOff = usb == false && wifi == false
        val usbOffWifiUnread = usb == false && wifi == null
        return when {
            anyOn -> Finding(
                id = id,
                title = "Depuración ADB",
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = evidence,
                explanation = "Este resultado mira los canales de depuración, USB y la inalámbrica, no el interruptor de desarrollador. Un canal activo deja entrar a un equipo ya autorizado. No implica que alguien lo haya hecho.",
                remediation = "Desactiva la depuración USB y la depuración inalámbrica si no las estás usando, y revoca las autorizaciones ADB.",
                limitations = adbLimitations,
            )
            bothOff -> Finding(
                id = id,
                title = "Depuración ADB",
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = evidence,
                explanation = "Este resultado mira los canales de depuración. USB e inalámbrica figuran desactivadas. No evalúa el interruptor de opciones de desarrollador.",
                remediation = "Déjalas desactivadas cuando no estés depurando.",
                limitations = adbLimitations,
            )
            usbOffWifiUnread -> Finding(
                id = id,
                title = "Depuración ADB",
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = evidence,
                explanation = "Este resultado mira los canales de depuración. La USB figura desactivada. La inalámbrica no se pudo leer, así que no se afirma que esté apagada.",
                remediation = "Si usas Android 11 o posterior, confirma también que la depuración inalámbrica esté apagada.",
                limitations = "Esta revisión no afirma que la depuración inalámbrica esté apagada. $adbLimitations",
            )
            else -> Finding(
                id = id,
                title = "Depuración ADB",
                severity = Severity.MEDIUM,
                confidence = Confidence.LOW,
                exposure = maxExposure,
                evidence = evidence,
                explanation = "Este resultado mira los canales de depuración y no pudo leerlos. No asume que estén apagados. La combinación con el interruptor de desarrollador es otra comprobación.",
                remediation = "Revisa la depuración USB y la depuración inalámbrica en Opciones de desarrollador.",
                limitations = adbLimitations,
            )
        }
    }
}

private fun flag(value: Boolean?): String = when (value) {
    true -> "activada"
    false -> "desactivada"
    null -> "no leída"
}

private const val adbLimitations =
    "No se consultan las claves RSA autorizadas ni se observa si hay un cable conectado. En Android anterior a 11 la depuración inalámbrica no existe y figura como no leída. Esto no detecta acceso remoto fuera de estos ajustes."
