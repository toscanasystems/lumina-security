package com.lumina.security.core.report

/**
 * Parte los nombres de paquete solo después de un punto o un guion.
 * El texto sin esas marcas invisibles es el valor completo.
 */
object ReadableText {
    const val BREAK = "\u200B"

    /** Ancho mínimo de la app, en caracteres de una línea de cuerpo, para 320 dp. */
    const val MIN_COLUMNS = 24

    fun withPackageBreaks(value: String): String {
        val out = StringBuilder(value.length + 8)
        var index = 0
        while (index < value.length) {
            val ch = value[index]
            out.append(ch)
            if ((ch == '.' || ch == '-') && index + 1 < value.length && value[index + 1] != ' ') {
                out.append(BREAK)
            }
            index++
        }
        return out.toString()
    }

    fun plain(value: String): String = value.replace(BREAK, "")

    fun wrap(value: String, columns: Int): List<String> {
        val width = columns.coerceAtLeast(1)
        val lines = mutableListOf<String>()
        val current = StringBuilder()
        var count = 0
        var index = 0
        while (index < value.length) {
            val ch = value[index]
            if (ch == BREAK[0]) {
                if (count >= width && current.isNotEmpty()) {
                    lines.add(current.toString())
                    current.clear()
                    count = 0
                }
                index++
                continue
            }
            val boundary = ch == ' ' || ch == '\n'
            if (boundary && count >= width && current.isNotEmpty()) {
                lines.add(current.toString().trimEnd())
                current.clear()
                count = 0
                if (ch == '\n') {
                    index++
                    continue
                }
            }
            if (ch != '\n') {
                current.append(ch)
                count++
            } else if (current.isNotEmpty()) {
                lines.add(current.toString())
                current.clear()
                count = 0
            }
            index++
        }
        if (current.isNotEmpty()) lines.add(current.toString())
        return lines
    }

    /** Ninguna línea corta una palabra: el corte cae en espacio, punto o guion. */
    fun breaksOnlyAtBoundaries(value: String, columns: Int = MIN_COLUMNS): Boolean {
        val lines = wrap(value, columns)
        if (plain(lines.joinToString("")) != plain(value).replace("\n", "")) return false
        val source = plain(value)
        var cursor = 0
        for (line in lines) {
            val clean = line.trimEnd()
            if (clean.isEmpty()) continue
            val end = cursor + clean.length
            if (end > source.length || source.substring(cursor, end) != clean) return false
            val more = end < source.length
            if (more) {
                val last = clean.last()
                val next = source[end]
                val boundary = last == '.' || last == '-' || last == ' ' || last == ',' || last == ':' ||
                    next == ' ' || next == '.' || next == '-'
                if (!boundary) return false
            }
            cursor = end
            while (cursor < source.length && source[cursor] == ' ') cursor++
        }
        return true
    }

    fun chipFits(label: String, columns: Int = MIN_COLUMNS): Boolean {
        if (label.isBlank() || label.contains('…') || label.contains(BREAK)) return false
        return label.length <= columns && breaksOnlyAtBoundaries(label, columns)
    }
}
