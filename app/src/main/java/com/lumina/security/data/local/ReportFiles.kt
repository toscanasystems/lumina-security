package com.lumina.security.data.local

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import androidx.core.content.FileProvider
import com.lumina.security.core.report.AppAnalysisReport
import com.lumina.security.core.report.ReportFormat
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.report.ScanReportMarkdown
import com.lumina.security.core.report.ScanReportText
import java.io.ByteArrayOutputStream
import java.io.File

object ReportPdf {
    fun bytes(plainText: String): ByteArray {
        val document = PdfDocument()
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = 10f
        }
        val pageWidth = 595
        val pageHeight = 842
        val margin = 40f
        val lineHeight = 13f
        val maxWidth = pageWidth - margin * 2
        val lines = wrap(plainText, paint, maxWidth)
        var pageNumber = 1
        var page = document.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
        var canvas = page.canvas
        var y = margin + paint.textSize
        for (line in lines) {
            if (y > pageHeight - margin) {
                document.finishPage(page)
                pageNumber += 1
                page = document.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
                canvas = page.canvas
                y = margin + paint.textSize
            }
            canvas.drawText(line, margin, y, paint)
            y += lineHeight
        }
        document.finishPage(page)
        val out = ByteArrayOutputStream()
        document.writeTo(out)
        document.close()
        return out.toByteArray()
    }

    private fun wrap(text: String, paint: Paint, maxWidth: Float): List<String> {
        val lines = ArrayList<String>()
        text.replace("\r\n", "\n").split('\n').forEach { paragraph ->
            if (paragraph.isEmpty()) {
                lines += ""
                return@forEach
            }
            var rest = paragraph
            while (rest.isNotEmpty()) {
                val count = paint.breakText(rest, true, maxWidth, null).coerceAtLeast(1)
                var end = count
                if (end < rest.length && rest[end - 1] != ' ') {
                    val split = rest.lastIndexOf(' ', end - 1)
                    if (split > 0) end = split
                }
                lines += rest.substring(0, end).trimEnd()
                rest = rest.substring(end).trimStart()
            }
        }
        return lines
    }
}

object ReportShare {
    fun share(context: Context, report: ScanReport, format: ReportFormat) {
        val plain = ScanReportText.render(report)
        val (name, mime, bytes) = when (format) {
            ReportFormat.TEXT -> Triple("lumina-informe-${report.dateLabel()}.txt", "text/plain", plain.encodeToByteArray())
            ReportFormat.MARKDOWN -> Triple(
                "lumina-informe-${report.dateLabel()}.md",
                "text/markdown",
                ScanReportMarkdown.render(report).encodeToByteArray(),
            )
            ReportFormat.PDF -> Triple(
                "lumina-informe-${report.dateLabel()}.pdf",
                "application/pdf",
                ReportPdf.bytes(plain),
            )
        }
        val dir = File(context.cacheDir, "reports")
        dir.mkdirs()
        dir.listFiles()?.forEach { file -> file.delete() }
        val target = File(dir, name)
        target.writeBytes(bytes)
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.report", target)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Lúmina — Informe de análisis")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            clipData = ClipData.newUri(context.contentResolver, "informe", uri)
        }
        val chooser = Intent.createChooser(send, "Compartir informe")
        chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(chooser)
    }

    fun shareAppAnalysis(context: Context, fileName: String, mime: String, body: String) {
        require(fileName.startsWith(AppAnalysisReport.FILE_PREFIX))
        require(fileName.endsWith(".html") || fileName.endsWith(".json"))
        require(!fileName.contains('/') && !fileName.contains('\\'))
        val dir = File(context.cacheDir, "reports")
        dir.mkdirs()
        dir.listFiles()?.filter { it.name.startsWith(AppAnalysisReport.FILE_PREFIX) }?.forEach { file -> file.delete() }
        val target = File(dir, fileName)
        target.writeBytes(body.encodeToByteArray())
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.report", target)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Lúmina — Informe de una aplicación")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            clipData = ClipData.newUri(context.contentResolver, "informe de aplicación", uri)
        }
        val chooser = Intent.createChooser(send, "Compartir informe de la aplicación")
        chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(chooser)
    }

    fun shareForensic(context: Context, fileName: String, body: String) {
        require(fileName.startsWith("lumina-forense-") && fileName.endsWith(".json"))
        require(!fileName.contains('/') && !fileName.contains('\\'))
        val dir = File(context.cacheDir, "reports")
        dir.mkdirs()
        dir.listFiles()?.filter { it.name.startsWith("lumina-forense-") }?.forEach { file -> file.delete() }
        val target = File(dir, fileName)
        target.writeBytes(body.encodeToByteArray())
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.report", target)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Lúmina — Informe para análisis forense")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            clipData = ClipData.newUri(context.contentResolver, "informe forense", uri)
        }
        val chooser = Intent.createChooser(send, "Compartir informe forense")
        chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(chooser)
    }
}
