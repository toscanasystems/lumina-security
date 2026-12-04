package com.lumina.security.core.appscan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Armado a mano de un DEX mínimo: cabecera, string_ids, type_ids, class_defs y datos. */
object SyntheticDex {
    fun build(classes: List<String>): ByteArray {
        val count = classes.size
        val stringIdsOff = 0x70
        val typeIdsOff = stringIdsOff + 4 * count
        val classDefsOff = typeIdsOff + 4 * count
        val dataOff = classDefsOff + 32 * count
        val data = ByteArrayOutputStream()
        val offsets = IntArray(count)
        classes.forEachIndexed { index, name ->
            offsets[index] = dataOff + data.size()
            val descriptor = "L${name.replace('.', '/')};"
            val bytes = descriptor.toByteArray(Charsets.UTF_8)
            data.write(descriptor.length)
            data.write(bytes)
            data.write(0)
        }
        val total = dataOff + data.size()
        val buffer = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), 10, '0'.code.toByte(), '3'.code.toByte(), '5'.code.toByte(), 0))
        buffer.putInt(0x38, count)
        buffer.putInt(0x3C, stringIdsOff)
        buffer.putInt(0x40, count)
        buffer.putInt(0x44, typeIdsOff)
        buffer.putInt(0x60, count)
        buffer.putInt(0x64, classDefsOff)
        for (index in 0 until count) {
            buffer.putInt(stringIdsOff + 4 * index, offsets[index])
            buffer.putInt(typeIdsOff + 4 * index, index)
            buffer.putInt(classDefsOff + 32 * index, index)
        }
        buffer.position(dataOff)
        buffer.put(data.toByteArray())
        return buffer.array()
    }
}

class DexClassReaderTest {
    @Test
    fun readsTheDefinedClassNames() {
        val dex = SyntheticDex.build(listOf("com.ejemplo.app.Main", "com.adjust.sdk.Adjust\$1", "Cañón"))
        assertEquals(
            listOf("com.ejemplo.app.Main", "com.adjust.sdk.Adjust\$1", "Cañón"),
            DexClassReader.classNames(dex),
        )
    }

    @Test
    fun aBrokenOrForeignFileGivesNoClassesAndNoCrash() {
        assertTrue(DexClassReader.classNames(ByteArray(0)).isEmpty())
        assertTrue(DexClassReader.classNames(ByteArray(0x200) { 7 }).isEmpty())
        val dex = SyntheticDex.build(listOf("com.ejemplo.app.Main", "com.ejemplo.app.Otra"))
        assertTrue(DexClassReader.classNames(dex.copyOf(0x80)).isEmpty())
        val corrupt = dex.copyOf()
        ByteBuffer.wrap(corrupt).order(ByteOrder.LITTLE_ENDIAN).putInt(0x64, Int.MAX_VALUE)
        assertTrue(DexClassReader.classNames(corrupt).isEmpty())
    }

    @Test
    fun anIndexOutsideTheTablesIsSkipped() {
        val dex = SyntheticDex.build(listOf("com.ejemplo.app.Main", "com.ejemplo.app.Otra"))
        val classDefsOff = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN).getInt(0x64)
        ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN).putInt(classDefsOff, 99)
        assertEquals(listOf("com.ejemplo.app.Otra"), DexClassReader.classNames(dex))
    }

    @Test
    fun theApkScannerReadsEveryClassesDexAndNothingElse() {
        val apk = Files.createTempFile("lumina-test", ".apk").toFile()
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(SyntheticDex.build(listOf("com.ejemplo.app.Main")))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes2.dex"))
                zip.write(SyntheticDex.build(listOf("com.adjust.sdk.Adjust")))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/classes3.dex"))
                zip.write(SyntheticDex.build(listOf("com.escondida.sdk.Clase")))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(byteArrayOf(1, 2, 3))
                zip.closeEntry()
            }
            val scan = ApkDexScanner.scan(apk)
            assertEquals(2, scan.dexFiles)
            assertEquals(listOf("com.ejemplo.app.Main", "com.adjust.sdk.Adjust"), scan.classNames)
        } finally {
            apk.delete()
        }
    }
}
