package com.lumina.security.data.local

import com.lumina.security.core.history.HistoryPolicy
import com.lumina.security.core.history.ScanHistoryCodec
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.history.StoredFinding
import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.report.ScanReportText
import com.lumina.security.core.rules.AccessibilityServicesRule
import com.lumina.security.core.rules.DeviceAdminsRule
import com.lumina.security.core.rules.NotificationListenersRule
import com.lumina.security.core.rules.testSnapshot
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.domain.HistoryAccessException
import com.lumina.security.domain.HistoryFailure
import com.lumina.security.domain.archiveLine
import com.lumina.security.domain.confirmText
import com.lumina.security.domain.summary
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.file.Files
import javax.crypto.KeyGenerator

class FileScanHistoryStoreTest {
    @Test
    fun historySurvivesASimulatedRestart() {
        val directory = Files.createTempDirectory("lumina-history")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val marker = "hallazgo.persistencia.unico.que-no-debe-verse-en-claro"
        val first = sample(marker, epoch = 1_700_000_000_000)
        val second = sample("android.version", epoch = 1_700_000_100_000)
        try {
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(first)
            val reopened = FileScanHistoryStore(file, AesGcmHistoryCipher(key))
            assertEquals(listOf(first), reopened.loadAll())
            reopened.save(second)
            val afterSecondRestart = FileScanHistoryStore(file, AesGcmHistoryCipher(key))
            assertEquals(listOf(first, second), afterSecondRestart.loadAll())
            val raw = String(file.readBytes(), Charsets.ISO_8859_1)
            assertFalse(raw.contains(marker))
            assertFalse(raw.contains("0.2.0"))
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun storedRecordOmitsDeviceEvidence() {
        val finding = Finding(
            id = "crypto.user_certificates",
            title = "Certificados de usuario",
            severity = Severity.LOW,
            confidence = Confidence.HIGH,
            exposure = Exposure.HIGH,
            evidence = "CN=NO-DEBE-APARECER",
            explanation = "texto del teléfono",
            remediation = "quitar",
            limitations = "no confirma intercepción",
        )
        val score = RiskScoreCalculator.calculate(listOf(finding))
        val record = ScanRecord.from(
            findings = listOf(finding),
            score = score,
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.2.0",
        )
        val plain = ScanHistoryCodec.encode(listOf(record)).decodeToString()
        assertFalse(plain.contains("NO-DEBE-APARECER"))
        assertFalse(plain.contains("texto del teléfono"))
        assertTrue(plain.contains(finding.id))
        assertTrue(plain.contains(Severity.LOW.name))
        assertTrue(plain.contains(score.score.toString()))
        assertTrue(plain.contains(score.theoreticalMaximum.toString()))
        assertEquals(score.pointsFor(finding.id), record.findings.single().points)
    }

    @Test
    fun historyFileBytesDoNotContainPackageNames() {
        val listener = NotificationListenersRule.evaluate(
            testSnapshot(notificationListeners = listOf("com.ejemplo.oyente", "com.otro.oyente")),
        )
        val admin = DeviceAdminsRule.evaluate(
            testSnapshot(deviceAdmins = listOf(DeviceAdminSight("com.ejemplo.admin", systemApp = false))),
        )
        val accessibility = AccessibilityServicesRule.evaluate(
            testSnapshot(
                accessibilityEnabled = true,
                accessibilityServices = listOf("com.ejemplo/.Servicio"),
            ),
        )
        val findings = listOf(listener, admin, accessibility)
        val record = ScanRecord.from(
            findings = findings,
            score = RiskScoreCalculator.calculate(findings),
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.2.0",
        )
        val plain = ScanHistoryCodec.encode(listOf(record)).decodeToString()
        assertFalse(plain.contains("com.ejemplo.oyente"))
        assertFalse(plain.contains("com.otro.oyente"))
        assertFalse(plain.contains("com.ejemplo.admin"))
        assertFalse(plain.contains("com.ejemplo"))
        assertTrue(plain.contains("2 oyentes"))
        assertTrue(plain.contains("1 administrador no de sistema"))
        val directory = Files.createTempDirectory("lumina-history-packages")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(record)
            val raw = String(file.readBytes(), Charsets.ISO_8859_1)
            assertFalse(raw.contains("com.ejemplo.oyente"))
            assertFalse(raw.contains("com.otro.oyente"))
            assertFalse(raw.contains("com.ejemplo.admin"))
            assertFalse(raw.contains("com.ejemplo"))
            val text = ScanReportText.render(
                ScanReport.fromHistory(FileScanHistoryStore(file, AesGcmHistoryCipher(key)).loadAll().single()),
            )
            assertTrue(text.contains("2 oyentes"))
            assertTrue(text.contains("1 administrador no de sistema"))
            assertFalse(text.contains("com.ejemplo"))
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun failedDecryptDoesNotOverwriteTheFile() {
        val directory = Files.createTempDirectory("lumina-history-locked")
        val file = directory.resolve("scan-history.bin").toFile()
        val originalKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val otherKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            FileScanHistoryStore(file, AesGcmHistoryCipher(originalKey)).save(sample("android.version", 10))
            val before = file.readBytes()
            val locked = FileScanHistoryStore(file, AesGcmHistoryCipher(otherKey))
            try {
                locked.loadAll()
                fail("el descifrado tenía que fallar")
            } catch (_: HistoryAccessException) {
            }
            try {
                locked.save(sample("device.secure_lock", 20))
                fail("un guardado con clave distinta no debe reescribir")
            } catch (_: HistoryAccessException) {
            }
            assertTrue(file.exists())
            assertArrayEquals(before, file.readBytes())
            assertTrue(file.parentFile?.list()?.none { it.endsWith(".tmp") } == true)
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun startingANewHistoryKeepsTheUnreadableFile() {
        val directory = Files.createTempDirectory("lumina-history-archive")
        val file = directory.resolve("scan-history.bin").toFile()
        val originalKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val otherKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            FileScanHistoryStore(file, AesGcmHistoryCipher(originalKey)).save(sample("android.version", 10))
            val before = file.readBytes()
            val locked = FileScanHistoryStore(file, AesGcmHistoryCipher(otherKey))
            val archivedName = locked.archiveUnreadable(1_700_000_222_000)
            val archived = directory.resolve(archivedName).toFile()
            assertTrue(archived.exists())
            assertFalse(file.exists())
            assertArrayEquals(before, archived.readBytes())
            val fresh = sample("device.secure_lock", 30)
            locked.save(fresh)
            assertEquals(listOf(fresh), locked.loadAll())
            assertArrayEquals(before, archived.readBytes())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun retentionDropsTheOldestAndKeepsTheNewest() {
        assertEquals(30, HistoryPolicy.MAX_RECORDS)
        val directory = Files.createTempDirectory("lumina-history-cap")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            val store = FileScanHistoryStore(file, AesGcmHistoryCipher(key), maxRecords = 3)
            store.save(sample("nuevo-50", 50))
            store.save(sample("viejo-10", 10))
            store.save(sample("medio-40", 40))
            store.save(sample("medio-30", 30))
            val ids = store.loadAll().map { it.findings.single().id }
            assertEquals(listOf("medio-30", "medio-40", "nuevo-50"), ids)
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun missingKeyDoesNotCreateTheFile() {
        val directory = Files.createTempDirectory("lumina-history-key")
        val file = directory.resolve("scan-history.bin").toFile()
        try {
            val store = FileScanHistoryStore(file, UnavailableHistoryCipher())
            try {
                store.save(sample("android.version", 10))
                fail("sin clave no se guarda")
            } catch (error: HistoryAccessException) {
                assertEquals(HistoryFailure.KEY_UNAVAILABLE, error.failure)
            }
            assertFalse(file.exists())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun encryptFailureLeavesTheFileUntouched() {
        val directory = Files.createTempDirectory("lumina-history-encrypt")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(sample("android.version", 10))
            val before = file.readBytes()
            val broken = FileScanHistoryStore(file, BrokenCipher())
            try {
                broken.save(sample("device.secure_lock", 20))
                fail("el cifrado roto no debe guardar")
            } catch (error: HistoryAccessException) {
                assertEquals(HistoryFailure.ENCRYPT, error.failure)
            }
            assertArrayEquals(before, file.readBytes())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun writeFailureDoesNotPretendTheRecordWasStored() {
        val directory = Files.createTempDirectory("lumina-history-write")
        val blocked = directory.resolve("not-a-directory").toFile()
        blocked.writeText("ocupado")
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            val store = FileScanHistoryStore(directory.resolve("not-a-directory/scan-history.bin").toFile(), AesGcmHistoryCipher(key))
            try {
                store.save(sample("android.version", 10))
                fail("no había carpeta donde escribir")
            } catch (error: HistoryAccessException) {
                assertEquals(HistoryFailure.WRITE, error.failure)
            }
            assertEquals("ocupado", blocked.readText())
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun serializeFailureDoesNotCreateTheFile() {
        val directory = Files.createTempDirectory("lumina-history-serialize")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            val store = FileScanHistoryStore(file, AesGcmHistoryCipher(key))
            try {
                store.save(sample("android.version", 10).copy(appVersion = "0.2\t0"))
                fail("una versión con tab no se serializa")
            } catch (error: HistoryAccessException) {
                assertEquals(HistoryFailure.SERIALIZE, error.failure)
            }
            assertFalse(file.exists())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun newFileStartsWithTheFormatVersion() {
        val directory = Files.createTempDirectory("lumina-history-version")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val record = sample("android.version", 10)
        try {
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(record)
            val bytes = file.readBytes()
            assertEquals(HistoryFileFormat.CURRENT.toLong(), bytes[0].toLong())
            val plain = AesGcmHistoryCipher(key).decrypt(bytes.copyOfRange(1, bytes.size))
            assertEquals(listOf(record), ScanHistoryCodec.decode(plain))
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun unversionedFileStillLoadsAndTheNextSaveAddsTheVersion() {
        val directory = Files.createTempDirectory("lumina-history-legacy")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val cipher = AesGcmHistoryCipher(key)
        val previous = sample("android.version", 10)
        val next = sample("device.secure_lock", 20)
        try {
            file.writeBytes(cipher.encrypt(ScanHistoryCodec.encode(listOf(previous))))
            val store = FileScanHistoryStore(file, cipher)
            assertEquals(listOf(previous), store.loadAll())
            store.save(next)
            assertEquals(HistoryFileFormat.CURRENT.toLong(), file.readBytes()[0].toLong())
            assertEquals(listOf(previous, next), store.loadAll())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun legacyFileWhoseFirstByteMatchesTheVersionStillLoads() {
        val directory = Files.createTempDirectory("lumina-history-collision")
        val file = directory.resolve("scan-history.bin").toFile()
        val record = sample("android.version", 10)
        val plain = ScanHistoryCodec.encode(listOf(record))
        val legacy = byteArrayOf(HistoryFileFormat.CURRENT) + plain
        val cipher = object : HistoryCipher {
            override fun encrypt(plain: ByteArray): ByteArray = plain

            override fun decrypt(payload: ByteArray): ByteArray {
                if (payload.contentEquals(legacy)) return plain
                throw IllegalArgumentException("recorte de versión")
            }
        }
        try {
            file.writeBytes(legacy)
            assertEquals(listOf(record), FileScanHistoryStore(file, cipher).loadAll())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun unknownFormatVersionIsNotRewritten() {
        val directory = Files.createTempDirectory("lumina-history-future")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val cipher = AesGcmHistoryCipher(key)
        val record = sample("android.version", 10)
        try {
            file.writeBytes(byteArrayOf(2) + cipher.encrypt(ScanHistoryCodec.encode(listOf(record))))
            val before = file.readBytes()
            val store = FileScanHistoryStore(file, cipher)
            try {
                store.loadAll()
                fail("un byte de versión desconocido no se lee como el sobre actual")
            } catch (error: HistoryAccessException) {
                assertEquals(HistoryFailure.ENCRYPT, error.failure)
            }
            try {
                store.save(sample("device.secure_lock", 20))
                fail("un formato desconocido no se reescribe")
            } catch (error: HistoryAccessException) {
                assertEquals(HistoryFailure.ENCRYPT, error.failure)
            }
            assertArrayEquals(before, file.readBytes())
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun eraseRemovesTheActiveFileAndTheArchives() {
        val directory = Files.createTempDirectory("lumina-history-erase")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val neighbor = directory.resolve("profileInstalled").toFile()
        try {
            neighbor.writeText("sigue")
            val store = FileScanHistoryStore(file, AesGcmHistoryCipher(key))
            store.save(sample("android.version", 10))
            store.save(sample("device.secure_lock", 20))
            val archived = directory.resolve("scan-history.bin.unread-9").toFile()
            archived.writeBytes(file.readBytes())
            val stock = store.historyStock()
            assertTrue(stock.offersErase)
            assertEquals(2, stock.analysisCount)
            assertEquals(archived.length(), stock.archivedBytes)
            assertTrue(stock.archiveLine().contains("Archivados: 1"))
            assertTrue(stock.confirmText().contains("2 análisis"))
            val result = store.eraseHistory()
            assertTrue(result.fullyDeleted)
            assertEquals(listOf("scan-history.bin", "scan-history.bin.unread-9"), result.deletedNames)
            assertFalse(file.exists())
            assertFalse(archived.exists())
            assertEquals("sigue", neighbor.readText())
            assertFalse(store.historyStock().offersErase)
            assertEquals("Se borraron 2 archivos.", result.summary())
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun eraseWithNothingStoredDoesNotFailAndOffersNothing() {
        val directory = Files.createTempDirectory("lumina-history-erase-empty")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            val store = FileScanHistoryStore(file, AesGcmHistoryCipher(key))
            val stock = store.historyStock()
            assertFalse(stock.offersErase)
            assertEquals("No hay historial guardado.", stock.confirmText())
            val result = store.eraseHistory()
            assertTrue(result.failedNames.isEmpty())
            assertTrue(result.deletedNames.isEmpty())
            assertFalse(result.fullyDeleted)
            assertEquals("No había historial que borrar.", result.summary())
            assertFalse(file.exists())
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun eraseFailureNamesTheFileAndIsNotSuccess() {
        val directory = Files.createTempDirectory("lumina-history-erase-fail")
        val file = directory.resolve("scan-history.bin").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val blocked = directory.resolve("scan-history.bin.unread-9").toFile()
        try {
            val store = FileScanHistoryStore(file, AesGcmHistoryCipher(key))
            store.save(sample("android.version", 10))
            blocked.mkdirs()
            directory.resolve("scan-history.bin.unread-9/ocupado").toFile().writeText("x")
            val result = store.eraseHistory()
            assertFalse(result.fullyDeleted)
            assertEquals(listOf("scan-history.bin"), result.deletedNames)
            assertEquals(listOf("scan-history.bin.unread-9"), result.failedNames)
            assertFalse(file.exists())
            assertTrue(blocked.exists())
            val note = result.summary()
            assertTrue(note.contains("Se borró 1 archivo."))
            assertTrue(note.contains("No se pudo borrar: scan-history.bin.unread-9."))
        } finally {
            directory.toFile().deleteRecursively()
        }
    }
}

private class BrokenCipher : HistoryCipher {
    override fun encrypt(plain: ByteArray): ByteArray = throw IllegalStateException("cifrado rechazado")

    override fun decrypt(payload: ByteArray): ByteArray = throw IllegalStateException("cifrado rechazado")
}

private fun sample(id: String, epoch: Long) = ScanRecord(
    recordedAtEpochMillis = epoch,
    appVersion = "0.2.0",
    visibleScore = 34,
    internalSum = 154,
    theoreticalMaximum = 452,
    findings = listOf(
        StoredFinding(
            id = id,
            severity = Severity.MEDIUM,
            confidence = Confidence.HIGH,
            exposure = Exposure.MEDIUM,
            points = 44,
        ),
    ),
)
