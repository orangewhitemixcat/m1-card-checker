package tw.nfc.m1checker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import tw.nfc.m1checker.domain.AtqaSakIdentifier
import tw.nfc.m1checker.domain.Block0Analyzer
import tw.nfc.m1checker.domain.CardClassifier
import tw.nfc.m1checker.domain.EncryptionClassification
import tw.nfc.m1checker.domain.PublicKeyType
import tw.nfc.m1checker.domain.SectorResult

class M1CardLogicTest {

    @Test
    fun identifyMifareClassic1kFromAndroidAtqaAndSak() {
        // Android NfcA.atqa 回傳 [0x04, 0x00] 對應標準規格 0x0004
        val androidAtqa = byteArrayOf(0x04, 0x00)
        assertEquals("00 04", AtqaSakIdentifier.formatAtqaNxpOrder(androidAtqa))

        val spec = AtqaSakIdentifier.identify(
            androidAtqa = androidAtqa,
            sak = 0x08.toShort(),
            techShortNames = listOf("NfcA", "MifareClassic")
        )
        assertTrue(spec.isLikelyMifareClassic)
        assertEquals("MIFARE Classic 1K (S50)", spec.cardTypeName)
        assertEquals(16, spec.expectedSectorCount)
    }

    @Test
    fun identifyDesfireAndUltralightAsNonM1() {
        val desfire = AtqaSakIdentifier.identify(
            androidAtqa = byteArrayOf(0x44, 0x03),
            sak = 0x20.toShort(),
            techShortNames = listOf("IsoDep", "NfcA")
        )
        assertFalse(desfire.isLikelyMifareClassic)
        assertEquals("MIFARE DESFire", desfire.cardTypeName)

        val ultralight = AtqaSakIdentifier.identify(
            androidAtqa = byteArrayOf(0x44, 0x00),
            sak = 0x00.toShort(),
            techShortNames = listOf("NfcA", "MifareUltralight")
        )
        assertFalse(ultralight.isLikelyMifareClassic)
    }

    @Test
    fun classifyAllDefaultSectorsAsUnencrypted() {
        val sectors = (0 until 16).map { idx ->
            SectorResult(
                sectorIndex = idx,
                blockCount = 4,
                keyAMatched = PublicKeyType.FACTORY_DEFAULT,
                keyBMatched = PublicKeyType.FACTORY_DEFAULT
            )
        }
        assertEquals(
            EncryptionClassification.UNENCRYPTED,
            CardClassifier.classify(totalSectors = 16, sectors = sectors)
        )
    }

    @Test
    fun classifyMixedSectorsAsSemiEncrypted() {
        val sectors = (0 until 16).map { idx ->
            val isDefault = idx < 4
            SectorResult(
                sectorIndex = idx,
                blockCount = 4,
                keyAMatched = if (isDefault) PublicKeyType.FACTORY_DEFAULT else null,
                keyBMatched = if (isDefault) PublicKeyType.FACTORY_DEFAULT else null
            )
        }
        assertEquals(
            EncryptionClassification.SEMI_ENCRYPTED,
            CardClassifier.classify(totalSectors = 16, sectors = sectors)
        )
    }

    @Test
    fun classifySingleSideDefaultKeyAsSemiEncrypted() {
        val sectors = (0 until 16).map { idx ->
            SectorResult(
                sectorIndex = idx,
                blockCount = 4,
                keyAMatched = PublicKeyType.FACTORY_DEFAULT,
                keyBMatched = null
            )
        }
        assertEquals(
            EncryptionClassification.SEMI_ENCRYPTED,
            CardClassifier.classify(totalSectors = 16, sectors = sectors)
        )
    }

    @Test
    fun classifyNoDefaultKeysAsFullEncrypted() {
        val sectors = (0 until 16).map { idx ->
            SectorResult(
                sectorIndex = idx,
                blockCount = 4,
                keyAMatched = null,
                keyBMatched = null
            )
        }
        assertEquals(
            EncryptionClassification.FULL_ENCRYPTED,
            CardClassifier.classify(totalSectors = 16, sectors = sectors)
        )
    }

    @Test
    fun classifyInterruptedScanAsIncomplete() {
        val partialSectors = (0 until 5).map { idx ->
            SectorResult(
                sectorIndex = idx,
                blockCount = 4,
                keyAMatched = PublicKeyType.FACTORY_DEFAULT,
                keyBMatched = PublicKeyType.FACTORY_DEFAULT
            )
        }
        assertEquals(
            EncryptionClassification.INCOMPLETE,
            CardClassifier.classify(
                totalSectors = 16,
                sectors = partialSectors,
                scanInterrupted = true
            )
        )
    }

    @Test
    fun analyze4ByteUidFudanBcdefghiBlock0() {
        // UID: 5B F0 36 8B, BCC: 5B^F0^36^8B = 16, SAK: 08, ATQA(LSB): 04 00, Mfg: bcdefghi
        val block0 = byteArrayOf(
            0x5B, 0xF0.toByte(), 0x36, 0x8B.toByte(),
            0x16, 0x08, 0x04, 0x00,
            0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69
        )
        val info = Block0Analyzer.analyze(
            block0Bytes = block0,
            uidLengthBytes = 4,
            reportedSakHex = "08",
            reportedAtqaHex = "00 04"
        )
        assertNotNull(info)
        info!!
        assertEquals("16", info.bccHex)
        assertEquals(true, info.bccValid)
        assertEquals("08", info.block0SakHex)
        assertEquals("00 04", info.block0AtqaHex)
        assertEquals("bcdefghi", info.manufacturerDataAscii)
        assertTrue(info.chipHintTitle.contains("FM11RF08"))
        assertNull(info.sakAtqaMismatchWarning)
    }

    @Test
    fun analyze4ByteUidInvalidBccAndMismatch() {
        val block0 = byteArrayOf(
            0x01, 0x02, 0x03, 0x04,
            0xFF.toByte(), // 錯誤 BCC（正確應為 04）
            0x18, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val info = Block0Analyzer.analyze(
            block0Bytes = block0,
            uidLengthBytes = 4,
            reportedSakHex = "08",
            reportedAtqaHex = "00 04"
        )
        assertNotNull(info)
        info!!
        assertEquals(false, info.bccValid)
        assertTrue(info.chipHintTitle.contains("BCC 校驗異常"))
        assertNotNull(info.sakAtqaMismatchWarning)
    }

    @Test
    fun analyze7ByteUidNxpEv1() {
        val block0 = byteArrayOf(
            0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x08, 0x44, 0x00,
            0x12, 0x34, 0x56, 0x78, 0x9A.toByte(), 0xBC.toByte()
        )
        val info = Block0Analyzer.analyze(
            block0Bytes = block0,
            uidLengthBytes = 7,
            reportedSakHex = "08",
            reportedAtqaHex = "00 44"
        )
        assertNotNull(info)
        info!!
        assertNull(info.bccHex)
        assertNull(info.bccValid)
        assertEquals("08", info.block0SakHex)
        assertEquals("00 44", info.block0AtqaHex)
        assertTrue(info.chipHintTitle.contains("NXP"))
        assertNull(info.sakAtqaMismatchWarning)
    }

    @Test
    fun analyze4ByteUidAllZeroManufacturerData() {
        val block0 = byteArrayOf(
            0x10, 0x20, 0x30, 0x40,
            0x40, // 10^20^30^40 = 40
            0x08, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val info = Block0Analyzer.analyze(
            block0Bytes = block0,
            uidLengthBytes = 4,
            reportedSakHex = "08",
            reportedAtqaHex = "00 04"
        )
        assertNotNull(info)
        info!!
        assertEquals(true, info.bccValid)
        assertTrue(info.chipHintTitle.contains("全為 00"))
    }

    @Test
    fun analyze4ByteUidNxpWithRfSak08AndBlock0Byte588() {
        // RF 回報 SAK=08、Block 0 Byte 5=88 且廠商區為 C8 27 00 20 00 00 00 25（NXP 4B NUID 典型格式）
        val block0 = byteArrayOf(
            0x12, 0x34, 0x56, 0x78,
            0x08, // 12^34^56^78 = 08
            0x88.toByte(), 0x04, 0x00,
            0xC8.toByte(), 0x27, 0x00, 0x20, 0x00, 0x00, 0x00, 0x25
        )
        val info = Block0Analyzer.analyze(
            block0Bytes = block0,
            uidLengthBytes = 4,
            reportedSakHex = "08",
            reportedAtqaHex = "00 04"
        )
        assertNotNull(info)
        info!!
        assertEquals(true, info.bccValid)
        assertTrue(info.chipHintTitle.contains("NXP"))
        assertFalse(info.chipHintTitle.contains("Infineon"))
        assertNull(info.sakAtqaMismatchWarning)
    }

    @Test
    fun analyze4ByteUidGenuineInfineonRfSak88() {
        val block0 = byteArrayOf(
            0x12, 0x34, 0x56, 0x78,
            0x08, // 12^34^56^78 = 08
            0x88.toByte(), 0x04, 0x00,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88.toByte()
        )
        val info = Block0Analyzer.analyze(
            block0Bytes = block0,
            uidLengthBytes = 4,
            reportedSakHex = "88",
            reportedAtqaHex = "00 04"
        )
        assertNotNull(info)
        info!!
        assertTrue(info.chipHintTitle.contains("Infineon"))
        assertNull(info.sakAtqaMismatchWarning)
    }
}
