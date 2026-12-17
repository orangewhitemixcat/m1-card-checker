package tw.nfc.m1checker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import tw.nfc.m1checker.domain.AtqaSakIdentifier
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
}
