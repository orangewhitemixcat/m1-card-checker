package tw.nfc.m1checker.nfc

import android.nfc.Tag
import android.nfc.TagLostException
import android.nfc.tech.MifareClassic
import android.nfc.tech.NfcA
import tw.nfc.m1checker.domain.AtqaSakIdentifier
import tw.nfc.m1checker.domain.Block0Analyzer
import tw.nfc.m1checker.domain.Block0Info
import tw.nfc.m1checker.domain.CardClassifier
import tw.nfc.m1checker.domain.EncryptionClassification
import tw.nfc.m1checker.domain.PublicKeyType
import tw.nfc.m1checker.domain.ScanResult
import tw.nfc.m1checker.domain.SectorResult
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Android NFC 卡片唯讀掃描器。
 *
 * 僅使用 Android SDK 內建的公開標準出廠金鑰常數逐一檢測各磁區狀態，
 * 以判定卡片屬於「無加密」、「半加密」或「全加密」，不執行任何寫入或破解行為。
 */
object M1CardScanner {

    fun scanTag(
        tag: Tag,
        includeStandardPublicKeys: Boolean,
        onProgress: (scannedSectors: Int, totalSectors: Int) -> Unit
    ): ScanResult {
        val nowMillis = System.currentTimeMillis()
        val timeText = SimpleDateFormat("HH:mm:ss", Locale.TAIWAN).format(Date(nowMillis))
        val uidBytes = tag.id ?: ByteArray(0)
        val uidHex = AtqaSakIdentifier.formatBytesHex(uidBytes)
        val techShortNames = tag.techList.map { it.substringAfterLast('.') }

        // NfcA 的 ATQA 與 SAK 由系統於感應階段即已快取，不需先行 connect()
        val nfcA = NfcA.get(tag)
        val rawAtqa = nfcA?.atqa
        val rawSak = nfcA?.sak
        val atqaHex = AtqaSakIdentifier.formatAtqaNxpOrder(rawAtqa)
        val sakHex = AtqaSakIdentifier.formatSakHex(rawSak)

        val mifare = MifareClassic.get(tag)

        // 若裝置無法提供 MifareClassic 介面，區分「手機不支援 M1」與「非 M1 卡片」
        if (mifare == null) {
            val spec = AtqaSakIdentifier.identify(
                androidAtqa = rawAtqa,
                sak = rawSak,
                techShortNames = techShortNames
            )
            val classification = if (spec.isLikelyMifareClassic) {
                EncryptionClassification.UNSUPPORTED_DEVICE
            } else {
                EncryptionClassification.NOT_MIFARE_CLASSIC
            }
            return ScanResult(
                id = nowMillis,
                scannedAtText = timeText,
                uidHex = uidHex,
                uidLengthBytes = uidBytes.size,
                atqaHex = atqaHex,
                sakHex = sakHex,
                techList = techShortNames,
                cardSpec = spec,
                classification = classification,
                totalSectors = spec.expectedSectorCount ?: 0,
                sectors = emptyList(),
                includedStandardPublicKeys = includeStandardPublicKeys
            )
        }

        val sectorCount = mifare.sectorCount
        val cardSpec = AtqaSakIdentifier.identify(
            androidAtqa = rawAtqa,
            sak = rawSak,
            techShortNames = techShortNames,
            mifareType = mifare.type,
            mifareSizeBytes = mifare.size,
            mifareSectorCount = sectorCount
        )

        val keysToTest = if (includeStandardPublicKeys) {
            listOf(
                PublicKeyType.FACTORY_DEFAULT,
                PublicKeyType.MAD,
                PublicKeyType.NFC_FORUM
            )
        } else {
            listOf(PublicKeyType.FACTORY_DEFAULT)
        }

        val sectorResults = mutableListOf<SectorResult>()
        var block0Info: Block0Info? = null
        var interrupted = false
        var errorMessage: String? = null

        try {
            mifare.connect()
            runCatching { mifare.timeout = 500 }

            for (sectorIndex in 0 until sectorCount) {
                val keyAMatched = findMatchingPublicKey(
                    mifare = mifare,
                    sectorIndex = sectorIndex,
                    keys = keysToTest,
                    isKeyA = true
                )
                val keyBMatched = findMatchingPublicKey(
                    mifare = mifare,
                    sectorIndex = sectorIndex,
                    keys = keysToTest,
                    isKeyA = false
                )

                // 當 Sector 0 具備預設／公開金鑰時，唯讀讀取 Block 0 出廠廠商區塊
                if (sectorIndex == 0 && (keyAMatched != null || keyBMatched != null)) {
                    val block0Bytes = readBlock0Safely(
                        mifare = mifare,
                        keyAMatched = keyAMatched,
                        keyBMatched = keyBMatched
                    )
                    if (block0Bytes != null) {
                        block0Info = Block0Analyzer.analyze(
                            block0Bytes = block0Bytes,
                            uidLengthBytes = uidBytes.size,
                            reportedSakHex = sakHex,
                            reportedAtqaHex = atqaHex
                        )
                    }
                }

                sectorResults += SectorResult(
                    sectorIndex = sectorIndex,
                    blockCount = mifare.getBlockCountInSector(sectorIndex),
                    keyAMatched = keyAMatched,
                    keyBMatched = keyBMatched
                )
                onProgress(sectorIndex + 1, sectorCount)
            }
        } catch (e: TagLostException) {
            interrupted = true
            errorMessage = "卡片於檢測中途離開感應區（已完成 ${sectorResults.size}/$sectorCount 個磁區），請將卡片貼緊背面 1～2 秒後重試。"
        } catch (e: IOException) {
            interrupted = true
            errorMessage = "NFC 讀取連線中斷（${e.message ?: "IO 錯誤"}），請保持卡片穩定貼合後重試。"
        } catch (e: SecurityException) {
            interrupted = true
            errorMessage = "卡片感應已失效，請移開後重新貼近手機。"
        } finally {
            runCatching { mifare.close() }
        }

        val classification = CardClassifier.classify(
            totalSectors = sectorCount,
            sectors = sectorResults,
            scanInterrupted = interrupted
        )

        return ScanResult(
            id = nowMillis,
            scannedAtText = timeText,
            uidHex = uidHex,
            uidLengthBytes = uidBytes.size,
            atqaHex = atqaHex,
            sakHex = sakHex,
            techList = techShortNames,
            cardSpec = cardSpec,
            classification = classification,
            totalSectors = sectorCount,
            sectors = sectorResults,
            includedStandardPublicKeys = includeStandardPublicKeys,
            block0Info = block0Info,
            errorMessage = errorMessage
        )
    }

    private fun readBlock0Safely(
        mifare: MifareClassic,
        keyAMatched: PublicKeyType?,
        keyBMatched: PublicKeyType?
    ): ByteArray? {
        // 剛結束 Key B 驗證：若 Key B 成功可直接嘗試讀 Block 0；否則改以 Key A 重新驗證後讀取
        if (keyBMatched != null) {
            val bytes = runCatching { mifare.readBlock(0) }.getOrNull()
            if (bytes != null && bytes.size == 16) return bytes
        }

        if (keyAMatched != null) {
            val bytes = runCatching {
                if (tryAuthenticate(mifare, 0, keyAMatched.bytes, isKeyA = true)) {
                    mifare.readBlock(0)
                } else {
                    null
                }
            }.getOrNull()
            if (bytes != null && bytes.size == 16) return bytes
        }

        // 若讀取失敗（例如特殊存取權限位），確保後續磁區掃描連線正常
        if (!mifare.isConnected) {
            runCatching { mifare.connect() }
        }
        return null
    }

    private fun findMatchingPublicKey(
        mifare: MifareClassic,
        sectorIndex: Int,
        keys: List<PublicKeyType>,
        isKeyA: Boolean
    ): PublicKeyType? {
        for (keyType in keys) {
            val authenticated = tryAuthenticate(
                mifare = mifare,
                sectorIndex = sectorIndex,
                keyBytes = keyType.bytes,
                isKeyA = isKeyA
            )
            if (authenticated) {
                return keyType
            }
        }
        return null
    }

    private fun tryAuthenticate(
        mifare: MifareClassic,
        sectorIndex: Int,
        keyBytes: ByteArray,
        isKeyA: Boolean
    ): Boolean {
        return try {
            if (isKeyA) {
                mifare.authenticateSectorWithKeyA(sectorIndex, keyBytes)
            } else {
                mifare.authenticateSectorWithKeyB(sectorIndex, keyBytes)
            }
        } catch (e: TagLostException) {
            // 部分 Android NFC 晶片在驗證失敗後需重建連線；若卡片仍在感應區可無縫恢復
            runCatching { mifare.close() }
            mifare.connect()
            if (isKeyA) {
                mifare.authenticateSectorWithKeyA(sectorIndex, keyBytes)
            } else {
                mifare.authenticateSectorWithKeyB(sectorIndex, keyBytes)
            }
        }
    }
}
