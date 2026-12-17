package tw.nfc.m1checker.nfc

import android.nfc.Tag
import android.nfc.TagLostException
import android.nfc.tech.MifareClassic
import android.nfc.tech.NfcA
import tw.nfc.m1checker.domain.AtqaSakIdentifier
import tw.nfc.m1checker.domain.FormatOverallStatus
import tw.nfc.m1checker.domain.FormatReport
import tw.nfc.m1checker.domain.FormatResultClassifier
import tw.nfc.m1checker.domain.KeyWritePermission
import tw.nfc.m1checker.domain.M1AccessBits
import tw.nfc.m1checker.domain.PublicKeyType
import tw.nfc.m1checker.domain.SectorFormatResult
import tw.nfc.m1checker.domain.SectorFormatStatus
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * MIFARE Classic（M1）卡片格式化工具：將所有具備已知／公開金鑰且具寫入權限的磁區
 * 還原為出廠預設空卡狀態（資料塊全 00、Key A/B 皆為 FF FF FF FF FF FF、控制位 FF 07 80 69）。
 *
 * 安全原則：
 * 1. 絕不寫入 Sector 0 Block 0（UID 廠商區塊）。
 * 2. 寫入任何磁區前先讀取並驗證 Sector Trailer 存取控制位，避免盲寫或損毀控制位。
 * 3. 尾塊固定寫入經驗證的 NXP 出廠傳輸設定常數（FF 07 80 69），絕不動態拼湊未校驗之控制位。
 * 4. 支援目標 UID 鎖定，避免誤刷到其他重要卡片。
 */
object M1CardFormatter {

    private data class CandidateKey(
        val label: String,
        val bytes: ByteArray,
        val isFactoryDefault: Boolean
    )

    fun formatTag(
        tag: Tag,
        expectedUidHex: String? = null,
        customKeyBytes: ByteArray? = null,
        onProgress: (processedSectors: Int, totalSectors: Int) -> Unit
    ): FormatReport {
        val nowMillis = System.currentTimeMillis()
        val timeText = SimpleDateFormat("HH:mm:ss", Locale.TAIWAN).format(Date(nowMillis))
        val uidBytes = tag.id ?: ByteArray(0)
        val uidHex = AtqaSakIdentifier.formatBytesHex(uidBytes)
        val techShortNames = tag.techList.map { it.substringAfterLast('.') }

        val nfcA = NfcA.get(tag)
        val rawAtqa = nfcA?.atqa
        val rawSak = nfcA?.sak
        val mifare = MifareClassic.get(tag)

        val cardSpec = if (mifare != null) {
            AtqaSakIdentifier.identify(
                androidAtqa = rawAtqa,
                sak = rawSak,
                techShortNames = techShortNames,
                mifareType = mifare.type,
                mifareSizeBytes = mifare.size,
                mifareSectorCount = mifare.sectorCount
            )
        } else {
            AtqaSakIdentifier.identify(
                androidAtqa = rawAtqa,
                sak = rawSak,
                techShortNames = techShortNames
            )
        }

        // 防呆檢查：若使用者鎖定特定 UID，先核對卡號再決定是否連線寫入
        if (!expectedUidHex.isNullOrBlank() && !uidHex.equals(expectedUidHex, ignoreCase = true)) {
            return FormatReport(
                formattedAtText = timeText,
                uidHex = uidHex,
                cardTypeName = cardSpec.cardTypeName,
                overallStatus = FormatOverallStatus.UID_MISMATCH,
                totalSectors = mifare?.sectorCount ?: 0,
                sectorResults = emptyList(),
                summaryMessage = "感應到不同卡片（UID：$uidHex，鎖定目標：$expectedUidHex），已立即中止寫入以保護卡片。",
                usedCustomKey = customKeyBytes != null
            )
        }

        if (mifare == null) {
            val msg = if (cardSpec.isLikelyMifareClassic) {
                "此手機的 NFC 硬體不支援 MIFARE Classic 讀寫，無法格式化此卡片。"
            } else {
                "偵測到「${cardSpec.cardTypeName}」，並非 MIFARE Classic（M1）卡片，無法執行 M1 出廠格式化。"
            }
            return FormatReport(
                formattedAtText = timeText,
                uidHex = uidHex,
                cardTypeName = cardSpec.cardTypeName,
                overallStatus = FormatOverallStatus.UNSUPPORTED,
                totalSectors = 0,
                sectorResults = emptyList(),
                summaryMessage = msg,
                usedCustomKey = customKeyBytes != null
            )
        }

        val candidateKeys = buildCandidateKeys(customKeyBytes)
        val sectorCount = mifare.sectorCount
        val sectorResults = mutableListOf<SectorFormatResult>()
        var interrupted = false
        var interruptedMessage: String? = null

        try {
            mifare.connect()
            // EEPROM 寫入耗時略高於讀取，給予較充裕的單次逾時時間
            runCatching { mifare.timeout = 800 }

            for (sectorIndex in 0 until sectorCount) {
                val sectorResult = formatSingleSector(
                    mifare = mifare,
                    sectorIndex = sectorIndex,
                    candidateKeys = candidateKeys
                )
                sectorResults += sectorResult
                onProgress(sectorIndex + 1, sectorCount)
            }
        } catch (e: TagLostException) {
            interrupted = true
            interruptedMessage =
                "卡片於格式化中途離開感應區（已完成 ${sectorResults.size}/$sectorCount 個磁區），請保持貼緊背面 2～3 秒後重試。"
        } catch (e: IOException) {
            interrupted = true
            interruptedMessage =
                "NFC 寫入連線中斷（${e.message ?: "IO 錯誤"}，已處理 ${sectorResults.size}/$sectorCount 個磁區），請重新貼卡確認狀態。"
        } catch (e: SecurityException) {
            interrupted = true
            interruptedMessage = "卡片感應已失效，請移開後重新貼近手機。"
        } finally {
            runCatching { mifare.close() }
        }

        val (overallStatus, summaryMessage) = FormatResultClassifier.summarize(
            totalSectors = sectorCount,
            sectorResults = sectorResults,
            interrupted = interrupted,
            interruptedMessage = interruptedMessage
        )

        return FormatReport(
            formattedAtText = timeText,
            uidHex = uidHex,
            cardTypeName = cardSpec.cardTypeName,
            overallStatus = overallStatus,
            totalSectors = sectorCount,
            sectorResults = sectorResults,
            summaryMessage = summaryMessage,
            usedCustomKey = customKeyBytes != null
        )
    }

    private fun buildCandidateKeys(customKeyBytes: ByteArray?): List<CandidateKey> {
        val list = mutableListOf(
            CandidateKey(
                label = PublicKeyType.FACTORY_DEFAULT.shortLabel,
                bytes = PublicKeyType.FACTORY_DEFAULT.bytes,
                isFactoryDefault = true
            ),
            CandidateKey(
                label = PublicKeyType.MAD.shortLabel,
                bytes = PublicKeyType.MAD.bytes,
                isFactoryDefault = false
            ),
            CandidateKey(
                label = PublicKeyType.NFC_FORUM.shortLabel,
                bytes = PublicKeyType.NFC_FORUM.bytes,
                isFactoryDefault = false
            )
        )
        if (customKeyBytes != null && customKeyBytes.size == 6) {
            val alreadyIncluded = list.any { it.bytes.contentEquals(customKeyBytes) }
            if (!alreadyIncluded) {
                list += CandidateKey(
                    label = "自訂金鑰",
                    bytes = customKeyBytes,
                    isFactoryDefault = false
                )
            }
        }
        return list
    }

    private fun formatSingleSector(
        mifare: MifareClassic,
        sectorIndex: Int,
        candidateKeys: List<CandidateKey>
    ): SectorFormatResult {
        val firstBlock = mifare.sectorToBlock(sectorIndex)
        val blockCount = mifare.getBlockCountInSector(sectorIndex)
        val trailerAbsBlock = firstBlock + blockCount - 1
        // Sector 0 Block 0 為出廠 UID 廠商區塊，永遠跳過不寫入
        val startDataRel = if (sectorIndex == 0) 1 else 0
        val endDataRel = blockCount - 2
        val totalDataBlocks = (endDataRel - startDataRel + 1).coerceAtLeast(0)

        // 步驟 1：偵測可用的 Key A 與 Key B
        val matchedA = findMatchingKey(mifare, sectorIndex, candidateKeys, isKeyA = true)
        val matchedB = findMatchingKey(mifare, sectorIndex, candidateKeys, isKeyA = false)

        if (matchedA == null && matchedB == null) {
            return SectorFormatResult(
                sectorIndex = sectorIndex,
                status = SectorFormatStatus.SKIPPED_ENCRYPTED,
                totalWritableDataBlocks = totalDataBlocks,
                detail = "Key A 與 Key B 皆非公開或已提供金鑰"
            )
        }

        // 記錄目前連線所處驗證狀態（true = Key A, false = Key B, null = 需重新驗證）
        var currentAuthIsKeyA: Boolean? = if (matchedB != null) false else null

        // 步驟 2：讀取現有磁區尾塊並解析 Access Bits
        // Key A 在所有 8 種控制位組合皆可讀取 Access Bits，優先使用 Key A 讀取尾塊
        val trailerBytes = readTrailerBlockSafely(
            mifare = mifare,
            sectorIndex = sectorIndex,
            trailerAbsBlock = trailerAbsBlock,
            matchedA = matchedA,
            matchedB = matchedB,
            initialAuthIsKeyA = currentAuthIsKeyA
        ).also { (_, activeSide) ->
            currentAuthIsKeyA = activeSide
        }.first

        val accessBits = trailerBytes?.let { M1AccessBits.parseFromSectorTrailer(it) }
        if (trailerBytes == null || accessBits == null) {
            return SectorFormatResult(
                sectorIndex = sectorIndex,
                status = SectorFormatStatus.FAILED,
                totalWritableDataBlocks = totalDataBlocks,
                detail = "無法讀取或校驗磁區尾塊控制位，已略過以避免誤寫"
            )
        }

        val trailerAlreadyFactory = M1AccessBits.isAlreadyFactoryTrailer(
            trailerBlock = trailerBytes,
            keyAIsFactoryDefault = matchedA?.isFactoryDefault == true
        )

        // 決定重設尾塊所需的金鑰側（true = Key A, false = Key B, null = 無法還原尾塊）
        val trailerWriteSide: Boolean? = when (accessBits.trailerFullResetPermission) {
            KeyWritePermission.KEY_A_ONLY -> if (matchedA != null) true else null
            KeyWritePermission.KEY_B_ONLY -> if (matchedB != null) false else null
            KeyWritePermission.KEY_A_OR_B -> if (matchedA != null) true else if (matchedB != null) false else null
            KeyWritePermission.NEVER -> null
        }

        var blocksWritten = 0
        var blocksAlreadyZero = 0
        val deferredReadOnlyRelBlocks = mutableListOf<Int>()
        var dataWriteFailed = false

        // 步驟 3（第一階段）：清空目前已有寫入權限的資料區塊（絕不寫入 Block 0）
        for (rel in startDataRel..endDataRel) {
            val absBlock = firstBlock + rel
            val perm = accessBits.dataBlockWritePermission(rel, blockCount)
            val chosenSide = chooseDataBlockWriteSide(
                permission = perm,
                accessBits = accessBits,
                preferredTrailerSide = trailerWriteSide,
                hasKeyA = matchedA != null,
                hasKeyB = matchedB != null
            )

            if (chosenSide == null) {
                // 若稍後可透過重設尾塊解除唯讀（例如資料 010 但尾塊 011），延至第二階段清空
                if (!trailerAlreadyFactory && trailerWriteSide != null) {
                    deferredReadOnlyRelBlocks += rel
                }
                continue
            }

            val keyToUse = if (chosenSide) matchedA!! else matchedB!!
            if (currentAuthIsKeyA != chosenSide) {
                val ok = tryAuthenticate(mifare, sectorIndex, keyToUse.bytes, isKeyA = chosenSide)
                if (!ok) {
                    currentAuthIsKeyA = null
                    dataWriteFailed = true
                    continue
                }
                currentAuthIsKeyA = chosenSide
            }

            // 若該資料塊本來即全 00，跳過寫入以縮短時間並減少 EEPROM 磨損
            val existing = try {
                mifare.readBlock(absBlock)
            } catch (e: TagLostException) {
                throw e
            } catch (_: IOException) {
                currentAuthIsKeyA = null
                ensureConnected(mifare)
                null
            }
            if (existing != null && existing.contentEquals(M1AccessBits.ZERO_BLOCK_BYTES)) {
                blocksAlreadyZero++
                continue
            }

            if (currentAuthIsKeyA != chosenSide) {
                val ok = tryAuthenticate(mifare, sectorIndex, keyToUse.bytes, isKeyA = chosenSide)
                if (!ok) {
                    currentAuthIsKeyA = null
                    dataWriteFailed = true
                    continue
                }
                currentAuthIsKeyA = chosenSide
            }

            try {
                mifare.writeBlock(absBlock, M1AccessBits.ZERO_BLOCK_BYTES)
                blocksWritten++
            } catch (e: TagLostException) {
                throw e
            } catch (e: IOException) {
                dataWriteFailed = true
                currentAuthIsKeyA = null
                ensureConnected(mifare)
            }
        }

        // 步驟 4：若尾塊非出廠預設且具備改寫權限，寫入標準出廠尾塊（FF..FF + FF 07 80 69 + FF..FF）
        var trailerWasReset = false
        var trailerWriteFailed = false
        if (!trailerAlreadyFactory && trailerWriteSide != null) {
            val trailerKey = if (trailerWriteSide) matchedA!! else matchedB!!
            if (currentAuthIsKeyA != trailerWriteSide) {
                val ok = tryAuthenticate(mifare, sectorIndex, trailerKey.bytes, isKeyA = trailerWriteSide)
                currentAuthIsKeyA = if (ok) trailerWriteSide else null
            }

            if (currentAuthIsKeyA == trailerWriteSide) {
                try {
                    mifare.writeBlock(trailerAbsBlock, M1AccessBits.FACTORY_TRAILER_BYTES)
                    trailerWasReset = true
                    currentAuthIsKeyA = null
                } catch (e: TagLostException) {
                    throw e
                } catch (e: IOException) {
                    trailerWriteFailed = true
                    currentAuthIsKeyA = null
                    ensureConnected(mifare)
                }

                if (trailerWasReset) {
                    // 寫入後立即以出廠 Key A (FF..FF) 驗證生效，同時供第二階段清空殘餘資料塊使用
                    val verified = try {
                        tryAuthenticate(
                            mifare = mifare,
                            sectorIndex = sectorIndex,
                            keyBytes = PublicKeyType.FACTORY_DEFAULT.bytes,
                            isKeyA = true
                        )
                    } catch (e: TagLostException) {
                        throw e
                    } catch (_: IOException) {
                        ensureConnected(mifare)
                        false
                    }
                    if (verified) {
                        currentAuthIsKeyA = true
                    }
                }
            } else {
                trailerWriteFailed = true
            }
        }

        // 步驟 5（第二階段）：若成功還原尾塊為出廠傳輸設定，回頭清空原唯讀的資料區塊
        if (trailerWasReset && deferredReadOnlyRelBlocks.isNotEmpty()) {
            if (currentAuthIsKeyA != true) {
                val ok = tryAuthenticate(
                    mifare = mifare,
                    sectorIndex = sectorIndex,
                    keyBytes = PublicKeyType.FACTORY_DEFAULT.bytes,
                    isKeyA = true
                )
                currentAuthIsKeyA = if (ok) true else null
            }

            if (currentAuthIsKeyA == true) {
                for (rel in deferredReadOnlyRelBlocks) {
                    val absBlock = firstBlock + rel
                    val existing = try {
                        mifare.readBlock(absBlock)
                    } catch (e: TagLostException) {
                        throw e
                    } catch (_: IOException) {
                        currentAuthIsKeyA = null
                        ensureConnected(mifare)
                        null
                    }
                    if (existing != null && existing.contentEquals(M1AccessBits.ZERO_BLOCK_BYTES)) {
                        blocksAlreadyZero++
                        continue
                    }
                    if (currentAuthIsKeyA != true) {
                        val ok = tryAuthenticate(
                            mifare = mifare,
                            sectorIndex = sectorIndex,
                            keyBytes = PublicKeyType.FACTORY_DEFAULT.bytes,
                            isKeyA = true
                        )
                        if (!ok) {
                            currentAuthIsKeyA = null
                            dataWriteFailed = true
                            continue
                        }
                        currentAuthIsKeyA = true
                    }
                    try {
                        mifare.writeBlock(absBlock, M1AccessBits.ZERO_BLOCK_BYTES)
                        blocksWritten++
                    } catch (e: TagLostException) {
                        throw e
                    } catch (e: IOException) {
                        dataWriteFailed = true
                        currentAuthIsKeyA = null
                        ensureConnected(mifare)
                    }
                }
            } else {
                dataWriteFailed = true
            }
        }

        val totalBlankDataBlocks = blocksWritten + blocksAlreadyZero
        val trailerIsFactoryNow = trailerAlreadyFactory || trailerWasReset
        val sector0Note = if (sectorIndex == 0) "（已跳過 Block 0 UID）" else ""

        return when {
            trailerIsFactoryNow && totalBlankDataBlocks == totalDataBlocks -> {
                if (blocksWritten == 0 && !trailerWasReset) {
                    SectorFormatResult(
                        sectorIndex = sectorIndex,
                        status = SectorFormatStatus.ALREADY_BLANK,
                        clearedDataBlocks = 0,
                        totalWritableDataBlocks = totalDataBlocks,
                        trailerReset = false,
                        detail = "原已為出廠空卡$sector0Note"
                    )
                } else {
                    val detail = when {
                        blocksWritten > 0 && trailerWasReset ->
                            "已清空 $blocksWritten 個資料塊並還原出廠尾塊$sector0Note"
                        trailerWasReset ->
                            "已還原出廠尾塊（資料原為空）$sector0Note"
                        else ->
                            "已清空 $blocksWritten 個資料塊（尾塊原為出廠預設）$sector0Note"
                    }
                    SectorFormatResult(
                        sectorIndex = sectorIndex,
                        status = SectorFormatStatus.FORMATTED,
                        clearedDataBlocks = blocksWritten,
                        totalWritableDataBlocks = totalDataBlocks,
                        trailerReset = trailerWasReset,
                        detail = detail
                    )
                }
            }

            blocksWritten > 0 || trailerWasReset -> {
                val reason = buildLockOrErrorReason(
                    accessBits = accessBits,
                    matchedA = matchedA,
                    matchedB = matchedB,
                    hasIoError = dataWriteFailed || trailerWriteFailed
                )
                SectorFormatResult(
                    sectorIndex = sectorIndex,
                    status = SectorFormatStatus.PARTIAL,
                    clearedDataBlocks = blocksWritten,
                    totalWritableDataBlocks = totalDataBlocks,
                    trailerReset = trailerWasReset,
                    detail = "已清空 $blocksWritten/$totalDataBlocks 個資料塊${if (trailerWasReset) "且還原尾塊" else ""}；$reason"
                )
            }

            dataWriteFailed || trailerWriteFailed -> {
                SectorFormatResult(
                    sectorIndex = sectorIndex,
                    status = SectorFormatStatus.FAILED,
                    clearedDataBlocks = 0,
                    totalWritableDataBlocks = totalDataBlocks,
                    trailerReset = false,
                    detail = "寫入磁區時發生 IO 錯誤（控制位 ${accessBits.rawAccessHex}）"
                )
            }

            else -> {
                SectorFormatResult(
                    sectorIndex = sectorIndex,
                    status = SectorFormatStatus.SKIPPED_LOCKED,
                    clearedDataBlocks = 0,
                    totalWritableDataBlocks = totalDataBlocks,
                    trailerReset = false,
                    detail = buildLockOrErrorReason(
                        accessBits = accessBits,
                        matchedA = matchedA,
                        matchedB = matchedB,
                        hasIoError = false
                    )
                )
            }
        }
    }

    private fun chooseDataBlockWriteSide(
        permission: KeyWritePermission,
        accessBits: M1AccessBits,
        preferredTrailerSide: Boolean?,
        hasKeyA: Boolean,
        hasKeyB: Boolean
    ): Boolean? {
        return when (permission) {
            KeyWritePermission.KEY_A_ONLY -> if (hasKeyA) true else null
            KeyWritePermission.KEY_B_ONLY -> if (hasKeyB) false else null
            KeyWritePermission.KEY_A_OR_B -> {
                when {
                    // Key B 可讀時依 NXP 規範優先用 Key A
                    accessBits.isKeyBReadableByKeyA && hasKeyA -> true
                    // 如 NDEF (7F 07 88) 尾塊需要 Key B，優先直接用 Key B 減少切換驗證次數
                    !accessBits.isKeyBReadableByKeyA && preferredTrailerSide == false && hasKeyB -> false
                    hasKeyA -> true
                    hasKeyB -> false
                    else -> null
                }
            }
            KeyWritePermission.NEVER -> null
        }
    }

    private fun buildLockOrErrorReason(
        accessBits: M1AccessBits,
        matchedA: CandidateKey?,
        matchedB: CandidateKey?,
        hasIoError: Boolean
    ): String {
        if (hasIoError) {
            return "部分寫入發生通訊錯誤（控制位 ${accessBits.rawAccessHex}）"
        }
        return when (accessBits.trailerFullResetPermission) {
            KeyWritePermission.NEVER ->
                "控制位 ${accessBits.rawAccessHex} 永久鎖定尾塊，無法還原出廠金鑰"
            KeyWritePermission.KEY_B_ONLY ->
                if (matchedB == null) {
                    "尾塊需使用 Key B 改寫（控制位 ${accessBits.rawAccessHex}），但 Key B 為未知金鑰"
                } else {
                    "部分資料塊受控制位 ${accessBits.rawAccessHex} 保護"
                }
            KeyWritePermission.KEY_A_ONLY ->
                if (matchedA == null) {
                    "尾塊需使用 Key A 改寫（控制位 ${accessBits.rawAccessHex}），但 Key A 為未知金鑰"
                } else {
                    "部分資料塊受控制位 ${accessBits.rawAccessHex} 保護"
                }
            KeyWritePermission.KEY_A_OR_B ->
                "部分區塊受控制位 ${accessBits.rawAccessHex} 限制"
        }
    }

    private fun readTrailerBlockSafely(
        mifare: MifareClassic,
        sectorIndex: Int,
        trailerAbsBlock: Int,
        matchedA: CandidateKey?,
        matchedB: CandidateKey?,
        initialAuthIsKeyA: Boolean?
    ): Pair<ByteArray?, Boolean?> {
        // 若目前剛好已驗證 Key B 且沒有 Key A，先試讀
        if (initialAuthIsKeyA == false && matchedB != null && matchedA == null) {
            val bytes = try {
                mifare.readBlock(trailerAbsBlock)
            } catch (e: TagLostException) {
                throw e
            } catch (_: IOException) {
                null
            }
            if (bytes != null && bytes.size == 16) {
                return bytes to false
            }
            ensureConnected(mifare)
        }

        // Key A 在所有控制位組合下均可讀取 Access Bits
        if (matchedA != null) {
            val ok = tryAuthenticate(mifare, sectorIndex, matchedA.bytes, isKeyA = true)
            if (ok) {
                val bytes = try {
                    mifare.readBlock(trailerAbsBlock)
                } catch (e: TagLostException) {
                    throw e
                } catch (_: IOException) {
                    null
                }
                if (bytes != null && bytes.size == 16) {
                    return bytes to true
                }
                ensureConnected(mifare)
            }
        }

        if (matchedB != null) {
            val ok = tryAuthenticate(mifare, sectorIndex, matchedB.bytes, isKeyA = false)
            if (ok) {
                val bytes = try {
                    mifare.readBlock(trailerAbsBlock)
                } catch (e: TagLostException) {
                    throw e
                } catch (_: IOException) {
                    null
                }
                if (bytes != null && bytes.size == 16) {
                    return bytes to false
                }
                ensureConnected(mifare)
            }
        }

        return null to null
    }

    private fun findMatchingKey(
        mifare: MifareClassic,
        sectorIndex: Int,
        keys: List<CandidateKey>,
        isKeyA: Boolean
    ): CandidateKey? {
        for (candidate in keys) {
            val authenticated = tryAuthenticate(
                mifare = mifare,
                sectorIndex = sectorIndex,
                keyBytes = candidate.bytes,
                isKeyA = isKeyA
            )
            if (authenticated) {
                return candidate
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
            runCatching { mifare.close() }
            mifare.connect()
            runCatching { mifare.timeout = 800 }
            if (isKeyA) {
                mifare.authenticateSectorWithKeyA(sectorIndex, keyBytes)
            } else {
                mifare.authenticateSectorWithKeyB(sectorIndex, keyBytes)
            }
        }
    }

    private fun ensureConnected(mifare: MifareClassic) {
        if (!mifare.isConnected) {
            runCatching {
                mifare.connect()
                mifare.timeout = 800
            }
        }
    }
}
