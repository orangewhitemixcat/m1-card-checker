package tw.nfc.m1checker.domain

import java.util.Locale

/**
 * 依據 NXP AN10833 規格，透過 ATQA、SAK 與 Android Tag Tech List 識別卡片規格。
 *
 * 注意：Android NfcA.getAtqa() 回傳的位元組順序為 LSB-first（低位元組在前），
 * 例如標準規格中的 ATQA 0x0004 在 Android 上會回傳 [0x04, 0x00]。
 */
object AtqaSakIdentifier {

    /** MifareClassic 常數對照（避免純單元測試相依 Android Framework） */
    const val TYPE_CLASSIC = 0
    const val TYPE_PLUS = 1
    const val TYPE_PRO = 2

    fun formatBytesHex(bytes: ByteArray): String {
        if (bytes.isEmpty()) return "-"
        return bytes.joinToString(" ") { "%02X".format(Locale.US, it.toInt() and 0xFF) }
    }

    /**
     * 將 Android NfcA.atqa（LSB-first）轉為 NXP 規格書標準顯示格式（MSB-first，如 "00 04"）。
     */
    fun formatAtqaNxpOrder(androidAtqa: ByteArray?): String? {
        if (androidAtqa == null || androidAtqa.size < 2) return null
        val high = androidAtqa[1].toInt() and 0xFF
        val low = androidAtqa[0].toInt() and 0xFF
        return "%02X %02X".format(Locale.US, high, low)
    }

    fun parseAtqaInt(androidAtqa: ByteArray?): Int? {
        if (androidAtqa == null || androidAtqa.size < 2) return null
        return ((androidAtqa[1].toInt() and 0xFF) shl 8) or (androidAtqa[0].toInt() and 0xFF)
    }

    fun formatSakHex(sak: Short?): String? {
        if (sak == null) return null
        return "%02X".format(Locale.US, sak.toInt() and 0xFF)
    }

    fun identify(
        androidAtqa: ByteArray?,
        sak: Short?,
        techShortNames: List<String>,
        mifareType: Int? = null,
        mifareSizeBytes: Int? = null,
        mifareSectorCount: Int? = null
    ): CardSpecInfo {
        val sakVal = sak?.toInt()?.and(0xFF)
        val atqaVal = parseAtqaInt(androidAtqa)

        // 若裝置成功取得 MifareClassic 介面，優先搭配實際容量資訊顯示
        if (mifareSectorCount != null && mifareSizeBytes != null) {
            val typePrefix = when (mifareType) {
                TYPE_PLUS -> "MIFARE Plus (相容 M1)"
                TYPE_PRO -> "MIFARE Pro (相容 M1)"
                else -> "MIFARE Classic"
            }
            val sizeLabel = when (mifareSizeBytes) {
                320 -> "Mini (S20)"
                1024 -> "1K (S50)"
                2048 -> "2K"
                4096 -> "4K (S70)"
                else -> "${mifareSizeBytes}B"
            }
            return CardSpecInfo(
                cardTypeName = "$typePrefix $sizeLabel",
                isLikelyMifareClassic = true,
                expectedSectorCount = mifareSectorCount,
                expectedCapacityBytes = mifareSizeBytes,
                note = "共 $mifareSectorCount 個磁區，容量 $mifareSizeBytes Bytes"
            )
        }

        // 依據 SAK / ATQA（ISO 14443-A）判斷
        if (sakVal != null) {
            return when (sakVal) {
                0x08 -> CardSpecInfo(
                    cardTypeName = "MIFARE Classic 1K (S50)",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 16,
                    expectedCapacityBytes = 1024,
                    note = "標準 M1 1K 卡（16 磁區 / 1024 Bytes）"
                )
                0x09 -> CardSpecInfo(
                    cardTypeName = "MIFARE Classic Mini (S20)",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 5,
                    expectedCapacityBytes = 320,
                    note = "M1 Mini 卡（5 磁區 / 320 Bytes）"
                )
                0x18 -> CardSpecInfo(
                    cardTypeName = "MIFARE Classic 4K (S70)",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 40,
                    expectedCapacityBytes = 4096,
                    note = "標準 M1 4K 卡（40 磁區 / 4096 Bytes）"
                )
                0x88 -> CardSpecInfo(
                    cardTypeName = "Infineon MIFARE Classic 1K 相容卡",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 16,
                    expectedCapacityBytes = 1024,
                    note = "英飛凌相容 M1 1K 晶片（16 磁區）"
                )
                0x28 -> CardSpecInfo(
                    cardTypeName = "智慧卡／JCOP 模擬 M1 1K",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 16,
                    expectedCapacityBytes = 1024,
                    note = "同時支援 ISO-DEP 與 MIFARE Classic 1K 模擬"
                )
                0x38 -> CardSpecInfo(
                    cardTypeName = "智慧卡／JCOP 模擬 M1 4K",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 40,
                    expectedCapacityBytes = 4096,
                    note = "同時支援 ISO-DEP 與 MIFARE Classic 4K 模擬"
                )
                0x10 -> CardSpecInfo(
                    cardTypeName = "MIFARE Plus SL2 (2K)",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 32,
                    expectedCapacityBytes = 2048,
                    note = "MIFARE Plus 安全等級 2（相容 M1 指令）"
                )
                0x11 -> CardSpecInfo(
                    cardTypeName = "MIFARE Plus SL2 (4K)",
                    isLikelyMifareClassic = true,
                    expectedSectorCount = 40,
                    expectedCapacityBytes = 4096,
                    note = "MIFARE Plus 安全等級 2（4K）"
                )
                0x00 -> CardSpecInfo(
                    cardTypeName = "MIFARE Ultralight / NTAG 系列",
                    isLikelyMifareClassic = false,
                    note = "屬於 NFC Type 2 標籤（非 M1 磁區加密結構）"
                )
                0x20 -> {
                    val detail = when (atqaVal) {
                        0x0344 -> "MIFARE DESFire（採用 AES/3DES 加密，非 M1 卡）"
                        else -> "ISO-DEP / CPU 智慧卡（如新一代交通卡、金融卡或 MIFARE Plus SL3）"
                    }
                    CardSpecInfo(
                        cardTypeName = if (atqaVal == 0x0344) "MIFARE DESFire" else "ISO-DEP / CPU 卡",
                        isLikelyMifareClassic = false,
                        note = detail
                    )
                }
                else -> CardSpecInfo(
                    cardTypeName = "ISO 14443-A 卡片 (SAK: ${formatSakHex(sak)})",
                    isLikelyMifareClassic = false,
                    note = "非標準 MIFARE Classic SAK 識別碼"
                )
            }
        }

        // 非 Type-A 卡片判斷
        return when {
            techShortNames.any { it.equals("NfcB", ignoreCase = true) } -> CardSpecInfo(
                cardTypeName = "ISO 14443-B 卡片",
                isLikelyMifareClassic = false,
                note = "屬於 Type-B 協定（非 M1 卡）"
            )
            techShortNames.any { it.equals("NfcF", ignoreCase = true) } -> CardSpecInfo(
                cardTypeName = "FeliCa (NFC-F) 卡片",
                isLikelyMifareClassic = false,
                note = "屬於 Sony FeliCa 協定（如 Suica／ICOCA，非 M1 卡）"
            )
            techShortNames.any { it.equals("NfcV", ignoreCase = true) } -> CardSpecInfo(
                cardTypeName = "ISO 15693 (NFC-V) 標籤",
                isLikelyMifareClassic = false,
                note = "高頻長距離標籤（非 M1 卡）"
            )
            else -> CardSpecInfo(
                cardTypeName = "未知 NFC 標籤",
                isLikelyMifareClassic = false,
                note = "無法辨識為 MIFARE Classic 卡片"
            )
        }
    }
}
