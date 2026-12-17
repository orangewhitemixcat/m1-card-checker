package tw.nfc.m1checker.domain

import java.util.Locale

/**
 * Sector 0 Block 0（16 Bytes 出廠廠商區塊）唯讀解析結果
 */
data class Block0Info(
    val rawHex: String,
    val uidStructureLabel: String,
    val bccHex: String?,
    val bccValid: Boolean?,
    val block0SakHex: String,
    val block0AtqaHex: String,
    val manufacturerDataHex: String,
    val manufacturerDataAscii: String,
    val chipHintTitle: String,
    val chipHintDetail: String,
    val sakAtqaMismatchWarning: String? = null
)

/**
 * 依據 ISO 14443-A / MIFARE Classic Block 0 公開結構進行唯讀解析。
 *
 * 注意：Block 0 在可改寫卡號的卡片（如部分副廠卡或模擬卡）中可被任意修改，
 * 且 Android NFC API 無法直接讀取底層 PRNG 亂數，因此辨識結果僅供晶片特徵參考。
 */
object Block0Analyzer {

    private val FUDAN_BCDEFGHI = byteArrayOf(
        0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69
    )

    private val ISO_MANUFACTURERS = mapOf(
        0x01 to "Motorola",
        0x02 to "STMicroelectronics（意法半導體）",
        0x03 to "Hitachi",
        0x04 to "NXP Semiconductors",
        0x05 to "Infineon Technologies（英飛凌）",
        0x06 to "Cylink",
        0x07 to "Texas Instruments（德州儀器）",
        0x08 to "Fujitsu",
        0x09 to "Matsushita",
        0x0A to "NEC",
        0x0B to "Oki Electric",
        0x0C to "Toshiba",
        0x0D to "Mitsubishi Electric",
        0x0E to "Samsung",
        0x0F to "Hynix",
        0x10 to "LG Semiconductors",
        0x16 to "EM Microelectronic",
        0x1D to "Fudan Microelectronics（復旦微電子）",
        0x2B to "Maxim Integrated",
        0x48 to "Taisys",
        0x52 to "Feitian"
    )

    fun analyze(
        block0Bytes: ByteArray,
        uidLengthBytes: Int,
        reportedSakHex: String?,
        reportedAtqaHex: String?
    ): Block0Info? {
        if (block0Bytes.size != 16) return null

        val rawHex = AtqaSakIdentifier.formatBytesHex(block0Bytes)

        return if (uidLengthBytes == 7) {
            analyze7ByteUid(block0Bytes, rawHex, reportedSakHex, reportedAtqaHex)
        } else {
            analyze4ByteUid(block0Bytes, rawHex, reportedSakHex, reportedAtqaHex)
        }
    }

    private fun analyze4ByteUid(
        b: ByteArray,
        rawHex: String,
        reportedSakHex: String?,
        reportedAtqaHex: String?
    ): Block0Info {
        val expectedBcc = (b[0].toInt() xor b[1].toInt() xor b[2].toInt() xor b[3].toInt()) and 0xFF
        val actualBcc = b[4].toInt() and 0xFF
        val bccValid = expectedBcc == actualBcc
        val bccHex = "%02X".format(Locale.US, actualBcc)

        val sakByte = b[5].toInt() and 0xFF
        val block0SakHex = "%02X".format(Locale.US, sakByte)
        val block0AtqaHex = "%02X %02X".format(Locale.US, b[7].toInt() and 0xFF, b[6].toInt() and 0xFF)

        val mfgBytes = b.copyOfRange(8, 16)
        val mfgHex = AtqaSakIdentifier.formatBytesHex(mfgBytes)
        val mfgAscii = toPrintableAscii(mfgBytes)

        val mismatchWarning = buildMismatchWarning(
            block0SakHex = block0SakHex,
            block0AtqaHex = block0AtqaHex,
            reportedSakHex = reportedSakHex,
            reportedAtqaHex = reportedAtqaHex
        )

        val (hintTitle, hintDetail) = infer4ByteChipHint(
            sakByte = sakByte,
            mfgBytes = mfgBytes,
            bccValid = bccValid
        )

        return Block0Info(
            rawHex = rawHex,
            uidStructureLabel = "4-Byte NUID",
            bccHex = bccHex,
            bccValid = bccValid,
            block0SakHex = block0SakHex,
            block0AtqaHex = block0AtqaHex,
            manufacturerDataHex = mfgHex,
            manufacturerDataAscii = mfgAscii,
            chipHintTitle = hintTitle,
            chipHintDetail = hintDetail,
            sakAtqaMismatchWarning = mismatchWarning
        )
    }

    private fun analyze7ByteUid(
        b: ByteArray,
        rawHex: String,
        reportedSakHex: String?,
        reportedAtqaHex: String?
    ): Block0Info {
        val manufacturerCode = b[0].toInt() and 0xFF
        val manufacturerCodeHex = "%02X".format(Locale.US, manufacturerCode)
        val manufacturerName = ISO_MANUFACTURERS[manufacturerCode]

        val sakByte = b[7].toInt() and 0xFF
        val block0SakHex = "%02X".format(Locale.US, sakByte)
        val block0AtqaHex = "%02X %02X".format(Locale.US, b[9].toInt() and 0xFF, b[8].toInt() and 0xFF)

        val mfgBytes = b.copyOfRange(10, 16)
        val mfgHex = AtqaSakIdentifier.formatBytesHex(mfgBytes)
        val mfgAscii = toPrintableAscii(mfgBytes)

        val mismatchWarning = buildMismatchWarning(
            block0SakHex = block0SakHex,
            block0AtqaHex = block0AtqaHex,
            reportedSakHex = reportedSakHex,
            reportedAtqaHex = reportedAtqaHex
        )

        val (hintTitle, hintDetail) = when {
            manufacturerCode == 0x04 -> Pair(
                "NXP 7-Byte UID（高機率為 MIFARE Classic EV1）",
                "UID 首位 ISO 製造商碼為 04（NXP Semiconductors）；7-Byte UID 的 M1 卡片通常屬於較新世代晶片。"
            )
            manufacturerName != null -> Pair(
                "$manufacturerName（7-Byte UID）",
                "依 ISO/IEC 7816-6 製造商碼 0x$manufacturerCodeHex 辨識。"
            )
            else -> Pair(
                "7-Byte UID M1 卡（製造商碼 0x$manufacturerCodeHex）",
                "7-Byte UID 結構多見於較新世代晶片；未對應至內建常見廠商表。"
            )
        }

        return Block0Info(
            rawHex = rawHex,
            uidStructureLabel = "7-Byte UID（ISO 碼 $manufacturerCodeHex）",
            bccHex = null,
            bccValid = null,
            block0SakHex = block0SakHex,
            block0AtqaHex = block0AtqaHex,
            manufacturerDataHex = mfgHex,
            manufacturerDataAscii = mfgAscii,
            chipHintTitle = hintTitle,
            chipHintDetail = hintDetail,
            sakAtqaMismatchWarning = mismatchWarning
        )
    }

    private fun infer4ByteChipHint(
        sakByte: Int,
        mfgBytes: ByteArray,
        bccValid: Boolean
    ): Pair<String, String> {
        if (!bccValid) {
            return Pair(
                "BCC 校驗異常（疑似改寫卡或非原廠卡）",
                "Block 0 第 5 位元組（BCC）與 UID 的 XOR 結果不符，標準原廠出廠卡不會出現此情形。"
            )
        }

        if (sakByte == 0x88) {
            return Pair(
                "Infineon（英飛凌）M1 1K 相容晶片",
                "SAK 為 88，符合 Infineon SLE66R35 等 MIFARE Classic 1K 相容晶片特徵。"
            )
        }

        if (mfgBytes.contentEquals(FUDAN_BCDEFGHI)) {
            return Pair(
                "復旦微電子 FM11RF08（常見特徵 bcdefghi）",
                "廠商區為 62 63 64 65 66 67 68 69（ASCII: bcdefghi），屬於市面上極常見的復旦微電子相容 M1 晶片出廠特徵。"
            )
        }

        if (mfgBytes.all { it == 0x00.toByte() }) {
            return Pair(
                "廠商區全為 00（常見於相容卡或可改寫卡）",
                "Byte 8～15 均為 00，常見於無生產批號的副廠相容卡、空白複製卡或模擬卡。"
            )
        }

        if (mfgBytes.all { it == 0xFF.toByte() }) {
            return Pair(
                "廠商區全為 FF（非標準原廠格式）",
                "Byte 8～15 均為 FF，常見於部分副廠晶片或模擬卡。"
            )
        }

        // 部分復旦微批次在廠商區尾端帶有 1D 或 62 63 開頭特徵
        if (mfgBytes[0] == 0x62.toByte() && mfgBytes[1] == 0x63.toByte()) {
            return Pair(
                "疑似復旦微電子（FM11RF08 系列特徵）",
                "廠商區前兩位元組為 62 63（ASCII: bc），常見於復旦微電子相容晶片批次。"
            )
        }

        return Pair(
            "一般 4-Byte NUID 晶片（含出廠批號資料）",
            "4-Byte UID 不含固定製造商代碼，廠商區帶有非全零生產批號（常見於 NXP S50 / EV1 或各廠標準相容卡）；單靠 Android NFC 無法精準區分 PRNG 強弱。"
        )
    }

    private fun buildMismatchWarning(
        block0SakHex: String,
        block0AtqaHex: String,
        reportedSakHex: String?,
        reportedAtqaHex: String?
    ): String? {
        val diffs = buildList {
            if (reportedSakHex != null && !reportedSakHex.equals(block0SakHex, ignoreCase = true)) {
                add("SAK（感應回報 $reportedSakHex ≠ Block 0 紀錄 $block0SakHex）")
            }
            if (reportedAtqaHex != null && !reportedAtqaHex.equals(block0AtqaHex, ignoreCase = true)) {
                add("ATQA（感應回報 $reportedAtqaHex ≠ Block 0 紀錄 $block0AtqaHex）")
            }
        }
        return if (diffs.isEmpty()) {
            null
        } else {
            "感應參數與 Block 0 紀錄不一致：${diffs.joinToString("、")}（常見於部分可改寫卡或模擬卡）。"
        }
    }

    private fun toPrintableAscii(bytes: ByteArray): String {
        return bytes.map { byte ->
            val code = byte.toInt() and 0xFF
            if (code in 0x20..0x7E) code.toChar() else '.'
        }.joinToString("")
    }
}
