package tw.nfc.m1checker.domain

/**
 * 單一資料區塊或磁區尾塊的寫入權限類型
 */
enum class KeyWritePermission {
    KEY_A_ONLY,
    KEY_B_ONLY,
    KEY_A_OR_B,
    NEVER
}

/**
 * 解析 MIFARE Classic 磁區尾塊（Sector Trailer）中的 3 Bytes Access Bits（Byte 6..8）。
 *
 * 依據 NXP MF1S50YYX 規格書 Section 8.6.3 & 8.7：
 * - Byte 6: [~C2_3..0 | ~C1_3..0]
 * - Byte 7: [ C1_3..0 | ~C3_3..0]
 * - Byte 8: [ C3_3..0 |  C2_3..0]
 */
data class M1AccessBits(
    val block0Bits: Triple<Int, Int, Int>,
    val block1Bits: Triple<Int, Int, Int>,
    val block2Bits: Triple<Int, Int, Int>,
    val trailerBits: Triple<Int, Int, Int>,
    val rawAccessHex: String
) {
    /**
     * 在尾塊條件 000 / 010 / 001 下，Key B 可由 Key A 讀取；
     * 依 NXP 規格，此時應優先使用 Key A 驗證與寫入（部分嚴格晶片不允許 Key B 驗證）。
     */
    val isKeyBReadableByKeyA: Boolean
        get() = trailerBits == Triple(0, 0, 0) ||
            trailerBits == Triple(0, 1, 0) ||
            trailerBits == Triple(0, 0, 1)

    /**
     * 將整組尾塊（Key A + Access Bits + Key B）還原為出廠預設（FF 07 80 69）所需的金鑰側。
     * 僅 (0,0,1) 可由 Key A 完整改寫三者，(0,1,1) 可由 Key B 完整改寫三者；
     * 其餘 6 種組合皆鎖定 Access Bits 或金鑰，無法還原為出廠預設。
     */
    val trailerFullResetPermission: KeyWritePermission
        get() = when (trailerBits) {
            Triple(0, 0, 1) -> KeyWritePermission.KEY_A_ONLY
            Triple(0, 1, 1) -> KeyWritePermission.KEY_B_ONLY
            else -> KeyWritePermission.NEVER
        }

    /**
     * 取得指定資料區塊（磁區內相對索引）的寫入權限。
     * 4 區塊磁區（Mini / 1K / 4K 前 32 區）：block 0,1,2 對應 group 0,1,2。
     * 16 區塊磁區（4K 後 8 區）：block 0..4 -> group 0, 5..9 -> group 1, 10..14 -> group 2。
     */
    fun dataBlockWritePermission(relativeBlockIndex: Int, blockCount: Int): KeyWritePermission {
        val group = dataBlockAccessGroup(relativeBlockIndex, blockCount)
        val bits = when (group) {
            0 -> block0Bits
            1 -> block1Bits
            else -> block2Bits
        }
        return when (bits) {
            Triple(0, 0, 0) -> KeyWritePermission.KEY_A_OR_B
            Triple(1, 0, 0),
            Triple(1, 1, 0),
            Triple(0, 1, 1) -> KeyWritePermission.KEY_B_ONLY
            else -> KeyWritePermission.NEVER
        }
    }

    /**
     * 是否為 NXP 出廠傳輸設定（資料區塊皆 000，尾塊為 001，即 FF 07 80）
     */
    val isFactoryTransportBits: Boolean
        get() = block0Bits == Triple(0, 0, 0) &&
            block1Bits == Triple(0, 0, 0) &&
            block2Bits == Triple(0, 0, 0) &&
            trailerBits == Triple(0, 0, 1)

    companion object {
        /** MIFARE Classic 標準出廠預設 16 Bytes 尾塊（FF..FF + FF 07 80 69 + FF..FF） */
        val FACTORY_TRAILER_BYTES: ByteArray = byteArrayOf(
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0xFF.toByte(), 0x07.toByte(), 0x80.toByte(), 0x69.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()
        )

        /** 空白資料區塊（16 Bytes 全 00） */
        val ZERO_BLOCK_BYTES: ByteArray = ByteArray(16)

        fun dataBlockAccessGroup(relativeBlockIndex: Int, blockCount: Int): Int {
            return if (blockCount == 16) {
                (relativeBlockIndex / 5).coerceIn(0, 2)
            } else {
                relativeBlockIndex.coerceIn(0, 2)
            }
        }

        /**
         * 解析 16 Bytes 磁區尾塊中的 Byte 6..8。若互補位元不符（損毀或無效控制位），回傳 null。
         */
        fun parseFromSectorTrailer(trailerBlock: ByteArray): M1AccessBits? {
            if (trailerBlock.size < 16) return null
            return parseAccessBytes(trailerBlock[6], trailerBlock[7], trailerBlock[8])
        }

        fun parseAccessBytes(byte6: Byte, byte7: Byte, byte8: Byte): M1AccessBits? {
            val b6 = byte6.toInt() and 0xFF
            val b7 = byte7.toInt() and 0xFF
            val b8 = byte8.toInt() and 0xFF

            val notC2 = (b6 ushr 4) and 0x0F
            val notC1 = b6 and 0x0F
            val c1 = (b7 ushr 4) and 0x0F
            val notC3 = b7 and 0x0F
            val c3 = (b8 ushr 4) and 0x0F
            val c2 = b8 and 0x0F

            // 互補位元完整性驗證
            if ((c1 xor notC1) != 0x0F || (c2 xor notC2) != 0x0F || (c3 xor notC3) != 0x0F) {
                return null
            }

            fun groupBits(groupIndex: Int): Triple<Int, Int, Int> {
                val bC1 = (c1 ushr groupIndex) and 0x01
                val bC2 = (c2 ushr groupIndex) and 0x01
                val bC3 = (c3 ushr groupIndex) and 0x01
                return Triple(bC1, bC2, bC3)
            }

            val rawHex = "%02X %02X %02X".format(b6, b7, b8)
            return M1AccessBits(
                block0Bits = groupBits(0),
                block1Bits = groupBits(1),
                block2Bits = groupBits(2),
                trailerBits = groupBits(3),
                rawAccessHex = rawHex
            )
        }

        /**
         * 檢查讀出的尾塊是否已完全符合出廠預設：
         * 必須已確認 Key A 為 FF..FF，且 Byte 6..9 為 FF 07 80 69、可讀出的 Key B（Byte 10..15）亦為 FF..FF。
         */
        fun isAlreadyFactoryTrailer(
            trailerBlock: ByteArray,
            keyAIsFactoryDefault: Boolean
        ): Boolean {
            if (!keyAIsFactoryDefault || trailerBlock.size < 16) return false
            for (i in 6..15) {
                if (trailerBlock[i] != FACTORY_TRAILER_BYTES[i]) return false
            }
            return true
        }

        /**
         * 解析選填的 6-Byte Hex 金鑰（允許空白、冒號、連字號分隔）。
         * 空字串回傳 null；格式錯誤時拋出 IllegalArgumentException。
         */
        fun parseOptionalHexKey(rawInput: String): ByteArray? {
            val cleaned = rawInput
                .replace(" ", "")
                .replace(":", "")
                .replace("-", "")
                .trim()
                .uppercase()
            if (cleaned.isEmpty()) return null
            require(cleaned.length == 12 && cleaned.all { it in '0'..'9' || it in 'A'..'F' }) {
                "自訂金鑰必須為 12 位十六進位字元（6 Bytes）"
            }
            return ByteArray(6) { idx ->
                cleaned.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
            }
        }
    }
}
