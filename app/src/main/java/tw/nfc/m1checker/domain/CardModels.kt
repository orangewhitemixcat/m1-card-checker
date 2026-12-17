package tw.nfc.m1checker.domain

/**
 * Android 官方 SDK 定義的公開標準金鑰類型（僅用於唯讀出廠狀態檢測）
 */
enum class PublicKeyType(
    val shortLabel: String,
    val displayHex: String,
    val bytes: ByteArray
) {
    /** MIFARE Classic 出廠預設金鑰（MifareClassic.KEY_DEFAULT） */
    FACTORY_DEFAULT(
        shortLabel = "預設 FF..FF",
        displayHex = "FF FF FF FF FF FF",
        bytes = byteArrayOf(
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()
        )
    ),

    /** MIFARE Application Directory 公開金鑰（MifareClassic.KEY_MIFARE_APPLICATION_DIRECTORY） */
    MAD(
        shortLabel = "公開 MAD",
        displayHex = "A0 A1 A2 A3 A4 A5",
        bytes = byteArrayOf(
            0xA0.toByte(), 0xA1.toByte(), 0xA2.toByte(),
            0xA3.toByte(), 0xA4.toByte(), 0xA5.toByte()
        )
    ),

    /** NFC Forum NDEF 公開金鑰（MifareClassic.KEY_NFC_FORUM） */
    NFC_FORUM(
        shortLabel = "公開 NDEF",
        displayHex = "D3 F7 D3 F7 D3 F7",
        bytes = byteArrayOf(
            0xD3.toByte(), 0xF7.toByte(), 0xD3.toByte(),
            0xF7.toByte(), 0xD3.toByte(), 0xF7.toByte()
        )
    )
}

/**
 * 單一磁區（Sector）的預設金鑰驗證結果
 */
data class SectorResult(
    val sectorIndex: Int,
    val blockCount: Int,
    val keyAMatched: PublicKeyType?,
    val keyBMatched: PublicKeyType?
) {
    /** Key A 與 Key B 皆為預設／公開金鑰 */
    val isFullyDefault: Boolean
        get() = keyAMatched != null && keyBMatched != null

    /** 僅單側金鑰為預設／公開，另一側已修改 */
    val isPartiallyDefault: Boolean
        get() = (keyAMatched != null) xor (keyBMatched != null)

    /** Key A 與 Key B 皆非預設金鑰（已加密） */
    val isFullyEncrypted: Boolean
        get() = keyAMatched == null && keyBMatched == null

    /** 至少有一側金鑰為預設／公開金鑰 */
    val hasAnyDefaultKey: Boolean
        get() = keyAMatched != null || keyBMatched != null
}

/**
 * M1 卡片加密型態分類結果
 */
enum class EncryptionClassification(
    val title: String,
    val badgeText: String
) {
    UNENCRYPTED("無加密 M1 卡", "無加密"),
    SEMI_ENCRYPTED("半加密 M1 卡", "半加密"),
    FULL_ENCRYPTED("全加密 M1 卡", "全加密"),
    UNSUPPORTED_DEVICE("手機不支援 M1 驗證", "裝置不支援"),
    NOT_MIFARE_CLASSIC("非 M1（MIFARE Classic）卡", "非 M1 卡"),
    INCOMPLETE("掃描中斷，請重新感應", "未完成")
}

/**
 * 依據 ATQA / SAK / Tech List 推斷的卡片硬體規格資訊
 */
data class CardSpecInfo(
    val cardTypeName: String,
    val isLikelyMifareClassic: Boolean,
    val expectedSectorCount: Int? = null,
    val expectedCapacityBytes: Int? = null,
    val note: String = ""
)

/**
 * 單次卡片感應檢測完整報告
 */
data class ScanResult(
    val id: Long,
    val scannedAtText: String,
    val uidHex: String,
    val uidLengthBytes: Int,
    val atqaHex: String?,
    val sakHex: String?,
    val techList: List<String>,
    val cardSpec: CardSpecInfo,
    val classification: EncryptionClassification,
    val totalSectors: Int,
    val sectors: List<SectorResult>,
    val includedStandardPublicKeys: Boolean,
    val block0Info: Block0Info? = null,
    val errorMessage: String? = null
) {
    val fullyDefaultSectorCount: Int
        get() = sectors.count { it.isFullyDefault }

    val partialDefaultSectorCount: Int
        get() = sectors.count { it.isPartiallyDefault }

    val fullyEncryptedSectorCount: Int
        get() = sectors.count { it.isFullyEncrypted }

    val anyDefaultSectorCount: Int
        get() = sectors.count { it.hasAnyDefaultKey }

    val keyADefaultCount: Int
        get() = sectors.count { it.keyAMatched != null }

    val keyBDefaultCount: Int
        get() = sectors.count { it.keyBMatched != null }
}
