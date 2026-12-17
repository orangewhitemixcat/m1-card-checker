package tw.nfc.m1checker.domain

/**
 * 依據各磁區預設金鑰驗證結果，判定卡片屬於「無加密」、「半加密」或「全加密」。
 */
object CardClassifier {

    /**
     * 判定規則：
     * - 所有磁區的 Key A 與 Key B 皆為預設／公開金鑰 -> 無加密（UNENCRYPTED）
     * - 所有磁區的 Key A 與 Key B 皆非預設／公開金鑰 -> 全加密（FULL_ENCRYPTED）
     * - 介於兩者之間（至少有一側金鑰為預設，且至少有一側金鑰已修改） -> 半加密（SEMI_ENCRYPTED）
     */
    fun classify(
        totalSectors: Int,
        sectors: List<SectorResult>,
        scanInterrupted: Boolean = false
    ): EncryptionClassification {
        if (totalSectors <= 0 || sectors.isEmpty() || (scanInterrupted && sectors.size < totalSectors)) {
            return EncryptionClassification.INCOMPLETE
        }

        val fullyDefaultCount = sectors.count { it.isFullyDefault }
        val anyDefaultCount = sectors.count { it.hasAnyDefaultKey }

        return when {
            fullyDefaultCount == totalSectors -> EncryptionClassification.UNENCRYPTED
            anyDefaultCount == 0 -> EncryptionClassification.FULL_ENCRYPTED
            else -> EncryptionClassification.SEMI_ENCRYPTED
        }
    }

    /**
     * 產生人類易讀的繁體中文判讀摘要
     */
    fun buildSummary(result: ScanResult): String {
        val keyScopeText = if (result.includedStandardPublicKeys) {
            "出廠預設／公開標準金鑰"
        } else {
            "出廠預設金鑰 (FF FF FF FF FF FF)"
        }

        return when (result.classification) {
            EncryptionClassification.UNENCRYPTED ->
                "全卡 ${result.totalSectors} 個磁區的 Key A 與 Key B 皆使用${keyScopeText}，屬於「無加密」卡片。"

            EncryptionClassification.SEMI_ENCRYPTED -> {
                val parts = buildList {
                    if (result.fullyDefaultSectorCount > 0) {
                        add("${result.fullyDefaultSectorCount} 個完全預設")
                    }
                    if (result.partialDefaultSectorCount > 0) {
                        add("${result.partialDefaultSectorCount} 個單側金鑰預設")
                    }
                    if (result.fullyEncryptedSectorCount > 0) {
                        add("${result.fullyEncryptedSectorCount} 個已加密")
                    }
                }
                "共 ${result.totalSectors} 個磁區（${parts.joinToString("、")}），屬於「半加密」卡片。"
            }

            EncryptionClassification.FULL_ENCRYPTED ->
                "全卡 ${result.totalSectors} 個磁區的 Key A 與 Key B 皆非${keyScopeText}，屬於「全加密」卡片。"

            EncryptionClassification.UNSUPPORTED_DEVICE ->
                "已辨識出此卡為「${result.cardSpec.cardTypeName}」，但本支手機的 NFC 硬體晶片不支援 MIFARE Classic 磁區驗證，請更換支援 M1 的手機（多數搭載 NXP NFC 晶片之機型）。"

            EncryptionClassification.NOT_MIFARE_CLASSIC ->
                "偵測到「${result.cardSpec.cardTypeName}」，${result.cardSpec.note}，不屬於 M1 磁區加密結構。"

            EncryptionClassification.INCOMPLETE ->
                result.errorMessage ?: "卡片過早移開，僅完成 ${result.sectors.size}/${result.totalSectors} 個磁區檢測，請將卡片貼緊感應區 1～2 秒後重試。"
        }
    }
}
