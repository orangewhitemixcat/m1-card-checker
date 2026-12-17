package tw.nfc.m1checker.domain

/**
 * 格式化過程中每個磁區的處理結果狀態
 */
enum class SectorFormatStatus(val shortLabel: String) {
    /** 已成功清空資料並還原為出廠預設金鑰與控制位（FF..FF / FF 07 80 69） */
    FORMATTED("已格式化"),

    /** 原先即為出廠空卡狀態（全 00 資料 + 出廠預設金鑰與控制位），無需寫入 */
    ALREADY_BLANK("原已空卡"),

    /** 僅部分完成（例如清空了資料塊，但磁區尾塊被控制位鎖死或缺少可改寫側金鑰） */
    PARTIAL("部分完成"),

    /** 磁區已加密（所有公開與選填金鑰皆無法驗證），已安全略過 */
    SKIPPED_ENCRYPTED("已加密略過"),

    /** 雖通過驗證，但控制位鎖定或缺少可寫入側金鑰，已安全略過 */
    SKIPPED_LOCKED("權限鎖定"),

    /** 寫入或通訊過程發生錯誤（例如卡片過早移開） */
    FAILED("失敗")
}

/**
 * 單一磁區格式化明細
 */
data class SectorFormatResult(
    val sectorIndex: Int,
    val status: SectorFormatStatus,
    val clearedDataBlocks: Int = 0,
    val totalWritableDataBlocks: Int = 0,
    val trailerReset: Boolean = false,
    val detail: String = ""
)

/**
 * 整張卡片格式化的整體狀態
 */
enum class FormatOverallStatus(val title: String) {
    /** 所有磁區皆已為出廠空卡狀態 */
    SUCCESS("格式化完成（已還原出廠空卡）"),

    /** 部分磁區成功，另有加密或鎖定磁區略過 */
    PARTIAL_SUCCESS("部分磁區已格式化"),

    /** 感應到的卡片 UID 與目標鎖定 UID 不符，已中止寫入 */
    UID_MISMATCH("UID 不符，已中止格式化"),

    /** 非 M1 卡或手機硬體不支援 MifareClassic */
    UNSUPPORTED("不支援格式化此卡片"),

    /** 無法完成格式化（全加密、全鎖定或感應中斷） */
    FAILED("格式化未完成")
}

/**
 * 單次卡片格式化完整報告
 */
data class FormatReport(
    val formattedAtText: String,
    val uidHex: String,
    val cardTypeName: String,
    val overallStatus: FormatOverallStatus,
    val totalSectors: Int,
    val sectorResults: List<SectorFormatResult>,
    val summaryMessage: String,
    val usedCustomKey: Boolean = false
) {
    val formattedCount: Int
        get() = sectorResults.count { it.status == SectorFormatStatus.FORMATTED }

    val alreadyBlankCount: Int
        get() = sectorResults.count { it.status == SectorFormatStatus.ALREADY_BLANK }

    val blankReadyCount: Int
        get() = formattedCount + alreadyBlankCount

    val partialCount: Int
        get() = sectorResults.count { it.status == SectorFormatStatus.PARTIAL }

    val skippedEncryptedCount: Int
        get() = sectorResults.count { it.status == SectorFormatStatus.SKIPPED_ENCRYPTED }

    val skippedLockedCount: Int
        get() = sectorResults.count { it.status == SectorFormatStatus.SKIPPED_LOCKED }

    val failedCount: Int
        get() = sectorResults.count { it.status == SectorFormatStatus.FAILED }
}

/**
 * 依據各磁區格式化明細，統整整張卡片的整體狀態與繁體中文摘要。
 */
object FormatResultClassifier {

    fun summarize(
        totalSectors: Int,
        sectorResults: List<SectorFormatResult>,
        interrupted: Boolean,
        interruptedMessage: String? = null
    ): Pair<FormatOverallStatus, String> {
        if (totalSectors <= 0) {
            return FormatOverallStatus.FAILED to (interruptedMessage ?: "無法取得卡片磁區資訊。")
        }

        val formattedCount = sectorResults.count { it.status == SectorFormatStatus.FORMATTED }
        val alreadyBlankCount = sectorResults.count { it.status == SectorFormatStatus.ALREADY_BLANK }
        val blankReadyCount = formattedCount + alreadyBlankCount
        val partialCount = sectorResults.count { it.status == SectorFormatStatus.PARTIAL }
        val encryptedCount = sectorResults.count { it.status == SectorFormatStatus.SKIPPED_ENCRYPTED }
        val lockedCount = sectorResults.count { it.status == SectorFormatStatus.SKIPPED_LOCKED }
        val failedCount = sectorResults.count { it.status == SectorFormatStatus.FAILED }

        if (interrupted && sectorResults.size < totalSectors) {
            val baseMsg = interruptedMessage
                ?: "卡片於格式化中途離開感應區（已處理 ${sectorResults.size}/$totalSectors 個磁區），請重新貼緊卡片後再試。"
            val status = if (formattedCount > 0 || partialCount > 0) {
                FormatOverallStatus.PARTIAL_SUCCESS
            } else {
                FormatOverallStatus.FAILED
            }
            return status to baseMsg
        }

        if (blankReadyCount == totalSectors) {
            val msg = if (formattedCount == 0) {
                "全卡 $totalSectors 個磁區原先即為出廠預設空卡（Key A/B 皆為 FF..FF，控制位 FF 07 80 69，資料皆為 00），未進行寫入。"
            } else if (alreadyBlankCount == 0) {
                "全卡 $totalSectors 個磁區已全部格式化並還原為出廠預設空卡（Key A/B 皆為 FF..FF，控制位 FF 07 80 69；Sector 0 Block 0 卡號維持不變）。"
            } else {
                "全卡 $totalSectors 個磁區已達出廠空卡狀態（本次格式化 $formattedCount 區、原已空卡 $alreadyBlankCount 區；Block 0 卡號維持不變）。"
            }
            return FormatOverallStatus.SUCCESS to msg
        }

        val detailParts = buildList {
            if (formattedCount > 0) add("已格式化 $formattedCount 區")
            if (alreadyBlankCount > 0) add("原已空卡 $alreadyBlankCount 區")
            if (partialCount > 0) add("部分完成 $partialCount 區")
            if (encryptedCount > 0) add("已加密略過 $encryptedCount 區")
            if (lockedCount > 0) add("權限鎖定 $lockedCount 區")
            if (failedCount > 0) add("失敗 $failedCount 區")
        }

        if (blankReadyCount > 0 || partialCount > 0) {
            return FormatOverallStatus.PARTIAL_SUCCESS to
                "共 $totalSectors 個磁區：${detailParts.joinToString("、")}。已加密或永久鎖定之磁區無法單靠手機 NFC 清除。"
        }

        val failReason = when {
            encryptedCount == totalSectors ->
                "全卡 $totalSectors 個磁區皆為未知加密金鑰，無法透過手機內建 NFC 格式化。"
            lockedCount == totalSectors ->
                "全卡 $totalSectors 個磁區均受存取控制位或金鑰權限鎖定，無法寫入還原。"
            else ->
                "格式化未成功（${detailParts.joinToString("、")}）。"
        }
        return FormatOverallStatus.FAILED to failReason
    }
}
