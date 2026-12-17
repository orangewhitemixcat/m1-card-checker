package tw.nfc.m1checker.ui

import android.nfc.Tag
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import tw.nfc.m1checker.domain.EncryptionClassification
import tw.nfc.m1checker.domain.FormatOverallStatus
import tw.nfc.m1checker.domain.FormatReport
import tw.nfc.m1checker.domain.M1AccessBits
import tw.nfc.m1checker.domain.ScanResult
import tw.nfc.m1checker.domain.SectorResult
import tw.nfc.m1checker.nfc.M1CardFormatter
import tw.nfc.m1checker.nfc.M1CardScanner
import java.util.concurrent.atomic.AtomicBoolean

enum class NfcAvailability {
    READY,
    DISABLED,
    NO_HARDWARE
}

sealed interface FormatModeState {
    /** 預設安全唯讀檢測模式 */
    data object Idle : FormatModeState

    /** 已啟用格式化模式，等待使用者將卡片貼近手機背面 */
    data class Armed(
        val expectedUidHex: String?,
        val customKeyHex: String?
    ) : FormatModeState

    /** 正在執行格式化寫入 */
    data class Formatting(
        val current: Int,
        val total: Int
    ) : FormatModeState
}

data class MainUiState(
    val nfcAvailability: NfcAvailability = NfcAvailability.READY,
    val isScanning: Boolean = false,
    val scanProgressCurrent: Int = 0,
    val scanProgressTotal: Int = 0,
    val includeStandardPublicKeys: Boolean = false,
    val currentResult: ScanResult? = null,
    val history: List<ScanResult> = emptyList(),
    val selectedSector: SectorResult? = null,
    val formatMode: FormatModeState = FormatModeState.Idle,
    val lastFormatReport: FormatReport? = null
)

class MainViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private val operationInFlight = AtomicBoolean(false)

    fun updateNfcAvailability(availability: NfcAvailability) {
        _uiState.update { it.copy(nfcAvailability = availability) }
    }

    fun setIncludeStandardPublicKeys(enabled: Boolean) {
        _uiState.update { it.copy(includeStandardPublicKeys = enabled) }
    }

    fun selectHistoryItem(result: ScanResult) {
        _uiState.update {
            it.copy(
                currentResult = result,
                selectedSector = null
            )
        }
    }

    fun selectSector(sector: SectorResult?) {
        _uiState.update { it.copy(selectedSector = sector) }
    }

    fun clearHistory() {
        _uiState.update {
            it.copy(
                history = emptyList(),
                currentResult = null,
                selectedSector = null
            )
        }
    }

    fun armFormatMode(expectedUidHex: String?, customKeyHex: String?) {
        if (operationInFlight.get()) return
        val normalizedCustomKey = customKeyHex?.trim()?.takeIf { it.isNotEmpty() }
        _uiState.update {
            it.copy(
                formatMode = FormatModeState.Armed(
                    expectedUidHex = expectedUidHex?.trim()?.takeIf { uid -> uid.isNotEmpty() },
                    customKeyHex = normalizedCustomKey
                ),
                lastFormatReport = null,
                selectedSector = null
            )
        }
    }

    fun cancelFormatMode() {
        _uiState.update { state ->
            if (state.formatMode is FormatModeState.Armed) {
                state.copy(formatMode = FormatModeState.Idle)
            } else {
                state
            }
        }
    }

    fun dismissFormatReport() {
        _uiState.update { it.copy(lastFormatReport = null) }
    }

    fun onTagDiscovered(tag: Tag, onOperationFinished: () -> Unit) {
        if (!operationInFlight.compareAndSet(false, true)) return

        val snapshot = _uiState.value
        val armedState = snapshot.formatMode as? FormatModeState.Armed

        if (armedState != null) {
            runFormatOperation(
                tag = tag,
                armedState = armedState,
                includeStandardKeys = snapshot.includeStandardPublicKeys,
                onOperationFinished = onOperationFinished
            )
        } else {
            runReadOnlyScan(
                tag = tag,
                includeStandardKeys = snapshot.includeStandardPublicKeys,
                onOperationFinished = onOperationFinished
            )
        }
    }

    private fun runReadOnlyScan(
        tag: Tag,
        includeStandardKeys: Boolean,
        onOperationFinished: () -> Unit
    ) {
        _uiState.update {
            it.copy(
                isScanning = true,
                scanProgressCurrent = 0,
                scanProgressTotal = 0,
                selectedSector = null
            )
        }

        viewModelScope.launch(Dispatchers.IO) {
            try {
                val result = M1CardScanner.scanTag(
                    tag = tag,
                    includeStandardPublicKeys = includeStandardKeys
                ) { scanned, total ->
                    _uiState.update { state ->
                        state.copy(
                            scanProgressCurrent = scanned,
                            scanProgressTotal = total
                        )
                    }
                }

                _uiState.update { state ->
                    val updatedHistory = (listOf(result) + state.history).take(30)
                    state.copy(
                        isScanning = false,
                        currentResult = result,
                        history = updatedHistory,
                        selectedSector = null
                    )
                }
                onOperationFinished()
            } finally {
                operationInFlight.set(false)
            }
        }
    }

    private fun runFormatOperation(
        tag: Tag,
        armedState: FormatModeState.Armed,
        includeStandardKeys: Boolean,
        onOperationFinished: () -> Unit
    ) {
        val customKeyBytes = runCatching {
            armedState.customKeyHex?.let { M1AccessBits.parseOptionalHexKey(it) }
        }.getOrNull()

        _uiState.update {
            it.copy(
                formatMode = FormatModeState.Formatting(current = 0, total = 0),
                lastFormatReport = null,
                selectedSector = null
            )
        }

        viewModelScope.launch(Dispatchers.IO) {
            try {
                val report = M1CardFormatter.formatTag(
                    tag = tag,
                    expectedUidHex = armedState.expectedUidHex,
                    customKeyBytes = customKeyBytes
                ) { processed, total ->
                    _uiState.update { state ->
                        state.copy(
                            formatMode = FormatModeState.Formatting(
                                current = processed,
                                total = total
                            )
                        )
                    }
                }

                // 格式化成功或部分成功後，若卡片仍貼在感應區，順便自動重掃更新主畫面狀態
                val refreshedScan = if (
                    report.overallStatus == FormatOverallStatus.SUCCESS ||
                    report.overallStatus == FormatOverallStatus.PARTIAL_SUCCESS
                ) {
                    runCatching {
                        M1CardScanner.scanTag(
                            tag = tag,
                            includeStandardPublicKeys = includeStandardKeys
                        ) { _, _ -> }
                    }.getOrNull()?.takeIf {
                        it.classification != EncryptionClassification.INCOMPLETE
                    }
                } else {
                    null
                }

                _uiState.update { state ->
                    val updatedHistory = if (refreshedScan != null) {
                        (listOf(refreshedScan) + state.history).take(30)
                    } else {
                        state.history
                    }
                    state.copy(
                        formatMode = FormatModeState.Idle,
                        lastFormatReport = report,
                        currentResult = refreshedScan ?: state.currentResult,
                        history = updatedHistory,
                        selectedSector = null
                    )
                }
                onOperationFinished()
            } finally {
                operationInFlight.set(false)
            }
        }
    }
}
