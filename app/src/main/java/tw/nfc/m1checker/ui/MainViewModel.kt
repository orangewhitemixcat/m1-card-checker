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
import tw.nfc.m1checker.domain.ScanResult
import tw.nfc.m1checker.domain.SectorResult
import tw.nfc.m1checker.nfc.M1CardScanner
import java.util.concurrent.atomic.AtomicBoolean

enum class NfcAvailability {
    READY,
    DISABLED,
    NO_HARDWARE
}

data class MainUiState(
    val nfcAvailability: NfcAvailability = NfcAvailability.READY,
    val isScanning: Boolean = false,
    val scanProgressCurrent: Int = 0,
    val scanProgressTotal: Int = 0,
    val includeStandardPublicKeys: Boolean = false,
    val currentResult: ScanResult? = null,
    val history: List<ScanResult> = emptyList(),
    val selectedSector: SectorResult? = null
)

class MainViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private val scanInFlight = AtomicBoolean(false)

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

    fun onTagDiscovered(tag: Tag, onScanFinished: () -> Unit) {
        if (!scanInFlight.compareAndSet(false, true)) return

        val includeStandardKeys = _uiState.value.includeStandardPublicKeys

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
                onScanFinished()
            } finally {
                scanInFlight.set(false)
            }
        }
    }
}
