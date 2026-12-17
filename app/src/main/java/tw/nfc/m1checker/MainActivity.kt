package tw.nfc.m1checker

import android.content.Context
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import tw.nfc.m1checker.ui.MainScreen
import tw.nfc.m1checker.ui.MainViewModel
import tw.nfc.m1checker.ui.NfcAvailability
import tw.nfc.m1checker.ui.theme.M1CheckerTheme

class MainActivity : ComponentActivity(), NfcAdapter.ReaderCallback {

    private val viewModel: MainViewModel by viewModels()
    private var nfcAdapter: NfcAdapter? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        nfcAdapter = NfcAdapter.getDefaultAdapter(this)

        setContent {
            M1CheckerTheme {
                val state by viewModel.uiState.collectAsStateWithLifecycle()
                MainScreen(
                    state = state,
                    onOpenNfcSettings = { openNfcSettings() },
                    onToggleStandardPublicKeys = viewModel::setIncludeStandardPublicKeys,
                    onSelectHistoryItem = viewModel::selectHistoryItem,
                    onClearHistory = viewModel::clearHistory,
                    onSelectSector = viewModel::selectSector,
                    onArmFormatMode = viewModel::armFormatMode,
                    onCancelFormatMode = viewModel::cancelFormatMode,
                    onDismissFormatReport = viewModel::dismissFormatReport
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val adapter = nfcAdapter ?: NfcAdapter.getDefaultAdapter(this).also { nfcAdapter = it }
        when {
            adapter == null -> {
                viewModel.updateNfcAvailability(NfcAvailability.NO_HARDWARE)
            }
            !adapter.isEnabled -> {
                viewModel.updateNfcAvailability(NfcAvailability.DISABLED)
            }
            else -> {
                viewModel.updateNfcAvailability(NfcAvailability.READY)
                // 使用 ReaderMode 並略過系統自動 NDEF 檢查，避免干擾 M1 磁區驗證
                val flags = NfcAdapter.FLAG_READER_NFC_A or
                    NfcAdapter.FLAG_READER_NFC_B or
                    NfcAdapter.FLAG_READER_NFC_F or
                    NfcAdapter.FLAG_READER_NFC_V or
                    NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
                adapter.enableReaderMode(this, this, flags, null)
            }
        }
    }

    override fun onPause() {
        super.onPause()
        // 離開前景時自動解除格式化待命，避免返回 App 時忘記處於寫入模式而誤刷卡片
        viewModel.cancelFormatMode()
        runCatching { nfcAdapter?.disableReaderMode(this) }
    }

    override fun onTagDiscovered(tag: Tag) {
        viewModel.onTagDiscovered(tag) {
            triggerHapticFeedback()
        }
    }

    private fun openNfcSettings() {
        val intent = Intent(Settings.ACTION_NFC_SETTINGS)
        runCatching { startActivity(intent) }
            .onFailure { startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }

    private fun triggerHapticFeedback() {
        runCatching {
            val vibrator: Vibrator? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val manager = getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
                manager?.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
            }
            vibrator?.vibrate(
                VibrationEffect.createOneShot(45L, VibrationEffect.DEFAULT_AMPLITUDE)
            )
        }
    }
}
