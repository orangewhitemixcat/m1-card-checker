package tw.nfc.m1checker.ui

import android.widget.Toast
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import tw.nfc.m1checker.domain.Block0Info
import tw.nfc.m1checker.domain.CardClassifier
import tw.nfc.m1checker.domain.EncryptionClassification
import tw.nfc.m1checker.domain.ScanResult
import tw.nfc.m1checker.domain.SectorResult
import tw.nfc.m1checker.ui.theme.StatusPalette
import tw.nfc.m1checker.ui.theme.rememberStatusPalette

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    state: MainUiState,
    onOpenNfcSettings: () -> Unit,
    onToggleStandardPublicKeys: (Boolean) -> Unit,
    onSelectHistoryItem: (ScanResult) -> Unit,
    onClearHistory: () -> Unit,
    onSelectSector: (SectorResult?) -> Unit
) {
    val palette = rememberStatusPalette()
    var showSettingsDialog by remember { mutableStateOf(false) }
    var showHistorySheet by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "M1 卡片型態檢測",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "無加密 / 半加密 / 全加密 唯讀檢測",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                ),
                actions = {
                    IconButton(onClick = { showHistorySheet = true }) {
                        BadgedBox(
                            badge = {
                                if (state.history.isNotEmpty()) {
                                    Badge { Text(state.history.size.toString()) }
                                }
                            }
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.History,
                                contentDescription = "掃描紀錄"
                            )
                        }
                    }
                    IconButton(onClick = { showSettingsDialog = true }) {
                        Icon(
                            imageVector = Icons.Rounded.Tune,
                            contentDescription = "檢測設定與說明"
                        )
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // NFC 硬體或開關異常提示
            if (state.nfcAvailability != NfcAvailability.READY) {
                NfcStatusBanner(
                    availability = state.nfcAvailability,
                    onOpenNfcSettings = onOpenNfcSettings
                )
            }

            // 即時掃描進度條
            if (state.isScanning) {
                ScanningProgressCard(
                    current = state.scanProgressCurrent,
                    total = state.scanProgressTotal
                )
            }

            // 尚未掃描或已顯示結果
            val result = state.currentResult
            if (result == null) {
                WaitingForCardSection(
                    isNfcReady = state.nfcAvailability == NfcAvailability.READY,
                    palette = palette
                )
            } else {
                ClassificationHeroCard(result = result, palette = palette)
                CardMetadataCard(result = result)
                if (result.block0Info != null) {
                    Block0InfoCard(
                        block0 = result.block0Info,
                        palette = palette
                    )
                } else if (result.cardSpec.isLikelyMifareClassic && result.sectors.isNotEmpty()) {
                    Block0UnavailableCard()
                }
                if (result.sectors.isNotEmpty()) {
                    SectorGridCard(
                        result = result,
                        selectedSector = state.selectedSector,
                        palette = palette,
                        onSelectSector = onSelectSector
                    )
                }
                ReadOnlyNoticeFooter(includeStandardPublicKeys = result.includedStandardPublicKeys)
            }
        }
    }

    // 檢測設定與判定規則說明對話框
    if (showSettingsDialog) {
        SettingsAndRuleDialog(
            includeStandardPublicKeys = state.includeStandardPublicKeys,
            onToggleStandardPublicKeys = onToggleStandardPublicKeys,
            onDismiss = { showSettingsDialog = false }
        )
    }

    // 掃描紀錄底部抽屜
    if (showHistorySheet) {
        ModalBottomSheet(onDismissRequest = { showHistorySheet = false }) {
            HistorySheetContent(
                history = state.history,
                palette = palette,
                onSelect = {
                    onSelectHistoryItem(it)
                    showHistorySheet = false
                },
                onClear = {
                    onClearHistory()
                    showHistorySheet = false
                }
            )
        }
    }
}

@Composable
private fun NfcStatusBanner(
    availability: NfcAvailability,
    onOpenNfcSettings: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer
        ),
        shape = RoundedCornerShape(14.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Warning,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onErrorContainer
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (availability == NfcAvailability.NO_HARDWARE) {
                        "本裝置不支援 NFC 功能"
                    } else {
                        "手機 NFC 尚未開啟"
                    },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
                Text(
                    text = if (availability == NfcAvailability.NO_HARDWARE) {
                        "需要具備 NFC 感應硬體的 Android 手機才能檢測 M1 卡片。"
                    } else {
                        "請先開啟手機 NFC，再將 M1 卡片貼近手機背面感應。"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
            if (availability == NfcAvailability.DISABLED) {
                Button(onClick = onOpenNfcSettings) {
                    Icon(
                        imageVector = Icons.Rounded.Settings,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("開啟")
                }
            }
        }
    }
}

@Composable
private fun ScanningProgressCard(current: Int, total: Int) {
    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.primaryContainer
        ),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "正在檢測磁區，請勿移開卡片…",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onPrimaryContainer
                )
                if (total > 0) {
                    Text(
                        text = "$current / $total",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                }
            }
            if (total > 0) {
                LinearProgressIndicator(
                    progress = { (current.toFloat() / total.toFloat()).coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(3.dp))
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(3.dp))
                )
            }
        }
    }
}

@Composable
private fun WaitingForCardSection(
    isNfcReady: Boolean,
    palette: StatusPalette
) {
    val infiniteTransition = rememberInfiniteTransition(label = "nfcPulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 0.92f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(1100),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulseScale"
    )

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(92.dp)
                    .scale(if (isNfcReady) pulseScale else 1f)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.Nfc,
                    contentDescription = null,
                    modifier = Modifier.size(46.dp),
                    tint = MaterialTheme.colorScheme.primary
                )
            }

            Text(
                text = if (isNfcReady) "請將 M1 卡片貼近手機背面" else "等待 NFC 就緒",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center
            )

            Text(
                text = "感應時請保持貼緊約 1～2 秒，App 會自動逐一檢查所有磁區的出廠預設金鑰，快速判別無加密、半加密或全加密。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                LegendRow(
                    badgeText = "無加密",
                    description = "全卡所有磁區皆維持出廠預設金鑰（FF..FF）",
                    fg = palette.unencryptedFg,
                    bg = palette.unencryptedBg
                )
                LegendRow(
                    badgeText = "半加密",
                    description = "部分磁區或單側金鑰仍為預設，其餘已設自訂金鑰",
                    fg = palette.semiEncryptedFg,
                    bg = palette.semiEncryptedBg
                )
                LegendRow(
                    badgeText = "全加密",
                    description = "所有磁區的 Key A 與 Key B 皆已修改為非預設金鑰",
                    fg = palette.fullEncryptedFg,
                    bg = palette.fullEncryptedBg
                )
            }
        }
    }
}

@Composable
private fun LegendRow(
    badgeText: String,
    description: String,
    fg: Color,
    bg: Color
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Surface(
            color = bg,
            shape = RoundedCornerShape(6.dp)
        ) {
            Text(
                text = badgeText,
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = fg
            )
        }
        Text(
            text = description,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ClassificationHeroCard(
    result: ScanResult,
    palette: StatusPalette
) {
    val (fg, bg, icon) = classificationVisual(result.classification, palette)

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = bg),
        border = BorderStroke(1.dp, fg.copy(alpha = 0.35f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(fg.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = fg,
                        modifier = Modifier.size(26.dp)
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = result.classification.title,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.ExtraBold,
                        color = fg
                    )
                    Text(
                        text = "${result.cardSpec.cardTypeName} ・ 掃描時間 ${result.scannedAtText}",
                        style = MaterialTheme.typography.labelMedium,
                        color = fg.copy(alpha = 0.85f)
                    )
                }
            }

            Text(
                text = CardClassifier.buildSummary(result),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )

            if (result.sectors.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    StatPill(
                        label = "完全預設 ${result.fullyDefaultSectorCount}/${result.totalSectors}",
                        fg = palette.unencryptedFg,
                        bg = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f)
                    )
                    if (result.partialDefaultSectorCount > 0) {
                        StatPill(
                            label = "單側預設 ${result.partialDefaultSectorCount}",
                            fg = palette.semiEncryptedFg,
                            bg = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f)
                        )
                    }
                    StatPill(
                        label = "已加密 ${result.fullyEncryptedSectorCount}/${result.totalSectors}",
                        fg = palette.fullEncryptedFg,
                        bg = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f)
                    )
                }
            }
        }
    }
}

@Composable
private fun StatPill(label: String, fg: Color, bg: Color) {
    Surface(
        color = bg,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(1.dp, fg.copy(alpha = 0.35f))
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = fg
        )
    }
}

@Composable
private fun CardMetadataCard(result: ScanResult) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "卡片基本資訊",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "UID（${result.uidLengthBytes} Bytes）",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = result.uidHex,
                        style = MaterialTheme.typography.bodyLarge,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                IconButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(result.uidHex))
                        Toast.makeText(context, "已複製 UID", Toast.LENGTH_SHORT).show()
                    }
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = "複製 UID",
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                InfoCell(
                    label = "ATQA",
                    value = result.atqaHex ?: "-",
                    monospace = true,
                    modifier = Modifier.weight(1f)
                )
                InfoCell(
                    label = "SAK",
                    value = result.sakHex ?: "-",
                    monospace = true,
                    modifier = Modifier.weight(1f)
                )
                InfoCell(
                    label = "磁區數",
                    value = if (result.totalSectors > 0) "${result.totalSectors}" else "-",
                    monospace = true,
                    modifier = Modifier.weight(1f)
                )
            }

            InfoCell(
                label = "支援協定（Tech）",
                value = result.techList.joinToString(" · ").ifEmpty { "-" },
                monospace = false
            )
        }
    }
}

@Composable
private fun Block0InfoCard(
    block0: Block0Info,
    palette: StatusPalette
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val tokens = block0.rawHex.split(" ")
    val line1 = tokens.take(8).joinToString(" ")
    val line2 = tokens.drop(8).joinToString(" ")
    val mfgRangeLabel = if (block0.bccHex != null) "廠商區（Byte 8～15）" else "廠商區（Byte 10～15）"

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Memory,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = "Block 0 晶片特徵（參考）",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                }
                IconButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(block0.rawHex))
                        Toast.makeText(context, "已複製 Block 0 原文", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = "複製 Block 0",
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            // 晶片特徵推斷摘要
            val isWarningHint = block0.bccValid == false
            Surface(
                color = if (isWarningHint) palette.semiEncryptedBg else MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                shape = RoundedCornerShape(10.dp)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = block0.chipHintTitle,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = if (isWarningHint) palette.semiEncryptedFg else MaterialTheme.colorScheme.onPrimaryContainer
                    )
                    Text(
                        text = block0.chipHintDetail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }

            // 若 Block 0 內紀錄的 SAK / ATQA 與感應回報不符，額外顯示提醒
            if (block0.sakAtqaMismatchWarning != null) {
                Surface(
                    color = palette.semiEncryptedBg,
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = palette.semiEncryptedFg,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = block0.sakAtqaMismatchWarning,
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.semiEncryptedFg
                        )
                    }
                }
            }

            // 16 Bytes 原文（每行 8 Bytes，避免窄螢幕斷字）
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = "Block 0 原文（16 Bytes）",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "00-07  $line1",
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "08-15  $line2",
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                InfoCell(
                    label = "UID 結構",
                    value = block0.uidStructureLabel,
                    monospace = false,
                    modifier = Modifier.weight(1f)
                )
                if (block0.bccHex != null && block0.bccValid != null) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "BCC 校驗",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = if (block0.bccValid) "${block0.bccHex} ✓ 正常" else "${block0.bccHex} ⚠ 異常",
                            style = MaterialTheme.typography.bodyMedium,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = if (block0.bccValid) palette.unencryptedFg else palette.fullEncryptedFg
                        )
                    }
                }
            }

            HorizontalDivider()

            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = mfgRangeLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = block0.manufacturerDataHex,
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    text = "ASCII：${block0.manufacturerDataAscii}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Text(
                text = "註：Block 0 在可改寫卡號卡片上可能遭修改，且 Android NFC 無法量測底層 PRNG 強弱，以上特徵僅供參考。",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun Block0UnavailableCard() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Memory,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "Sector 0 已加密或受限，無法唯讀取得 Block 0 廠商區塊。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun InfoCell(
    label: String,
    value: String,
    monospace: Boolean,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
private fun SectorGridCard(
    result: ScanResult,
    selectedSector: SectorResult?,
    palette: StatusPalette,
    onSelectSector: (SectorResult?) -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "磁區加密明細（點擊查看）",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Key A 預設 ${result.keyADefaultCount} / Key B 預設 ${result.keyBDefaultCount}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            // 4 欄式磁區總覽網格
            val rows = result.sectors.chunked(4)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                rows.forEach { rowItems ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        rowItems.forEach { sector ->
                            SectorCell(
                                sector = sector,
                                isSelected = selectedSector?.sectorIndex == sector.sectorIndex,
                                palette = palette,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    if (selectedSector?.sectorIndex == sector.sectorIndex) {
                                        onSelectSector(null)
                                    } else {
                                        onSelectSector(sector)
                                    }
                                }
                            )
                        }
                        repeat(4 - rowItems.size) {
                            Spacer(modifier = Modifier.weight(1f))
                        }
                    }
                }
            }

            // 點選磁區後的單一磁區詳細資訊
            if (selectedSector != null) {
                HorizontalDivider()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "磁區 S%02d（共 %d 個區塊）".format(
                            selectedSector.sectorIndex,
                            selectedSector.blockCount
                        ),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Key A：${
                            selectedSector.keyAMatched?.let { "${it.shortLabel} (${it.displayHex})" }
                                ?: "已加密（非預設金鑰）"
                        }",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = "Key B：${
                            selectedSector.keyBMatched?.let { "${it.shortLabel} (${it.displayHex})" }
                                ?: "已加密（非預設金鑰）"
                        }",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}

@Composable
private fun SectorCell(
    sector: SectorResult,
    isSelected: Boolean,
    palette: StatusPalette,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val (fg, bg) = when {
        sector.isFullyDefault -> palette.unencryptedFg to palette.unencryptedBg
        sector.isPartiallyDefault -> palette.semiEncryptedFg to palette.semiEncryptedBg
        else -> palette.fullEncryptedFg to palette.fullEncryptedBg
    }

    val statusCode = when {
        sector.isFullyDefault -> "A✓ B✓"
        sector.keyAMatched != null -> "A✓ B🔒"
        sector.keyBMatched != null -> "A🔒 B✓"
        else -> "已加密"
    }

    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        color = bg,
        border = BorderStroke(
            width = if (isSelected) 2.dp else 1.dp,
            color = if (isSelected) MaterialTheme.colorScheme.primary else fg.copy(alpha = 0.35f)
        )
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 4.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = "S%02d".format(sector.sectorIndex),
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = fg
            )
            Text(
                text = statusCode,
                style = MaterialTheme.typography.labelSmall,
                color = fg,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun ReadOnlyNoticeFooter(includeStandardPublicKeys: Boolean) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Icon(
            imageVector = Icons.Rounded.Info,
            contentDescription = null,
            modifier = Modifier.size(16.dp),
            tint = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = if (includeStandardPublicKeys) {
                "唯讀檢測模式：僅驗證出廠預設（FF..FF）、MAD 與 NDEF 公開金鑰，不進行破解或寫入。"
            } else {
                "唯讀檢測模式：僅驗證出廠預設金鑰（FF FF FF FF FF FF），不進行破解或寫入。"
            },
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun SettingsAndRuleDialog(
    includeStandardPublicKeys: Boolean,
    onToggleStandardPublicKeys: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("檢測選項與判定說明") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "包含公開標準金鑰（MAD / NDEF）",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "關閉時僅檢查 FF FF FF FF FF FF；開啟後會一併辨識官方公開的 MAD（A0..A5）與 NFC Forum（D3..F7）金鑰。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Switch(
                        checked = includeStandardPublicKeys,
                        onCheckedChange = onToggleStandardPublicKeys
                    )
                }

                HorizontalDivider()

                Text(
                    text = "判定標準：\n• 無加密：所有磁區的 Key A 與 Key B 皆為預設金鑰。\n• 半加密：至少 1 個磁區（或單側金鑰）為預設，同時存在已加密金鑰。\n• 全加密：所有磁區的 Key A 與 Key B 均非預設金鑰。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("完成")
            }
        }
    )
}

@Composable
private fun HistorySheetContent(
    history: List<ScanResult>,
    palette: StatusPalette,
    onSelect: (ScanResult) -> Unit,
    onClear: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp)
            .padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "本次掃描紀錄（${history.size}）",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            if (history.isNotEmpty()) {
                TextButton(onClick = onClear) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteOutline,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("清除")
                }
            }
        }

        if (history.isEmpty()) {
            Text(
                text = "尚未掃描任何卡片。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 20.dp)
            )
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                items(history, key = { it.id }) { item ->
                    val (fg, bg, _) = classificationVisual(item.classification, palette)
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelect(item) },
                        shape = RoundedCornerShape(12.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceVariant
                        )
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = item.uidHex,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "${item.cardSpec.cardTypeName} ・ ${item.scannedAtText}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Surface(
                                color = bg,
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Text(
                                    text = item.classification.badgeText,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = fg
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun classificationVisual(
    classification: EncryptionClassification,
    palette: StatusPalette
): Triple<Color, Color, ImageVector> {
    return when (classification) {
        EncryptionClassification.UNENCRYPTED ->
            Triple(palette.unencryptedFg, palette.unencryptedBg, Icons.Rounded.CheckCircle)
        EncryptionClassification.SEMI_ENCRYPTED ->
            Triple(palette.semiEncryptedFg, palette.semiEncryptedBg, Icons.Rounded.LockOpen)
        EncryptionClassification.FULL_ENCRYPTED ->
            Triple(palette.fullEncryptedFg, palette.fullEncryptedBg, Icons.Rounded.Lock)
        EncryptionClassification.UNSUPPORTED_DEVICE,
        EncryptionClassification.INCOMPLETE ->
            Triple(palette.semiEncryptedFg, palette.semiEncryptedBg, Icons.Rounded.Warning)
        EncryptionClassification.NOT_MIFARE_CLASSIC ->
            Triple(palette.neutralFg, palette.neutralBg, Icons.Rounded.Info)
    }
}
