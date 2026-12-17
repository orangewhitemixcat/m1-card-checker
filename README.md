# M1 卡片型態檢測器（Android APK 獨立專案）

使用 **Kotlin + Jetpack Compose (Material 3)** 製作的離線 NFC 唯讀檢測 App，用於快速判斷 MIFARE Classic（M1）卡片屬於 **無加密**、**半加密** 或 **全加密**。

> 本專案為完全獨立的 Android 專案，無需任何網路權限。僅驗證 Android 官方 SDK 公開的出廠預設金鑰（`FF FF FF FF FF FF`，可選含 MAD／NDEF 公開金鑰），**不包含任何金鑰破解、字典爆破、寫入或複製功能**。

## 主要功能

- **一貼即判加密型態**：
  - **無加密（綠）**：全卡所有磁區的 Key A 與 Key B 皆為預設金鑰。
  - **半加密（橘）**：部分磁區（或單側金鑰）仍為預設，其餘已修改為自訂金鑰。
  - **全加密（紅）**：所有磁區的 Key A 與 Key B 皆非預設金鑰。
- **卡片硬體規格辨識（ATQA / SAK）**：
  - 自動識別 MIFARE Classic Mini / 1K (S50) / 4K (S70) / Plus，以及非 M1 卡（如 Ultralight、NTAG、DESFire、ISO-DEP CPU 卡、FeliCa 等）。
  - 顯示 UID（支援一鍵複製）、ATQA（NXP 標準位元組序）、SAK 與支援技術清單。
- **Block 0 出廠廠商區塊解析（v1.1.0 新增）**：
  - 當 Sector 0 使用預設金鑰（未加密）時，自動唯讀讀取 16 Bytes Block 0 原文（支援一鍵複製），驗證 4-Byte UID 的 BCC 校驗碼、比對 Block 0 與感應回報的 SAK/ATQA 一致性，並顯示 7-Byte UID ISO 製造商碼或常見廠商特徵（如復旦微電子 `FM11RF08` 的 `bcdefghi`、英飛凌 `SAK 88` 等）。
- **磁區狀態視覺化網格**：
  - 以 4 欄網格呈現每個磁區（`S00`～`S15` 或 `S39`）的 Key A / Key B 狀態，點擊磁區即可查看細節。
- **手機硬體相容性偵測**：
  - 若感應到 M1 卡片但手機 NFC 晶片不支援 `MifareClassic`（例如部分非 NXP NFC 晶片機型），會明確提示而非閃退。
- **本次掃描紀錄**：
  - 自動保留最近 30 筆掃描紀錄，方便連續檢測多張卡片並快速比對。

## 專案結構

```text
m1-card-checker/
├── .github/workflows/android-build.yml   # GitHub Actions 自動測試並產出 Debug APK
├── app/src/main/
│   ├── AndroidManifest.xml               # NFC / VIBRATE 權限（無網路權限）
│   └── java/tw/nfc/m1checker/
│       ├── MainActivity.kt               # NfcAdapter.enableReaderMode 與震動回饋
│       ├── domain/
│       │   ├── CardModels.kt             # 資料模型與公開預設金鑰定義
│       │   ├── AtqaSakIdentifier.kt      # NXP AN10833 ATQA/SAK 卡片識別
│       │   └── CardClassifier.kt         # 無加密 / 半加密 / 全加密 判定引擎
│       ├── nfc/
│       │   └── M1CardScanner.kt          # MifareClassic 逐磁區唯讀檢測
│       └── ui/
│           ├── MainViewModel.kt          # 掃描進度與歷史紀錄狀態管理
│           ├── MainScreen.kt             # Material 3 介面與磁區狀態網格
│           └── theme/Theme.kt            # 淺色 / 深色主題與狀態配色
└── app/src/test/java/tw/nfc/m1checker/
    └── M1CardLogicTest.kt                # 卡片識別與分類規則單元測試
```

## 如何編譯取得 APK

### 方式一：透過 GitHub Actions（免安裝 Android Studio）
1. 將 `m1-card-checker/` 資料夾單獨推送至你的 GitHub 儲存庫（`main` 分支）。
2. 前往該儲存庫的 **Actions** 頁籤，等待 **Android CI Build** 執行完成。
3. 在 Artifacts 區下載 `m1-card-checker-debug-apk` 並解壓縮，即可取得可安裝於 Android 手機的 `.apk` 檔。

### 方式二：透過 Android Studio 本機編譯
1. 使用 **Android Studio**（建議 Ladybug 2024.2 以上版本，內建 JDK 17）直接開啟 `m1-card-checker` 資料夾。
2. 等待 Gradle Sync 完成後，點選選單 **Build → Build Bundle(s) / APK(s) → Build APK(s)**。
3. 編譯完成後於 `app/build/outputs/apk/debug/app-debug.apk` 取得 APK，或直接連接手機點 **Run** 安裝測試。

## 硬體注意事項

- 請確認測試用的 Android 手機具備支援 **MIFARE Classic** 的 NFC 晶片（多數搭載 NXP 晶片的機型皆支援；部分機型如部分 Pixel 或早期特定機型僅能讀到 UID/ATQA/SAK，無法執行 M1 磁區驗證，App 會自動提示）。
- 掃描時請將卡片平貼手機背面 NFC 感應區約 **1～2 秒**，直到感覺輕微震動再移開。
