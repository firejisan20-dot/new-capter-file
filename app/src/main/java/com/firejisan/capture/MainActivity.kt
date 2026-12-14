package com.firejisan.capture

import android.Manifest
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Outline
import android.graphics.drawable.Drawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewOutlineProvider
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.Toast
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.firejisan.capture.databinding.ActivityMainBinding
import com.firejisan.capture.databinding.DialogAppPickerBinding
import com.firejisan.capture.databinding.DialogCaptureModeBinding
import com.firejisan.capture.databinding.DialogDecProtobufBinding
import com.firejisan.capture.databinding.DialogMajorLoginBinding
import com.firejisan.capture.databinding.DialogSessionFilesBinding
import com.firejisan.capture.databinding.ItemAppPickerBinding
import com.firejisan.capture.databinding.ItemSessionFileBinding
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var logAdapter: LogAdapter

    private var activeFilter: PacketTag? = null
    private var activeTransportFilter: TransportFilter = TransportFilter.ALL
    private var requestedNotificationsOnce = false
    private var overlayPromptSkippedThisSession = false
    private var pulseAnimator: ObjectAnimator? = null

    private var pendingTargetPackage: String? = null
    private var pendingTargetAppName: String? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnServiceAndLaunchTarget()
        } else {
            Toast.makeText(this, R.string.toast_vpn_denied, Toast.LENGTH_SHORT).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        continueAfterNotificationPermission()
    }

    private val overlayPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        openTargetAppPickerDialog()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.BLACK),
            navigationBarStyle = SystemBarStyle.dark(Color.BLACK)
        )
        super.onCreate(savedInstanceState)

        SessionStorageManager.init(this)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        applySystemBarInsets()
        applyCircularLogoClips()
        binding.neonBorderGlow.cornerRadiusDp = 14f
        setupRecyclerView()
        setupButtons()
        setupFilterButtons()
        observeCaptureState()
    }

    override fun onDestroy() {
        pulseAnimator?.cancel()
        super.onDestroy()
    }

    private fun applySystemBarInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.rootLayout) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
    }

    private fun applyCircularLogoClips() {
        val ovalOutline = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) {
                outline.setOval(0, 0, view.width, view.height)
            }
        }
        binding.ivBrandLogo.outlineProvider = ovalOutline
        binding.ivBrandLogo.clipToOutline = true

        binding.ivEmptyRadar.outlineProvider = ovalOutline
        binding.ivEmptyRadar.clipToOutline = true
    }

    private fun setupRecyclerView() {
        logAdapter = LogAdapter(
            onMajorLoginClick = { openMajorLoginChapterDialog() },
            onDecodeHexClick = { hex -> openDeCProtobufDialog(hex) }
        )
        binding.rvLogs.apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = logAdapter
            itemAnimator = null
            setHasFixedSize(false)
        }
    }

    private fun setupButtons() {
        binding.btnStartStop.setOnClickListener { view ->
            animateTap(view)
            if (CaptureVpnService.isRunning.value || RootCaptureService.isRunning.value) {
                stopActiveCapture()
            } else {
                beginCaptureFlow()
            }
        }

        binding.btnClear.setOnClickListener { view ->
            animateTap(view)
            CaptureVpnService.clearLogs()
            Toast.makeText(this, R.string.toast_logs_cleared, Toast.LENGTH_SHORT).show()
        }

        binding.btnFiles.setOnClickListener { view ->
            animateTap(view)
            openSessionFilesDialog(preselectBotConfig = false)
        }

        binding.layoutBotMonitor.setOnClickListener { view ->
            animateTap(view)
            openMajorLoginChapterDialog()
        }

        binding.btnFfOnly.setOnClickListener { view ->
            animateTap(view)
            val next = !FilterEngine.gameOnlyFilter.value
            FilterEngine.setGameOnlyFilter(next)
            if (CaptureVpnService.isRunning.value || RootCaptureService.isRunning.value) {
                Toast.makeText(this, R.string.toast_ff_mode_restart, Toast.LENGTH_SHORT).show()
            }
        }

        binding.btnOpenFfQuick.setOnClickListener { view ->
            animateTap(view)
            val pkg = CaptureVpnService.findInstalledFreeFirePackage(this)
            if (pkg != null) {
                launchPackage(pkg)
            } else {
                Toast.makeText(this, R.string.toast_ff_not_installed, Toast.LENGTH_SHORT).show()
                openTargetAppPickerDialog()
            }
        }

        binding.btnCaptureMode.setOnClickListener { view ->
            animateTap(view)
            openCaptureModeSelectorDialog()
        }

        binding.btnDecodeHex.setOnClickListener { view ->
            animateTap(view)
            openDeCProtobufDialog("")
        }

        binding.layoutSessionPill.setOnClickListener { view ->
            animateTap(view)
            val transitionEntry = FilterEngine.toggleSessionModeManual()
            if (transitionEntry != null) {
                CaptureVpnService.appendLog(transitionEntry)
            }
        }
    }

    private fun setupFilterButtons() {
        val filterMap = mapOf<MaterialButton, PacketTag?>(
            binding.btnFilterAll to null,
            binding.btnFilterMajorLogin to PacketTag.MAJOR_LOGIN,
            binding.btnFilterLobby to PacketTag.LOBBY,
            binding.btnFilterMatch to PacketTag.MATCH,
            binding.btnFilterMovement to PacketTag.MOVEMENT,
            binding.btnFilterGuestGen to PacketTag.GUEST_GEN
        )

        fun refreshFilterSelection() {
            val selectedColor = ContextCompat.getColorStateList(this, R.color.accent_red)
            val unselectedColor = ContextCompat.getColorStateList(this, R.color.surface_elevated)
            filterMap.forEach { (button, tag) ->
                button.backgroundTintList = if (tag == activeFilter) selectedColor else unselectedColor
            }
        }

        filterMap.forEach { (button, tag) ->
            button.setOnClickListener {
                activeFilter = tag
                refreshFilterSelection()
                renderLogs(CaptureVpnService.logs.value)
            }
        }
        refreshFilterSelection()

        val protoMap = mapOf(
            binding.btnProtoAll to TransportFilter.ALL,
            binding.btnProtoHttp to TransportFilter.HTTP,
            binding.btnProtoTcp to TransportFilter.TCP,
            binding.btnProtoUdp to TransportFilter.UDP
        )

        fun refreshProtoSelection() {
            val selectedColor = ContextCompat.getColorStateList(this, R.color.accent_dark_red)
            val unselectedColor = ContextCompat.getColorStateList(this, R.color.surface_elevated)
            protoMap.forEach { (button, proto) ->
                button.backgroundTintList = if (proto == activeTransportFilter) selectedColor else unselectedColor
            }
        }

        protoMap.forEach { (button, proto) ->
            button.setOnClickListener {
                activeTransportFilter = proto
                refreshProtoSelection()
                renderLogs(CaptureVpnService.logs.value)
            }
        }
        refreshProtoSelection()
    }

    private fun observeCaptureState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    combine(
                        CaptureVpnService.isRunning,
                        FilterEngine.sessionMode,
                        CaptureVpnService.captureTargetLabel,
                        FilterEngine.gameOnlyFilter,
                        FilterEngine.botSnapshot,
                        CaptureVpnService.logs,
                        FilterEngine.captureEngineMode
                    ) { values ->
                        UiState(
                            running = values[0] as Boolean,
                            sessionMode = values[1] as SessionMode,
                            targetLabel = values[2] as String,
                            gameOnly = values[3] as Boolean,
                            snapshot = values[4] as BotUpdateSnapshot,
                            logs = @Suppress("UNCHECKED_CAST") (values[5] as List<LogEntry>),
                            engineMode = values[6] as CaptureEngineMode
                        )
                    }.collect { state ->
                        updateRunningUi(
                            state.running,
                            state.sessionMode,
                            state.targetLabel,
                            state.gameOnly,
                            state.snapshot,
                            state.engineMode
                        )
                        renderLogs(state.logs)
                    }
                }

                launch {
                    RootCaptureService.rootErrorEvent.collect { err ->
                        if (!err.isNullOrBlank()) {
                            Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                            RootCaptureService.clearRootError()
                            FilterEngine.setCaptureEngineMode(CaptureEngineMode.NORMAL_VPN)
                        }
                    }
                }
            }
        }
    }

    private fun updateRunningUi(
        running: Boolean,
        sessionMode: SessionMode,
        targetLabel: String,
        gameOnly: Boolean,
        snapshot: BotUpdateSnapshot,
        engineMode: CaptureEngineMode
    ) {
        binding.tvCaptureTarget.text = if (running) {
            targetLabel
        } else {
            getString(R.string.brand_subtitle)
        }

        binding.tvBlueprintRow1.text = getString(
            R.string.blueprint_row1_format,
            snapshot.detectedVersion,
            snapshot.unityVersion,
            snapshot.region,
            snapshot.deviceName
        )
        binding.tvBlueprintRow2.text = getString(
            R.string.blueprint_row2_format,
            snapshot.accountName,
            snapshot.accountUid,
            snapshot.tcpOnlineAddr,
            snapshot.detectedGameMode,
            snapshot.detectedModeId,
            if (snapshot.vpnTurboActive) "TURBO" else "STD"
        )

        binding.btnFfOnly.setText(
            if (gameOnly) R.string.action_ff_only_on else R.string.action_ff_only_off
        )
        binding.btnFfOnly.backgroundTintList = ContextCompat.getColorStateList(
            this,
            if (gameOnly) R.color.accent_dark_red else R.color.surface_elevated
        )

        binding.btnCaptureMode.setText(
            when (engineMode) {
                CaptureEngineMode.NORMAL_VPN -> R.string.mode_normal_vpn
                CaptureEngineMode.ROOT_TCPDUMP -> R.string.mode_root_sniffer
                CaptureEngineMode.TEMP_ROOT -> R.string.mode_temp_root
                CaptureEngineMode.SU_SHELL -> R.string.mode_su_shell
            }
        )
        binding.btnCaptureMode.backgroundTintList = ContextCompat.getColorStateList(
            this,
            if (engineMode.isRootBased) R.color.accent_dark_red else R.color.surface_elevated
        )

        if (running) {
            binding.btnStartStop.setText(R.string.action_stop_capture)
            binding.btnStartStop.backgroundTintList =
                ContextCompat.getColorStateList(this, R.color.accent_bright_red)

            binding.viewLivePulse.visibility = View.VISIBLE
            startLivePulse()

            val (statusRes, bgColor) = when (sessionMode) {
                SessionMode.IN_MATCH -> R.string.status_in_match to R.color.accent_bright_red
                SessionMode.LOBBY -> R.string.status_lobby to R.color.accent_red
                SessionMode.WAIT_LOGIN -> R.string.status_wait_login to R.color.accent_dark_red
                SessionMode.IDLE -> R.string.status_idle to R.color.surface_elevated
            }
            binding.tvSessionStatus.setText(statusRes)
            binding.layoutSessionPill.setBackgroundColor(ContextCompat.getColor(this, bgColor))
        } else {
            binding.btnStartStop.setText(R.string.action_start)
            binding.btnStartStop.backgroundTintList =
                ContextCompat.getColorStateList(this, R.color.accent_red)

            stopLivePulse()
            binding.viewLivePulse.visibility = View.GONE
            binding.tvSessionStatus.setText(R.string.status_idle)
            binding.layoutSessionPill.setBackgroundColor(
                ContextCompat.getColor(this, R.color.surface_elevated)
            )
        }
    }

    private fun beginCaptureFlow() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !requestedNotificationsOnce) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                requestedNotificationsOnce = true
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        continueAfterNotificationPermission()
    }

    private fun continueAfterNotificationPermission() {
        if (!Settings.canDrawOverlays(this) && !overlayPromptSkippedThisSession) {
            showOverlayPermissionDialog()
            return
        }
        openTargetAppPickerDialog()
    }

    private fun showOverlayPermissionDialog() {
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.overlay_perm_title)
            .setMessage(R.string.overlay_perm_message)
            .setPositiveButton(R.string.action_enable_overlay) { _, _ ->
                val intent = Intent(
                    Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:$packageName")
                )
                overlayPermissionLauncher.launch(intent)
            }
            .setNegativeButton(R.string.action_skip_overlay) { _, _ ->
                overlayPromptSkippedThisSession = true
                openTargetAppPickerDialog()
            }
            .create()

        dialog.setOnShowListener {
            dialog.window?.decorView?.setBackgroundColor(ContextCompat.getColor(this, R.color.surface_dark))
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.setTextColor(
                ContextCompat.getColor(this, R.color.accent_bright_red)
            )
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE)?.setTextColor(
                ContextCompat.getColor(this, R.color.white_70)
            )
        }
        dialog.show()
    }

    private fun openTargetAppPickerDialog() {
        val dialog = BottomSheetDialog(this)
        val pickerBinding = DialogAppPickerBinding.inflate(layoutInflater)
        dialog.setContentView(pickerBinding.root)

        pickerBinding.btnClosePicker.setOnClickListener { dialog.dismiss() }

        var allApps: List<TargetAppItem> = emptyList()

        fun renderAppList(query: String) {
            val trimmed = query.trim().lowercase(Locale.ROOT)
            val filtered = if (trimmed.isEmpty()) {
                allApps
            } else {
                allApps.filter {
                    it.label.lowercase(Locale.ROOT).contains(trimmed) ||
                        it.subtitle.lowercase(Locale.ROOT).contains(trimmed)
                }
            }

            pickerBinding.containerApps.removeAllViews()
            pickerBinding.tvPickerEmpty.visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE

            val inflater = LayoutInflater.from(this)
            filtered.forEach { item ->
                val itemBinding = ItemAppPickerBinding.inflate(
                    inflater,
                    pickerBinding.containerApps,
                    false
                )
                itemBinding.tvAppName.text = item.label
                itemBinding.tvAppPackage.text = item.subtitle
                itemBinding.tvRecommendedBadge.visibility =
                    if (item.isRecommended) View.VISIBLE else View.GONE
                if (item.icon != null) {
                    itemBinding.ivAppIcon.setImageDrawable(item.icon)
                } else {
                    itemBinding.ivAppIcon.setImageResource(R.drawable.fire_jisan_red_logo_1797160897291)
                }
                itemBinding.root.setOnClickListener {
                    dialog.dismiss()
                    pendingTargetPackage = item.packageName
                    pendingTargetAppName = item.label
                    prepareAndStartCapture()
                }
                pickerBinding.containerApps.addView(itemBinding.root)
            }
        }

        pickerBinding.etSearchApps.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                renderAppList(s?.toString().orEmpty())
            }
        })

        lifecycleScope.launch {
            allApps = withContext(Dispatchers.IO) {
                loadLaunchableTargetApps()
            }
            renderAppList(pickerBinding.etSearchApps.text?.toString().orEmpty())
        }

        dialog.show()
    }

    private fun loadLaunchableTargetApps(): List<TargetAppItem> {
        val pm = packageManager
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launcherIntent, 0)
        }

        val seenPackages = HashSet<String>()
        val recommended = mutableListOf<TargetAppItem>()
        val others = mutableListOf<TargetAppItem>()

        // Check known Free Fire packages first in case launcher query omits them
        CaptureVpnService.FREE_FIRE_PACKAGES.forEach { ffPkg ->
            if (seenPackages.add(ffPkg)) {
                runCatching {
                    val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getApplicationInfo(ffPkg, PackageManager.ApplicationInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getApplicationInfo(ffPkg, 0)
                    }
                    val label = pm.getApplicationLabel(appInfo).toString()
                    val icon = pm.getApplicationIcon(appInfo)
                    recommended.add(
                        TargetAppItem(
                            packageName = ffPkg,
                            label = label,
                            subtitle = ffPkg,
                            icon = icon,
                            isRecommended = true
                        )
                    )
                }
            }
        }

        resolved.forEach { ri ->
            val pkg = ri.activityInfo?.packageName ?: return@forEach
            if (pkg == packageName || !seenPackages.add(pkg)) return@forEach
            val label = ri.loadLabel(pm).toString()
            val icon = runCatching { ri.loadIcon(pm) }.getOrNull()
            val isFf = CaptureVpnService.FREE_FIRE_PACKAGES.contains(pkg) ||
                label.contains("free fire", ignoreCase = true)
            val entry = TargetAppItem(
                packageName = pkg,
                label = label,
                subtitle = pkg,
                icon = icon,
                isRecommended = isFf
            )
            if (isFf) recommended.add(entry) else others.add(entry)
        }

        others.sortBy { it.label.lowercase(Locale.ROOT) }

        val smartFallback = TargetAppItem(
            packageName = null,
            label = getString(R.string.picker_smart_filter_name),
            subtitle = getString(R.string.picker_smart_filter_pkg),
            icon = null,
            isRecommended = recommended.isEmpty()
        )

        return recommended + listOf(smartFallback) + others
    }

    private fun openSessionFilesDialog(preselectBotConfig: Boolean) {
        SessionStorageManager.refreshBotConfig(FilterEngine.botSnapshot.value)
        val dialog = BottomSheetDialog(this)
        val sheetBinding = DialogSessionFilesBinding.inflate(layoutInflater)
        dialog.setContentView(sheetBinding.root)

        var currentPreviewText = ""

        fun showPreview(info: SessionStorageManager.SessionFileInfo) {
            lifecycleScope.launch {
                val content = withContext(Dispatchers.IO) {
                    runCatching {
                        if (info.displayName.endsWith(".bin")) {
                            val bytes = info.file.readBytes()
                            "BINARY HEX (${bytes.size} bytes):\n" + PayloadDecoder.toFullHex(bytes, 4096)
                        } else {
                            val text = info.file.readText(Charsets.UTF_8)
                            if (text.length > 32_000) text.takeLast(32_000) else text
                        }
                    }.getOrDefault("Unable to read file.")
                }
                currentPreviewText = content
                sheetBinding.tvPreviewFileName.text = info.displayName
                sheetBinding.tvPreviewContent.text = content
                sheetBinding.layoutFileList.visibility = View.GONE
                sheetBinding.layoutFilePreview.visibility = View.VISIBLE
            }
        }

        fun loadFiles() {
            lifecycleScope.launch {
                val (sessionName, files) = withContext(Dispatchers.IO) {
                    SessionStorageManager.listSessionFiles(this@MainActivity)
                }

                sheetBinding.tvSessionFolderName.text = if (sessionName.isNotBlank()) {
                    sessionName
                } else {
                    "No session yet"
                }

                sheetBinding.containerFiles.removeAllViews()
                if (files.isEmpty()) {
                    sheetBinding.tvFilesEmpty.visibility = View.VISIBLE
                    sheetBinding.btnExportDownloads.isEnabled = false
                    sheetBinding.btnExportDownloads.alpha = 0.5f
                } else {
                    sheetBinding.tvFilesEmpty.visibility = View.GONE
                    sheetBinding.btnExportDownloads.isEnabled = true
                    sheetBinding.btnExportDownloads.alpha = 1f

                    val inflater = LayoutInflater.from(this@MainActivity)
                    files.forEach { info ->
                        val itemBinding = ItemSessionFileBinding.inflate(
                            inflater,
                            sheetBinding.containerFiles,
                            false
                        )
                        itemBinding.tvFileName.text = info.displayName
                        itemBinding.tvFileDesc.text = info.description
                        val sizeLabel = if (info.sizeBytes >= 1024) {
                            String.format(Locale.US, "%.1f KB", info.sizeBytes / 1024.0)
                        } else {
                            "${info.sizeBytes} B"
                        }
                        itemBinding.tvFileStats.text = when {
                            info.displayName == SessionStorageManager.BOT_CONFIG_FILE -> "CONFIG • $sizeLabel"
                            info.displayName == SessionStorageManager.VERSION_PIN_FILE -> "PIN • $sizeLabel"
                            info.displayName.endsWith(".json") -> "JSON • $sizeLabel"
                            info.displayName.endsWith(".bin") -> "RAW BIN • $sizeLabel"
                            info.displayName.endsWith(".csv") -> "${info.entryCount} IDs • $sizeLabel"
                            else -> "${info.entryCount} logs • $sizeLabel"
                        }
                        itemBinding.root.setOnClickListener {
                            showPreview(info)
                        }
                        sheetBinding.containerFiles.addView(itemBinding.root)
                    }

                    if (preselectBotConfig) {
                        files.firstOrNull { it.displayName == SessionStorageManager.BOT_CONFIG_FILE }
                            ?.let { showPreview(it) }
                    }
                }
            }
        }

        sheetBinding.btnCloseDialog.setOnClickListener { dialog.dismiss() }
        sheetBinding.btnBackToList.setOnClickListener {
            sheetBinding.layoutFilePreview.visibility = View.GONE
            sheetBinding.layoutFileList.visibility = View.VISIBLE
        }
        sheetBinding.btnCopyFile.setOnClickListener {
            if (currentPreviewText.isNotBlank()) {
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("Fire Jisan", currentPreviewText))
                Toast.makeText(this, R.string.toast_copied, Toast.LENGTH_SHORT).show()
            }
        }
        sheetBinding.btnExportDownloads.setOnClickListener {
            lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) {
                    SessionStorageManager.exportAllSessionFilesToDownloads(this@MainActivity)
                }
                res.onSuccess { dest ->
                    Toast.makeText(
                        this@MainActivity,
                        getString(R.string.toast_export_success, dest),
                        Toast.LENGTH_LONG
                    ).show()
                }.onFailure { err ->
                    Toast.makeText(
                        this@MainActivity,
                        getString(R.string.toast_export_failed, err.message ?: "Error"),
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }

        loadFiles()
        dialog.show()
    }

    private fun openMajorLoginChapterDialog() {
        val dialog = BottomSheetDialog(this)
        val chapterBinding = DialogMajorLoginBinding.inflate(layoutInflater)
        dialog.setContentView(chapterBinding.root)
        chapterBinding.majorDialogNeonGlow.cornerRadiusDp = 14f

        fun bindChapter(chapter: MajorLoginChapter) {
            chapterBinding.tvMajorChapterMeta.text =
                "Updated: ${chapter.lastUpdatedTime} • Steps: ${chapter.packetCount}"
            chapterBinding.tvMajorDeviceInfo.text =
                "Device: ${chapter.deviceName} (${chapter.deviceHardware} | GPU: ${chapter.gpuRenderer})"
            chapterBinding.tvMajorVersion.text =
                "Version: ${chapter.gameVersion} (Code: ${chapter.clientVersionCode}) | Unity: ${chapter.unityVersion}"
            chapterBinding.tvMajorLoginMethod.text =
                "Login Method: ${chapter.loginMethod}"
            chapterBinding.tvMajorLoginHost.text =
                "MajorLogin Host: ${chapter.majorLoginHost}"
            chapterBinding.tvMajorAccountInfo.text =
                "Account UID: ${chapter.accountUid} (${chapter.accountName}) • Region: ${chapter.region}"
            chapterBinding.tvMajorGateways.text =
                "Online: ${chapter.onlineGatewayAddr} • Chat: ${chapter.chatGatewayAddr}"
            chapterBinding.tvMajorJwtToken.text =
                "Field 8 (JWT): ${chapter.jwtToken}"
            chapterBinding.tvMajorFullText.text = chapter.toFullChapterText()
        }

        bindChapter(FilterEngine.majorLoginChapter.value)
        val collectorJob = lifecycleScope.launch {
            FilterEngine.majorLoginChapter.collect { chapter ->
                bindChapter(chapter)
            }
        }
        dialog.setOnDismissListener { collectorJob.cancel() }

        chapterBinding.btnCloseMajorChapter.setOnClickListener { dialog.dismiss() }
        chapterBinding.btnOpenDecProtobuf.setOnClickListener {
            val capturedHex = FilterEngine.majorLoginChapter.value.latestHexCode
            dialog.dismiss()
            openDeCProtobufDialog(capturedHex)
        }
        chapterBinding.btnMajorSessionFiles.setOnClickListener {
            dialog.dismiss()
            openSessionFilesDialog(preselectBotConfig = false)
        }
        chapterBinding.btnCopyMajorChapter.setOnClickListener {
            val fullText = FilterEngine.majorLoginChapter.value.toFullChapterText()
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("MajorLogin Chapter", fullText))
            Toast.makeText(this, R.string.toast_copied, Toast.LENGTH_SHORT).show()
        }

        dialog.show()
    }

    private fun openDeCProtobufDialog(initialHex: String) {
        val dialog = BottomSheetDialog(this)
        val decBinding = DialogDecProtobufBinding.inflate(layoutInflater)
        dialog.setContentView(decBinding.root)
        decBinding.decNeonGlow.cornerRadiusDp = 14f

        var lastResult: PayloadDecoder.ManualDecodeResult? = null

        fun runDecode(rawHex: String) {
            if (rawHex.isBlank()) {
                Toast.makeText(this, R.string.toast_dec_empty, Toast.LENGTH_SHORT).show()
                return
            }
            val res = PayloadDecoder.decodeHexProtobufManual(rawHex)
            lastResult = res
            if (res.success) {
                decBinding.tvDecModeSummary.text = res.modeSummary
                decBinding.tvDecJsonOutput.text = res.jsonOutput
                decBinding.btnApplyToMajorLogin.isEnabled = true
                decBinding.btnApplyToMajorLogin.alpha = 1f

                if (res.field8Token.isNotBlank()) {
                    decBinding.layoutDecField8.visibility = View.VISIBLE
                    decBinding.tvDecField8Jwt.text = res.field8Token
                    if (res.decodedJwtPayload.isNotBlank()) {
                        decBinding.tvDecJwtClaimsHeader.visibility = View.VISIBLE
                        decBinding.tvDecJwtClaims.visibility = View.VISIBLE
                        decBinding.tvDecJwtClaims.text = res.decodedJwtPayload
                    } else {
                        decBinding.tvDecJwtClaimsHeader.visibility = View.GONE
                        decBinding.tvDecJwtClaims.visibility = View.GONE
                    }
                } else {
                    decBinding.layoutDecField8.visibility = View.GONE
                }
            } else {
                decBinding.tvDecModeSummary.text = res.modeSummary
                decBinding.tvDecJsonOutput.text = res.errorMessage
                decBinding.layoutDecField8.visibility = View.GONE
                decBinding.btnApplyToMajorLogin.isEnabled = false
                decBinding.btnApplyToMajorLogin.alpha = 0.5f
            }
        }

        decBinding.btnCloseDecDialog.setOnClickListener { dialog.dismiss() }

        decBinding.btnPasteHex.setOnClickListener {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val pasted = clipboard.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
            if (pasted.isNotBlank()) {
                decBinding.etHexInput.setText(pasted)
                runDecode(pasted)
            } else {
                Toast.makeText(this, R.string.toast_dec_empty, Toast.LENGTH_SHORT).show()
            }
        }

        decBinding.btnRunDecode.setOnClickListener {
            runDecode(decBinding.etHexInput.text?.toString().orEmpty())
        }

        decBinding.btnCopyDecJwt.setOnClickListener {
            val token = lastResult?.field8Token.orEmpty()
            if (token.isNotBlank()) {
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("Field 8 JWT", token))
                Toast.makeText(this, R.string.toast_jwt_copied, Toast.LENGTH_SHORT).show()
            }
        }

        decBinding.btnCopyDecJson.setOnClickListener {
            val json = lastResult?.jsonOutput.orEmpty()
            if (json.isNotBlank()) {
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("Protobuf JSON", json))
                Toast.makeText(this, R.string.toast_json_copied, Toast.LENGTH_SHORT).show()
            }
        }

        decBinding.btnApplyToMajorLogin.setOnClickListener {
            val res = lastResult ?: return@setOnClickListener
            if (!res.success) return@setOnClickListener
            val entry = FilterEngine.applyManualMajorLoginDecode(res)
            CaptureVpnService.appendLog(entry)
            Toast.makeText(this, R.string.toast_dec_applied, Toast.LENGTH_LONG).show()
            dialog.dismiss()
        }

        if (initialHex.isNotBlank()) {
            decBinding.etHexInput.setText(initialHex)
            runDecode(initialHex)
        } else {
            decBinding.btnApplyToMajorLogin.alpha = 0.5f
        }

        dialog.show()
    }

    private fun startLivePulse() {
        if (pulseAnimator?.isRunning == true) return
        pulseAnimator = ObjectAnimator.ofFloat(binding.viewLivePulse, View.ALPHA, 1f, 0.25f, 1f).apply {
            duration = 1000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
            start()
        }
    }

    private fun stopLivePulse() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        binding.viewLivePulse.alpha = 1f
    }

    private fun animateTap(view: View) {
        view.animate().cancel()
        view.scaleX = 0.96f
        view.scaleY = 0.96f
        view.animate()
            .scaleX(1f)
            .scaleY(1f)
            .setDuration(140L)
            .start()
    }

    private fun renderLogs(allLogs: List<LogEntry>) {
        binding.tvPacketCount.text = getString(R.string.packets_count_format, allLogs.size)
        val byTag = activeFilter?.let { filter ->
            allLogs.filter { it.tag == filter }
        } ?: allLogs

        val filtered = when (activeTransportFilter) {
            TransportFilter.ALL -> byTag
            TransportFilter.HTTP -> byTag.filter { it.protocol.equals("HTTP", ignoreCase = true) }
            TransportFilter.TCP -> byTag.filter { it.protocol.equals("TCP", ignoreCase = true) }
            TransportFilter.UDP -> byTag.filter { it.protocol.equals("UDP", ignoreCase = true) }
        }

        val layoutManager = binding.rvLogs.layoutManager as? LinearLayoutManager
        val shouldStayAtTop = (layoutManager?.findFirstVisibleItemPosition() ?: 0) <= 1

        logAdapter.submitList(filtered) {
            if (shouldStayAtTop && filtered.isNotEmpty()) {
                binding.rvLogs.scrollToPosition(0)
            }
        }

        val isEmpty = filtered.isEmpty()
        binding.layoutEmptyState.visibility = if (isEmpty) View.VISIBLE else View.GONE
        binding.rvLogs.visibility = if (isEmpty) View.GONE else View.VISIBLE
    }

    private fun openCaptureModeSelectorDialog() {
        val dialog = BottomSheetDialog(this)
        val modeBinding = DialogCaptureModeBinding.inflate(layoutInflater)
        dialog.setContentView(modeBinding.root)
        modeBinding.captureModeNeonGlow.cornerRadiusDp = 14f

        val current = FilterEngine.captureEngineMode.value
        modeBinding.badgeModeNormalVpn.visibility =
            if (current == CaptureEngineMode.NORMAL_VPN) View.VISIBLE else View.GONE
        modeBinding.badgeModeRoot.visibility =
            if (current == CaptureEngineMode.ROOT_TCPDUMP) View.VISIBLE else View.GONE
        modeBinding.badgeModeTempRoot.visibility =
            if (current == CaptureEngineMode.TEMP_ROOT) View.VISIBLE else View.GONE
        modeBinding.badgeModeSuShell.visibility =
            if (current == CaptureEngineMode.SU_SHELL) View.VISIBLE else View.GONE

        fun selectMode(mode: CaptureEngineMode) {
            dialog.dismiss()
            if (CaptureVpnService.isRunning.value || RootCaptureService.isRunning.value) {
                stopActiveCapture()
            }
            FilterEngine.setCaptureEngineMode(mode)
            Toast.makeText(
                this,
                getString(R.string.toast_mode_switched, mode.label),
                Toast.LENGTH_SHORT
            ).show()
        }

        modeBinding.btnCloseModeDialog.setOnClickListener { dialog.dismiss() }
        modeBinding.cardModeNormalVpn.setOnClickListener { selectMode(CaptureEngineMode.NORMAL_VPN) }
        modeBinding.cardModeRoot.setOnClickListener { selectMode(CaptureEngineMode.ROOT_TCPDUMP) }
        modeBinding.cardModeTempRoot.setOnClickListener { selectMode(CaptureEngineMode.TEMP_ROOT) }
        modeBinding.cardModeSuShell.setOnClickListener { selectMode(CaptureEngineMode.SU_SHELL) }

        dialog.show()
    }

    private fun prepareAndStartCapture() {
        val engineMode = FilterEngine.captureEngineMode.value
        if (engineMode.isRootBased) {
            startRootServiceAndLaunchTarget(engineMode)
            return
        }
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnServiceAndLaunchTarget()
        }
    }

    private fun startVpnServiceAndLaunchTarget() {
        val targetPkg = pendingTargetPackage
        val targetName = pendingTargetAppName

        val intent = Intent(this, CaptureVpnService::class.java).apply {
            action = CaptureVpnService.ACTION_START
            if (!targetPkg.isNullOrBlank()) {
                putExtra(CaptureVpnService.EXTRA_TARGET_PACKAGE, targetPkg)
            }
            if (!targetName.isNullOrBlank()) {
                putExtra(CaptureVpnService.EXTRA_TARGET_APP_NAME, targetName)
            }
        }
        ContextCompat.startForegroundService(this, intent)

        if (!targetPkg.isNullOrBlank()) {
            lifecycleScope.launch {
                delay(280L)
                launchPackage(targetPkg)
            }
        }
    }

    private fun startRootServiceAndLaunchTarget(engineMode: CaptureEngineMode) {
        val targetPkg = pendingTargetPackage
        val targetName = pendingTargetAppName

        val intent = Intent(this, RootCaptureService::class.java).apply {
            action = RootCaptureService.ACTION_START
            putExtra(RootCaptureService.EXTRA_ENGINE_MODE, engineMode.name)
            if (!targetPkg.isNullOrBlank()) {
                putExtra(CaptureVpnService.EXTRA_TARGET_PACKAGE, targetPkg)
            }
            if (!targetName.isNullOrBlank()) {
                putExtra(CaptureVpnService.EXTRA_TARGET_APP_NAME, targetName)
            }
        }
        ContextCompat.startForegroundService(this, intent)

        if (!targetPkg.isNullOrBlank()) {
            lifecycleScope.launch {
                delay(350L)
                launchPackage(targetPkg)
            }
        }
    }

    private fun launchPackage(pkg: String) {
        val launchIntent = packageManager.getLaunchIntentForPackage(pkg)?.apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (launchIntent != null) {
            startActivity(launchIntent)
        } else {
            Toast.makeText(this, R.string.toast_ff_not_installed, Toast.LENGTH_SHORT).show()
        }
    }

    private fun stopActiveCapture() {
        if (CaptureVpnService.isRunning.value) {
            startService(
                Intent(this, CaptureVpnService::class.java).apply {
                    action = CaptureVpnService.ACTION_STOP
                }
            )
        }
        if (RootCaptureService.isRunning.value) {
            startService(
                Intent(this, RootCaptureService::class.java).apply {
                    action = RootCaptureService.ACTION_STOP
                }
            )
        }
    }

    private data class TargetAppItem(
        val packageName: String?,
        val label: String,
        val subtitle: String,
        val icon: Drawable?,
        val isRecommended: Boolean
    )

    private data class UiState(
        val running: Boolean,
        val sessionMode: SessionMode,
        val targetLabel: String,
        val gameOnly: Boolean,
        val snapshot: BotUpdateSnapshot,
        val logs: List<LogEntry>,
        val engineMode: CaptureEngineMode
    )
}
