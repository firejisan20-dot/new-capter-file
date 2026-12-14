package com.firejisan.capture

import android.annotation.SuppressLint
import android.app.Service
import android.content.Intent
import android.graphics.Color
import android.graphics.Outline
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.IBinder
import android.provider.Settings
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.ViewOutlineProvider
import android.view.WindowManager
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlin.math.abs

/**
 * Floating red circular bubble + expandable live capture monitor over Free Fire.
 * Uses pure View + GradientDrawable so it inflates safely inside a Service context.
 */
class FloatingOverlayService : Service() {

    private var windowManager: WindowManager? = null
    private var rootView: View? = null
    private var layoutParams: WindowManager.LayoutParams? = null

    private var serviceScope: CoroutineScope? = null
    private var stateJob: Job? = null

    private var isExpanded = false
    private var bubbleX = 16
    private var bubbleY = 260
    private val expandedIds = HashSet<Long>()

    // Cached view references
    private lateinit var layoutBubble: View
    private lateinit var ivBubbleLogo: ImageView
    private lateinit var bubbleNeonGlow: NeonBorderGlowView
    private lateinit var viewBubbleDot: View
    private lateinit var tvBubbleCount: TextView

    private lateinit var layoutMonitorPanel: View
    private lateinit var panelNeonGlow: NeonBorderGlowView
    private lateinit var layoutPanelHeader: View
    private lateinit var ivPanelLogo: ImageView
    private lateinit var tvPanelTarget: TextView
    private lateinit var tvPanelPhase: TextView
    private lateinit var btnPanelMinimize: TextView
    private lateinit var layoutLiveStrip: View
    private lateinit var viewStripDot: View
    private lateinit var tvLiveState: TextView
    private lateinit var tvLiveCount: TextView
    private lateinit var tvLastEvent: TextView
    private lateinit var tvCategoryCounts: TextView
    private lateinit var scrollOverlayLogs: ScrollView
    private lateinit var containerOverlayLogs: LinearLayout
    private lateinit var tvOverlayEmpty: TextView
    private lateinit var btnOverlayHide: TextView
    private lateinit var btnOverlayOpenStudio: TextView
    private lateinit var btnOverlayStop: TextView

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_HIDE) {
            removeOverlay()
            stopSelf()
            return START_NOT_STICKY
        }

        if (!Settings.canDrawOverlays(this)) {
            stopSelf()
            return START_NOT_STICKY
        }

        if (rootView == null) {
            createOverlay()
        }
        startObserving()
        return START_STICKY
    }

    override fun onDestroy() {
        stateJob?.cancel()
        serviceScope?.cancel()
        removeOverlay()
        super.onDestroy()
    }

    @SuppressLint("InflateParams")
    private fun createOverlay() {
        val wm = getSystemService(WINDOW_SERVICE) as WindowManager
        windowManager = wm

        val view = LayoutInflater.from(this).inflate(R.layout.overlay_floating_monitor, null)
        rootView = view

        bindViews(view)
        applyBlackRedStyling()
        setupDragAndClicks()

        val metrics = resources.displayMetrics
        bubbleX = 16
        bubbleY = (metrics.heightPixels * 0.28f).toInt()

        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = bubbleX
            y = bubbleY
        }
        layoutParams = params

        try {
            wm.addView(view, params)
        } catch (_: Exception) {
            rootView = null
            stopSelf()
        }
    }

    private fun bindViews(view: View) {
        layoutBubble = view.findViewById(R.id.layoutBubble)
        ivBubbleLogo = view.findViewById(R.id.ivBubbleLogo)
        bubbleNeonGlow = view.findViewById(R.id.bubbleNeonGlow)
        viewBubbleDot = view.findViewById(R.id.viewBubbleDot)
        tvBubbleCount = view.findViewById(R.id.tvBubbleCount)

        layoutMonitorPanel = view.findViewById(R.id.layoutMonitorPanel)
        panelNeonGlow = view.findViewById(R.id.panelNeonGlow)
        layoutPanelHeader = view.findViewById(R.id.layoutPanelHeader)
        ivPanelLogo = view.findViewById(R.id.ivPanelLogo)
        tvPanelTarget = view.findViewById(R.id.tvPanelTarget)
        tvPanelPhase = view.findViewById(R.id.tvPanelPhase)
        btnPanelMinimize = view.findViewById(R.id.btnPanelMinimize)
        layoutLiveStrip = view.findViewById(R.id.layoutLiveStrip)
        viewStripDot = view.findViewById(R.id.viewStripDot)
        tvLiveState = view.findViewById(R.id.tvLiveState)
        tvLiveCount = view.findViewById(R.id.tvLiveCount)
        tvLastEvent = view.findViewById(R.id.tvLastEvent)
        tvCategoryCounts = view.findViewById(R.id.tvCategoryCounts)
        scrollOverlayLogs = view.findViewById(R.id.scrollOverlayLogs)
        containerOverlayLogs = view.findViewById(R.id.containerOverlayLogs)
        tvOverlayEmpty = view.findViewById(R.id.tvOverlayEmpty)
        btnOverlayHide = view.findViewById(R.id.btnOverlayHide)
        btnOverlayOpenStudio = view.findViewById(R.id.btnOverlayOpenStudio)
        btnOverlayStop = view.findViewById(R.id.btnOverlayStop)
    }

    private fun applyBlackRedStyling() {
        val red = ContextCompat.getColor(this, R.color.accent_red)
        val brightRed = ContextCompat.getColor(this, R.color.accent_bright_red)
        val darkRed = ContextCompat.getColor(this, R.color.accent_dark_red)
        val black = ContextCompat.getColor(this, R.color.black)
        val surfaceDark = ContextCompat.getColor(this, R.color.surface_dark)
        val surfaceCard = ContextCompat.getColor(this, R.color.surface_card)
        val surfaceElevated = ContextCompat.getColor(this, R.color.surface_elevated)

        val circleOutline = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) {
                outline.setOval(0, 0, view.width, view.height)
            }
        }

        // Circular bubble with glowing red neon ring
        layoutBubble.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(black)
            setStroke(dp(1), darkRed)
        }
        bubbleNeonGlow.isCircular = true
        ivBubbleLogo.outlineProvider = circleOutline
        ivBubbleLogo.clipToOutline = true

        ivPanelLogo.outlineProvider = circleOutline
        ivPanelLogo.clipToOutline = true

        viewBubbleDot.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(brightRed)
            setStroke(dp(1), black)
        }
        tvBubbleCount.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(red)
            setStroke(dp(1), black)
        }

        // Expanded panel styling with 4-corner neon border glow
        layoutMonitorPanel.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(14).toFloat()
            setColor(surfaceDark)
            setStroke(dp(1), darkRed)
        }
        panelNeonGlow.isCircular = false
        panelNeonGlow.cornerRadiusDp = 14f

        layoutLiveStrip.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(surfaceCard)
            setStroke(dp(1), darkRed)
        }

        viewStripDot.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(brightRed)
        }

        scrollOverlayLogs.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(black)
            setStroke(dp(1), ContextCompat.getColor(this@FloatingOverlayService, R.color.border_subtle))
        }

        tvOverlayEmpty.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(black)
            setStroke(dp(1), ContextCompat.getColor(this@FloatingOverlayService, R.color.border_subtle))
        }

        btnOverlayHide.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(surfaceElevated)
            setStroke(dp(1), darkRed)
        }
        btnOverlayOpenStudio.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(red)
        }
        btnOverlayStop.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(8).toFloat()
            setColor(brightRed)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun setupDragAndClicks() {
        val touchSlopPx = dp(8)

        layoutBubble.setOnTouchListener(object : View.OnTouchListener {
            private var startX = 0
            private var startY = 0
            private var touchX = 0f
            private var touchY = 0f
            private var moved = false

            override fun onTouch(v: View, event: MotionEvent): Boolean {
                val params = layoutParams ?: return false
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> {
                        startX = params.x
                        startY = params.y
                        touchX = event.rawX
                        touchY = event.rawY
                        moved = false
                        return true
                    }

                    MotionEvent.ACTION_MOVE -> {
                        val dx = (event.rawX - touchX).toInt()
                        val dy = (event.rawY - touchY).toInt()
                        if (abs(dx) > touchSlopPx || abs(dy) > touchSlopPx) {
                            moved = true
                        }
                        params.x = startX + dx
                        params.y = (startY + dy).coerceAtLeast(0)
                        bubbleX = params.x
                        bubbleY = params.y
                        tryUpdateLayout(params)
                        return true
                    }

                    MotionEvent.ACTION_UP -> {
                        if (!moved) {
                            toggleExpanded(true)
                        } else {
                            // Snap bubble cleanly to nearest screen edge
                            val screenW = resources.displayMetrics.widthPixels
                            val viewW = layoutBubble.width.coerceAtLeast(dp(60))
                            params.x = if (params.x + viewW / 2 < screenW / 2) {
                                dp(6)
                            } else {
                                (screenW - viewW - dp(6)).coerceAtLeast(0)
                            }
                            bubbleX = params.x
                            bubbleY = params.y
                            tryUpdateLayout(params)
                        }
                        return true
                    }
                }
                return false
            }
        })

        // Drag expanded panel via header
        layoutPanelHeader.setOnTouchListener(object : View.OnTouchListener {
            private var startX = 0
            private var startY = 0
            private var touchX = 0f
            private var touchY = 0f

            override fun onTouch(v: View, event: MotionEvent): Boolean {
                val params = layoutParams ?: return false
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> {
                        startX = params.x
                        startY = params.y
                        touchX = event.rawX
                        touchY = event.rawY
                        return true
                    }

                    MotionEvent.ACTION_MOVE -> {
                        params.x = startX + (event.rawX - touchX).toInt()
                        params.y = (startY + (event.rawY - touchY).toInt()).coerceAtLeast(0)
                        tryUpdateLayout(params)
                        return true
                    }
                }
                return false
            }
        })

        btnPanelMinimize.setOnClickListener { toggleExpanded(false) }
        btnOverlayHide.setOnClickListener { toggleExpanded(false) }

        btnOverlayOpenStudio.setOnClickListener {
            toggleExpanded(false)
            val openIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            startActivity(openIntent)
        }

        btnOverlayStop.setOnClickListener {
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
            removeOverlay()
            stopSelf()
        }
    }

    private fun toggleExpanded(expand: Boolean) {
        isExpanded = expand
        val params = layoutParams ?: return
        if (expand) {
            layoutBubble.visibility = View.GONE
            layoutMonitorPanel.visibility = View.VISIBLE
            val screenW = resources.displayMetrics.widthPixels
            val panelW = dp(304)
            params.x = ((screenW - panelW) / 2).coerceAtLeast(dp(8))
            params.y = bubbleY.coerceAtLeast(dp(24))
        } else {
            layoutMonitorPanel.visibility = View.GONE
            layoutBubble.visibility = View.VISIBLE
            params.x = bubbleX
            params.y = bubbleY
        }
        tryUpdateLayout(params)
    }

    private fun startObserving() {
        if (stateJob?.isActive == true) return
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        serviceScope = scope
        stateJob = scope.launch {
            combine(
                CaptureVpnService.isRunning,
                FilterEngine.sessionMode,
                FilterEngine.botSnapshot,
                CaptureVpnService.logs
            ) { running, mode, snapshot, logs ->
                OverlayUiState(running, mode, snapshot, logs)
            }.collect { state ->
                if (!state.running) {
                    removeOverlay()
                    stopSelf()
                    return@collect
                }
                renderOverlayState(state)
            }
        }
    }

    private fun renderOverlayState(state: OverlayUiState) {
        if (rootView == null) return

        val logs = state.logs
        val snap = state.snapshot

        tvPanelTarget.text = "Target: ${snap.targetAppName.ifBlank { "Free Fire" }}"

        val phaseColor = when (state.mode) {
            SessionMode.IN_MATCH -> ContextCompat.getColor(this, R.color.accent_bright_red)
            SessionMode.LOBBY -> ContextCompat.getColor(this, R.color.accent_red)
            SessionMode.WAIT_LOGIN -> ContextCompat.getColor(this, R.color.accent_dark_red)
            SessionMode.IDLE -> ContextCompat.getColor(this, R.color.surface_elevated)
        }
        tvPanelPhase.text = state.mode.label
        tvPanelPhase.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(6).toFloat()
            setColor(phaseColor)
        }

        if (logs.isNotEmpty()) {
            tvBubbleCount.visibility = View.VISIBLE
            tvBubbleCount.text = if (logs.size > 99) "99+" else logs.size.toString()
            tvLiveState.setText(R.string.overlay_status_capturing)
            tvLiveState.setTextColor(ContextCompat.getColor(this, R.color.white))
            (viewStripDot.background as? GradientDrawable)?.setColor(
                ContextCompat.getColor(this, R.color.accent_bright_red)
            )
            (viewBubbleDot.background as? GradientDrawable)?.setColor(
                ContextCompat.getColor(this, R.color.accent_bright_red)
            )
            val latest = logs.first()
            tvLastEvent.text = "${latest.time} • [${latest.tag.label}] ${latest.summary}"
        } else {
            tvBubbleCount.visibility = View.GONE
            tvLiveState.setText(R.string.overlay_status_waiting)
            tvLiveState.setTextColor(ContextCompat.getColor(this, R.color.accent_bright_red))
            (viewStripDot.background as? GradientDrawable)?.setColor(
                ContextCompat.getColor(this, R.color.accent_dark_red)
            )
            (viewBubbleDot.background as? GradientDrawable)?.setColor(
                ContextCompat.getColor(this, R.color.accent_red)
            )
            tvLastEvent.text = snap.lastCapturedTitle
        }

        tvLiveCount.text = "${logs.size} pkts"
        val modeTxt = if (snap.detectedGameMode != "—") {
            val idPart = if (snap.detectedModeId != "—") "(ID:${snap.detectedModeId})" else ""
            "  MODE:${snap.detectedGameMode}$idPart"
        } else {
            ""
        }
        val turboTxt = if (snap.vpnTurboActive) "  TURBO" else ""
        tvCategoryCounts.text =
            "LOGIN:${snap.majorLoginCount}  LOBBY:${snap.lobbyCount}  MATCH:${snap.matchCount}  MOVE:${snap.movementCount}  GUEST:${snap.guestGenCount}$modeTxt$turboTxt"

        if (logs.isEmpty()) {
            scrollOverlayLogs.visibility = View.GONE
            tvOverlayEmpty.visibility = View.VISIBLE
        } else {
            scrollOverlayLogs.visibility = View.VISIBLE
            tvOverlayEmpty.visibility = View.GONE
            renderOverlayLogItems(logs.take(8))
        }
    }

    private fun renderOverlayLogItems(entries: List<LogEntry>) {
        containerOverlayLogs.removeAllViews()
        val cardBgColor = ContextCompat.getColor(this, R.color.surface_card)
        val borderColor = ContextCompat.getColor(this, R.color.border_subtle)
        val redColor = ContextCompat.getColor(this, R.color.accent_red)
        val brightRed = ContextCompat.getColor(this, R.color.accent_bright_red)
        val white = ContextCompat.getColor(this, R.color.white)
        val white70 = ContextCompat.getColor(this, R.color.white_70)
        val white50 = ContextCompat.getColor(this, R.color.white_50)

        entries.forEach { entry ->
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(7), dp(6), dp(7), dp(6))
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(6).toFloat()
                    setColor(cardBgColor)
                    setStroke(dp(1), borderColor)
                }
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = dp(5)
                }
                layoutParams = lp
            }

            val topLine = TextView(this).apply {
                text = buildString {
                    append(entry.time)
                    append(" • ")
                    append(entry.tag.label)
                    if (entry.gameMode.isNotBlank()) {
                        append(" [")
                        append(entry.gameMode)
                        if (entry.modeId.isNotBlank()) {
                            append(" ID:")
                            append(entry.modeId)
                        }
                        append("]")
                    }
                    if (entry.actionLabel.isNotBlank()) {
                        append(" [")
                        append(entry.actionLabel.substringBefore(" ("))
                        append("]")
                    } else if (entry.prefixOrCmd.isNotBlank()) {
                        append(" [")
                        append(entry.prefixOrCmd)
                        append("]")
                    }
                    append(" • ")
                    append(entry.direction.label)
                }
                setTextColor(brightRed)
                textSize = 9.5f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            }

            val summaryLine = TextView(this).apply {
                text = "${entry.host} — ${entry.summary}"
                setTextColor(white)
                textSize = 10f
                maxLines = 2
            }

            card.addView(topLine)
            card.addView(summaryLine)

            val fullHex = if (entry.requiresHex) entry.fullHexCode.ifBlank { entry.rawHexPreview } else ""
            if (entry.decodedData.isNotBlank() || fullHex.isNotBlank()) {
                val isItemExpanded = expandedIds.contains(entry.id)
                if (entry.decodedData.isNotBlank()) {
                    val decodedLine = TextView(this).apply {
                        text = "TEXT: ${entry.decodedData}"
                        setTextColor(if (isItemExpanded) white else white70)
                        textSize = 9f
                        typeface = Typeface.MONOSPACE
                        maxLines = if (isItemExpanded) 30 else 3
                        setPadding(0, dp(3), 0, 0)
                    }
                    card.addView(decodedLine)
                }

                if (entry.requiresHex && fullHex.isNotBlank()) {
                    val hexLine = TextView(this).apply {
                        text = "HEX: $fullHex"
                        setTextColor(white50)
                        textSize = 8.5f
                        typeface = Typeface.MONOSPACE
                        maxLines = if (isItemExpanded) 18 else 1
                        setPadding(0, dp(2), 0, 0)
                    }
                    card.addView(hexLine)
                }

                if (!isItemExpanded && (entry.decodedData.lines().size > 3 || fullHex.length > 48)) {
                    val hint = TextView(this).apply {
                        text = "Tap to expand full text & hex..."
                        setTextColor(redColor)
                        textSize = 8.5f
                        setPadding(0, dp(2), 0, 0)
                    }
                    card.addView(hint)
                }

                card.setOnClickListener {
                    if (!expandedIds.add(entry.id)) {
                        expandedIds.remove(entry.id)
                    }
                    renderOverlayLogItems(entries)
                }
            } else {
                val noPayload = TextView(this).apply {
                    text = "size=${entry.sizeBytes}B • ${entry.protocol}"
                    setTextColor(white50)
                    textSize = 8.5f
                    typeface = Typeface.MONOSPACE
                }
                card.addView(noPayload)
            }

            containerOverlayLogs.addView(card)
        }
    }

    private fun tryUpdateLayout(params: WindowManager.LayoutParams) {
        val view = rootView ?: return
        try {
            windowManager?.updateViewLayout(view, params)
        } catch (_: Exception) {
        }
    }

    private fun removeOverlay() {
        val view = rootView ?: return
        rootView = null
        try {
            windowManager?.removeViewImmediate(view)
        } catch (_: Exception) {
        }
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt()
    }

    private data class OverlayUiState(
        val running: Boolean,
        val mode: SessionMode,
        val snapshot: BotUpdateSnapshot,
        val logs: List<LogEntry>
    )

    companion object {
        const val ACTION_SHOW = "com.firejisan.capture.OVERLAY_SHOW"
        const val ACTION_HIDE = "com.firejisan.capture.OVERLAY_HIDE"
    }
}
