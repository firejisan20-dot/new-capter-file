package com.firejisan.capture

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Clean Free Fire & Glory/TCP Bot protocol categorizer:
 * - MAJOR_LOGIN: Unified MajorLogin Chapter + Protobuf JSON + JWT Field 8 (NO hex spam)
 * - LOBBY: All Lobby clicks (Squad, Invite, Ready, Emote, Glory/Clan Chat, Status, Room) + Bot Hex
 * - MATCH: Mode Name + ID, Matchmaking Start/Found, Combat/Fire/Skill/Gun + Bot Hex
 * - MOVEMENT: Separate Movement tab (ONLY real player movement OUT deltas — ZERO idle spam!)
 * - GUEST_GEN: Strictly when creating a new guest account (guest:register, MajorRegister, etc.)
 */
object FilterEngine {

    const val MAJOR_LOGIN_ENTRY_ID = 1L
    private val idGenerator = AtomicLong(10L)
    private val sessionLock = Any()

    private val _sessionMode = MutableStateFlow(SessionMode.IDLE)
    val sessionMode: StateFlow<SessionMode> = _sessionMode.asStateFlow()

    private val _captureEngineMode = MutableStateFlow(CaptureEngineMode.NORMAL_VPN)
    val captureEngineMode: StateFlow<CaptureEngineMode> = _captureEngineMode.asStateFlow()

    private val _vpnTurboActive = MutableStateFlow(false)
    val vpnTurboActive: StateFlow<Boolean> = _vpnTurboActive.asStateFlow()

    private val _gameOnlyFilter = MutableStateFlow(true)
    val gameOnlyFilter: StateFlow<Boolean> = _gameOnlyFilter.asStateFlow()

    private val _botSnapshot = MutableStateFlow(BotUpdateSnapshot())
    val botSnapshot: StateFlow<BotUpdateSnapshot> = _botSnapshot.asStateFlow()

    private val _majorLoginChapter = MutableStateFlow(MajorLoginChapter())
    val majorLoginChapter: StateFlow<MajorLoginChapter> = _majorLoginChapter.asStateFlow()

    private val lastTlsSniHostMs = ConcurrentHashMap<String, Long>()

    @Volatile
    private var lastMatchTrafficMs: Long = 0L

    @Volatile
    private var lastKeepAliveLoggedMs: Long = 0L

    @Volatile
    private var lastMovementLoggedMs: Long = 0L

    @Volatile
    private var lastOutMoveSize: Int = -1

    @Volatile
    private var lastOutMoveHexSig: String = ""

    @Volatile
    private var sameIdleMoveStreak: Int = 0

    private val recentIdleMoveSignatures = LinkedHashMap<String, Long>()

    @Volatile
    var latestTelemetry: DeviceTelemetryCollector.DeviceFingerprint? = null
        private set

    private const val MATCH_IDLE_TO_LOBBY_MS = 25_000L
    private const val KEEPALIVE_THROTTLE_MS = 60_000L
    private const val TLS_SNI_DEDUP_MS = 45_000L
    private const val MOVEMENT_THROTTLE_MS = 240L

    private val allowedBotAndGameHosts = listOf(
        "loginbp.",
        "clientbp.",
        "client.ind.freefiremobile",
        "client.us.freefiremobile",
        "version.ggwhitehawk",
        "100067.connect.garena",
        "connect.garena",
        "ffmconnect",
        "ggpolarbear",
        "ppmainecoonghj",
        "ff.garena.com",
        "ggblueshark",
        "freefireind.in"
    )

    private val strictGuestCreationKeywords = listOf(
        "guest:register",
        "majorregister",
        "choosenewbiechoice",
        "chooseregion"
    )

    private val majorLoginKeywords = listOf(
        "majorlogin",
        "getlogindata",
        "check_banned",
        "version.ggwhitehawk",
        "ver.php",
        "oauth/guest/token:grant",
        "100067.connect.garena",
        "connect.garena",
        "ffmconnect",
        "loginbp",
        "clientbp",
        "client.ind.freefiremobile",
        "client.us.freefiremobile",
        "ggpolarbear",
        "ppmainecoonghj",
        "ff.garena.com"
    )

    private val matchKeywords = listOf(
        "0319", "0314", "0315", "0300",
        "matchmaking",
        "match_found",
        "match found",
        "match search",
        "startmatch",
        "br_match",
        "cs_rank",
        "lone wolf",
        "cmd103",
        "cmd104",
        "cmd107",
        "sv_frame"
    )

    private val lobbyKeywords = listOf(
        "0519", "0514", "0515", "0500",
        "1201", "1215", "1200",
        "0f15", "0f00", "0e15",
        "authclan", "requestjoinclan", "getclan", "sticker", "titleid",
        "squad", "emote", "badge", "ghost", "bundle", "status", "whisper", "clan"
    )

    private val noisePatterns = listOf(
        "google", "googleapis", "gstatic", "gvt1", "gvt2", "1e100.net",
        "doubleclick", "googlesyndication", "googleadservices", "google-analytics",
        "googletagmanager", "app-measurement", "crashlytics", "firebase",
        "fbcdn", "fbsbx", "instagram", "tiktok", "bytedance",
        "unity3d", "unityads", "applovin", "ironsource", "vungle", "admob",
        "adjust.com", "appsflyer", "branch.io", "sentry.io", "datadog",
        "telemetry", "metrics.", "analytics", "adservice", "adnxs", "adsrvr",
        "pagead", "connectivitycheck", "youtube", "whatsapp", "play.google",
        "clients3.google", "clients4.google",
        "abhotupdates", "dl-sg-production", "dl-bs", "core-bs", "dl.", "cdn.",
        "ggmcdn", "cloudfront", "akamai", "fastly", "webview", "notice.",
        "event.", "shop.", "store.", "pay.", "img.", "pic."
    )

    fun setGameOnlyFilter(enabled: Boolean) {
        _gameOnlyFilter.value = enabled
    }

    fun toggleCaptureEngineMode(): CaptureEngineMode {
        val values = CaptureEngineMode.entries
        val next = values[(values.indexOf(_captureEngineMode.value) + 1) % values.size]
        _captureEngineMode.value = next
        _botSnapshot.value = _botSnapshot.value.copy(captureEngineMode = next)
        return next
    }

    fun setCaptureEngineMode(mode: CaptureEngineMode) {
        _captureEngineMode.value = mode
        _botSnapshot.value = _botSnapshot.value.copy(captureEngineMode = mode)
    }

    fun onCaptureStarted(
        sessionName: String = "",
        targetAppName: String = "Free Fire",
        targetPackage: String = "",
        telemetry: DeviceTelemetryCollector.DeviceFingerprint? = null
    ) {
        synchronized(sessionLock) {
            lastMatchTrafficMs = 0L
            lastKeepAliveLoggedMs = 0L
            lastMovementLoggedMs = 0L
            lastOutMoveSize = -1
            lastOutMoveHexSig = ""
            sameIdleMoveStreak = 0
            recentIdleMoveSignatures.clear()
            lastTlsSniHostMs.clear()
            latestTelemetry = telemetry
            _sessionMode.value = SessionMode.WAIT_LOGIN
            _vpnTurboActive.value = false

            val initVer = telemetry?.clientVersion?.takeIf { it != "—" } ?: "—"
            val initRel = telemetry?.obBuild?.takeIf { it != "—" } ?: "—"
            val initCode = telemetry?.clientVersionCode?.takeIf { it != "—" } ?: "—"
            val initUnity = telemetry?.unityVersion?.takeIf { it != "—" } ?: "—"
            val initDev = telemetry?.deviceName?.takeIf { it != "—" } ?: "—"
            val initHw = telemetry?.systemHardware?.takeIf { it != "—" } ?: "—"
            val initGpu = telemetry?.gpuRenderer?.takeIf { it != "Unknown" } ?: "—"
            val initLib = telemetry?.libraryPath?.takeIf { it != "—" } ?: "—"

            val initialChapter = MajorLoginChapter(
                gameVersion = initVer,
                releaseVersion = initRel,
                clientVersionCode = initCode,
                unityVersion = initUnity,
                deviceName = initDev,
                deviceHardware = initHw,
                gpuRenderer = initGpu,
                libraryPath = initLib,
                lastUpdatedTime = LogEntry.formatNow()
            )
            _majorLoginChapter.value = initialChapter
            _botSnapshot.value = BotUpdateSnapshot(
                sessionName = sessionName,
                targetAppName = targetAppName,
                targetPackage = targetPackage,
                captureEngineMode = _captureEngineMode.value,
                detectedVersion = initVer,
                clientVersionCode = initCode,
                unityVersion = initUnity,
                deviceName = initDev
            )
        }
        if (telemetry != null) {
            SessionStorageManager.syncDeviceTelemetry(telemetry, _majorLoginChapter.value)
        }
    }

    fun onCaptureStopped() {
        synchronized(sessionLock) {
            lastMatchTrafficMs = 0L
            lastTlsSniHostMs.clear()
            _vpnTurboActive.value = false
            _sessionMode.value = SessionMode.IDLE
        }
    }

    fun toggleSessionModeManual(): LogEntry? {
        synchronized(sessionLock) {
            if (_sessionMode.value == SessionMode.IDLE) return null
            val next = if (_sessionMode.value == SessionMode.IN_MATCH) {
                SessionMode.LOBBY
            } else {
                lastMatchTrafficMs = System.currentTimeMillis()
                SessionMode.IN_MATCH
            }
            _sessionMode.value = next
            _vpnTurboActive.value = (next == SessionMode.IN_MATCH)
            _botSnapshot.value = _botSnapshot.value.copy(vpnTurboActive = _vpnTurboActive.value)
            return createSessionTransitionEntry(next, manual = true)
        }
    }

    fun checkIdleTransition(): LogEntry? {
        synchronized(sessionLock) {
            if (_sessionMode.value != SessionMode.IN_MATCH) return null
            val now = System.currentTimeMillis()
            if (lastMatchTrafficMs > 0L && now - lastMatchTrafficMs > MATCH_IDLE_TO_LOBBY_MS) {
                _sessionMode.value = SessionMode.LOBBY
                _vpnTurboActive.value = false
                _botSnapshot.value = _botSnapshot.value.copy(vpnTurboActive = false)
                return createSessionTransitionEntry(SessionMode.LOBBY, manual = false)
            }
            return null
        }
    }

    /**
     * Merges manual DeCProtobuf decoded MajorLogin JSON + Field 8 JWT directly into the unified chapter!
     */
    fun applyManualMajorLoginDecode(res: PayloadDecoder.ManualDecodeResult): LogEntry {
        val now = LogEntry.formatNow()
        val chapter: MajorLoginChapter
        synchronized(sessionLock) {
            val cur = _majorLoginChapter.value
            val ver = res.detectedVersion ?: cur.gameVersion
            val host = res.serverUrl?.substringAfter("://")?.substringBefore('/') ?: cur.majorLoginHost
            val endpoints = if (!res.serverUrl.isNullOrBlank() && !cur.httpEndpoints.contains(res.serverUrl)) {
                (cur.httpEndpoints + res.serverUrl).takeLast(20)
            } else {
                cur.httpEndpoints
            }
            val steps = (cur.stepDetails + "[$now] DeCProtobuf: ${res.modeSummary}").takeLast(24)

            val nextHex = res.sourceHex.ifBlank { cur.latestHexCode }
            chapter = cur.copy(
                gameVersion = ver,
                releaseVersion = if (ver.startsWith("OB")) ver else cur.releaseVersion,
                loginMethod = if (res.field8Token.isNotBlank()) "MajorLogin JWT (Decoded)" else cur.loginMethod,
                majorLoginHost = host,
                region = res.region ?: cur.region,
                accountUid = res.accountUid ?: cur.accountUid,
                accountName = res.accountName ?: cur.accountName,
                onlineGatewayAddr = res.onlineAddr ?: cur.onlineGatewayAddr,
                chatGatewayAddr = res.chatAddr ?: cur.chatGatewayAddr,
                jwtToken = res.field8Token.ifBlank { cur.jwtToken },
                decodedProtoJson = res.jsonOutput.ifBlank { cur.decodedProtoJson },
                latestHexCode = nextHex,
                httpEndpoints = endpoints,
                stepDetails = steps,
                packetCount = cur.packetCount + 1,
                lastUpdatedTime = now
            )
            _majorLoginChapter.value = chapter
            _botSnapshot.value = _botSnapshot.value.copy(
                majorLoginHost = chapter.majorLoginHost,
                detectedVersion = chapter.gameVersion,
                clientVersionCode = chapter.clientVersionCode,
                unityVersion = chapter.unityVersion,
                deviceName = chapter.deviceName,
                region = chapter.region,
                accountUid = chapter.accountUid,
                accountName = chapter.accountName,
                loginMethod = chapter.loginMethod,
                tcpOnlineAddr = chapter.onlineGatewayAddr,
                tcpChatAddr = chapter.chatGatewayAddr,
                majorLoginCount = chapter.packetCount
            )
        }
        latestTelemetry?.let { SessionStorageManager.syncDeviceTelemetry(it, chapter) }
        return LogEntry(
            id = MAJOR_LOGIN_ENTRY_ID,
            time = now,
            tag = PacketTag.MAJOR_LOGIN,
            host = chapter.majorLoginHost.takeIf { it != "—" } ?: "MajorLogin Protobuf",
            direction = PacketDirection.IN,
            sizeBytes = res.jsonOutput.length,
            summary = buildMajorLoginSummary(chapter),
            decodedData = chapter.toFullChapterText(),
            fullHexCode = chapter.latestHexCode,
            requiresHex = chapter.latestHexCode.isNotBlank(),
            protocol = "HTTP",
            prefixOrCmd = "DeCProtobuf • ${chapter.packetCount} steps",
            sessionMode = _sessionMode.value
        )
    }

    fun evaluate(
        host: String,
        protocol: String,
        srcPort: Int,
        dstPort: Int,
        direction: PacketDirection,
        sizeBytes: Int,
        decoded: PayloadDecoder.DecodedPayload = PayloadDecoder.DecodedPayload(),
        detailHint: String = "",
        fromAllowedGameApp: Boolean = false
    ): List<LogEntry> {
        if (decoded.hint == PayloadDecoder.ProtocolHint.TLS_OPAQUE) {
            return emptyList()
        }

        if (protocol == "DNS") {
            return emptyList()
        }

        val normalizedHost = host.trim().lowercase(Locale.ROOT)
        val combined = buildString {
            append(normalizedHost)
            if (decoded.searchableText.isNotBlank()) {
                append(' ')
                append(decoded.searchableText.lowercase(Locale.ROOT))
            }
            if (decoded.protocolDetail.isNotBlank()) {
                append(' ')
                append(decoded.protocolDetail.lowercase(Locale.ROOT))
            }
            if (detailHint.isNotBlank()) {
                append(' ')
                append(detailHint.lowercase(Locale.ROOT))
            }
        }

        if (isNoiseHost(normalizedHost) || combined.contains("abhotupdates")) {
            return emptyList()
        }

        val targetPort = if (direction == PacketDirection.OUT) dstPort else srcPort
        if (targetPort == 5222 || targetPort == 5228 || targetPort == 5229 || targetPort == 5230) {
            return emptyList() // Drop FCM / Google Play background push sockets
        }

        // Ultra-clean Bot-Core Only filtering: drop keepalive heartbeats completely
        if (decoded.isKeepAlive) {
            return emptyList()
        }

        val isCoreBotHost = allowedBotAndGameHosts.any { combined.contains(it) } ||
            strictGuestCreationKeywords.any { combined.contains(it) } ||
            majorLoginKeywords.any { combined.contains(it) }

        val isKnownTcpProtocol = decoded.hint in listOf(
            PayloadDecoder.ProtocolHint.TCP_ONLINE_AUTH,
            PayloadDecoder.ProtocolHint.TCP_CHAT_AUTH,
            PayloadDecoder.ProtocolHint.TCP_SQUAD,
            PayloadDecoder.ProtocolHint.TCP_CHAT,
            PayloadDecoder.ProtocolHint.TCP_STATUS,
            PayloadDecoder.ProtocolHint.TCP_ROOM,
            PayloadDecoder.ProtocolHint.TCP_MATCH_SEARCH,
            PayloadDecoder.ProtocolHint.TCP_MATCH_FOUND
        )
        val isRealtimeGameUdp = protocol == "UDP" && targetPort != 53 && targetPort != 443 && targetPort != 80
        val isBotGatewayPort = (targetPort in 39690..39710) || (targetPort in 10000..10099)
        val isRawGatewayTcp = protocol == "TCP" && targetPort != 443 && targetPort != 80 && targetPort != 53

        val now = System.currentTimeMillis()
        if (decoded.hint == PayloadDecoder.ProtocolHint.TLS_SNI) {
            if (!isCoreBotHost) {
                return emptyList()
            }
            val lastSeen = lastTlsSniHostMs[normalizedHost] ?: 0L
            if (now - lastSeen < TLS_SNI_DEDUP_MS) {
                return emptyList()
            }
            lastTlsSniHostMs[normalizedHost] = now
        }

        if (_gameOnlyFilter.value) {
            if (decoded.hint == PayloadDecoder.ProtocolHint.HTTP_API) {
                val isBotHttpApi = isCoreBotHost ||
                    decoded.isGuestCreation ||
                    combined.contains("majorlogin") ||
                    combined.contains("getlogindata") ||
                    combined.contains("ver.php") ||
                    combined.contains("oauth") ||
                    combined.contains("server_url") ||
                    combined.contains("latest_release_version")
                if (!isBotHttpApi) return emptyList()
            } else if (decoded.hint == PayloadDecoder.ProtocolHint.NONE) {
                val hasBotKeyword = isCoreBotHost ||
                    matchKeywords.any { combined.contains(it) } ||
                    lobbyKeywords.any { combined.contains(it) }
                if (!isBotGatewayPort && !hasBotKeyword) return emptyList()
                if (decoded.decodedText.isBlank() && !isRealtimeGameUdp) return emptyList()
            }
        }

        if (_gameOnlyFilter.value && !isCoreBotHost && !isKnownTcpProtocol && !isRealtimeGameUdp && !isRawGatewayTcp) {
            return emptyList()
        }
        if (!isCoreBotHost && !isKnownTcpProtocol && !isRealtimeGameUdp && !isRawGatewayTcp && !fromAllowedGameApp) {
            return emptyList()
        }
        if (decoded.hint == PayloadDecoder.ProtocolHint.NONE &&
            decoded.decodedText.isBlank() &&
            !isCoreBotHost &&
            !isRealtimeGameUdp
        ) {
            return emptyList()
        }

        val tag = categorize(combined, decoded, isRawGatewayTcp, isRealtimeGameUdp)

        // STRICT IDLE MOVEMENT GATE:
        // 1) Only verified 0x5A UDP_MATCH_MOVEMENT OUT frames allowed.
        // 2) Never log inbound server UDP sync packets as player movement!
        // 3) Suppress steady OR alternating repeated OUT idle ticks (standing completely still = ZERO movement capture!)
        if (tag == PacketTag.MOVEMENT) {
            if (direction == PacketDirection.IN || decoded.hint != PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT) {
                return emptyList()
            }
            synchronized(sessionLock) {
                val hexSig = decoded.rawHexPreview.ifBlank { decoded.fullHexCode.take(36) }
                val moveFingerprint = "$sizeBytes:${hexSig.take(26)}"
                val prevSeenAt = recentIdleMoveSignatures[moveFingerprint]
                val seenRecently = prevSeenAt != null && (now - prevSeenAt) <= 4_000L
                val isRepeatIdle = (sizeBytes == lastOutMoveSize && hexSig == lastOutMoveHexSig) ||
                    (sizeBytes == lastOutMoveSize && sameIdleMoveStreak >= 2) ||
                    seenRecently

                if (sizeBytes == lastOutMoveSize) {
                    sameIdleMoveStreak++
                } else {
                    sameIdleMoveStreak = 0
                }
                lastOutMoveSize = sizeBytes
                lastOutMoveHexSig = hexSig

                recentIdleMoveSignatures[moveFingerprint] = now
                if (recentIdleMoveSignatures.size > 12) {
                    val oldestKey = recentIdleMoveSignatures.entries.firstOrNull()?.key
                    if (oldestKey != null) recentIdleMoveSignatures.remove(oldestKey)
                }

                if (isRepeatIdle) {
                    return emptyList()
                }
                if (now - lastMovementLoggedMs < MOVEMENT_THROTTLE_MS) {
                    return emptyList()
                }
                lastMovementLoggedMs = now
            }
        }

        val resolvedGameMode = decoded.gameMode.ifBlank {
            val existing = _botSnapshot.value.detectedGameMode
            if (tag == PacketTag.MATCH && existing != "—") existing else ""
        }
        val resolvedModeId = decoded.modeId.ifBlank {
            val existingId = _botSnapshot.value.detectedModeId
            if (tag == PacketTag.MATCH && existingId != "—") existingId else ""
        }

        val results = mutableListOf<LogEntry>()
        val transitionEntry = updateSessionAwareness(tag, decoded, resolvedGameMode, resolvedModeId)
        if (transitionEntry != null) {
            results.add(transitionEntry)
        }

        val updatedMode = _sessionMode.value
        val displayHost = if (host.isBlank()) "unknown" else host
        val timeNow = LogEntry.formatNow()
        val transportLabel = decoded.transportTag.ifBlank { protocol }

        if (tag == PacketTag.MAJOR_LOGIN) {
            val chapter = mergeIntoMajorLoginChapter(
                host = displayHost,
                port = targetPort,
                protocol = transportLabel,
                timeNow = timeNow,
                decoded = decoded,
                detailHint = detailHint
            )
            val entry = LogEntry(
                id = MAJOR_LOGIN_ENTRY_ID,
                time = timeNow,
                tag = PacketTag.MAJOR_LOGIN,
                host = chapter.majorLoginHost.takeIf { it != "—" } ?: displayHost,
                direction = direction,
                sizeBytes = sizeBytes,
                summary = buildMajorLoginSummary(chapter),
                decodedData = chapter.toFullChapterText(),
                fullHexCode = chapter.latestHexCode,
                requiresHex = chapter.latestHexCode.isNotBlank(),
                protocol = transportLabel,
                prefixOrCmd = "FULL CHAPTER • ${chapter.packetCount} steps",
                rawHexPreview = decoded.rawHexPreview,
                decodedProtoJson = decoded.decodedProtoJson.orEmpty(),
                regionList = decoded.regionList,
                sessionMode = updatedMode
            )
            updateBotSnapshot(entry, targetPort, decoded, resolvedGameMode, resolvedModeId)
            results.add(entry)
            return results
        }

        // Propagate observed Account UID, Name, Region, and Version from LOBBY / MATCH packets back into MajorLoginChapter
        enrichChapterFromObservedContext(decoded, timeNow)

        val summary = buildHumanSummary(tag, transportLabel, targetPort, direction, decoded, detailHint, resolvedGameMode, resolvedModeId)
        val allowHex = tag != PacketTag.GUEST_GEN && decoded.requiresHex && decoded.fullHexCode.isNotBlank()

        val entry = LogEntry(
            id = idGenerator.getAndIncrement(),
            time = timeNow,
            tag = tag,
            host = displayHost,
            direction = direction,
            sizeBytes = sizeBytes,
            summary = summary,
            decodedData = decoded.decodedText,
            fullHexCode = if (allowHex) decoded.fullHexCode else "",
            requiresHex = allowHex,
            gameMode = resolvedGameMode,
            modeId = resolvedModeId,
            mapId = decoded.mapId,
            actionLabel = decoded.actionLabel,
            protocol = transportLabel,
            prefixOrCmd = decoded.prefixOrCmd,
            rawHexPreview = if (allowHex) decoded.rawHexPreview else "",
            decodedProtoJson = decoded.decodedProtoJson.orEmpty(),
            regionList = decoded.regionList,
            rudpMsgId = decoded.rudpMsgId,
            rudpMsgName = decoded.rudpMsgName,
            sessionMode = updatedMode
        )

        updateBotSnapshot(entry, targetPort, decoded, resolvedGameMode, resolvedModeId)
        results.add(entry)
        return results
    }

    private fun enrichChapterFromObservedContext(
        decoded: PayloadDecoder.DecodedPayload,
        timeNow: String
    ) {
        val hasCtx = !decoded.accountUid.isNullOrBlank() ||
            !decoded.accountName.isNullOrBlank() ||
            !decoded.detectedRegion.isNullOrBlank() ||
            !decoded.detectedVersion.isNullOrBlank() ||
            !decoded.unityVersion.isNullOrBlank()
        if (!hasCtx) return

        synchronized(sessionLock) {
            val cur = _majorLoginChapter.value
            val nextVer = decoded.detectedVersion?.takeIf { it != "—" } ?: cur.gameVersion
            val nextRel = if (nextVer.startsWith("OB")) nextVer else cur.releaseVersion
            val nextUnity = decoded.unityVersion?.takeIf { it != "—" } ?: cur.unityVersion
            val nextUid = decoded.accountUid?.takeIf { it != "—" } ?: cur.accountUid
            val nextName = decoded.accountName?.takeIf { it != "—" } ?: cur.accountName
            val nextReg = decoded.detectedRegion?.takeIf { it != "—" && it != "FF" && it != "SERVER" }
                ?: cur.region

            val changed = nextVer != cur.gameVersion ||
                nextRel != cur.releaseVersion ||
                nextUnity != cur.unityVersion ||
                nextUid != cur.accountUid ||
                nextName != cur.accountName ||
                nextReg != cur.region

            if (changed) {
                _majorLoginChapter.value = cur.copy(
                    gameVersion = nextVer,
                    releaseVersion = nextRel,
                    unityVersion = nextUnity,
                    accountUid = nextUid,
                    accountName = nextName,
                    region = nextReg,
                    lastUpdatedTime = timeNow
                )
            }
        }
    }

    private fun mergeIntoMajorLoginChapter(
        host: String,
        port: Int,
        protocol: String,
        timeNow: String,
        decoded: PayloadDecoder.DecodedPayload,
        detailHint: String
    ): MajorLoginChapter {
        synchronized(sessionLock) {
            val cur = _majorLoginChapter.value
            val ver = decoded.detectedVersion
                ?: if (cur.gameVersion != "—") cur.gameVersion else "—"

            val relVer = if (ver.startsWith("OB")) ver else cur.releaseVersion
            val unity = decoded.unityVersion ?: cur.unityVersion

            val method = when {
                !decoded.loginMethod.isNullOrBlank() -> decoded.loginMethod
                else -> cur.loginMethod
            }

            val nextHost = if (host.contains('.') &&
                (host.contains("loginbp") || host.contains("clientbp") || host.contains("freefiremobile") || cur.majorLoginHost == "—")
            ) {
                host
            } else {
                cur.majorLoginHost
            }

            val nextRegion = decoded.detectedRegion ?: cur.region
            val nextUid = decoded.accountUid ?: cur.accountUid
            val nextAccName = decoded.accountName ?: cur.accountName
            val nextJwt = decoded.jwtToken ?: cur.jwtToken
            val nextPbJson = decoded.decodedProtoJson?.takeIf { it.isNotBlank() } ?: cur.decodedProtoJson
            val nextHexCode = decoded.fullHexCode.ifBlank { cur.latestHexCode }

            val nextOnlineAddr = decoded.discoveredOnlineAddr
                ?: if (decoded.hint == PayloadDecoder.ProtocolHint.TCP_ONLINE_AUTH && port > 0 && port != 443 && port != 80) {
                    "$host:$port"
                } else {
                    cur.onlineGatewayAddr
                }

            val nextChatAddr = decoded.discoveredChatAddr
                ?: if (decoded.hint == PayloadDecoder.ProtocolHint.TCP_CHAT_AUTH && port > 0 && port != 443 && port != 80) {
                    "$host:$port"
                } else {
                    cur.chatGatewayAddr
                }

            val ep = decoded.httpEndpoint?.trim().orEmpty()
            val nextEndpoints = if (ep.isNotBlank() && !cur.httpEndpoints.contains(ep)) {
                (cur.httpEndpoints + ep).takeLast(20)
            } else {
                cur.httpEndpoints
            }

            val stepLabel = decoded.protocolDetail.ifBlank { detailHint }.ifBlank { "$protocol:$port ($host)" }
            val stepLine = "[$timeNow] $stepLabel"
            val nextSteps = if (cur.stepDetails.lastOrNull()?.endsWith(stepLabel) == true) {
                cur.stepDetails
            } else {
                (cur.stepDetails + stepLine).takeLast(24)
            }

            val updated = cur.copy(
                gameVersion = ver,
                releaseVersion = relVer,
                unityVersion = unity,
                loginMethod = method,
                majorLoginHost = nextHost,
                region = nextRegion,
                accountUid = nextUid,
                accountName = nextAccName,
                onlineGatewayAddr = nextOnlineAddr,
                chatGatewayAddr = nextChatAddr,
                jwtToken = nextJwt,
                decodedProtoJson = nextPbJson,
                latestHexCode = nextHexCode,
                httpEndpoints = nextEndpoints,
                stepDetails = nextSteps,
                packetCount = cur.packetCount + 1,
                lastUpdatedTime = timeNow
            )
            _majorLoginChapter.value = updated
            return updated
        }
    }

    private fun buildMajorLoginSummary(chapter: MajorLoginChapter): String {
        val parts = mutableListOf<String>()
        if (chapter.gameVersion != "—") parts.add("Ver: ${chapter.gameVersion}")
        if (chapter.unityVersion != "—") parts.add("Unity: ${chapter.unityVersion}")
        if (chapter.region != "—") parts.add("Reg: ${chapter.region}")
        if (chapter.accountName != "—") parts.add("Acc: ${chapter.accountName}")
        if (chapter.loginMethod != "—") parts.add("Auth: ${chapter.loginMethod}")
        if (chapter.onlineGatewayAddr != "—") parts.add("Online: ${chapter.onlineGatewayAddr}")
        if (chapter.jwtToken != "—") parts.add("JWT Ready")
        return if (parts.isEmpty()) {
            "MajorLogin Full Chapter (Tap to view or Decode Hex)"
        } else {
            parts.joinToString(" • ") + " (Tap for full page)"
        }
    }

    private fun updateBotSnapshot(
        entry: LogEntry,
        port: Int,
        decoded: PayloadDecoder.DecodedPayload,
        resolvedGameMode: String,
        resolvedModeId: String
    ) {
        synchronized(sessionLock) {
            val cur = _botSnapshot.value
            val chapter = _majorLoginChapter.value
            val nextPrefixes = if (entry.prefixOrCmd.isNotBlank() && !cur.observedPrefixes.contains(entry.prefixOrCmd)) {
                (cur.observedPrefixes + entry.prefixOrCmd).takeLast(16)
            } else {
                cur.observedPrefixes
            }

            val nextOnlineAddr = if (chapter.onlineGatewayAddr != "—") {
                chapter.onlineGatewayAddr
            } else if (entry.tag == PacketTag.LOBBY && port > 0 && port != 443 && port != 80 &&
                decoded.hint != PayloadDecoder.ProtocolHint.TCP_CHAT
            ) {
                "${entry.host}:$port"
            } else {
                cur.tcpOnlineAddr
            }

            val nextChatAddr = if (chapter.chatGatewayAddr != "—") {
                chapter.chatGatewayAddr
            } else if (decoded.hint == PayloadDecoder.ProtocolHint.TCP_CHAT && port > 0 && port != 443 && port != 80) {
                "${entry.host}:$port"
            } else {
                cur.tcpChatAddr
            }

            val nextUdpServer = decoded.discoveredUdpServer
                ?: if ((entry.tag == PacketTag.MATCH || entry.tag == PacketTag.MOVEMENT) && entry.protocol == "UDP" && port > 0) {
                    "${entry.host}:$port"
                } else {
                    cur.udpMatchServer
                }

            val nextGameMode = if (resolvedGameMode.isNotBlank()) resolvedGameMode else cur.detectedGameMode
            val nextModeId = if (resolvedModeId.isNotBlank()) resolvedModeId else cur.detectedModeId

            _botSnapshot.value = cur.copy(
                captureEngineMode = _captureEngineMode.value,
                majorLoginHost = chapter.majorLoginHost,
                detectedVersion = chapter.gameVersion,
                clientVersionCode = chapter.clientVersionCode,
                unityVersion = chapter.unityVersion,
                deviceName = chapter.deviceName,
                region = chapter.region,
                accountUid = chapter.accountUid,
                accountName = chapter.accountName,
                loginMethod = chapter.loginMethod,
                detectedGameMode = nextGameMode,
                detectedModeId = nextModeId,
                tcpOnlineAddr = nextOnlineAddr,
                tcpChatAddr = nextChatAddr,
                udpMatchServer = nextUdpServer,
                observedPrefixes = nextPrefixes,
                lastCapturedTitle = "[${entry.tag.label}] ${entry.summary}",
                lastCapturedTime = entry.time,
                majorLoginCount = if (entry.tag == PacketTag.MAJOR_LOGIN) chapter.packetCount else cur.majorLoginCount,
                lobbyCount = cur.lobbyCount + if (entry.tag == PacketTag.LOBBY) 1 else 0,
                matchCount = cur.matchCount + if (entry.tag == PacketTag.MATCH) 1 else 0,
                movementCount = cur.movementCount + if (entry.tag == PacketTag.MOVEMENT) 1 else 0,
                guestGenCount = cur.guestGenCount + if (entry.tag == PacketTag.GUEST_GEN) 1 else 0,
                vpnTurboActive = _vpnTurboActive.value
            )
        }
    }

    private fun updateSessionAwareness(
        tag: PacketTag,
        decoded: PayloadDecoder.DecodedPayload,
        resolvedGameMode: String,
        resolvedModeId: String
    ): LogEntry? {
        val now = System.currentTimeMillis()
        synchronized(sessionLock) {
            if (_sessionMode.value == SessionMode.IDLE) {
                _sessionMode.value = SessionMode.WAIT_LOGIN
            }

            val isMatchFlow = tag == PacketTag.MATCH ||
                tag == PacketTag.MOVEMENT ||
                decoded.hint == PayloadDecoder.ProtocolHint.TCP_MATCH_SEARCH ||
                decoded.hint == PayloadDecoder.ProtocolHint.TCP_MATCH_FOUND ||
                decoded.hint == PayloadDecoder.ProtocolHint.UDP_MATCH_STARTUP ||
                decoded.hint == PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT ||
                decoded.hint == PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION

            if (isMatchFlow) {
                lastMatchTrafficMs = now
                if (_sessionMode.value != SessionMode.IN_MATCH) {
                    _sessionMode.value = SessionMode.IN_MATCH
                    _vpnTurboActive.value = true
                    _botSnapshot.value = _botSnapshot.value.copy(vpnTurboActive = true)
                    return createSessionTransitionEntry(
                        SessionMode.IN_MATCH,
                        manual = false,
                        gameMode = resolvedGameMode,
                        modeId = resolvedModeId
                    )
                }
                return null
            }

            if (_sessionMode.value == SessionMode.WAIT_LOGIN &&
                (tag == PacketTag.MAJOR_LOGIN || tag == PacketTag.LOBBY || tag == PacketTag.GUEST_GEN)
            ) {
                _sessionMode.value = SessionMode.LOBBY
                _vpnTurboActive.value = false
                return null
            }

            if (_sessionMode.value == SessionMode.IN_MATCH &&
                (tag == PacketTag.LOBBY || tag == PacketTag.MAJOR_LOGIN) &&
                lastMatchTrafficMs > 0L &&
                now - lastMatchTrafficMs > 15_000L
            ) {
                _sessionMode.value = SessionMode.LOBBY
                _vpnTurboActive.value = false
                _botSnapshot.value = _botSnapshot.value.copy(vpnTurboActive = false)
                return createSessionTransitionEntry(SessionMode.LOBBY, manual = false)
            }
        }
        return null
    }

    private fun createSessionTransitionEntry(
        newMode: SessionMode,
        manual: Boolean,
        gameMode: String = "",
        modeId: String = ""
    ): LogEntry {
        val modePrefix = if (gameMode.isNotBlank()) "$gameMode " else ""
        val idSuffix = if (modeId.isNotBlank()) " (ID:$modeId)" else ""
        val (tag, summary, decoded) = if (newMode == SessionMode.IN_MATCH) {
            Triple(
                PacketTag.MATCH,
                "${modePrefix}ম্যাচ শুরু — Turbo Pass-Through Active$idSuffix",
                if (manual) "Manual Match Mode: Match (03) & Movement (04) separated cleanly"
                else "${modePrefix}Match active$idSuffix: 03_match_engine.txt & 04_movement_actions.txt active"
            )
        } else {
            Triple(
                PacketTag.LOBBY,
                "লবিতে ফিরে এসেছে (Lobby / Glory / Clicks)",
                if (manual) "Manual switch: monitoring Lobby clicks, Squad, Glory/Clan & Emotes"
                else "Match ended: monitoring Lobby clicks & Glory/TCP Bot frames"
            )
        }
        return LogEntry(
            id = idGenerator.getAndIncrement(),
            time = LogEntry.formatNow(),
            tag = tag,
            host = "Fire Jisan Engine",
            direction = PacketDirection.IN,
            sizeBytes = 0,
            summary = summary,
            decodedData = decoded,
            requiresHex = false,
            gameMode = gameMode,
            modeId = modeId,
            protocol = "ENGINE",
            prefixOrCmd = if (newMode == SessionMode.IN_MATCH) "TURBO:MATCH" else "PHASE:LOBBY",
            sessionMode = newMode
        )
    }

    private fun isNoiseHost(normalizedHost: String): Boolean {
        if (normalizedHost.isEmpty()) return false
        val labels = normalizedHost.split('.')
        if (labels.any { it == "ad" || it == "ads" }) return true
        return noisePatterns.any { normalizedHost.contains(it) }
    }

    private fun categorize(
        combined: String,
        decoded: PayloadDecoder.DecodedPayload,
        isRawGatewayTcp: Boolean,
        isRealtimeGameUdp: Boolean
    ): PacketTag {
        if (decoded.isGuestCreation || strictGuestCreationKeywords.any { combined.contains(it) }) {
            return PacketTag.GUEST_GEN
        }

        when (decoded.hint) {
            PayloadDecoder.ProtocolHint.TCP_ONLINE_AUTH,
            PayloadDecoder.ProtocolHint.TCP_CHAT_AUTH -> return PacketTag.MAJOR_LOGIN

            PayloadDecoder.ProtocolHint.TCP_SQUAD,
            PayloadDecoder.ProtocolHint.TCP_CHAT,
            PayloadDecoder.ProtocolHint.TCP_STATUS,
            PayloadDecoder.ProtocolHint.TCP_ROOM,
            PayloadDecoder.ProtocolHint.TCP_KEEPALIVE -> return PacketTag.LOBBY

            PayloadDecoder.ProtocolHint.TCP_MATCH_SEARCH,
            PayloadDecoder.ProtocolHint.TCP_MATCH_FOUND,
            PayloadDecoder.ProtocolHint.UDP_MATCH_STARTUP,
            PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION,
            PayloadDecoder.ProtocolHint.UDP_KEEPALIVE -> return PacketTag.MATCH

            PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT -> return PacketTag.MOVEMENT

            else -> Unit
        }

        return when {
            matchKeywords.any { combined.contains(it) } -> PacketTag.MATCH
            isRealtimeGameUdp -> PacketTag.MATCH
            lobbyKeywords.any { combined.contains(it) } || isRawGatewayTcp -> PacketTag.LOBBY
            majorLoginKeywords.any { combined.contains(it) } -> PacketTag.MAJOR_LOGIN
            else -> PacketTag.MAJOR_LOGIN
        }
    }

    private fun buildHumanSummary(
        tag: PacketTag,
        protocol: String,
        port: Int,
        direction: PacketDirection,
        decoded: PayloadDecoder.DecodedPayload,
        detailHint: String,
        resolvedGameMode: String,
        resolvedModeId: String
    ): String {
        val core = when {
            decoded.actionLabel.isNotBlank() -> {
                if (resolvedGameMode.isNotBlank() && tag == PacketTag.MATCH && !decoded.actionLabel.contains(resolvedGameMode)) {
                    val idPart = if (resolvedModeId.isNotBlank()) " (ID:$resolvedModeId)" else ""
                    "${decoded.actionLabel} • $resolvedGameMode$idPart"
                } else {
                    decoded.actionLabel
                }
            }
            decoded.protocolDetail.isNotBlank() -> decoded.protocolDetail
            detailHint.isNotBlank() -> detailHint
            else -> when (tag) {
                PacketTag.MAJOR_LOGIN -> "MajorLogin Full Chapter"
                PacketTag.LOBBY -> "লবি অ্যাকশন / Glory Bot Frame"
                PacketTag.MATCH -> "ম্যাচ ইঞ্জিন / কমব্যাট (Match)"
                PacketTag.MOVEMENT -> if (direction == PacketDirection.OUT) {
                    "প্লেয়ার মুভমেন্ট (Movement)"
                } else {
                    "ওয়ার্ল্ড মুভমেন্ট সিঙ্ক"
                }
                PacketTag.GUEST_GEN -> "New Guest Account Creation"
            }
        }
        val portInfo = if (port > 0) "$protocol:$port" else protocol
        return "$core ($portInfo)"
    }
}
