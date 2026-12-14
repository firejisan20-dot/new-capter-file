package com.firejisan.capture

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * Persists captured Free Fire & Bot-Core traffic into 5 clean separated files + Bot Config:
 * - 00_bot_update_config.txt
 * - 01_major_login.txt (Chapter summary at top + growing decoded MajorLogin log history below)
 * - 02_lobby_actions.txt
 * - 03_match_engine.txt
 * - 04_movement_actions.txt
 * - 05_guest_generator.txt (Created & updated when new Guest account creation runs)
 */
object SessionStorageManager {

    private const val SESSIONS_ROOT = "sessions"
    const val BOT_CONFIG_FILE = "00_bot_update_config.txt"
    const val DEVICE_FINGERPRINT_FILE = "device_fingerprint.json"
    const val VERSION_PIN_FILE = "version_pin.txt"
    const val MAJOR_LOGIN_JSON_FILE = "majorlogin_capture.json"
    const val MAJOR_LOGIN_RAW_BIN_FILE = "majorlogin_raw.bin"
    const val TCP_SESSION_JSONL_FILE = "tcp_session.jsonl"
    const val STARTMATCH_CAPTURE_FILE = "startmatch_capture.json"
    const val RUDP_IDS_CSV_FILE = "rudp_ids_seen.csv"
    private const val MAJOR_LOGIN_HISTORY_FILE = ".major_login_history.tmp"

    private val writeExecutor = Executors.newSingleThreadExecutor()
    private val lock = Any()

    @Volatile
    private var rootDir: File? = null

    @Volatile
    private var activeSessionDir: File? = null

    @Volatile
    private var activeSessionName: String = ""

    private val sessionFormat = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)

    fun init(context: Context) {
        synchronized(lock) {
            if (rootDir == null) {
                rootDir = File(context.applicationContext.filesDir, SESSIONS_ROOT).apply {
                    mkdirs()
                }
            }
        }
    }

    fun startNewSession(context: Context? = null): File? {
        if (context != null) init(context)
        val root = rootDir ?: return null
        val stamp = sessionFormat.format(Date())
        val folderName = "Session_$stamp"
        val dir = File(root, folderName).apply { mkdirs() }
        synchronized(lock) {
            activeSessionDir = dir
            activeSessionName = folderName
        }

        writeExecutor.execute {
            listOf(
                PacketTag.MAJOR_LOGIN,
                PacketTag.LOBBY,
                PacketTag.MATCH,
                PacketTag.MOVEMENT
            ).forEach { tag ->
                val f = File(dir, tag.fileName)
                if (!f.exists()) {
                    f.writeText(buildTagFileHeader(tag, folderName), Charsets.UTF_8)
                }
            }
            val csvFile = File(dir, RUDP_IDS_CSV_FILE)
            if (!csvFile.exists()) {
                csvFile.writeText("time,msg_id,name,size,direction,hex_prefix\n", Charsets.UTF_8)
            }
            val tcpJsonl = File(dir, TCP_SESSION_JSONL_FILE)
            if (!tcpJsonl.exists()) {
                tcpJsonl.writeText("", Charsets.UTF_8)
            }
            writeBotConfigInternal(dir, FilterEngine.botSnapshot.value)
        }
        return dir
    }

    fun syncDeviceTelemetry(
        telemetry: DeviceTelemetryCollector.DeviceFingerprint,
        chapter: MajorLoginChapter
    ) {
        val dir = activeSessionDir ?: return
        writeExecutor.execute {
            runCatching {
                File(dir, DEVICE_FINGERPRINT_FILE).writeText(
                    telemetry.toFingerprintJson(chapter),
                    Charsets.UTF_8
                )
                File(dir, VERSION_PIN_FILE).writeText(
                    telemetry.toVersionPinText(chapter),
                    Charsets.UTF_8
                )
                File(dir, MAJOR_LOGIN_JSON_FILE).writeText(
                    telemetry.toMajorLoginSchemaJson(chapter),
                    Charsets.UTF_8
                )
                writeBotConfigInternal(dir, FilterEngine.botSnapshot.value)
            }
        }
    }

    private fun buildTagFileHeader(tag: PacketTag, sessionName: String): String {
        return buildString {
            appendLine("# Fire Jisan — ${tag.fileTitle}")
            appendLine("# Session: $sessionName")
            appendLine("# Created: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
            appendLine("================================================================================")
        }
    }

    fun getOrSelectLatestSessionDir(context: Context): File? {
        init(context)
        synchronized(lock) {
            activeSessionDir?.let { if (it.exists()) return it }
        }
        val root = rootDir ?: return null
        return root.listFiles()
            ?.filter { it.isDirectory && it.name.startsWith("Session_") }
            ?.maxByOrNull { it.lastModified() }
    }

    fun recordEntry(
        entry: LogEntry,
        snapshot: BotUpdateSnapshot,
        majorChapter: MajorLoginChapter = FilterEngine.majorLoginChapter.value
    ) {
        val dir = activeSessionDir ?: return
        val telemetry = FilterEngine.latestTelemetry
        writeExecutor.execute {
            runCatching {
                if (entry.tag == PacketTag.MAJOR_LOGIN) {
                    val histFile = File(dir, MAJOR_LOGIN_HISTORY_FILE)
                    histFile.appendText(
                        "[${entry.time}] [${entry.protocol}] host=${entry.host} | ${entry.prefixOrCmd} | size=${entry.sizeBytes}B\n" +
                            (majorChapter.decodedProtoJson.takeIf { it.isNotBlank() }?.let { "  PROTOBUF JSON:\n$it\n" } ?: "") +
                            "--------------------------------------------------------------------------------\n",
                        Charsets.UTF_8
                    )
                    writeMajorLoginChapterInternal(dir, majorChapter, histFile)
                    if (majorChapter.latestHexCode.isNotBlank()) {
                        val cleanHex = majorChapter.latestHexCode.substringBefore("...").filter { it.isLetterOrDigit() }
                        if (cleanHex.length >= 4 && cleanHex.length % 2 == 0) {
                            runCatching {
                                File(dir, MAJOR_LOGIN_RAW_BIN_FILE).writeBytes(PayloadDecoder.hexToBytes(cleanHex))
                            }
                        }
                    }
                    if (telemetry != null) {
                        File(dir, DEVICE_FINGERPRINT_FILE).writeText(telemetry.toFingerprintJson(majorChapter), Charsets.UTF_8)
                        File(dir, VERSION_PIN_FILE).writeText(telemetry.toVersionPinText(majorChapter), Charsets.UTF_8)
                        File(dir, MAJOR_LOGIN_JSON_FILE).writeText(telemetry.toMajorLoginSchemaJson(majorChapter), Charsets.UTF_8)
                    } else {
                        File(dir, MAJOR_LOGIN_JSON_FILE).writeText(
                            buildFallbackMajorLoginJson(majorChapter),
                            Charsets.UTF_8
                        )
                        File(dir, VERSION_PIN_FILE).writeText(
                            buildFallbackVersionPin(majorChapter),
                            Charsets.UTF_8
                        )
                    }
                } else {
                    val targetFile = File(dir, entry.tag.fileName)
                    if (!targetFile.exists()) {
                        targetFile.writeText(buildTagFileHeader(entry.tag, dir.name), Charsets.UTF_8)
                    }
                    targetFile.appendText(entry.toExportLine(), Charsets.UTF_8)
                }

                // Append tcp_session.jsonl for TCP frames
                if (entry.protocol.equals("TCP", ignoreCase = true) && entry.sizeBytes > 0) {
                    val tcpLine = buildTcpSessionJsonLine(entry)
                    File(dir, TCP_SESSION_JSONL_FILE).appendText("$tcpLine\n", Charsets.UTF_8)
                }

                // Update startmatch_capture.json on Match Search / Match Found / Startup frames
                if (entry.tag == PacketTag.MATCH && (
                        entry.prefixOrCmd.contains("SEARCH") ||
                            entry.prefixOrCmd.contains("FOUND") ||
                            entry.gameMode.isNotBlank() ||
                            entry.regionList.isNotEmpty()
                        )
                ) {
                    File(dir, STARTMATCH_CAPTURE_FILE).writeText(
                        buildStartMatchJson(entry, snapshot),
                        Charsets.UTF_8
                    )
                }

                // Append rudp_ids_seen.csv for UDP RUDP / Match messages
                if (entry.protocol.equals("UDP", ignoreCase = true) &&
                    (entry.rudpMsgId != null || !entry.rudpMsgName.isNullOrBlank())
                ) {
                    val csvFile = File(dir, RUDP_IDS_CSV_FILE)
                    if (!csvFile.exists()) {
                        csvFile.writeText("time,msg_id,name,size,direction,hex_prefix\n", Charsets.UTF_8)
                    }
                    val idStr = entry.rudpMsgId?.toString() ?: ""
                    val nameStr = entry.rudpMsgName ?: entry.prefixOrCmd
                    val hexPrefix = entry.rawHexPreview.replace(" ", "").take(24)
                    csvFile.appendText(
                        "${entry.time},$idStr,$nameStr,${entry.sizeBytes},${entry.direction.label},$hexPrefix\n",
                        Charsets.UTF_8
                    )
                }

                writeBotConfigInternal(dir, snapshot)
            }
        }
    }

    fun refreshBotConfig(snapshot: BotUpdateSnapshot) {
        val dir = activeSessionDir ?: return
        val chapter = FilterEngine.majorLoginChapter.value
        val telemetry = FilterEngine.latestTelemetry
        writeExecutor.execute {
            runCatching {
                writeBotConfigInternal(dir, snapshot)
                if (telemetry != null) {
                    File(dir, DEVICE_FINGERPRINT_FILE).writeText(telemetry.toFingerprintJson(chapter), Charsets.UTF_8)
                    File(dir, VERSION_PIN_FILE).writeText(telemetry.toVersionPinText(chapter), Charsets.UTF_8)
                    File(dir, MAJOR_LOGIN_JSON_FILE).writeText(telemetry.toMajorLoginSchemaJson(chapter), Charsets.UTF_8)
                }
            }
        }
    }

    private fun buildTcpSessionJsonLine(entry: LogEntry): String {
        val opcode = entry.prefixOrCmd.substringBefore(' ').trim()
        val pbBlock = entry.decodedProtoJson.trim().takeIf { it.startsWith("{") }
            ?.replace("\n", " ")?.replace(Regex("\\s+"), " ") ?: "{}"
        return buildString {
            append("{")
            append("\"time\":\"${jsonEsc(entry.time)}\",")
            append("\"direction\":\"${entry.direction.label}\",")
            append("\"opcode\":\"${jsonEsc(opcode)}\",")
            append("\"length\":${entry.sizeBytes},")
            append("\"host\":\"${jsonEsc(entry.host)}\",")
            append("\"tag\":\"${entry.tag.label}\",")
            append("\"summary\":\"${jsonEsc(entry.summary)}\",")
            append("\"payload_hex\":\"${jsonEsc(entry.fullHexCode.take(512))}\",")
            append("\"fields\":$pbBlock")
            append("}")
        }
    }

    private fun buildStartMatchJson(entry: LogEntry, snapshot: BotUpdateSnapshot): String {
        val regionsJson = entry.regionList.joinToString(",") { "\"${jsonEsc(it)}\"" }
        val pbBlock = entry.decodedProtoJson.trim().takeIf { it.startsWith("{") } ?: "{}"
        val clientVer = snapshot.detectedVersion.takeIf { it != "—" } ?: ""
        return buildString {
            appendLine("{")
            appendLine("  \"time\": \"${jsonEsc(entry.time)}\",")
            appendLine("  \"mode_name\": \"${jsonEsc(entry.gameMode.ifBlank { snapshot.detectedGameMode })}\",")
            appendLine("  \"mode_id\": \"${jsonEsc(entry.modeId.ifBlank { snapshot.detectedModeId })}\",")
            appendLine("  \"map_id\": \"${jsonEsc(entry.mapId)}\",")
            appendLine("  \"region_list\": [$regionsJson],")
            appendLine("  \"client_version\": \"${jsonEsc(clientVer)}\",")
            appendLine("  \"client_version_code\": \"${jsonEsc(snapshot.clientVersionCode)}\",")
            appendLine("  \"udp_match_server\": \"${jsonEsc(snapshot.udpMatchServer)}\",")
            appendLine("  \"opcode\": \"${jsonEsc(entry.prefixOrCmd)}\",")
            appendLine("  \"raw_hex\": \"${jsonEsc(entry.fullHexCode)}\",")
            appendLine("  \"protobuf_fields\": $pbBlock")
            append("}")
        }
    }

    private fun buildFallbackVersionPin(chapter: MajorLoginChapter): String {
        return buildString {
            appendLine("ReleaseVersion=${chapter.releaseVersion}")
            appendLine("client_version=${chapter.gameVersion}")
            appendLine("client_version_code=${chapter.clientVersionCode}")
            appendLine("unity_version=${chapter.unityVersion}")
            appendLine("ob_build=${chapter.releaseVersion}")
            appendLine("device_model=${chapter.deviceName}")
            appendLine("region=${chapter.region}")
            appendLine("account_uid=${chapter.accountUid}")
            appendLine("account_name=${chapter.accountName}")
        }.trimEnd()
    }

    private fun buildFallbackMajorLoginJson(chapter: MajorLoginChapter): String {
        val pbBlock = chapter.decodedProtoJson.trim().takeIf { it.startsWith("{") } ?: "{}"
        return buildString {
            appendLine("{")
            appendLine("  \"capture_meta\": {")
            appendLine("    \"major_login_host\": \"${jsonEsc(chapter.majorLoginHost)}\",")
            appendLine("    \"login_method\": \"${jsonEsc(chapter.loginMethod)}\",")
            appendLine("    \"client_version\": \"${jsonEsc(chapter.gameVersion)}\",")
            appendLine("    \"release_version\": \"${jsonEsc(chapter.releaseVersion)}\",")
            appendLine("    \"unity_version\": \"${jsonEsc(chapter.unityVersion)}\",")
            appendLine("    \"device_type\": \"${jsonEsc(chapter.deviceName)}\",")
            appendLine("    \"region\": \"${jsonEsc(chapter.region)}\",")
            appendLine("    \"account_uid\": \"${jsonEsc(chapter.accountUid)}\",")
            appendLine("    \"account_name\": \"${jsonEsc(chapter.accountName)}\",")
            appendLine("    \"online_gateway\": \"${jsonEsc(chapter.onlineGatewayAddr)}\",")
            appendLine("    \"chat_gateway\": \"${jsonEsc(chapter.chatGatewayAddr)}\",")
            appendLine("    \"jwt_token\": \"${jsonEsc(chapter.jwtToken)}\"")
            appendLine("  },")
            appendLine("  \"decoded_packet_protobuf\": $pbBlock")
            append("}")
        }
    }

    private fun jsonEsc(raw: String): String {
        return raw
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", " ")
            .replace("\r", " ")
    }

    private fun writeMajorLoginChapterInternal(
        dir: File,
        chapter: MajorLoginChapter,
        histFile: File
    ) {
        val f = File(dir, PacketTag.MAJOR_LOGIN.fileName)
        val history = if (histFile.exists()) histFile.readText(Charsets.UTF_8) else ""
        val content = buildString {
            append(buildTagFileHeader(PacketTag.MAJOR_LOGIN, dir.name))
            appendLine(chapter.toFullChapterText())
            appendLine()
            appendLine("[BOT LOGIN PIPELINE]")
            appendLine("  1. ver.php / CheckVersion -> ReleaseVersion & server_url")
            appendLine("  2. OAuth Token Grant (100067 / ffmconnect) -> open_id & access_token")
            appendLine("  3. POST /MajorLogin (AES-128-CBC PB) -> JWT token (f8), server_url (f10)")
            appendLine("  4. POST /GetLoginData (AES-128-CBC PB) -> online_addr (f14), chat_addr (f32)")
            appendLine("  5. AES_KEY=\"Yg&tc%DEuh6%Zc^8\" | AES_IV=\"6oyZDr22E3ychjM%\"")
            if (history.isNotBlank()) {
                appendLine()
                appendLine("================================================================================")
                appendLine("[MAJOR LOGIN DECODED STREAM LOGS]")
                append(history)
            }
        }
        f.writeText(content, Charsets.UTF_8)
    }

    private fun writeBotConfigInternal(dir: File, snapshot: BotUpdateSnapshot) {
        val configFile = File(dir, BOT_CONFIG_FILE)
        val prefixes = if (snapshot.observedPrefixes.isEmpty()) "None yet" else snapshot.observedPrefixes.joinToString(", ")
        val content = buildString {
            appendLine("# ==============================================================================")
            appendLine("# FIRE JISAN — GLORY BOT & TCP BOT CONFIG")
            appendLine("# Session    : ${dir.name}")
            appendLine("# Engine     : ${snapshot.captureEngineMode.label}")
            appendLine("# Target App : ${snapshot.targetAppName} (${snapshot.targetPackage.ifBlank { "Auto" }})")
            appendLine("# Device     : ${snapshot.deviceName}")
            appendLine("# Updated    : ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
            appendLine("# ==============================================================================")
            appendLine()
            appendLine("[MAJOR LOGIN CHAPTER]")
            appendLine("FREE_FIRE_VERSION     = ${snapshot.detectedVersion} (Code: ${snapshot.clientVersionCode})")
            appendLine("UNITY_ENGINE          = ${snapshot.unityVersion}")
            appendLine("REGION                = ${snapshot.region}")
            appendLine("ACCOUNT_UID_NAME      = ${snapshot.accountUid} (${snapshot.accountName})")
            appendLine("LOGIN_METHOD          = ${snapshot.loginMethod}")
            appendLine("MAJOR_LOGIN_HOST      = ${snapshot.majorLoginHost}")
            appendLine("AES_KEY_ASCII         = Yg&tc%DEuh6%Zc^8")
            appendLine("AES_IV_ASCII          = 6oyZDr22E3ychjM%")
            appendLine()
            appendLine("[GLORY & TCP BOT GATEWAYS]")
            appendLine("TCP_ONLINE_ADDR       = ${snapshot.tcpOnlineAddr}")
            appendLine("TCP_CHAT_ADDR         = ${snapshot.tcpChatAddr}")
            appendLine("UDP_MATCH_SERVER      = ${snapshot.udpMatchServer}")
            appendLine("SELECTED_MATCH_MODE   = ${snapshot.detectedGameMode} (ID=${snapshot.detectedModeId})")
            appendLine("OPCODES_SEEN          = $prefixes")
            appendLine()
            appendLine("[SEPARATE CAPTURE FILES]")
            appendLine("01_major_login.txt      = ${snapshot.majorLoginCount} login events (Unified Chapter + Logs)")
            appendLine("02_lobby_actions.txt    = ${snapshot.lobbyCount} lobby/glory/click packets")
            appendLine("03_match_engine.txt     = ${snapshot.matchCount} match & combat packets")
            appendLine("04_movement_actions.txt = ${snapshot.movementCount} real movement packets")
            appendLine("05_guest_generator.txt  = ${snapshot.guestGenCount} guest creation packets")
            appendLine()
            appendLine("[BOT UPDATE STRUCTURED ARTIFACTS]")
            appendLine("device_fingerprint.json = Real device hardware, GPU, RAM, storage & APK info")
            appendLine("version_pin.txt         = Pinned ReleaseVersion, client_version, unity_version")
            appendLine("majorlogin_capture.json = Field-numbered MajorLogin Protobuf map (3..100+)")
            appendLine("tcp_session.jsonl       = C2S/S2C TCP online/chat JSON lines")
            appendLine("startmatch_capture.json = StartUDPMatch mode_id, region_list & UDP endpoint")
            appendLine("rudp_ids_seen.csv       = RUDP message IDs table (100..812)")
        }
        configFile.writeText(content, Charsets.UTF_8)
    }

    data class SessionFileInfo(
        val file: File,
        val displayName: String,
        val description: String,
        val entryCount: Int,
        val sizeBytes: Long
    )

    fun listSessionFiles(context: Context): Pair<String, List<SessionFileInfo>> {
        val dir = getOrSelectLatestSessionDir(context) ?: return "" to emptyList()
        val orderedNames = listOf(
            BOT_CONFIG_FILE,
            VERSION_PIN_FILE,
            DEVICE_FINGERPRINT_FILE,
            MAJOR_LOGIN_JSON_FILE,
            STARTMATCH_CAPTURE_FILE,
            RUDP_IDS_CSV_FILE,
            TCP_SESSION_JSONL_FILE,
            MAJOR_LOGIN_RAW_BIN_FILE
        ) + PacketTag.entries.map { it.fileName }

        val descriptions = buildMap {
            put(BOT_CONFIG_FILE, "Auto-updated Glory/TCP Bot Config & Server Addrs")
            put(VERSION_PIN_FILE, "Pinned Free Fire version, versionCode, Unity & OB build")
            put(DEVICE_FINGERPRINT_FILE, "Device hardware, GPU, RAM, storage, APK & VPN state")
            put(MAJOR_LOGIN_JSON_FILE, "MajorLogin Protobuf field map (3..100+) + JWT & gateways")
            put(STARTMATCH_CAPTURE_FILE, "StartMatch mode_id, region_list & UDP server JSON")
            put(RUDP_IDS_CSV_FILE, "RUDP message IDs seen (100..812) with direction & size")
            put(TCP_SESSION_JSONL_FILE, "C2S/S2C TCP online/chat frames (JSON lines)")
            put(MAJOR_LOGIN_RAW_BIN_FILE, "Raw MajorLogin / Gateway binary bytes")
            PacketTag.entries.forEach { put(it.fileName, it.fileTitle) }
        }

        val items = orderedNames.mapNotNull { name ->
            val f = File(dir, name)
            if (!f.exists()) return@mapNotNull null
            val lines = when (name) {
                PacketTag.MAJOR_LOGIN.fileName -> FilterEngine.botSnapshot.value.majorLoginCount.coerceAtLeast(1)
                TCP_SESSION_JSONL_FILE -> runCatching { f.readLines(Charsets.UTF_8).count { it.isNotBlank() } }.getOrDefault(0)
                RUDP_IDS_CSV_FILE -> runCatching { (f.readLines(Charsets.UTF_8).size - 1).coerceAtLeast(0) }.getOrDefault(0)
                DEVICE_FINGERPRINT_FILE, VERSION_PIN_FILE, MAJOR_LOGIN_JSON_FILE, STARTMATCH_CAPTURE_FILE -> 1
                MAJOR_LOGIN_RAW_BIN_FILE -> f.length().toInt()
                else -> runCatching {
                    f.readLines(Charsets.UTF_8).count { it.startsWith("[") && it.contains("] [") }
                }.getOrDefault(0)
            }
            SessionFileInfo(
                file = f,
                displayName = name,
                description = descriptions[name] ?: "Captured session log",
                entryCount = lines,
                sizeBytes = f.length()
            )
        }
        return dir.name to items
    }

    fun exportAllSessionFilesToDownloads(context: Context): Result<String> {
        val dir = getOrSelectLatestSessionDir(context)
            ?: return Result.failure(IllegalStateException("No capture session found yet."))
        val allowedExts = setOf(".txt", ".json", ".jsonl", ".csv", ".bin")
        val files = dir.listFiles()?.filter { f ->
            f.isFile && allowedExts.any { f.name.endsWith(it) }
        } ?: emptyList()
        if (files.isEmpty()) {
            return Result.failure(IllegalStateException("Session folder is empty."))
        }

        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val resolver = context.contentResolver
                val relPath = "${Environment.DIRECTORY_DOWNLOADS}/FireJisan/${dir.name}"
                files.forEach { src ->
                    val mime = when {
                        src.name.endsWith(".json") || src.name.endsWith(".jsonl") -> "application/json"
                        src.name.endsWith(".csv") -> "text/csv"
                        src.name.endsWith(".bin") -> "application/octet-stream"
                        else -> "text/plain"
                    }
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, src.name)
                        put(MediaStore.Downloads.MIME_TYPE, mime)
                        put(MediaStore.Downloads.RELATIVE_PATH, relPath)
                    }
                    val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                        ?: error("Could not create ${src.name} in Downloads")
                    resolver.openOutputStream(uri)?.use { out ->
                        out.write(src.readBytes())
                    }
                }
                "Downloads/FireJisan/${dir.name}"
            } else {
                dir.absolutePath
            }
        }
    }
}
