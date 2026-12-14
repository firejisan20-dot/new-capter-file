package com.firejisan.capture

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class PacketTag(val label: String, val fileName: String, val fileTitle: String) {
    MAJOR_LOGIN(
        "MAJOR LOGIN",
        "01_major_login.txt",
        "Full MajorLogin Chapter — Game Version, Protobuf JSON, JWT (f8) & Gateways"
    ),
    LOBBY(
        "LOBBY",
        "02_lobby_actions.txt",
        "In-Game Lobby Clicks, Squad, Glory/Clan, Emote, Status & Bot Hex"
    ),
    MATCH(
        "MATCH",
        "03_match_engine.txt",
        "Match Mode (Name + ID), Matchmaking, Startup, Combat, Skill & Fire + Bot Hex"
    ),
    MOVEMENT(
        "MOVEMENT",
        "04_movement_actions.txt",
        "Real In-Match Player Movement Only (Run, Turn Left/Right, Jump — Zero Idle Spam)"
    ),
    GUEST_GEN(
        "GUEST GEN",
        "05_guest_generator.txt",
        "New Guest Account Generation (Register, MajorRegister, Region & Newbie Setup)"
    )
}

enum class CaptureEngineMode(val label: String, val shortDesc: String) {
    NORMAL_VPN("NORMAL (VPN)", "Local Scoped VPN (No Root Required)"),
    ROOT_TCPDUMP("ROOT (SNIFFER)", "Permanent Root (su + tcpdump, No VPN)"),
    TEMP_ROOT("TEMP ROOT", "Temporary Root (/debug_ramdisk/su, /data/local/tmp/tcpdump)"),
    SU_SHELL("SU SHELL (su -c)", "Direct Superuser Stream (su 0 / su -c tcpdump)");

    val isRootBased: Boolean
        get() = this != NORMAL_VPN
}

enum class TransportFilter(val label: String) {
    ALL("ALL PROTO"),
    HTTP("HTTP"),
    TCP("TCP"),
    UDP("UDP")
}

enum class PacketDirection(val label: String) {
    IN("IN"),
    OUT("OUT")
}

enum class SessionMode(val label: String) {
    IDLE("IDLE"),
    WAIT_LOGIN("WAIT LOGIN"),
    LOBBY("LOBBY / CLICKS"),
    IN_MATCH("IN MATCH (TURBO)")
}

data class MajorLoginChapter(
    val gameVersion: String = "—",
    val releaseVersion: String = "—",
    val clientVersionCode: String = "—",
    val unityVersion: String = "—",
    val deviceName: String = "—",
    val deviceHardware: String = "—",
    val gpuRenderer: String = "—",
    val libraryPath: String = "—",
    val loginMethod: String = "—",
    val majorLoginHost: String = "—",
    val region: String = "—",
    val accountUid: String = "—",
    val accountName: String = "—",
    val onlineGatewayAddr: String = "—",
    val chatGatewayAddr: String = "—",
    val jwtToken: String = "—",
    val decodedProtoJson: String = "",
    val latestHexCode: String = "",
    val httpEndpoints: List<String> = emptyList(),
    val stepDetails: List<String> = emptyList(),
    val packetCount: Int = 0,
    val lastUpdatedTime: String = "—"
) {
    fun toFullChapterText(): String {
        return buildString {
            appendLine("=== MAJOR LOGIN FULL CHAPTER ===")
            appendLine("Device            : $deviceName ($deviceHardware | GPU: $gpuRenderer)")
            appendLine("Free Fire Version : $gameVersion (Code: $clientVersionCode | Release: $releaseVersion)")
            appendLine("Unity Engine      : $unityVersion")
            appendLine("Library Path      : $libraryPath")
            appendLine("Login Auth Method : $loginMethod")
            appendLine("MajorLogin Host   : $majorLoginHost")
            appendLine("Region            : $region")
            appendLine("Account UID / Name: $accountUid ($accountName)")
            appendLine("Online Gateway    : $onlineGatewayAddr")
            appendLine("Chat / Clan Addr  : $chatGatewayAddr")
            appendLine("Field 8 (JWT)     : ${if (jwtToken.length > 80) jwtToken.take(80) + "..." else jwtToken}")
            appendLine("Updated           : $lastUpdatedTime  (Captured steps: $packetCount)")
            appendLine()
            appendLine("[HTTP & AUTH ENDPOINTS]")
            if (httpEndpoints.isEmpty()) {
                appendLine("  Waiting for login HTTP calls (ver.php / OAuth / MajorLogin / GetLoginData)...")
            } else {
                httpEndpoints.forEachIndexed { idx, ep ->
                    appendLine("  ${idx + 1}. $ep")
                }
            }
            if (decodedProtoJson.isNotBlank()) {
                appendLine()
                appendLine("[DECODED PROTOBUF JSON]")
                appendLine(decodedProtoJson)
            }
            if (latestHexCode.isNotBlank()) {
                appendLine()
                appendLine("[LOGIN DATA HEX (READY FOR DECODE PB)]")
                appendLine(latestHexCode)
            }
            if (stepDetails.isNotEmpty()) {
                appendLine()
                appendLine("[CAPTURED LOGIN DETAILS]")
                stepDetails.forEach { line ->
                    appendLine("  • $line")
                }
            }
        }.trimEnd()
    }
}

data class BotUpdateSnapshot(
    val sessionName: String = "",
    val targetAppName: String = "Free Fire",
    val targetPackage: String = "",
    val captureEngineMode: CaptureEngineMode = CaptureEngineMode.NORMAL_VPN,
    val majorLoginHost: String = "—",
    val detectedVersion: String = "—",
    val clientVersionCode: String = "—",
    val unityVersion: String = "—",
    val deviceName: String = "—",
    val region: String = "—",
    val accountUid: String = "—",
    val accountName: String = "—",
    val loginMethod: String = "—",
    val detectedGameMode: String = "—",
    val detectedModeId: String = "—",
    val tcpOnlineAddr: String = "—",
    val tcpChatAddr: String = "—",
    val udpMatchServer: String = "—",
    val observedPrefixes: List<String> = emptyList(),
    val lastCapturedTitle: String = "Waiting for Free Fire packets...",
    val lastCapturedTime: String = "",
    val majorLoginCount: Int = 0,
    val lobbyCount: Int = 0,
    val matchCount: Int = 0,
    val movementCount: Int = 0,
    val guestGenCount: Int = 0,
    val vpnTurboActive: Boolean = false
)

data class LogEntry(
    val id: Long,
    val time: String,
    val tag: PacketTag,
    val host: String,
    val direction: PacketDirection,
    val sizeBytes: Int,
    val summary: String,
    val decodedData: String = "",
    val fullHexCode: String = "",
    val requiresHex: Boolean = false,
    val gameMode: String = "",
    val modeId: String = "",
    val mapId: String = "",
    val actionLabel: String = "",
    val protocol: String = "TCP",
    val prefixOrCmd: String = "",
    val rawHexPreview: String = "",
    val decodedProtoJson: String = "",
    val regionList: List<String> = emptyList(),
    val rudpMsgId: Int? = null,
    val rudpMsgName: String? = null,
    val sessionMode: SessionMode = SessionMode.LOBBY
) {
    fun toExportTextBlock(): String {
        return buildString {
            val modePart = buildString {
                if (gameMode.isNotBlank()) append(" [$gameMode]")
                if (modeId.isNotBlank()) append(" [ID:$modeId]")
                if (actionLabel.isNotBlank()) append(" [$actionLabel]")
            }
            val cmdPart = if (prefixOrCmd.isNotBlank()) " [$prefixOrCmd]" else ""
            appendLine("[$time] [${tag.label}]$modePart [${direction.label}] [$protocol]$cmdPart host=$host | size=${sizeBytes}B | phase=${sessionMode.label}")
            appendLine("  SUMMARY     : $summary")
            if (decodedData.isNotBlank()) {
                val indented = decodedData.lines().joinToString("\n") { "    $it" }
                appendLine("  TEXT/DECODED:")
                appendLine(indented)
            }
        }
    }

    fun toExportLine(): String {
        return buildString {
            append(toExportTextBlock())
            if (requiresHex && fullHexCode.isNotBlank()) {
                appendLine("  HEX CODE    : $fullHexCode")
            }
            appendLine("================================================================================")
        }
    }

    companion object {
        private val timeFormat = object : ThreadLocal<SimpleDateFormat>() {
            override fun initialValue(): SimpleDateFormat {
                return SimpleDateFormat("HH:mm:ss", Locale.US)
            }
        }

        fun formatNow(): String {
            return timeFormat.get()?.format(Date()) ?: "00:00:00"
        }
    }
}
