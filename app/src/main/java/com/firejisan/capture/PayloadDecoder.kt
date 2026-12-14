package com.firejisan.capture

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Full-packet Free Fire protocol decoder + BlackboxProtobuf-style recursive Hex -> JSON decoder.
 * - Supports DeCProtobuf-style decoding (`trydecode` UTF-8 or hex fallback) + Field "8" JWT extraction
 * - HTTP / TCP / UDP Free Fire game protocol decoding
 * - Idle-safe UDP match & movement classification (no false "Running" while standing still)
 */
object PayloadDecoder {

    private const val MAX_DECOMPRESS_BYTES = 32 * 1024
    private const val MAX_DECODED_DISPLAY_CHARS = 12288
    private const val MAX_FULL_HEX_BYTES = 4096

    private val FF_AES_KEY = byteArrayOf(
        89, 103, 38, 116, 99, 37, 68, 69,
        117, 104, 54, 37, 90, 99, 94, 56
    ) // "Yg&tc%DEuh6%Zc^8"

    private val FF_AES_IV = byteArrayOf(
        54, 111, 121, 90, 68, 114, 50, 50,
        69, 51, 121, 99, 104, 106, 77, 37
    ) // "6oyZDr22E3ychjM%"

    private val ONLINE_AUTH_PREFIXES = setOf("830c", "7219", "7214", "7215", "9219", "9214", "9215")
    private val CHAT_AUTH_PREFIXES = setOf("6d19")
    private val KEEPALIVE_PREFIXES = setOf("0219", "0214", "0215")
    private val SQUAD_PREFIXES = setOf("0519", "0514", "0515", "0500")
    private val CHAT_PREFIXES = setOf("1201", "1215", "1200")
    private val STATUS_PREFIXES = setOf("0f15", "0f00")
    private val ROOM_PREFIXES = setOf("0e15")
    private val MATCH_SEARCH_PREFIXES = setOf("0319", "0314", "0315")
    private val MATCH_FOUND_PREFIXES = setOf("0300")

    private val KNOWN_TCP_PREFIXES = ONLINE_AUTH_PREFIXES +
        CHAT_AUTH_PREFIXES +
        KEEPALIVE_PREFIXES +
        SQUAD_PREFIXES +
        CHAT_PREFIXES +
        STATUS_PREFIXES +
        ROOM_PREFIXES +
        MATCH_SEARCH_PREFIXES +
        MATCH_FOUND_PREFIXES

    val RUDP_MSG_NAMES: Map<Int, String> = mapOf(
        100 to "JOIN_MATCH",
        101 to "PLAYER_JOIN",
        102 to "PLAYER_QUIT",
        103 to "MATCH_END",
        104 to "FIRE_SHOOT",
        105 to "USE_SKILL",
        107 to "MATCH_END_CMD",
        110 to "BATTLE_START",
        117 to "SAFE_ZONE_CHANGE",
        130 to "JOIN_MATCH_FINISHED",
        195 to "TEAM_INFO",
        236 to "TEAM_RANK_SCORE",
        447 to "JOIN_MATCH_PREPARE",
        448 to "JOIN_MATCH_POST",
        455 to "CSSO_TEAMELIMINATE",
        464 to "SYNC_CSSO_BATTLE_RESULT",
        468 to "SYNC_CSSO_TEAMELIMINATEINFO",
        635 to "COIN_BONUS_REPORT",
        642 to "C2S_REPORT",
        812 to "S2C_REPORTFEEDBACK"
    )

    private val RUDP_STARTUP_IDS = setOf(100, 101, 102, 103, 107, 110, 130, 447, 448)

    enum class ProtocolHint {
        NONE,
        TLS_SNI,
        TLS_OPAQUE,
        HTTP_API,
        TCP_ONLINE_AUTH,
        TCP_CHAT_AUTH,
        TCP_KEEPALIVE,
        TCP_SQUAD,
        TCP_CHAT,
        TCP_STATUS,
        TCP_ROOM,
        TCP_MATCH_SEARCH,
        TCP_MATCH_FOUND,
        UDP_KEEPALIVE,
        UDP_MATCH_STARTUP,
        UDP_MATCH_ACTION,
        UDP_MATCH_MOVEMENT
    }

    data class DecodedPayload(
        val discoveredHost: String? = null,
        val protocolDetail: String = "",
        val decodedText: String = "",
        val searchableText: String = "",
        val prefixOrCmd: String = "",
        val fullHexCode: String = "",
        val rawHexPreview: String = "",
        val requiresHex: Boolean = false,
        val transportTag: String = "TCP",
        val detectedVersion: String? = null,
        val unityVersion: String? = null,
        val loginMethod: String? = null,
        val httpEndpoint: String? = null,
        val accountUid: String? = null,
        val accountName: String? = null,
        val jwtToken: String? = null,
        val decodedProtoJson: String? = null,
        val discoveredOnlineAddr: String? = null,
        val discoveredChatAddr: String? = null,
        val discoveredUdpServer: String? = null,
        val detectedRegion: String? = null,
        val regionList: List<String> = emptyList(),
        val rudpMsgId: Int? = null,
        val rudpMsgName: String? = null,
        val gameMode: String = "",
        val modeId: String = "",
        val mapId: String = "",
        val actionLabel: String = "",
        val isGuestCreation: Boolean = false,
        val isModeSelect: Boolean = false,
        val hint: ProtocolHint = ProtocolHint.NONE,
        val isKeepAlive: Boolean = false
    )

    data class ManualDecodeResult(
        val success: Boolean,
        val modeSummary: String,
        val jsonOutput: String,
        val sourceHex: String = "",
        val field8Token: String = "",
        val decodedJwtPayload: String = "",
        val detectedVersion: String? = null,
        val accountUid: String? = null,
        val accountName: String? = null,
        val region: String? = null,
        val serverUrl: String? = null,
        val onlineAddr: String? = null,
        val chatAddr: String? = null,
        val errorMessage: String = ""
    )

    /**
     * Exact BlackboxProtobuf-style Hex -> JSON Decoder (mirrors DeCProtobuf.py).
     * Automatically cleans whitespace/0x prefixes, optionally strips FF TCP header / decrypts AES /
     * decompresses GZIP, decodes Protobuf recursively with trydecode (UTF-8 or hex fallback),
     * and extracts Field "8" (MajorLogin JWT token) + decoded JWT payload!
     */
    fun decodeHexProtobufManual(rawHexInput: String): ManualDecodeResult {
        val cleaned = rawHexInput
            .replace("0x", "", ignoreCase = true)
            .replace(Regex("[^0-9a-fA-F]"), "")
        if (cleaned.length < 4 || cleaned.length % 2 != 0) {
            return ManualDecodeResult(
                success = false,
                modeSummary = "Invalid Hex",
                jsonOutput = "",
                errorMessage = "Valid even-length Hex string required (at least 2 bytes)."
            )
        }

        val rawBytes = runCatching { hexToBytes(cleaned) }.getOrNull()
            ?: return ManualDecodeResult(
                success = false,
                modeSummary = "Hex Parse Error",
                jsonOutput = "",
                errorMessage = "Could not parse hex bytes."
            )

        // Step 1: check if it's a framed Free Fire TCP packet (0519 / 0319 / 1201 / 0f00 etc.)
        val prefix = if (rawBytes.size >= 2) {
            String.format("%02x%02x", rawBytes[0].toInt() and 0xFF, rawBytes[1].toInt() and 0xFF)
        } else ""
        val framedBody = if (prefix in KNOWN_TCP_PREFIXES) extractTcpBody(prefix, rawBytes) else null
        val candidateBytes = framedBody ?: rawBytes

        val decompressed = tryDecompress(candidateBytes)
        val aesDecrypted = decryptAesCbcOrNull(decompressed, FF_AES_KEY, FF_AES_IV)

        val pbAes = aesDecrypted?.let { parseProtobufTree(it, maxDepth = 5) }.orEmpty()
        val pbRaw = parseProtobufTree(decompressed, maxDepth = 5)

        val (chosenTree, modeNote) = when {
            pbAes.isNotEmpty() && pbAes.size >= pbRaw.size ->
                pbAes to (if (framedBody != null) "TCP Frame ($prefix) -> AES-128-CBC -> Protobuf" else "AES-128-CBC -> Protobuf")
            pbRaw.isNotEmpty() ->
                pbRaw to (if (framedBody != null) "TCP Frame ($prefix) -> Protobuf" else "Raw BlackboxProtobuf")
            else -> {
                val asText = decompressed.toString(Charsets.UTF_8)
                val kvOrJson = tryFormatJsonOrKeyValue(asText)
                return if (kvOrJson.isNotBlank()) {
                    ManualDecodeResult(
                        success = true,
                        modeSummary = "Plaintext JSON / Key-Value",
                        jsonOutput = kvOrJson,
                        detectedVersion = extractVersionString(asText)
                    )
                } else {
                    ManualDecodeResult(
                        success = false,
                        modeSummary = "Not Protobuf",
                        jsonOutput = "",
                        errorMessage = "No valid Protobuf or UTF-8 structure found in this hex."
                    )
                }
            }
        }

        val jsonOut = formatProtobufJson(chosenTree)
        val f8 = findField8Token(chosenTree).orEmpty()
        val jwtDecoded = if (f8.count { it == '.' } >= 2) decodeJwtPayload(f8) else ""

        val uid = chosenTree[1]?.firstOrNull()?.varintVal?.takeIf { it > 1000L }?.toString()
            ?: extractJsonVal(jwtDecoded, "account_id")
        val accName = chosenTree[4]?.firstOrNull()?.strVal
            ?: extractJsonVal(jwtDecoded, "nickname")
        val reg = chosenTree[2]?.firstOrNull()?.strVal?.takeIf { it.length in 2..5 }
            ?: chosenTree[21]?.firstOrNull()?.strVal?.takeIf { it.length in 2..5 }
            ?: extractJsonVal(jwtDecoded, "lock_region")
        val srvUrl = chosenTree[10]?.firstOrNull()?.strVal?.takeIf { it.contains("http", ignoreCase = true) || it.contains('.') }
        val online = chosenTree[14]?.firstOrNull()?.strVal?.takeIf { it.contains(':') }
            ?: extractIpPortFromText(jsonOut)
        val chat = chosenTree[32]?.firstOrNull()?.strVal?.takeIf { it.contains(':') }
        val ver = extractVersionString("$jsonOut\n$jwtDecoded")

        return ManualDecodeResult(
            success = true,
            modeSummary = modeNote,
            jsonOutput = jsonOut,
            sourceHex = cleaned,
            field8Token = f8,
            decodedJwtPayload = jwtDecoded,
            detectedVersion = ver,
            accountUid = uid,
            accountName = accName,
            region = reg,
            serverUrl = srvUrl,
            onlineAddr = online,
            chatAddr = chat
        )
    }

    private fun findField8Token(tree: Map<Int, List<ProtoFieldVal>>): String? {
        tree[8]?.firstOrNull()?.strVal?.let { if (it.isNotBlank()) return it }
        for ((_, list) in tree) {
            for (item in list) {
                if (item.nested != null) {
                    val found = findField8Token(item.nested)
                    if (!found.isNullOrBlank()) return found
                }
            }
        }
        return null
    }

    private fun decodeJwtPayload(jwt: String): String {
        val parts = jwt.split('.')
        if (parts.size < 2) return ""
        return runCatching {
            val payloadBytes = Base64.getUrlDecoder().decode(parts[1])
            val raw = String(payloadBytes, Charsets.UTF_8)
            tryFormatJsonOrKeyValue(raw).ifBlank { raw }
        }.getOrDefault("")
    }

    private fun extractJsonVal(text: String, key: String): String? {
        if (text.isBlank()) return null
        val regex = Regex("""\b$key:\s*([^\n]+)""")
        return regex.find(text)?.groupValues?.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() && it != "null" }
    }

    fun decode(payload: ByteArray, protocol: String, dstPort: Int): DecodedPayload {
        if (payload.isEmpty()) return DecodedPayload(transportTag = protocol)

        val fullHex = toFullHex(payload)
        val hexSig = toHexPreview(payload, 24)

        // 1. TLS handling: keep ONLY ClientHello SNI; mark encrypted TLS records as TLS_OPAQUE
        if (protocol == "TCP") {
            val sni = extractTlsSni(payload, 0, payload.size)
            if (!sni.isNullOrBlank()) {
                val methodGuess = when {
                    sni.contains("facebook", ignoreCase = true) -> "Facebook Login"
                    sni.contains("google", ignoreCase = true) -> "Google Login"
                    sni.contains("100067.connect.garena", ignoreCase = true) ||
                        sni.contains("ffmconnect", ignoreCase = true) -> "Garena OAuth"
                    sni.contains("version.ggwhitehawk", ignoreCase = true) -> "Version Config (ver.php)"
                    else -> null
                }
                return DecodedPayload(
                    discoveredHost = sni,
                    protocolDetail = "TLS Endpoint: $sni",
                    decodedText = "HTTPS Endpoint -> $sni (Port $dstPort)",
                    searchableText = sni,
                    prefixOrCmd = "HTTP/TLS:$dstPort",
                    rawHexPreview = hexSig,
                    requiresHex = false,
                    transportTag = "HTTP",
                    loginMethod = methodGuess,
                    httpEndpoint = "HTTPS://$sni",
                    hint = ProtocolHint.TLS_SNI
                )
            }

            if (isOpaqueTlsRecord(payload, dstPort)) {
                return DecodedPayload(
                    protocolDetail = "Encrypted TLS Record",
                    prefixOrCmd = "TLS:$dstPort",
                    rawHexPreview = hexSig,
                    requiresHex = false,
                    transportTag = "HTTP",
                    hint = ProtocolHint.TLS_OPAQUE
                )
            }
        }

        // 2. Decompress GZIP or ZLIB if applicable
        val workingBytes = tryDecompress(payload)
        val wasDecompressed = workingBytes !== payload
        val effectiveHex = if (wasDecompressed) toFullHex(workingBytes) else fullHex

        // 3. Plaintext HTTP + JSON / Free Fire MajorLogin / GetLoginData / ver.php / Guest Register
        val httpResult = extractHttpAndBody(workingBytes, hexSig)
        if (httpResult != null) {
            return if (wasDecompressed) {
                httpResult.copy(protocolDetail = "GZIP • ${httpResult.protocolDetail}")
            } else {
                httpResult
            }
        }

        // 4. Direct JSON / Key-Value text
        val textSample = workingBytes.toString(Charsets.UTF_8)
        val jsonSummary = tryFormatJsonOrKeyValue(textSample)
        if (jsonSummary.isNotBlank()) {
            val ver = extractVersionString(textSample)
            val formatted = jsonSummary.take(MAX_DECODED_DISPLAY_CHARS)
            val isGuestReg = textSample.contains("guest:register", ignoreCase = true) ||
                textSample.contains("MajorRegister", ignoreCase = true)
            return DecodedPayload(
                protocolDetail = if (wasDecompressed) "GZIP JSON" else "HTTP JSON Response",
                decodedText = formatted,
                searchableText = formatted,
                prefixOrCmd = if (wasDecompressed) "GZIP:JSON" else "HTTP:JSON",
                rawHexPreview = hexSig,
                requiresHex = false,
                transportTag = "HTTP",
                detectedVersion = ver,
                isGuestCreation = isGuestReg,
                hint = ProtocolHint.HTTP_API
            )
        }

        // 5. Free Fire TCP Online, Lobby/Glory & Match framing
        if (protocol == "TCP" && dstPort != 443 && dstPort != 80 && dstPort != 53) {
            decodeFreeFireTcpFrame(workingBytes, hexSig, effectiveHex)?.let { return it }
        }

        // 6. Free Fire UDP sv_frame Match & Movement decoder
        if (protocol == "UDP" && dstPort != 53 && dstPort != 443 && dstPort != 80) {
            decodeFreeFireUdpFrame(workingBytes, hexSig, effectiveHex)?.let { return it }
        }

        // 7. Fallback raw protobuf or meaningful strings
        val pbTree = parseProtobufTree(workingBytes, maxDepth = 4)
        if (pbTree.isNotEmpty()) {
            val fullJson = formatProtobufJson(pbTree)
            val f8 = findField8Token(pbTree)
            val ver = extractVersionString(fullJson)
            return DecodedPayload(
                protocolDetail = "Protobuf Packet (${workingBytes.size}B)",
                decodedText = fullJson.take(MAX_DECODED_DISPLAY_CHARS),
                searchableText = fullJson,
                prefixOrCmd = "PB:${workingBytes.size}B",
                fullHexCode = effectiveHex,
                rawHexPreview = hexSig,
                requiresHex = (protocol == "TCP" && dstPort != 443 && dstPort != 80) || protocol == "UDP",
                transportTag = protocol,
                detectedVersion = ver,
                jwtToken = f8,
                decodedProtoJson = fullJson.take(MAX_DECODED_DISPLAY_CHARS)
            )
        }

        val extractedStrings = extractMeaningfulStrings(workingBytes)
        if (extractedStrings.isNotEmpty()) {
            val joined = extractedStrings.joinToString(" • ").take(MAX_DECODED_DISPLAY_CHARS)
            return DecodedPayload(
                protocolDetail = if (wasDecompressed) "Decompressed Strings" else "Decoded Fields",
                decodedText = joined,
                searchableText = joined,
                prefixOrCmd = "${protocol}:${workingBytes.size}B",
                rawHexPreview = hexSig,
                requiresHex = false,
                transportTag = protocol,
                detectedVersion = extractVersionString(joined)
            )
        }

        return DecodedPayload(
            rawHexPreview = hexSig,
            requiresHex = false,
            transportTag = protocol,
            prefixOrCmd = "${protocol}:${workingBytes.size}B"
        )
    }

    fun splitTcpFrames(data: ByteArray): List<ByteArray> {
        if (data.size < 6) return listOf(data)
        val frames = mutableListOf<ByteArray>()
        var offset = 0
        while (offset + 5 <= data.size) {
            val p0 = data[offset].toInt() and 0xFF
            val p1 = data[offset + 1].toInt() and 0xFF
            val prefix = String.format("%02x%02x", p0, p1)
            if (prefix !in KNOWN_TCP_PREFIXES) {
                if (frames.isEmpty()) return listOf(data)
                break
            }

            if (prefix in KEEPALIVE_PREFIXES) {
                val frameLen = minOf(4, data.size - offset)
                frames.add(data.copyOfRange(offset, offset + frameLen))
                offset += frameLen
                continue
            }

            val totalFrameLen: Int? = when {
                prefix.endsWith("00") && offset + 5 <= data.size -> {
                    val bodyLen = ((data[offset + 2].toInt() and 0xFF) shl 16) or
                        ((data[offset + 3].toInt() and 0xFF) shl 8) or
                        (data[offset + 4].toInt() and 0xFF)
                    if (bodyLen in 1..32768 && offset + 5 + bodyLen <= data.size) 5 + bodyLen else null
                }
                offset + 6 <= data.size -> {
                    val bodyLen = readUInt32BE(data, offset + 2).toInt()
                    if (bodyLen in 1..32768 && offset + 6 + bodyLen <= data.size) 6 + bodyLen else null
                }
                else -> null
            }

            if (totalFrameLen == null) {
                if (frames.isEmpty()) return listOf(data)
                frames.add(data.copyOfRange(offset, data.size))
                break
            }

            frames.add(data.copyOfRange(offset, offset + totalFrameLen))
            offset += totalFrameLen
        }
        return if (frames.isEmpty()) listOf(data) else frames
    }

    fun decodeFreeFireTcpFrame(
        data: ByteArray,
        hexSig: String = toHexPreview(data, 24),
        fullHex: String = toFullHex(data)
    ): DecodedPayload? {
        if (data.size < 2) return null
        val prefix = String.format("%02x%02x", data[0].toInt() and 0xFF, data[1].toInt() and 0xFF)

        if (data.size <= 4 && prefix in KEEPALIVE_PREFIXES) {
            return DecodedPayload(
                protocolDetail = "Gateway KeepAlive ($prefix)",
                decodedText = "Gateway KeepAlive ($prefix)",
                searchableText = "keepalive $prefix",
                prefixOrCmd = "$prefix • PING",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "TCP",
                hint = ProtocolHint.TCP_KEEPALIVE,
                isKeepAlive = true
            )
        }

        if (prefix == "830c") {
            val uid = if (data.size >= 10) readUInt64BE(data, 2) else 0L
            val kts = if (data.size >= 14) readUInt32BE(data, 10) else 0L
            val encLen = if (data.size >= 22) readUInt64BE(data, 14) else (data.size - 2).toLong()
            return DecodedPayload(
                protocolDetail = "Online Gateway Auth (830c)",
                decodedText = "{\n  \"opcode\": \"830c\",\n  \"account_uid\": $uid,\n  \"kts_timestamp\": $kts,\n  \"encrypted_token_bytes\": $encLen\n}",
                searchableText = "online auth 830c $uid",
                prefixOrCmd = "830c • AUTH",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "TCP",
                accountUid = if (uid > 0L) uid.toString() else null,
                hint = ProtocolHint.TCP_ONLINE_AUTH
            )
        }

        if (prefix in CHAT_AUTH_PREFIXES) {
            val uid = if (data.size >= 10) readUInt64BE(data, 2) else 0L
            val ts = if (data.size >= 14) readUInt32BE(data, 10) else 0L
            val encLen = if (data.size >= 18) readUInt32BE(data, 14) else (data.size - 2).toLong()
            return DecodedPayload(
                protocolDetail = "Clan / Chat Gateway Auth (6d19)",
                decodedText = "{\n  \"opcode\": \"6d19\",\n  \"account_uid\": $uid,\n  \"timestamp\": $ts,\n  \"encrypted_jwt_bytes\": $encLen\n}",
                searchableText = "chat clan auth 6d19 $uid",
                prefixOrCmd = "6d19 • CLAN AUTH",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "TCP",
                accountUid = if (uid > 0L) uid.toString() else null,
                hint = ProtocolHint.TCP_CHAT_AUTH
            )
        }

        if (prefix in ONLINE_AUTH_PREFIXES && data.size >= 18) {
            val uid = readUInt64BE(data, 2)
            val serverTime = readUInt32BE(data, 10)
            val regionLabel = regionFromPrefix(prefix)
            return DecodedPayload(
                protocolDetail = "Online Gateway Startup ($prefix)",
                decodedText = "{\n  \"opcode\": \"$prefix\",\n  \"region\": \"$regionLabel\",\n  \"account_id\": $uid,\n  \"server_time\": $serverTime,\n  \"packet_bytes\": ${data.size}\n}",
                searchableText = "online startup auth $prefix $regionLabel $uid",
                prefixOrCmd = "$prefix • STARTUP",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "TCP",
                accountUid = if (uid > 0L) uid.toString() else null,
                detectedRegion = regionLabel,
                hint = ProtocolHint.TCP_ONLINE_AUTH
            )
        }

        val body = extractTcpBody(prefix, data)
        if (body != null && body.isNotEmpty()) {
            val regionLabel = regionFromPrefix(prefix)

            val decrypted = decryptAesCbcOrNull(body, FF_AES_KEY, FF_AES_IV)
            val treeFromAes = decrypted?.let { parseBestProtobufTree(it, unwrapChatWrapper = prefix in CHAT_PREFIXES) } ?: emptyMap()
            val treeFromRaw = parseBestProtobufTree(body, unwrapChatWrapper = prefix in CHAT_PREFIXES)

            val pbMap = if (treeFromAes.size >= treeFromRaw.size && treeFromAes.isNotEmpty()) {
                treeFromAes
            } else {
                treeFromRaw
            }
            val usedAes = (pbMap === treeFromAes && treeFromAes.isNotEmpty())
            val fullProtoJson = formatProtobufJson(pbMap)
            val ver = extractVersionString(fullProtoJson)
            val modeInfo = detectModeDetails(prefix, pbMap, fullProtoJson)
            val ctxInfo = extractTcpAccountAndRegion(prefix, pbMap)
            val effectiveRegion = ctxInfo.region ?: regionLabel
            val extractedRegions = extractRegionList(pbMap)

            when {
                prefix in SQUAD_PREFIXES -> {
                    val actionOp = pbMap[1]?.firstOrNull()?.varintVal?.toInt()
                    val opName = interpretSquadOpcode(prefix, actionOp, pbMap, modeInfo.modeName)
                    val highlights = extractSquadAndBotHighlights(pbMap, modeInfo)
                    val fullDecoded = buildString {
                        append("$opName | Region=$effectiveRegion | Mode=${if (usedAes) "AES+PB" else "PB"}")
                        if (modeInfo.modeName.isNotBlank()) {
                            append(" | MatchMode=${modeInfo.modeName}")
                            if (modeInfo.modeId.isNotBlank()) append(" (ID:${modeInfo.modeId})")
                            if (modeInfo.mapId.isNotBlank()) append(" [Map:${modeInfo.mapId}]")
                        }
                        if (highlights.isNotBlank()) append("\n$highlights")
                        if (fullProtoJson.isNotBlank()) append("\n$fullProtoJson")
                    }.take(MAX_DECODED_DISPLAY_CHARS)

                    val isModeSelection = actionOp in listOf(1, 4, 9, 17) && modeInfo.modeName.isNotBlank()
                    val cmdBadge = buildString {
                        append(prefix)
                        if (actionOp != null) append(" • f1=$actionOp")
                        if (modeInfo.modeName.isNotBlank()) append(" • ${modeInfo.modeName}")
                    }

                    return DecodedPayload(
                        protocolDetail = "$prefix • $opName",
                        decodedText = fullDecoded,
                        searchableText = "lobby squad $prefix $opName ${modeInfo.modeName} ${modeInfo.modeId} $effectiveRegion $fullProtoJson",
                        prefixOrCmd = cmdBadge,
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        detectedVersion = ver,
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = effectiveRegion,
                        regionList = extractedRegions,
                        decodedProtoJson = fullProtoJson,
                        gameMode = modeInfo.modeName,
                        modeId = modeInfo.modeId,
                        mapId = modeInfo.mapId,
                        actionLabel = opName,
                        isModeSelect = isModeSelection,
                        hint = ProtocolHint.TCP_SQUAD
                    )
                }

                prefix in CHAT_PREFIXES -> {
                    val opName = interpretChatOpcode(prefix, pbMap)
                    val highlights = extractChatHighlights(pbMap)
                    val fullDecoded = buildString {
                        append("$opName | Mode=${if (usedAes) "AES+PB" else "PB"}")
                        if (highlights.isNotBlank()) append("\n$highlights")
                        if (fullProtoJson.isNotBlank()) append("\n$fullProtoJson")
                    }.take(MAX_DECODED_DISPLAY_CHARS)

                    return DecodedPayload(
                        protocolDetail = "$prefix • $opName",
                        decodedText = fullDecoded,
                        searchableText = "lobby clan chat glory $prefix $opName $highlights $fullProtoJson",
                        prefixOrCmd = "$prefix • CLAN/CHAT",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        detectedVersion = ver,
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = ctxInfo.region,
                        decodedProtoJson = fullProtoJson,
                        actionLabel = opName,
                        hint = ProtocolHint.TCP_CHAT
                    )
                }

                prefix in STATUS_PREFIXES -> {
                    val statusSummary = interpretStatusPacket(prefix, pbMap)
                    val fullDecoded = buildString {
                        append(statusSummary)
                        if (fullProtoJson.isNotBlank()) append("\n$fullProtoJson")
                    }.take(MAX_DECODED_DISPLAY_CHARS)

                    return DecodedPayload(
                        protocolDetail = "$prefix • $statusSummary",
                        decodedText = fullDecoded,
                        searchableText = "lobby status $prefix $statusSummary $fullProtoJson",
                        prefixOrCmd = "$prefix • STATUS",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = ctxInfo.region,
                        decodedProtoJson = fullProtoJson,
                        actionLabel = statusSummary,
                        hint = ProtocolHint.TCP_STATUS
                    )
                }

                prefix in ROOM_PREFIXES -> {
                    val modeTag = modeInfo.modeName.ifBlank { "CUSTOM ROOM" }
                    val fullDecoded = buildString {
                        append("Custom Room Action ($prefix) | Mode=$modeTag")
                        if (modeInfo.modeId.isNotBlank()) append(" | ModeID=${modeInfo.modeId}")
                        if (fullProtoJson.isNotBlank()) append("\n$fullProtoJson")
                    }.take(MAX_DECODED_DISPLAY_CHARS)
                    return DecodedPayload(
                        protocolDetail = "$prefix • $modeTag",
                        decodedText = fullDecoded,
                        searchableText = "room match $prefix $modeTag ${modeInfo.modeId} $fullProtoJson",
                        prefixOrCmd = "$prefix • $modeTag",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = effectiveRegion,
                        decodedProtoJson = fullProtoJson,
                        gameMode = modeTag,
                        modeId = modeInfo.modeId,
                        mapId = modeInfo.mapId,
                        actionLabel = "কাস্টম রুম ($modeTag)",
                        hint = ProtocolHint.TCP_ROOM
                    )
                }

                prefix in MATCH_SEARCH_PREFIXES -> {
                    val modeLabel = modeInfo.modeName.ifBlank { "MATCH" }
                    val idPart = if (modeInfo.modeId.isNotBlank()) " | ModeID=${modeInfo.modeId}" else ""
                    val mapPart = if (modeInfo.mapId.isNotBlank()) " | MapID=${modeInfo.mapId}" else ""
                    val regListPart = if (extractedRegions.isNotEmpty()) " | Regions=${extractedRegions.joinToString(",")}" else ""
                    val fullDecoded = buildString {
                        append("$modeLabel Matchmaking Start$idPart$mapPart | Region=$effectiveRegion$regListPart | Bytes=${body.size}")
                        if (ver != null) append(" | Ver=$ver")
                        if (fullProtoJson.isNotBlank()) append("\n$fullProtoJson")
                    }.take(MAX_DECODED_DISPLAY_CHARS)
                    return DecodedPayload(
                        protocolDetail = "$prefix • $modeLabel Match Search",
                        decodedText = fullDecoded,
                        searchableText = "match matchmaking search $modeLabel ${modeInfo.modeId} $prefix $effectiveRegion $fullProtoJson",
                        prefixOrCmd = "$prefix • $modeLabel SEARCH",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        detectedVersion = ver,
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = effectiveRegion,
                        regionList = extractedRegions,
                        decodedProtoJson = fullProtoJson,
                        gameMode = modeLabel,
                        modeId = modeInfo.modeId,
                        mapId = modeInfo.mapId,
                        actionLabel = "ম্যাচ স্টার্ট ($modeLabel)",
                        isModeSelect = true,
                        hint = ProtocolHint.TCP_MATCH_SEARCH
                    )
                }

                prefix in MATCH_FOUND_PREFIXES -> {
                    val modeLabel = modeInfo.modeName.ifBlank { "MATCH" }
                    val udpServer = extractIpPortFromText(fullProtoJson)
                    val fullDecoded = buildString {
                        append("$modeLabel Match Found / Server Assigned | Bytes=${body.size}")
                        if (modeInfo.modeId.isNotBlank()) append(" | ModeID=${modeInfo.modeId}")
                        if (udpServer != null) append(" | UDP=$udpServer")
                        if (fullProtoJson.isNotBlank()) append("\n$fullProtoJson")
                    }.take(MAX_DECODED_DISPLAY_CHARS)
                    return DecodedPayload(
                        protocolDetail = "$prefix • $modeLabel Match Found",
                        decodedText = fullDecoded,
                        searchableText = "match match_found $modeLabel ${modeInfo.modeId} $prefix $udpServer $fullProtoJson",
                        prefixOrCmd = "$prefix • $modeLabel FOUND",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        detectedVersion = ver,
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = ctxInfo.region,
                        regionList = extractedRegions,
                        decodedProtoJson = fullProtoJson,
                        discoveredUdpServer = udpServer,
                        gameMode = modeLabel,
                        modeId = modeInfo.modeId,
                        mapId = modeInfo.mapId,
                        actionLabel = "ম্যাচ ফাউন্ড ($modeLabel)",
                        hint = ProtocolHint.TCP_MATCH_FOUND
                    )
                }

                fullProtoJson.isNotBlank() -> {
                    return DecodedPayload(
                        protocolDetail = "$prefix • Gateway Protobuf",
                        decodedText = "Frame $prefix (${body.size}B, ${if (usedAes) "AES" else "RAW"})\n$fullProtoJson".take(MAX_DECODED_DISPLAY_CHARS),
                        searchableText = "lobby gateway $prefix $fullProtoJson",
                        prefixOrCmd = "$prefix • PB",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "TCP",
                        detectedVersion = ver,
                        accountUid = ctxInfo.uid,
                        accountName = ctxInfo.name,
                        detectedRegion = ctxInfo.region,
                        decodedProtoJson = fullProtoJson,
                        gameMode = modeInfo.modeName,
                        modeId = modeInfo.modeId,
                        hint = ProtocolHint.TCP_SQUAD
                    )
                }
            }
        }

        val rawPb = parseBestProtobufTree(data, unwrapChatWrapper = false)
        if (rawPb.isNotEmpty()) {
            val fullProtoJson = formatProtobufJson(rawPb)
            return DecodedPayload(
                protocolDetail = "Gateway Stream ($prefix)",
                decodedText = fullProtoJson.take(MAX_DECODED_DISPLAY_CHARS),
                searchableText = "lobby proto $prefix $fullProtoJson",
                prefixOrCmd = "$prefix • PB",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "TCP",
                detectedVersion = extractVersionString(fullProtoJson),
                decodedProtoJson = fullProtoJson,
                hint = ProtocolHint.TCP_SQUAD
            )
        }

        return DecodedPayload(
            protocolDetail = "Gateway Frame ($prefix)",
            decodedText = "Gateway binary frame ($prefix, ${data.size}B)",
            searchableText = "lobby gateway $prefix",
            prefixOrCmd = "$prefix • ${data.size}B",
            fullHexCode = fullHex,
            rawHexPreview = hexSig,
            requiresHex = true,
            transportTag = "TCP",
            hint = ProtocolHint.TCP_SQUAD
        )
    }

    private fun extractTcpBody(prefix: String, data: ByteArray): ByteArray? {
        if (prefix.endsWith("00") && data.size >= 6) {
            val len3 = ((data[2].toInt() and 0xFF) shl 16) or
                ((data[3].toInt() and 0xFF) shl 8) or
                (data[4].toInt() and 0xFF)
            if (len3 in 2..(data.size - 5)) {
                return data.copyOfRange(5, 5 + len3)
            }
        }
        if (data.size >= 8) {
            val len4 = readUInt32BE(data, 2).toInt()
            if (len4 in 2..(data.size - 6) && len4 <= 32768) {
                return data.copyOfRange(6, 6 + len4)
            }
        }
        if (data.size >= 6 && prefix.endsWith("00")) {
            return data.copyOfRange(5, data.size)
        }
        return null
    }

    private fun parseBestProtobufTree(data: ByteArray, unwrapChatWrapper: Boolean): Map<Int, List<ProtoFieldVal>> {
        val direct = parseProtobufTree(data, maxDepth = 4)
        if (!unwrapChatWrapper) return direct
        val f1 = direct[1]?.firstOrNull()?.varintVal
        val f2Nested = direct[2]?.firstOrNull()?.nested
        if (f1 == 1L && !f2Nested.isNullOrEmpty() && direct.size <= 2) {
            return f2Nested
        }
        return direct
    }

    private data class TcpAccountRegion(
        val uid: String? = null,
        val name: String? = null,
        val region: String? = null
    )

    private fun extractTcpAccountAndRegion(
        prefix: String,
        tree: Map<Int, List<ProtoFieldVal>>
    ): TcpAccountRegion {
        val body = tree[2]?.firstOrNull()?.nested ?: tree
        val d1 = tree[5]?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.nested

        val uid = listOfNotNull(
            body[1]?.firstOrNull()?.varintVal,
            tree[1]?.firstOrNull()?.varintVal,
            d1?.get(1)?.firstOrNull()?.varintVal,
            body[2]?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.varintVal
        ).firstOrNull { it > 10000L }?.toString()

        val name = listOfNotNull(
            body[6]?.firstOrNull()?.strVal,
            d1?.get(2)?.firstOrNull()?.strVal,
            body[2]?.firstOrNull()?.nested?.get(3)?.firstOrNull()?.strVal,
            tree[4]?.firstOrNull()?.strVal
        ).firstOrNull { cand ->
            val t = cand.trim()
            t.length in 2..32 &&
                !t.equals("free fire", ignoreCase = true) &&
                !t.equals("SOLO", ignoreCase = true) &&
                !t.equals("INSQUAD", ignoreCase = true) &&
                !t.equals("INGAME", ignoreCase = true) &&
                !t.all { it.isDigit() }
        }?.trim()

        val langStr = listOfNotNull(
            body[5]?.firstOrNull()?.strVal,
            body[21]?.firstOrNull()?.strVal,
            tree[21]?.firstOrNull()?.strVal
        ).firstOrNull { it.length in 2..8 }?.lowercase(Locale.ROOT)

        val inferredRegion = when (langStr) {
            "bn", "bd" -> "BD"
            "id" -> "ID"
            "hi", "in" -> "IND"
            "sg" -> "SG"
            "th" -> "TH"
            "vi", "vn" -> "VN"
            "pt", "br" -> "BR"
            else -> regionFromPrefix(prefix).takeIf { it != "SERVER" && it != "CHAT" && it != "FF" }
        }
        return TcpAccountRegion(uid = uid, name = name, region = inferredRegion)
    }

    private fun extractRegionList(tree: Map<Int, List<ProtoFieldVal>>): List<String> {
        val out = LinkedHashSet<String>()
        val knownRegions = setOf("BD", "IND", "SG", "ID", "BR", "ME", "EU", "US", "NA", "SAC", "TH", "VN", "TW", "PK", "RU")
        fun walk(node: Map<Int, List<ProtoFieldVal>>) {
            for ((_, vals) in node) {
                for (v in vals) {
                    val s = v.strVal?.trim()?.uppercase(Locale.US)
                    if (s != null && s in knownRegions) {
                        out.add(s)
                    }
                    if (!v.nested.isNullOrEmpty()) {
                        walk(v.nested)
                    }
                }
            }
        }
        walk(tree)
        return out.toList()
    }

    private data class ModeDetails(
        val modeName: String = "",
        val modeId: String = "",
        val mapId: String = ""
    )

    private fun detectModeDetails(
        prefix: String,
        tree: Map<Int, List<ProtoFieldVal>>,
        fullJson: String
    ): ModeDetails {
        val body = tree[2]?.firstOrNull()?.nested ?: tree
        val mapCand = body[11]?.firstOrNull()?.nested?.get(2)?.firstOrNull()?.varintVal
            ?: body[10]?.firstOrNull()?.varintVal
            ?: body[2]?.firstOrNull()?.varintVal
        val mapIdStr = if (mapCand != null && mapCand in 1L..9999L) mapCand.toString() else ""

        if (prefix in ROOM_PREFIXES) {
            return ModeDetails("CUSTOM ROOM", "15", mapIdStr)
        }

        val lower = fullJson.lowercase(Locale.ROOT)
        // Priority 1: explicit Lone Wolf / 1v1 / 2v2 keywords anywhere in payload before numeric heuristics
        if (lower.contains("lone") || lower.contains("1v1") || lower.contains("2v2") || lower.contains("cage")) {
            val lwId = listOfNotNull(
                body[19]?.firstOrNull()?.varintVal?.toInt(),
                body[9]?.firstOrNull()?.varintVal?.toInt(),
                body[11]?.firstOrNull()?.nested?.get(2)?.firstOrNull()?.varintVal?.toInt()
            ).firstOrNull { it in setOf(16, 43, 44, 48, 55, 56, 63, 64, 71) }
            return ModeDetails("LONE WOLF", lwId?.toString() ?: "43", mapIdStr)
        }

        // Priority 2: authoritative mode-ID fields ONLY (NEVER let squad-size body[4] == 1 or 2 shadow f19/f9!)
        val primaryModeCandidates = listOfNotNull(
            body[19]?.firstOrNull()?.varintVal?.toInt(),
            body[11]?.firstOrNull()?.nested?.get(2)?.firstOrNull()?.varintVal?.toInt(),
            body[9]?.firstOrNull()?.varintVal?.toInt(),
            body[20]?.firstOrNull()?.varintVal?.toInt(),
            tree[3]?.firstOrNull()?.varintVal?.toInt()
        )
        // Secondary: body[4] ONLY allowed for unambiguous multi-digit/unique mode IDs, never 1 or 2 (team size!)
        val body4ModeCandidate = body[4]?.firstOrNull()?.varintVal?.toInt()?.takeIf {
            it !in setOf(1, 2, 3, 4)
        }
        val candidateModeValues = primaryModeCandidates + listOfNotNull(body4ModeCandidate)

        var matchedId = ""
        var matchedName = ""

        for (id in candidateModeValues) {
            when (id) {
                16, 43, 44, 48, 55, 56, 63, 64, 71 -> {
                    matchedName = "LONE WOLF"; matchedId = id.toString(); break
                }
                329, 410 -> {
                    matchedName = "BR RANK"; matchedId = id.toString(); break
                }
                1, 101, 1001 -> {
                    matchedName = if (lower.contains("rank")) "BR RANK" else "BR CLASSIC"
                    matchedId = id.toString()
                    break
                }
                6, 201, 401 -> {
                    matchedName = "CS RANK"; matchedId = id.toString(); break
                }
                2, 102 -> {
                    matchedName = if (lower.contains("rank")) "CS RANK" else "CS CLASSIC"
                    matchedId = id.toString()
                    break
                }
                15 -> {
                    matchedName = "CUSTOM ROOM"; matchedId = "15"; break
                }
                4, 104 -> {
                    matchedName = "TRAINING"; matchedId = id.toString(); break
                }
            }
        }

        if (matchedName.isBlank()) {
            matchedName = when {
                lower.contains("lone") || lower.contains("1v1") || lower.contains("2v2") || lower.contains("cage") -> "LONE WOLF"
                lower.contains("cs_rank") || (lower.contains("clash") && lower.contains("rank")) -> "CS RANK"
                lower.contains("clash") || lower.contains("4v4") -> "CS CLASSIC"
                lower.contains("br_rank") || (lower.contains("rank") && lower.contains("bermuda")) -> "BR RANK"
                lower.contains("bermuda") || lower.contains("purgatory") || lower.contains("kalahari") ||
                    lower.contains("alpine") || lower.contains("nexterra") || lower.contains("solara") -> "BR CLASSIC"
                lower.contains("training") -> "TRAINING"
                lower.contains("room") || lower.contains("custom") -> "CUSTOM ROOM"
                else -> ""
            }
        }

        return ModeDetails(matchedName, matchedId, mapIdStr)
    }

    private fun interpretSquadOpcode(
        prefix: String,
        f1: Int?,
        tree: Map<Int, List<ProtoFieldVal>>,
        gameMode: String
    ): String {
        val modePrefix = if (gameMode.isNotBlank()) "$gameMode " else ""
        if (prefix == "0500") {
            val f4 = tree[4]?.firstOrNull()?.varintVal
            val f5 = tree[5]?.firstOrNull()?.nested
            if (f4 == 8L && f5?.get(2)?.firstOrNull()?.varintVal == 5L) {
                return "স্কোয়াড লিভ / কিক (Leave Squad)"
            }
            if (f5?.get(8) != null && f5[1] != null) {
                return "স্কোয়াড ইনভাইট এসেছে (Squad Invite In)"
            }
            return "${modePrefix}স্কোয়াড আপডেট (Lobby Update)"
        }
        return when (f1) {
            1 -> "স্কোয়াড/মোড তৈরি (${modePrefix}Open Squad)"
            2 -> "প্লেয়ার ইনভাইট (Send Invite)"
            3 -> "স্কোয়াড মেম্বার আপডেট (Member Sync)"
            4 -> "স্কোয়াড জয়েন (${modePrefix}Join Squad)"
            5 -> "রেডি / ব্যানার ক্লিক (Ready)"
            9 -> "ম্যাচমেকিং স্টার্ট (${modePrefix}Start Match)"
            15 -> "স্কিন / গান সিঙ্ক (Skin Sync)"
            17 -> "মোড চেঞ্জ / রিফ্রেশ (${modePrefix}Mode Switch)"
            21, 26 -> "ইমোট ক্লিক (Emote Play)"
            33 -> "ব্যাজ স্কোয়াড রিকোয়েস্ট (Badge Join)"
            38 -> "ইনভাইট অ্যাকসেপ্ট (Accept Invite)"
            61 -> "ঘোস্ট জয়েন (Ghost Join)"
            72 -> "টিম ইনফো রিকোয়েস্ট (Get Squad)"
            78 -> "কাস্টম রুম ক্লিক (Room Burst)"
            88 -> "অ্যানিমেশন / বান্ডেল (Look Changer)"
            else -> if (f1 != null) "${modePrefix}লবি অ্যাকশন (Op f1=$f1)" else "${modePrefix}লবি গেটওয়ে ফ্রেম"
        }
    }

    private fun extractSquadAndBotHighlights(tree: Map<Int, List<ProtoFieldVal>>, modeInfo: ModeDetails): String {
        val items = mutableListOf<String>()
        if (modeInfo.modeName.isNotBlank()) {
            val idStr = if (modeInfo.modeId.isNotBlank()) " (ID:${modeInfo.modeId})" else ""
            items.add("Mode=${modeInfo.modeName}$idStr")
        }
        if (modeInfo.mapId.isNotBlank()) items.add("MapID=${modeInfo.mapId}")
        val body = tree[2]?.firstOrNull()?.nested
        val f1 = tree[1]?.firstOrNull()?.varintVal?.toInt()

        if (body != null) {
            body[1]?.firstOrNull()?.varintVal?.let { uid -> if (uid > 1000L) items.add("UID=$uid") }
            body[5]?.firstOrNull()?.strVal?.let { s -> items.add(if (f1 == 4) "SquadCode=$s" else "Lang=$s") }
            body[10]?.firstOrNull()?.strVal?.let { gid -> if (gid.isNotBlank() && gid.length > 2) items.add("Group=$gid") }

            if (f1 == 21) {
                body[5]?.firstOrNull()?.nested?.get(3)?.firstOrNull()?.varintVal?.let { eid ->
                    items.add("EmoteID=$eid")
                }
            }
            if (f1 == 26) {
                body[2]?.firstOrNull()?.varintVal?.let { eid -> items.add("EmoteID=$eid") }
            }

            if (f1 == 33) {
                body[6]?.firstOrNull()?.strVal?.let { nick -> items.add("Nick=$nick") }
                body[32]?.firstOrNull()?.varintVal?.let { badge ->
                    val bName = when (badge) {
                        1048576L -> "Craftland"
                        32768L -> "V-Badge"
                        2048L -> "Moderator"
                        64L -> "Small-V"
                        262144L -> "Pro"
                        else -> badge.toString()
                    }
                    items.add("Badge=$bName ($badge)")
                }
            }

            if (f1 == 88) {
                body[1]?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.varintVal?.let { bid ->
                    items.add("Bundle/AnimID=$bid")
                }
            }

            if (f1 == 61) {
                body[2]?.firstOrNull()?.nested?.get(3)?.firstOrNull()?.strVal?.let { name -> items.add("GhostName=$name") }
                body[3]?.firstOrNull()?.strVal?.let { sc -> items.add("SecretCode=$sc") }
            }

            body[9]?.firstOrNull()?.nested?.get(8)?.firstOrNull()?.strVal?.let { ver -> items.add("GameVer=$ver") }
            body[14]?.firstOrNull()?.nested?.get(8)?.firstOrNull()?.strVal?.let { ver -> items.add("GameVer=$ver") }
        }

        return items.distinct().joinToString(" • ")
    }

    private fun interpretChatOpcode(prefix: String, tree: Map<Int, List<ProtoFieldVal>>): String {
        if (prefix == "1200") return "গ্লোরি/স্কোয়াড মেসেজ এসেছে (Incoming Chat)"
        val f1 = tree[1]?.firstOrNull()?.varintVal?.toInt()
        if (f1 == 3) return "ক্ল্যান/গ্লোরি চ্যাট অথ (AuthClan)"
        if (f1 == 4) return "চ্যানেল লিভ (Leave Channel)"
        val f8Str = tree[2]?.firstOrNull()?.nested?.get(8)?.firstOrNull()?.strVal
            ?: tree[8]?.firstOrNull()?.strVal
        if (f8Str != null) {
            if (f8Str.contains("Sticker", ignoreCase = true)) return "স্টিকার পাঠানো (Send Sticker)"
            if (f8Str.contains("Title", ignoreCase = true)) return "প্রোফাইল টাইটেল (Profile Title)"
        }
        if (tree[4]?.firstOrNull()?.strVal != null || tree[5]?.firstOrNull()?.nested?.get(9)?.firstOrNull()?.nested?.get(1) != null) {
            return "গিল্ড/স্কোয়াড চ্যাট (Send Message)"
        }
        return "গ্লোরি/ক্ল্যান গেটওয়ে ($prefix)"
    }

    private fun extractChatHighlights(tree: Map<Int, List<ProtoFieldVal>>): String {
        val items = mutableListOf<String>()
        tree[1]?.firstOrNull()?.varintVal?.let { id -> if (id > 1000L) items.add("TargetID=$id") }
        tree[4]?.firstOrNull()?.strVal?.let { msg -> items.add("Msg=\"${msg.take(80)}\"") }
        tree[2]?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.varintVal?.let { id -> if (id > 1000L) items.add("ID=$id") }
        tree[2]?.firstOrNull()?.nested?.get(8)?.firstOrNull()?.strVal?.let { meta -> items.add("Data=$meta") }
        tree[5]?.firstOrNull()?.nested?.get(2)?.firstOrNull()?.varintVal?.let { clan -> if (clan > 1000L) items.add("ClanID=$clan") }
        tree[5]?.firstOrNull()?.nested?.get(9)?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.strVal?.let { msg ->
            items.add("Msg=\"${msg.take(80)}\"")
        }
        return items.distinct().joinToString(" • ")
    }

    private fun interpretStatusPacket(prefix: String, tree: Map<Int, List<ProtoFieldVal>>): String {
        if (prefix == "0f15") {
            val tgt = tree[2]?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.varintVal
            return if (tgt != null) "প্লেয়ার স্ট্যাটাস চেক (UID=$tgt)" else "প্লেয়ার স্ট্যাটাস চেক"
        }
        val d1 = tree[5]?.firstOrNull()?.nested?.get(1)?.firstOrNull()?.nested
        val uid = d1?.get(1)?.firstOrNull()?.varintVal
        val st = d1?.get(3)?.firstOrNull()?.varintVal?.toInt()
        val stateLabel = when (st) {
            1 -> "SOLO"
            2 -> "INSQUAD"
            3, 5 -> "INGAME"
            4 -> "IN ROOM"
            6, 7 -> "SOCIAL ISLAND"
            else -> "STATUS"
        }
        return if (uid != null) "প্লেয়ার স্ট্যাটাস: $stateLabel (UID=$uid)" else "প্লেয়ার স্ট্যাটাস ($stateLabel)"
    }

    /**
     * Decodes UDP RUDP + sv_frame match & movement frames.
     * - Recognizes explicit RUDP message IDs (100..812) and tags them into MATCH (never MOVEMENT).
     * - Idle/keepalive ticks (<= 28B) and unrecognized non-0x5A UDP ACK/sync datagrams are marked
     *   `isKeepAlive = true` so standing still NEVER emits false movement spam!
     */
    fun decodeFreeFireUdpFrame(
        data: ByteArray,
        hexSig: String = toHexPreview(data, 24),
        fullHex: String = toFullHex(data)
    ): DecodedPayload? {
        if (data.size < 4) return null
        val b0 = data[0].toInt() and 0xFF
        val b1 = data[1].toInt() and 0xFF
        val leLen = (data[2].toInt() and 0xFF) or ((data[3].toInt() and 0xFF) shl 8)

        if (b0 == 0x5A && (b1 and 0x80) == 0 && leLen > 0 && leLen == data.size - 4) {
            val expectedCrc = crc7(data, 2, data.size)
            val crcValid = (b1 == expectedCrc)
            val crcLabel = if (crcValid) "CRC7:OK" else "CRC7:0x%02X".format(b1)

            val innerByte = data[4].toInt() and 0xFF
            val innerCmdLe = if (data.size >= 8) (data[6].toInt() and 0xFF) or ((data[7].toInt() and 0xFF) shl 8) else 0
            val innerCmdBe = if (data.size >= 8) ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF) else 0
            val innerCmd = when {
                innerCmdLe in RUDP_MSG_NAMES -> innerCmdLe
                innerCmdBe in RUDP_MSG_NAMES -> innerCmdBe
                else -> innerCmdLe
            }
            val rudpName = RUDP_MSG_NAMES[innerCmd]

            if (rudpName != null && innerCmd != 104 && innerCmd != 105) {
                val isStartup = innerCmd in RUDP_STARTUP_IDS
                return DecodedPayload(
                    protocolDetail = "RUDP $rudpName (ID=$innerCmd | $crcLabel)",
                    decodedText = "{\n  \"frame\": \"0x5A sv_frame\",\n  \"rudp_msg_id\": $innerCmd,\n  \"rudp_name\": \"$rudpName\",\n  \"body_bytes\": $leLen,\n  \"crc7\": \"$crcLabel\"\n}",
                    searchableText = "match rudp $rudpName cmd$innerCmd sv_frame",
                    prefixOrCmd = "RUDP:$innerCmd • $rudpName",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = innerCmd,
                    rudpMsgName = rudpName,
                    actionLabel = "RUDP $rudpName ($innerCmd)",
                    hint = if (isStartup) ProtocolHint.UDP_MATCH_STARTUP else ProtocolHint.UDP_MATCH_ACTION
                )
            }

            // Idle heartbeat / stationary sync ticks (<= 28B): mark keepAlive so standing still produces zero movement
            if (data.size <= 28 && innerByte != 0x5B && innerByte != 0x68 && innerCmd != 104) {
                return DecodedPayload(
                    protocolDetail = "Idle Sync / Ping ($crcLabel)",
                    decodedText = "{\n  \"frame\": \"0x5A sv_frame\",\n  \"action\": \"Idle Tick / KeepAlive\",\n  \"body_bytes\": $leLen,\n  \"crc7\": \"$crcLabel\"\n}",
                    searchableText = "match udp idle keepalive",
                    prefixOrCmd = "0x5A • IDLE",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    actionLabel = "আইডল সিঙ্ক (Idle Ping)",
                    hint = ProtocolHint.UDP_KEEPALIVE,
                    isKeepAlive = true
                )
            }

            if (innerByte == 0x5B) {
                return DecodedPayload(
                    protocolDetail = "ম্যাচ হ্যান্ডশেক (Match Hello)",
                    decodedText = "{\n  \"frame\": \"0x5A sv_frame\",\n  \"action\": \"Match Handshake (Hello)\",\n  \"body_bytes\": $leLen,\n  \"crc7\": \"$crcLabel\"\n}",
                    searchableText = "match udp handshake hello sv_frame",
                    prefixOrCmd = "0x5A • HELLO",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = 100,
                    rudpMsgName = "JOIN_MATCH",
                    actionLabel = "ম্যাচ হ্যান্ডশেক (Hello)",
                    hint = ProtocolHint.UDP_MATCH_STARTUP
                )
            }

            if (data.size >= 220) {
                return DecodedPayload(
                    protocolDetail = "ম্যাচ স্টার্টআপ / ম্যাপ লোড ($crcLabel)",
                    decodedText = "{\n  \"frame\": \"0x5A sv_frame\",\n  \"action\": \"Match Startup / World Spawn\",\n  \"body_bytes\": $leLen,\n  \"crc7\": \"$crcLabel\"\n}",
                    searchableText = "match startup loading map round sv_frame",
                    prefixOrCmd = "0x5A • STARTUP",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = 130,
                    rudpMsgName = "JOIN_MATCH_FINISHED",
                    actionLabel = "ম্যাচ স্টার্টআপ (Startup)",
                    hint = ProtocolHint.UDP_MATCH_STARTUP
                )
            }

            val (banglaEngLabel, cmdTag, isMovementCategory) = classifyMatchOrMovement(data.size, innerByte, innerCmd)
            return DecodedPayload(
                protocolDetail = "$banglaEngLabel ($crcLabel)",
                decodedText = "{\n  \"frame\": \"0x5A sv_frame\",\n  \"action\": \"$banglaEngLabel\",\n  \"inner_cmd\": $innerCmd,\n  \"body_bytes\": $leLen,\n  \"crc7\": \"$crcLabel\"\n}",
                searchableText = "match movement action $banglaEngLabel cmd$innerCmd sv_frame",
                prefixOrCmd = cmdTag,
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "UDP",
                rudpMsgId = if (innerCmd in RUDP_MSG_NAMES) innerCmd else null,
                rudpMsgName = rudpName,
                actionLabel = banglaEngLabel,
                hint = if (isMovementCategory) ProtocolHint.UDP_MATCH_MOVEMENT else ProtocolHint.UDP_MATCH_ACTION
            )
        }

        if (b0 in listOf(0x5B, 0x5E, 0x6D, 0x68) && data.size >= 6) {
            val cmdLe = (data[2].toInt() and 0xFF) or ((data[3].toInt() and 0xFF) shl 8)
            val cmdBe = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
            val cmd = if (cmdBe in RUDP_MSG_NAMES && cmdLe !in RUDP_MSG_NAMES) cmdBe else cmdLe
            val rudpName = RUDP_MSG_NAMES[cmd]
            return when {
                b0 == 0x6D -> DecodedPayload(
                    protocolDetail = "Match KeepAlive (0x6D)",
                    decodedText = "{\n  \"frame\": \"0x6D\",\n  \"action\": \"Match KeepAlive Ping\",\n  \"bytes\": ${data.size}\n}",
                    searchableText = "match udp ping keepalive",
                    prefixOrCmd = "0x6D • PING",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    actionLabel = "আইডল পিং (Ping)",
                    hint = ProtocolHint.UDP_KEEPALIVE,
                    isKeepAlive = true
                )
                rudpName != null && cmd != 104 -> {
                    val isStartup = cmd in RUDP_STARTUP_IDS
                    DecodedPayload(
                        protocolDetail = "RUDP $rudpName (CMD $cmd)",
                        decodedText = "{\n  \"frame\": \"0x%02X\",\n  \"rudp_msg_id\": $cmd,\n  \"rudp_name\": \"$rudpName\",\n  \"bytes\": ${data.size}\n}".format(b0),
                        searchableText = "match rudp $rudpName cmd$cmd",
                        prefixOrCmd = "RUDP:$cmd • $rudpName",
                        fullHexCode = fullHex,
                        rawHexPreview = hexSig,
                        requiresHex = true,
                        transportTag = "UDP",
                        rudpMsgId = cmd,
                        rudpMsgName = rudpName,
                        actionLabel = "RUDP $rudpName ($cmd)",
                        hint = if (isStartup) ProtocolHint.UDP_MATCH_STARTUP else ProtocolHint.UDP_MATCH_ACTION
                    )
                }
                b0 == 0x5E || cmd == 447 || cmd == 448 -> DecodedPayload(
                    protocolDetail = "ম্যাচ স্টার্টআপ (CMD $cmd)",
                    decodedText = "{\n  \"frame\": \"0x%02X\",\n  \"cmd\": $cmd,\n  \"action\": \"Match Startup / Round Sync\",\n  \"bytes\": ${data.size}\n}".format(b0),
                    searchableText = "match startup cmd$cmd thunder",
                    prefixOrCmd = "0x%02X • CMD:$cmd".format(b0),
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = if (cmd == 447 || cmd == 448) cmd else 447,
                    rudpMsgName = RUDP_MSG_NAMES[cmd] ?: "JOIN_MATCH_PREPARE",
                    actionLabel = "ম্যাচ স্টার্টআপ (Startup)",
                    hint = ProtocolHint.UDP_MATCH_STARTUP
                )
                b0 == 0x5B -> DecodedPayload(
                    protocolDetail = "ম্যাচ হ্যান্ডশেক (0x5B)",
                    decodedText = "{\n  \"frame\": \"0x5B\",\n  \"cmd\": $cmd,\n  \"action\": \"Match Hello Handshake\",\n  \"bytes\": ${data.size}\n}",
                    searchableText = "match hello handshake",
                    prefixOrCmd = "0x5B • HELLO",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = 100,
                    rudpMsgName = "JOIN_MATCH",
                    actionLabel = "ম্যাচ হ্যান্ডশেক (Hello)",
                    hint = ProtocolHint.UDP_MATCH_STARTUP
                )
                cmd == 103 || cmd == 107 -> DecodedPayload(
                    protocolDetail = "ম্যাচ শেষ (Match Finished CMD $cmd)",
                    decodedText = "{\n  \"frame\": \"0x%02X\",\n  \"cmd\": $cmd,\n  \"action\": \"Match Finished\",\n  \"bytes\": ${data.size}\n}".format(b0),
                    searchableText = "match finished end cmd$cmd",
                    prefixOrCmd = "0x%02X • END:$cmd".format(b0),
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = cmd,
                    rudpMsgName = RUDP_MSG_NAMES[cmd] ?: "MATCH_END",
                    actionLabel = "ম্যাচ শেষ (Match End)",
                    hint = ProtocolHint.UDP_MATCH_STARTUP
                )
                b0 == 0x68 || cmd == 104 -> DecodedPayload(
                    protocolDetail = "গুলি করা (Fire / Shoot CMD $cmd)",
                    decodedText = "{\n  \"frame\": \"0x68\",\n  \"cmd\": $cmd,\n  \"action\": \"গুলি করা (Fire / Shoot)\",\n  \"bytes\": ${data.size}\n}",
                    searchableText = "match fire shoot combat cmd104",
                    prefixOrCmd = "0x68 • FIRE:$cmd",
                    fullHexCode = fullHex,
                    rawHexPreview = hexSig,
                    requiresHex = true,
                    transportTag = "UDP",
                    rudpMsgId = 104,
                    rudpMsgName = "FIRE_SHOOT",
                    actionLabel = "গুলি করা (Fire / Shoot)",
                    hint = ProtocolHint.UDP_MATCH_ACTION
                )
                else -> null
            }
        }

        // Check structured RUDP headers on non-0x5A transport frames ONLY if explicit match IDs match
        detectStructuredRudpId(data)?.let { msgId ->
            val name = RUDP_MSG_NAMES[msgId] ?: "RUDP_$msgId"
            val isStartup = msgId in RUDP_STARTUP_IDS
            return DecodedPayload(
                protocolDetail = "RUDP $name (ID=$msgId)",
                decodedText = "{\n  \"rudp_msg_id\": $msgId,\n  \"rudp_name\": \"$name\",\n  \"bytes\": ${data.size}\n}",
                searchableText = "match rudp $name cmd$msgId",
                prefixOrCmd = "RUDP:$msgId • $name",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "UDP",
                rudpMsgId = msgId,
                rudpMsgName = name,
                actionLabel = "RUDP $name ($msgId)",
                hint = if (isStartup) ProtocolHint.UDP_MATCH_STARTUP else ProtocolHint.UDP_MATCH_ACTION
            )
        }

        return when {
            data.size >= 260 -> DecodedPayload(
                protocolDetail = "ম্যাচ ওয়ার্ল্ড স্পন (World Spawn)",
                decodedText = "Match World / Spawn Frame (${data.size}B)",
                searchableText = "match world state spawn",
                prefixOrCmd = "UDP • SPAWN",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "UDP",
                rudpMsgId = 130,
                rudpMsgName = "JOIN_MATCH_FINISHED",
                actionLabel = "ম্যাচ স্পন (World Spawn)",
                hint = ProtocolHint.UDP_MATCH_STARTUP
            )
            // Non-0x5A small/medium UDP packets (KCP/ENet ACKs, idle sync, keepalive pings <= 259B):
            // Never classify random non-0x5A UDP datagrams as player movement!
            else -> DecodedPayload(
                protocolDetail = "Match Heartbeat / Transport Sync (${data.size}B)",
                decodedText = "UDP Match Idle/Transport Sync (${data.size}B)",
                searchableText = "match udp heartbeat ack",
                prefixOrCmd = "UDP • SYNC",
                fullHexCode = fullHex,
                rawHexPreview = hexSig,
                requiresHex = true,
                transportTag = "UDP",
                actionLabel = "আইডল সিঙ্ক (Sync/Ack)",
                hint = ProtocolHint.UDP_KEEPALIVE,
                isKeepAlive = true
            )
        }
    }

    private fun detectStructuredRudpId(data: ByteArray): Int? {
        if (data.size < 6) return null
        val c0Le = (data[0].toInt() and 0xFF) or ((data[1].toInt() and 0xFF) shl 8)
        val c2Le = (data[2].toInt() and 0xFF) or ((data[3].toInt() and 0xFF) shl 8)
        val c4Le = (data[4].toInt() and 0xFF) or ((data[5].toInt() and 0xFF) shl 8)
        // High-confidence multi-byte RUDP IDs (>= 130 or exact lifecycle IDs with length consistency)
        val highConfidenceIds = setOf(100, 101, 102, 103, 110, 117, 130, 195, 236, 447, 448, 455, 464, 468, 635, 642, 812)
        if (c0Le in highConfidenceIds && data.size >= 12) return c0Le
        if ((data[0].toInt() and 0xFF) in setOf(0x01, 0x02, 0x04, 0x05, 0x10) && c2Le in highConfidenceIds) return c2Le
        if (data.size >= 8 && c4Le in highConfidenceIds && (data[0].toInt() and 0xFF) == 0x5A) return c4Le
        return null
    }

    /**
     * Returns Triple(label, cmdTag, isMovementTab).
     * Movement tab: Jump, Run/Move, Left-Right/Look.
     * Match tab: Fire, Use Skill, Fight/Combat, Equip Gun.
     */
    private fun classifyMatchOrMovement(
        packetSize: Int,
        innerByte: Int,
        innerCmd: Int
    ): Triple<String, String, Boolean> {
        return when {
            innerByte == 0x68 || innerCmd == 104 ->
                Triple("গুলি করা (Fire / Shoot)", "FIRE • CMD:104", false)
            innerCmd in listOf(105, 106, 108, 109, 110, 112) || packetSize in 74..118 ->
                Triple("স্কিল ব্যবহার করা (Use Skill)", "SKILL • ${packetSize}B", false)
            packetSize in 119..219 ->
                Triple("ফাইট করা (Fight / Combat)", "FIGHT • ${packetSize}B", false)
            packetSize in 52..73 ->
                Triple("গান হাতে নেওয়া (Equip Gun)", "GUN • ${packetSize}B", false)
            packetSize in 40..51 ->
                Triple("লাফ দেওয়া (Jump)", "JUMP • ${packetSize}B", true)
            packetSize in 30..39 ->
                Triple("দৌড় দেওয়া (Run / Move)", "RUN • ${packetSize}B", true)
            else ->
                Triple("ডানে/বামে/চারদিক ঘুরা (Move / Turn)", "MOVE • ${packetSize}B", true)
        }
    }

    private fun isOpaqueTlsRecord(payload: ByteArray, dstPort: Int): Boolean {
        if (payload.size < 5) return false
        val b0 = payload[0].toInt() and 0xFF
        val b1 = payload[1].toInt() and 0xFF
        val b2 = payload[2].toInt() and 0xFF
        if (b0 in 0x14..0x17 && b1 == 0x03 && b2 in 0x00..0x04) {
            return true
        }
        if (dstPort == 443 && !isMostlyPrintableUtf8(payload.copyOfRange(0, minOf(payload.size, 32)))) {
            return true
        }
        return false
    }

    fun decryptAesCbcOrNull(
        ciphertext: ByteArray,
        key: ByteArray = FF_AES_KEY,
        iv: ByteArray = FF_AES_IV
    ): ByteArray? {
        if (ciphertext.isEmpty() || ciphertext.size % 16 != 0) return null
        return runCatching {
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            cipher.doFinal(ciphertext)
        }.getOrNull()
    }

    fun crc7(buf: ByteArray, start: Int = 0, end: Int = buf.size): Int {
        var crc = 0
        for (idx in start until end) {
            crc = crc xor (buf[idx].toInt() and 0xFF)
            for (bit in 0 until 8) {
                crc = if ((crc and 1) != 0) {
                    (crc ushr 1) xor 0x8C
                } else {
                    crc ushr 1
                }
            }
        }
        return crc and 0x7F
    }

    private data class ProtoFieldVal(
        val wireType: Int,
        val varintVal: Long? = null,
        val fixedVal: Long? = null,
        val bytesVal: ByteArray? = null,
        val strVal: String? = null,
        val nested: Map<Int, List<ProtoFieldVal>>? = null
    )

    private fun parseProtobufTree(data: ByteArray, maxDepth: Int, depth: Int = 0): Map<Int, List<ProtoFieldVal>> {
        if (data.isEmpty() || depth > maxDepth) return emptyMap()
        val result = LinkedHashMap<Int, MutableList<ProtoFieldVal>>()
        var pos = 0
        while (pos < data.size) {
            val tagPair = readVarint(data, pos) ?: return emptyMap()
            val tag = tagPair.first
            pos = tagPair.second
            val fieldNum = (tag ushr 3).toInt()
            val wireType = (tag and 0x07).toInt()
            if (fieldNum <= 0 || fieldNum > 5000) return emptyMap()

            when (wireType) {
                0 -> {
                    val vPair = readVarint(data, pos) ?: return emptyMap()
                    pos = vPair.second
                    result.getOrPut(fieldNum) { mutableListOf() }
                        .add(ProtoFieldVal(wireType = 0, varintVal = vPair.first))
                }
                1 -> {
                    if (pos + 8 > data.size) return emptyMap()
                    val v = ByteBuffer.wrap(data, pos, 8).order(ByteOrder.LITTLE_ENDIAN).long
                    pos += 8
                    result.getOrPut(fieldNum) { mutableListOf() }
                        .add(ProtoFieldVal(wireType = 1, fixedVal = v))
                }
                2 -> {
                    val lenPair = readVarint(data, pos) ?: return emptyMap()
                    val len = lenPair.first.toInt()
                    pos = lenPair.second
                    if (len < 0 || pos + len > data.size) return emptyMap()
                    val slice = data.copyOfRange(pos, pos + len)
                    pos += len

                    val nested = if (depth < maxDepth && slice.size >= 2) {
                        parseProtobufTree(slice, maxDepth, depth + 1)
                    } else {
                        emptyMap()
                    }

                    val str = if (nested.isEmpty() && isMostlyPrintableUtf8(slice)) {
                        String(slice, Charsets.UTF_8)
                    } else {
                        null
                    }

                    result.getOrPut(fieldNum) { mutableListOf() }
                        .add(
                            ProtoFieldVal(
                                wireType = 2,
                                bytesVal = slice,
                                strVal = str,
                                nested = nested.ifEmpty { null }
                            )
                        )
                }
                5 -> {
                    if (pos + 4 > data.size) return emptyMap()
                    val v = ByteBuffer.wrap(data, pos, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
                    pos += 4
                    result.getOrPut(fieldNum) { mutableListOf() }
                        .add(ProtoFieldVal(wireType = 5, fixedVal = v))
                }
                else -> return emptyMap()
            }
        }
        return result
    }

    fun parseProtobufSummary(data: ByteArray, maxDepth: Int = 3): String {
        val tree = parseProtobufTree(data, maxDepth)
        return formatProtobufJson(tree)
    }

    private fun formatProtobufJson(tree: Map<Int, List<ProtoFieldVal>>, indent: Int = 0): String {
        if (tree.isEmpty()) return ""
        val pad = "  ".repeat(indent)
        val innerPad = "  ".repeat(indent + 1)
        val entries = mutableListOf<String>()

        for ((fn, values) in tree) {
            val renderedList = values.map { v ->
                when {
                    v.varintVal != null -> "${v.varintVal}"
                    !v.strVal.isNullOrBlank() -> "\"${v.strVal.replace("\"", "'").replace("\n", "\\n")}\""
                    !v.nested.isNullOrEmpty() -> formatProtobufJson(v.nested, indent + 1)
                    v.bytesVal != null -> "\"${toHexCompact(v.bytesVal)}\""
                    v.fixedVal != null -> "${v.fixedVal}"
                    else -> "0"
                }
            }
            if (renderedList.size == 1) {
                entries.add("$innerPad\"$fn\": ${renderedList.first()}")
            } else {
                entries.add("$innerPad\"$fn\": [\n${renderedList.joinToString(",\n") { "$innerPad  $it" }}\n$innerPad]")
            }
        }
        return "{\n${entries.joinToString(",\n")}\n$pad}"
    }

    private fun readVarint(data: ByteArray, start: Int): Pair<Long, Int>? {
        var result = 0L
        var shift = 0
        var pos = start
        while (pos < data.size && shift <= 63) {
            val b = data[pos].toInt() and 0xFF
            pos++
            result = result or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) {
                return result to pos
            }
            shift += 7
        }
        return null
    }

    private fun isMostlyPrintableUtf8(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        var printable = 0
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            if (v in 32..126 || v == 10 || v == 13) printable++
        }
        return printable * 10 >= bytes.size * 8
    }

    private fun readUInt32BE(buf: ByteArray, offset: Int): Long {
        return ByteBuffer.wrap(buf, offset, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
    }

    private fun readUInt64BE(buf: ByteArray, offset: Int): Long {
        return ByteBuffer.wrap(buf, offset, 8).order(ByteOrder.BIG_ENDIAN).long
    }

    private fun regionFromPrefix(prefix: String): String {
        return when {
            prefix.endsWith("19") -> "BD/ID"
            prefix.endsWith("14") -> "IND"
            prefix.endsWith("15") -> "GLOBAL"
            prefix.endsWith("00") -> "SERVER"
            prefix.endsWith("01") -> "CHAT"
            else -> "FF"
        }
    }

    private fun tryDecompress(data: ByteArray): ByteArray {
        if (data.size < 4) return data
        val b0 = data[0].toInt() and 0xFF
        val b1 = data[1].toInt() and 0xFF

        if (b0 == 0x1F && b1 == 0x8B) {
            runCatching {
                GZIPInputStream(ByteArrayInputStream(data)).use { gzip ->
                    return readBounded(gzip)
                }
            }
        }

        if (b0 == 0x78 && (b1 == 0x01 || b1 == 0x5E || b1 == 0x9C || b1 == 0xDA)) {
            runCatching {
                InflaterInputStream(ByteArrayInputStream(data)).use { inf ->
                    return readBounded(inf)
                }
            }
        }

        return data
    }

    private fun readBounded(stream: java.io.InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        var total = 0
        while (total < MAX_DECOMPRESS_BYTES) {
            val n = stream.read(buf, 0, minOf(buf.size, MAX_DECOMPRESS_BYTES - total))
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun extractHttpAndBody(data: ByteArray, hexSig: String): DecodedPayload? {
        val sampleLen = minOf(data.size, 4096)
        if (sampleLen < 12) return null
        val text = String(data, 0, sampleLen, Charsets.UTF_8)
        val headerBodySplit = text.indexOf("\r\n\r\n")
        val headerSection = if (headerBodySplit >= 0) text.substring(0, headerBodySplit) else text
        val lines = headerSection.split("\r\n")
        if (lines.isEmpty()) return null

        val firstLine = lines.first().trim()
        val isHttp = firstLine.startsWith("GET ") ||
            firstLine.startsWith("POST ") ||
            firstLine.startsWith("PUT ") ||
            firstLine.startsWith("DELETE ") ||
            firstLine.startsWith("HEAD ") ||
            firstLine.startsWith("PATCH ") ||
            firstLine.startsWith("HTTP/")

        if (!isHttp) return null

        var hostHeader: String? = null
        var releaseVer: String? = null
        var unityVer: String? = null
        for (i in 1 until lines.size) {
            val line = lines[i]
            when {
                line.startsWith("Host:", ignoreCase = true) ->
                    hostHeader = line.substringAfter(':').trim().substringBefore(':')
                line.startsWith("ReleaseVersion:", ignoreCase = true) ->
                    releaseVer = line.substringAfter(':').trim()
                line.startsWith("X-Unity-Version:", ignoreCase = true) ->
                    unityVer = line.substringAfter(':').trim()
            }
        }

        var pbTree: Map<Int, List<ProtoFieldVal>> = emptyMap()
        var pbJsonOut = ""
        var rawBodyHex = ""
        val bodyDecoded = if (headerBodySplit >= 0 && headerBodySplit + 4 < data.size) {
            val rawBody = data.copyOfRange(headerBodySplit + 4, data.size)
            val rawBodyText = rawBody.toString(Charsets.UTF_8).trim()
            val jsonOrKv = tryFormatJsonOrKeyValue(rawBodyText)
            if (jsonOrKv.isNotBlank()) {
                jsonOrKv
            } else {
                val decAes = decryptAesCbcOrNull(rawBody, FF_AES_KEY, FF_AES_IV)
                pbTree = decAes?.let { parseBestProtobufTree(it, false) }?.takeIf { it.isNotEmpty() }
                    ?: parseBestProtobufTree(rawBody, false)
                if (pbTree.isNotEmpty() || firstLine.contains("MajorLogin", ignoreCase = true) || firstLine.contains("GetLoginData", ignoreCase = true)) {
                    if (rawBody.isNotEmpty()) {
                        rawBodyHex = toFullHex(rawBody)
                    }
                }
                if (pbTree.isNotEmpty()) {
                    pbJsonOut = formatProtobufJson(pbTree)
                    val modeHint = if (decAes != null) "AES-128-CBC Decrypted Protobuf" else "Protobuf"
                    "$modeHint:\n$pbJsonOut"
                } else {
                    rawBodyText.replace(Regex("\\s+"), " ").take(512)
                }
            }
        } else {
            ""
        }

        val combinedText = "$firstLine ${hostHeader.orEmpty()} $bodyDecoded"
        val ver = releaseVer ?: extractVersionString(combinedText)
        val cmdPath = firstLine.substringAfter(' ').substringBefore(' ').take(64)
        val endpoint = if (!hostHeader.isNullOrBlank()) {
            "${firstLine.substringBefore(' ')} https://$hostHeader$cmdPath"
        } else {
            firstLine.take(96)
        }

        val isGuestCreate = combinedText.contains("guest:register", ignoreCase = true) ||
            combinedText.contains("MajorRegister", ignoreCase = true) ||
            combinedText.contains("ChooseNewbieChoice", ignoreCase = true) ||
            combinedText.contains("ChooseRegion", ignoreCase = true)

        val loginMethod = when {
            isGuestCreate -> "New Guest Creation"
            combinedText.contains("oauth/guest/token:grant", ignoreCase = true) -> "Guest OAuth Token"
            combinedText.contains("facebook", ignoreCase = true) -> "Facebook Login"
            combinedText.contains("google", ignoreCase = true) -> "Google Login"
            combinedText.contains("vk", ignoreCase = true) -> "VK Login"
            cmdPath.contains("MajorLogin", ignoreCase = true) -> "MajorLogin (AES Protobuf)"
            cmdPath.contains("GetLoginData", ignoreCase = true) -> "GetLoginData (Server Routing)"
            cmdPath.contains("ver.php", ignoreCase = true) -> "Version Config (ver.php)"
            else -> null
        }

        val f8Jwt = findField8Token(pbTree)
        val jwtClaims = if (!f8Jwt.isNullOrBlank() && f8Jwt.count { it == '.' } >= 2) decodeJwtPayload(f8Jwt) else ""
        val onlineAddr = pbTree[14]?.firstOrNull()?.strVal?.takeIf { it.contains(':') }
            ?: extractIpPortFromText(bodyDecoded)
        val chatAddr = pbTree[32]?.firstOrNull()?.strVal?.takeIf { it.contains(':') }
        val uid = pbTree[1]?.firstOrNull()?.varintVal?.takeIf { it > 1000L }?.toString()
            ?: extractJsonVal(jwtClaims, "account_id")
        val accName = pbTree[4]?.firstOrNull()?.strVal?.takeIf { it.isNotBlank() && it != "free fire" }
            ?: extractJsonVal(jwtClaims, "nickname")
        val regionVal = pbTree[2]?.firstOrNull()?.strVal?.takeIf { it.length in 2..4 }
            ?: pbTree[21]?.firstOrNull()?.strVal?.takeIf { it.length in 2..4 }
            ?: extractJsonVal(jwtClaims, "lock_region")

        val decodedDisplay = buildString {
            append(firstLine)
            if (!hostHeader.isNullOrBlank()) append("\nHost: $hostHeader")
            if (!releaseVer.isNullOrBlank()) append("\nReleaseVersion: $releaseVer")
            if (!unityVer.isNullOrBlank()) append(" | X-Unity-Version: $unityVer")
            if (!onlineAddr.isNullOrBlank()) append("\nOnline Gateway: $onlineAddr")
            if (!chatAddr.isNullOrBlank()) append(" | Chat Gateway: $chatAddr")
            if (!f8Jwt.isNullOrBlank()) append("\nField 8 JWT: ${f8Jwt.take(120)}${if (f8Jwt.length > 120) "..." else ""}")
            if (bodyDecoded.isNotBlank()) append("\n$bodyDecoded")
        }.take(MAX_DECODED_DISPLAY_CHARS)

        val keepHttpBodyHex = !isGuestCreate && rawBodyHex.isNotBlank()

        return DecodedPayload(
            discoveredHost = hostHeader,
            protocolDetail = firstLine.take(72),
            decodedText = decodedDisplay,
            searchableText = "$firstLine ${hostHeader.orEmpty()} ${releaseVer.orEmpty()} $bodyDecoded",
            prefixOrCmd = cmdPath.ifBlank { "HTTP" },
            fullHexCode = if (keepHttpBodyHex) rawBodyHex else "",
            rawHexPreview = hexSig,
            requiresHex = keepHttpBodyHex,
            transportTag = "HTTP",
            detectedVersion = ver,
            unityVersion = unityVer,
            loginMethod = loginMethod,
            httpEndpoint = endpoint,
            accountUid = uid,
            accountName = accName,
            jwtToken = f8Jwt,
            decodedProtoJson = pbJsonOut.ifBlank { null },
            discoveredOnlineAddr = onlineAddr,
            discoveredChatAddr = chatAddr,
            detectedRegion = regionVal,
            isGuestCreation = isGuestCreate,
            hint = ProtocolHint.HTTP_API
        )
    }

    fun tryFormatJsonOrKeyValue(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.length < 4) return ""

        if ((trimmed.startsWith("{") && trimmed.contains(":")) ||
            (trimmed.startsWith("[") && trimmed.contains("{"))
        ) {
            val pairRegex = Regex("\"([A-Za-z0-9_.-]{1,36})\"\\s*:\\s*(\"[^\"]{0,240}\"|true|false|null|-?\\d+(?:\\.\\d+)?)")
            val matches = pairRegex.findAll(trimmed)
                .map { m ->
                    val k = m.groupValues[1]
                    val v = m.groupValues[2].trim('"')
                    "$k: $v"
                }
                .distinct()
                .take(28)
                .toList()
            if (matches.isNotEmpty()) {
                return matches.joinToString("\n")
            }
        }

        if (trimmed.contains("=") && !trimmed.contains("\u0000")) {
            val kvRegex = Regex("\\b([A-Za-z0-9_.-]{2,28})=([A-Za-z0-9_.:/@+-]{1,120})")
            val matches = kvRegex.findAll(trimmed)
                .map { "${it.groupValues[1]}=${it.groupValues[2]}" }
                .distinct()
                .take(16)
                .toList()
            if (matches.size >= 2) {
                return matches.joinToString(" • ")
            }
        }

        return ""
    }

    fun extractMeaningfulStrings(data: ByteArray): List<String> {
        if (data.isEmpty()) return emptyList()
        val limit = minOf(data.size, 2000)
        val results = LinkedHashSet<String>()
        val current = StringBuilder()

        fun flushToken() {
            if (current.length >= 4) {
                val token = current.toString().trim()
                val alphaNumCount = token.count { it.isLetterOrDigit() }
                val letterCount = token.count { it.isLetter() }
                if (token.length >= 4 && letterCount >= 3 && alphaNumCount * 2 >= token.length) {
                    results.add(token.take(80))
                }
            }
            current.clear()
        }

        for (i in 0 until limit) {
            val b = data[i].toInt() and 0xFF
            val c = b.toChar()
            if (b in 32..126 && (c.isLetterOrDigit() || c in "._-/:=?& ")) {
                current.append(c)
            } else {
                flushToken()
            }
            if (results.size >= 12) break
        }
        flushToken()

        return results.toList()
    }

    fun extractTlsSni(payload: ByteArray, offset: Int, length: Int): String? {
        if (length < 43 || offset + length > payload.size) return null
        if ((payload[offset].toInt() and 0xFF) != 0x16) return null
        if ((payload[offset + 5].toInt() and 0xFF) != 0x01) return null

        var pos = offset + 43
        val end = offset + length
        if (pos >= end) return null

        val sessionIdLen = payload[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > end) return null

        val cipherLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        pos += 2 + cipherLen
        if (pos + 1 > end) return null

        val compLen = payload[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > end) return null

        val extTotalLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = minOf(end, pos + extTotalLen)

        while (pos + 4 <= extEnd) {
            val extType = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
            val extLen = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + extLen > extEnd) break

            if (extType == 0x0000 && extLen >= 5) {
                val nameType = payload[pos + 2].toInt() and 0xFF
                val nameLen = ((payload[pos + 3].toInt() and 0xFF) shl 8) or (payload[pos + 4].toInt() and 0xFF)
                if (nameType == 0 && pos + 5 + nameLen <= pos + extLen) {
                    return String(payload, pos + 5, nameLen, Charsets.US_ASCII)
                }
            }
            pos += extLen
        }
        return null
    }

    private fun extractVersionString(text: String): String? {
        val obMatch = Regex("\\bOB\\d{2,3}\\b", RegexOption.IGNORE_CASE).find(text)?.value
        if (obMatch != null) return obMatch.uppercase()
        return Regex("\\b[12]\\.\\d{2,3}\\.\\d{1,3}\\b").find(text)?.value
    }

    private fun extractIpPortFromText(text: String): String? {
        return Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}:\\d{2,5}\\b").find(text)?.value
    }

    fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        var i = 0
        while (i < hex.length) {
            out[i / 2] = ((hex[i].digitToInt(16) shl 4) or hex[i + 1].digitToInt(16)).toByte()
            i += 2
        }
        return out
    }

    fun toFullHex(data: ByteArray, maxBytes: Int = MAX_FULL_HEX_BYTES): String {
        if (data.isEmpty()) return ""
        val count = minOf(data.size, maxBytes)
        val sb = StringBuilder(count * 2 + 16)
        for (i in 0 until count) {
            sb.append(String.format("%02x", data[i].toInt() and 0xFF))
        }
        if (data.size > maxBytes) {
            sb.append("...(total=${data.size}B)")
        }
        return sb.toString()
    }

    private fun toHexCompact(data: ByteArray): String {
        val sb = StringBuilder(data.size * 2)
        for (b in data) sb.append(String.format("%02x", b.toInt() and 0xFF))
        return sb.toString()
    }

    fun toHexPreview(data: ByteArray, maxBytes: Int = 24): String {
        if (data.isEmpty()) return ""
        val count = minOf(data.size, maxBytes)
        val sb = StringBuilder(count * 3)
        for (i in 0 until count) {
            if (i > 0) sb.append(' ')
            sb.append(String.format("%02x", data[i].toInt() and 0xFF))
        }
        if (data.size > maxBytes) sb.append(" ...")
        return sb.toString()
    }
}
