package com.firejisan.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class ExampleUnitTest {

    private fun buildEncryptedGatewayPacket(prefixHex: String, protobufPlain: ByteArray): ByteArray {
        val key = "Yg&tc%DEuh6%Zc^8".toByteArray(Charsets.US_ASCII)
        val iv = "6oyZDr22E3ychjM%".toByteArray(Charsets.US_ASCII)
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val enc = cipher.doFinal(protobufPlain)

        val p0 = prefixHex.substring(0, 2).toInt(16).toByte()
        val p1 = prefixHex.substring(2, 4).toInt(16).toByte()
        val buf = ByteBuffer.allocate(6 + enc.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(p0)
        buf.put(p1)
        buf.putInt(enc.size)
        buf.put(enc)
        return buf.array()
    }

    private fun buildThreeByteServerFrame(prefixHex: String, protobufPlain: ByteArray): ByteArray {
        val key = "Yg&tc%DEuh6%Zc^8".toByteArray(Charsets.US_ASCII)
        val iv = "6oyZDr22E3ychjM%".toByteArray(Charsets.US_ASCII)
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val enc = cipher.doFinal(protobufPlain)

        val p0 = prefixHex.substring(0, 2).toInt(16).toByte()
        val p1 = prefixHex.substring(2, 4).toInt(16).toByte()
        val len = enc.size
        return byteArrayOf(
            p0,
            p1,
            ((len ushr 16) and 0xFF).toByte(),
            ((len ushr 8) and 0xFF).toByte(),
            (len and 0xFF).toByte()
        ) + enc
    }

    private fun buildSvFrame(bodySize: Int, firstBodyByte: Int = 0x10, cmdLo: Int = 0, cmdHi: Int = 0): ByteArray {
        val body = ByteArray(bodySize)
        body[0] = firstBodyByte.toByte()
        if (bodySize >= 4) {
            body[2] = cmdLo.toByte()
            body[3] = cmdHi.toByte()
        }
        val pkt = ByteArray(4 + body.size)
        pkt[0] = 0x5A.toByte()
        pkt[2] = (body.size and 0xFF).toByte()
        pkt[3] = ((body.size ushr 8) and 0xFF).toByte()
        System.arraycopy(body, 0, pkt, 4, body.size)
        pkt[1] = PayloadDecoder.crc7(pkt, 2, pkt.size).toByte()
        return pkt
    }

    @Test
    fun payloadDecoder_decryptsFreeFireTcpSquadPacketWithFullHexAndMode() {
        val f14 = byteArrayOf(
            0x42, 0x08,
            '1'.code.toByte(), '.'.code.toByte(), '1'.code.toByte(), '3'.code.toByte(),
            '2'.code.toByte(), '.'.code.toByte(), '2'.code.toByte(), '1'.code.toByte()
        )
        val f2 = byteArrayOf(
            0x2A, 0x02, 'b'.code.toByte(), 'n'.code.toByte(),
            0x72, f14.size.toByte()
        ) + f14 + byteArrayOf(0x98.toByte(), 0x01, 0x06) // f19 = 6 (CS RANK)
        val proto = byteArrayOf(0x08, 0x01, 0x12, f2.size.toByte()) + f2

        val packet = buildEncryptedGatewayPacket("0519", proto)
        val decoded = PayloadDecoder.decode(packet, "TCP", 39699)

        assertEquals(PayloadDecoder.ProtocolHint.TCP_SQUAD, decoded.hint)
        assertTrue(decoded.actionLabel.contains("Open Squad"))
        assertTrue(decoded.decodedText.contains("\"5\": \"bn\""))
        assertEquals("1.132.21", decoded.detectedVersion)
        assertEquals("CS RANK", decoded.gameMode)
        assertEquals("6", decoded.modeId)
        assertTrue(decoded.requiresHex)
        assertEquals(packet.size * 2, decoded.fullHexCode.length)
        assertTrue(decoded.fullHexCode.startsWith("0519"))
        assertFalse(decoded.fullHexCode.contains("..."))
    }

    @Test
    fun payloadDecoder_detectsLoneWolfAndSplitsConcatenatedTcpFrames() {
        val mapName = "LONE WOLF 1V1".toByteArray(Charsets.US_ASCII)
        val protoMatch = byteArrayOf(0x0A, mapName.size.toByte()) + mapName
        val frame1 = buildEncryptedGatewayPacket("0319", protoMatch)
        val frame2 = ByteArray(26).apply {
            this[0] = 0x83.toByte()
            this[1] = 0x0C
        }

        val combined = frame1 + frame2
        val split = PayloadDecoder.splitTcpFrames(combined)
        assertEquals(2, split.size)

        val decodedMatch = PayloadDecoder.decode(split[0], "TCP", 39699)
        assertEquals(PayloadDecoder.ProtocolHint.TCP_MATCH_SEARCH, decodedMatch.hint)
        assertEquals("LONE WOLF", decodedMatch.gameMode)
        assertTrue(decodedMatch.requiresHex)
        assertEquals(frame1.size * 2, decodedMatch.fullHexCode.length)
    }

    @Test
    fun payloadDecoder_decodes830cAnd6d19And1201AuthClan() {
        val onlineAuth = ByteArray(26)
        onlineAuth[0] = 0x83.toByte()
        onlineAuth[1] = 0x0C
        val onlineDecoded = PayloadDecoder.decode(onlineAuth, "TCP", 39699)
        assertEquals(PayloadDecoder.ProtocolHint.TCP_ONLINE_AUTH, onlineDecoded.hint)
        assertTrue(onlineDecoded.prefixOrCmd.contains("830c"))

        val chatAuth = ByteArray(22)
        chatAuth[0] = 0x6D
        chatAuth[1] = 0x19
        val chatDecoded = PayloadDecoder.decode(chatAuth, "TCP", 39698)
        assertEquals(PayloadDecoder.ProtocolHint.TCP_CHAT_AUTH, chatDecoded.hint)
        assertTrue(chatDecoded.prefixOrCmd.contains("6d19"))

        val f2Clan = byteArrayOf(0x08, 0xB9.toByte(), 0x60) // f1 = 12345
        val innerAuthClan = byteArrayOf(0x08, 0x03, 0x12, f2Clan.size.toByte()) + f2Clan
        val proto1201 = byteArrayOf(0x08, 0x01, 0x12, innerAuthClan.size.toByte()) + innerAuthClan
        val pkt1201 = buildEncryptedGatewayPacket("1201", proto1201)
        val decoded1201 = PayloadDecoder.decode(pkt1201, "TCP", 39698)
        assertEquals(PayloadDecoder.ProtocolHint.TCP_CHAT, decoded1201.hint)
        assertTrue(decoded1201.protocolDetail.contains("AuthClan"))
        assertTrue(decoded1201.decodedText.contains("12345"))
        assertTrue(decoded1201.requiresHex)
    }

    @Test
    fun payloadDecoder_decodesThreeByte0f00StatusFrame() {
        val inner = byteArrayOf(0x0A, 0x04, 'S'.code.toByte(), 'O'.code.toByte(), 'L'.code.toByte(), 'O'.code.toByte())
        val proto = byteArrayOf(0x12, inner.size.toByte()) + inner
        val pkt = buildThreeByteServerFrame("0f00", proto)
        val decoded = PayloadDecoder.decode(pkt, "TCP", 39699)
        assertEquals(PayloadDecoder.ProtocolHint.TCP_STATUS, decoded.hint)
        assertTrue(decoded.decodedText.contains("SOLO"))
        assertTrue(decoded.requiresHex)
    }

    @Test
    fun payloadDecoder_decodesInMatchActionsAndBanglaLabels() {
        val firePkt = buildSvFrame(bodySize = 60, firstBodyByte = 0x68, cmdLo = 104)
        val fire = PayloadDecoder.decode(firePkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION, fire.hint)
        assertTrue(fire.actionLabel.contains("গুলি করা"))
        assertTrue(fire.requiresHex)

        val skillPkt = buildSvFrame(bodySize = 84)
        val skill = PayloadDecoder.decode(skillPkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION, skill.hint)
        assertTrue(skill.actionLabel.contains("স্কিল ব্যবহার করা"))

        val gunPkt = buildSvFrame(bodySize = 56)
        val gun = PayloadDecoder.decode(gunPkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION, gun.hint)
        assertTrue(gun.actionLabel.contains("গান হাতে নেওয়া"))

        val jumpPkt = buildSvFrame(bodySize = 40) // total 44B -> Jump -> MOVEMENT
        val jump = PayloadDecoder.decode(jumpPkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT, jump.hint)
        assertTrue(jump.actionLabel.contains("লাফ দেওয়া"))

        val fightPkt = buildSvFrame(bodySize = 140)
        val fight = PayloadDecoder.decode(fightPkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION, fight.hint)
        assertTrue(fight.actionLabel.contains("ফাইট করা"))

        val runPkt = buildSvFrame(bodySize = 28) // total 32B -> Run -> MOVEMENT
        val run = PayloadDecoder.decode(runPkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT, run.hint)
        assertTrue(run.actionLabel.contains("দৌড় দেওয়া"))

        val idlePkt = buildSvFrame(bodySize = 18) // total 22B <= 26B -> KeepAlive idle
        val idle = PayloadDecoder.decode(idlePkt, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_KEEPALIVE, idle.hint)
        assertTrue(idle.isKeepAlive)
    }

    @Test
    fun payloadDecoder_deCProtobufManualExtractsJsonAndField8Jwt() {
        val headerB64 = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"alg":"HS256","typ":"JWT"}""".toByteArray(Charsets.UTF_8))
        val payloadB64 = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"account_id":99887766,"nickname":"JisanPro","lock_region":"BD"}""".toByteArray(Charsets.UTF_8))
        val jwt = "$headerB64.$payloadB64.sig123456"
        val jwtBytes = jwt.toByteArray(Charsets.UTF_8)

        // Protobuf: field 2 = 1 (0x10 0x01), field 8 = jwt (0x42 + varint(len) + jwtBytes)
        val lenVarint = byteArrayOf((jwtBytes.size and 0x7F or 0x80).toByte(), (jwtBytes.size ushr 7).toByte())
        val proto = byteArrayOf(0x10, 0x01, 0x42) + lenVarint + jwtBytes

        val hexWithSpaces = proto.joinToString(" ") { String.format("%02x", it.toInt() and 0xFF) }
        val res = PayloadDecoder.decodeHexProtobufManual(hexWithSpaces)

        assertTrue(res.success)
        assertTrue(res.jsonOutput.contains("\"2\": 1"))
        assertEquals(jwt, res.field8Token)
        assertTrue(res.decodedJwtPayload.contains("99887766"))
        assertEquals("99887766", res.accountUid)
        assertEquals("BD", res.region)
    }

    @Test
    fun filterEngine_unifiesMajorLoginDropsHexAndSeparatesLobbyMatchMovementGuest() {
        FilterEngine.setGameOnlyFilter(true)
        FilterEngine.onCaptureStarted("Session_Test", "Free Fire", "com.dts.freefireth")

        // 1. Opaque TLS dropped
        val tlsAppData = byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x20) + ByteArray(32) { 0xAB.toByte() }
        val opaqueRes = FilterEngine.evaluate(
            host = "loginbp.ggpolarbear.com",
            protocol = "TCP",
            srcPort = 51000,
            dstPort = 443,
            direction = PacketDirection.OUT,
            sizeBytes = tlsAppData.size,
            decoded = PayloadDecoder.decode(tlsAppData, "TCP", 443),
            fromAllowedGameApp = true
        )
        assertTrue(opaqueRes.isEmpty())

        // 2. HTTP /MajorLogin consolidates into ONE MajorLogin entry with NO hex
        val httpLogin = FilterEngine.evaluate(
            host = "loginbp.ggpolarbear.com",
            protocol = "TCP",
            srcPort = 51001,
            dstPort = 443,
            direction = PacketDirection.OUT,
            sizeBytes = 240,
            decoded = PayloadDecoder.DecodedPayload(
                discoveredHost = "loginbp.ggpolarbear.com",
                protocolDetail = "POST /MajorLogin",
                decodedText = "POST /MajorLogin",
                searchableText = "majorlogin ob55",
                httpEndpoint = "POST https://loginbp.ggpolarbear.com/MajorLogin",
                detectedVersion = "OB55",
                loginMethod = "Guest OAuth Token",
                discoveredOnlineAddr = "34.87.10.2:39699",
                discoveredChatAddr = "34.87.10.2:39698",
                requiresHex = false,
                transportTag = "HTTP",
                hint = PayloadDecoder.ProtocolHint.HTTP_API
            ),
            fromAllowedGameApp = true
        )
        assertEquals(1, httpLogin.size)
        val loginEntry = httpLogin.first()
        assertEquals(FilterEngine.MAJOR_LOGIN_ENTRY_ID, loginEntry.id)
        assertEquals(PacketTag.MAJOR_LOGIN, loginEntry.tag)
        assertFalse(loginEntry.requiresHex)
        assertEquals("", loginEntry.fullHexCode)
        assertTrue(loginEntry.decodedData.contains("OB55"))
        assertTrue(loginEntry.decodedData.contains("Guest OAuth Token"))
        assertTrue(loginEntry.decodedData.contains("34.87.10.2:39699"))

        // 3. OAuth token grant on 100067 stays MAJOR_LOGIN; actual guest:register goes to GUEST_GEN
        val tokenGrant = FilterEngine.evaluate(
            host = "100067.connect.garena.com",
            protocol = "TCP",
            srcPort = 51001,
            dstPort = 443,
            direction = PacketDirection.OUT,
            sizeBytes = 180,
            decoded = PayloadDecoder.DecodedPayload(
                discoveredHost = "100067.connect.garena.com",
                protocolDetail = "POST /oauth/guest/token:grant",
                searchableText = "oauth/guest/token:grant",
                loginMethod = "Guest OAuth Token",
                isGuestCreation = false,
                transportTag = "HTTP",
                hint = PayloadDecoder.ProtocolHint.HTTP_API
            )
        )
        assertTrue(tokenGrant.any { it.tag == PacketTag.MAJOR_LOGIN })

        val guestRegister = FilterEngine.evaluate(
            host = "100067.connect.garena.com",
            protocol = "TCP",
            srcPort = 51002,
            dstPort = 443,
            direction = PacketDirection.OUT,
            sizeBytes = 210,
            decoded = PayloadDecoder.DecodedPayload(
                discoveredHost = "100067.connect.garena.com",
                protocolDetail = "POST /oauth/guest:register",
                searchableText = "guest:register",
                isGuestCreation = true,
                requiresHex = false,
                transportTag = "HTTP",
                hint = PayloadDecoder.ProtocolHint.HTTP_API
            )
        )
        assertTrue(guestRegister.any { it.tag == PacketTag.GUEST_GEN && !it.requiresHex })

        // 4. Lobby squad/clan clicks -> LOBBY with hex
        val lobbyClan = FilterEngine.evaluate(
            host = "34.87.10.2",
            protocol = "TCP",
            srcPort = 51002,
            dstPort = 39698,
            direction = PacketDirection.OUT,
            sizeBytes = 140,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "1201 • AuthClan",
                decodedText = "AuthClan",
                searchableText = "1201 authclan",
                fullHexCode = "120100000010aabbcc",
                requiresHex = true,
                actionLabel = "ক্ল্যান/গ্লোরি চ্যাট অথ (AuthClan)",
                hint = PayloadDecoder.ProtocolHint.TCP_CHAT
            )
        )
        assertTrue(lobbyClan.any { it.tag == PacketTag.LOBBY && it.requiresHex })

        // 5. Match Search -> MATCH + Turbo Active
        val matchRes = FilterEngine.evaluate(
            host = "34.126.10.20",
            protocol = "TCP",
            srcPort = 51002,
            dstPort = 39699,
            direction = PacketDirection.OUT,
            sizeBytes = 140,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "0319 • CS RANK Match Search",
                decodedText = "CS RANK Matchmaking Search",
                searchableText = "match cs",
                fullHexCode = "031900000010",
                requiresHex = true,
                gameMode = "CS RANK",
                modeId = "6",
                actionLabel = "ম্যাচ স্টার্ট (CS RANK)",
                hint = PayloadDecoder.ProtocolHint.TCP_MATCH_SEARCH
            )
        )
        assertTrue(matchRes.any { it.tag == PacketTag.MATCH && it.gameMode == "CS RANK" && it.modeId == "6" })
        assertEquals("CS RANK", FilterEngine.botSnapshot.value.detectedGameMode)
        assertEquals("6", FilterEngine.botSnapshot.value.detectedModeId)
        assertTrue(FilterEngine.vpnTurboActive.value)

        // 6. Idle Movement Gate: IN movement ticks are dropped, and steady repeated OUT size is suppressed
        val inboundMove = FilterEngine.evaluate(
            host = "34.126.10.20",
            protocol = "UDP",
            srcPort = 10001,
            dstPort = 52000,
            direction = PacketDirection.IN,
            sizeBytes = 34,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "Sync",
                decodedText = "Sync",
                fullHexCode = "5a001c00aabb",
                requiresHex = true,
                transportTag = "UDP",
                actionLabel = "দৌড় দেওয়া (Run / Move)",
                hint = PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT
            ),
            fromAllowedGameApp = true
        )
        assertTrue(inboundMove.isEmpty())

        val jumpOut = FilterEngine.evaluate(
            host = "34.126.10.20",
            protocol = "UDP",
            srcPort = 52000,
            dstPort = 10001,
            direction = PacketDirection.OUT,
            sizeBytes = 44,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "Jump",
                decodedText = "Jump",
                fullHexCode = "5a002800ccddee",
                requiresHex = true,
                transportTag = "UDP",
                actionLabel = "লাফ দেওয়া (Jump)",
                hint = PayloadDecoder.ProtocolHint.UDP_MATCH_MOVEMENT
            ),
            fromAllowedGameApp = true
        )
        assertTrue(jumpOut.any { it.tag == PacketTag.MOVEMENT })

        // 7. Hotupdate, KeepAlive, FCM & unrelated HTTP noise dropped in Bot-Only mode
        val hotUpdateNoise = FilterEngine.evaluate(
            host = "abhotupdates.freefiremobile.com",
            protocol = "TCP",
            srcPort = 56002,
            dstPort = 443,
            direction = PacketDirection.OUT,
            sizeBytes = 512
        )
        assertTrue(hotUpdateNoise.isEmpty())

        val keepAliveDropped = FilterEngine.evaluate(
            host = "34.87.10.2",
            protocol = "TCP",
            srcPort = 51002,
            dstPort = 39699,
            direction = PacketDirection.OUT,
            sizeBytes = 4,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "Gateway KeepAlive (0219)",
                prefixOrCmd = "0219 • PING",
                hint = PayloadDecoder.ProtocolHint.TCP_KEEPALIVE,
                isKeepAlive = true
            )
        )
        assertTrue(keepAliveDropped.isEmpty())

        val unrelatedHttpDropped = FilterEngine.evaluate(
            host = "random-banner.example.org",
            protocol = "TCP",
            srcPort = 51002,
            dstPort = 80,
            direction = PacketDirection.OUT,
            sizeBytes = 120,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "GET /banner.json",
                decodedText = "banner: promo",
                searchableText = "banner promo",
                hint = PayloadDecoder.ProtocolHint.HTTP_API
            ),
            fromAllowedGameApp = true
        )
        assertTrue(unrelatedHttpDropped.isEmpty())

        // 8. MajorLogin retains both decoded text & captured LoginData hex when login hex arrives
        val onlineAuthHex = "830c000000000075bcd150000000000000000010aabbcc"
        val authRes = FilterEngine.evaluate(
            host = "34.87.10.2",
            protocol = "TCP",
            srcPort = 51002,
            dstPort = 39699,
            direction = PacketDirection.OUT,
            sizeBytes = 26,
            decoded = PayloadDecoder.DecodedPayload(
                protocolDetail = "Online Gateway Auth (830c)",
                decodedText = "account_uid: 123456789",
                searchableText = "online auth 830c",
                fullHexCode = onlineAuthHex,
                requiresHex = true,
                hint = PayloadDecoder.ProtocolHint.TCP_ONLINE_AUTH
            )
        )
        assertTrue(authRes.any { it.tag == PacketTag.MAJOR_LOGIN && it.requiresHex && it.fullHexCode == onlineAuthHex })
        assertEquals(onlineAuthHex, FilterEngine.majorLoginChapter.value.latestHexCode)

        // 9. Verify all 4 CaptureEngineMode options (Normal VPN, Root, Temp Root, SU Shell)
        assertFalse(CaptureEngineMode.NORMAL_VPN.isRootBased)
        assertTrue(CaptureEngineMode.ROOT_TCPDUMP.isRootBased)
        assertTrue(CaptureEngineMode.TEMP_ROOT.isRootBased)
        assertTrue(CaptureEngineMode.SU_SHELL.isRootBased)
        assertEquals(4, CaptureEngineMode.entries.size)

        FilterEngine.onCaptureStopped()
        assertFalse(FilterEngine.vpnTurboActive.value)
    }

    @Test
    fun payloadDecoder_decodesJsonAndGzipVerPhp() {
        val json = """{"latest_release_version":"OB55","remote_version":"1.134.21","server_url":"https://loginbp.ggpolarbear.com/"}"""
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(json.toByteArray(Charsets.UTF_8)) }

        val decoded = PayloadDecoder.decode(out.toByteArray(), "TCP", 80)
        assertTrue(decoded.decodedText.contains("latest_release_version: OB55"))
        assertEquals("OB55", decoded.detectedVersion)
        assertFalse(decoded.requiresHex)
    }

    @Test
    fun payloadDecoder_loneWolfWithBody4Equal2IsNotMisclassifiedAsCsClassic() {
        // In 0519/0319, f4=2 means 2-player squad/mode slot while f19=16 or 55 means LONE WOLF!
        // Build f2 = { f4=2 (0x20 0x02), f5="bd" (0x2a 0x02 'bd'), f6="JisanFF" (0x32 0x07 'JisanFF'), f19=55 (0x98 0x01 0x37) }
        val nick = "JisanFF".toByteArray(Charsets.US_ASCII)
        val f2 = byteArrayOf(
            0x08, 0x80.toByte(), 0xC2.toByte(), 0xD7.toByte(), 0x2F, // f1 = 100000000 (UID)
            0x20, 0x02,                                             // f4 = 2 (team size)
            0x2A, 0x02, 'b'.code.toByte(), 'd'.code.toByte(),       // f5 = "bd"
            0x32, nick.size.toByte()
        ) + nick + byteArrayOf(
            0x98.toByte(), 0x01, 0x37                               // f19 = 55 (Lone Wolf)
        )
        val proto = byteArrayOf(0x08, 0x09, 0x12, f2.size.toByte()) + f2
        val pkt = buildEncryptedGatewayPacket("0319", proto)
        val decoded = PayloadDecoder.decode(pkt, "TCP", 39699)

        assertEquals(PayloadDecoder.ProtocolHint.TCP_MATCH_SEARCH, decoded.hint)
        assertEquals("LONE WOLF", decoded.gameMode)
        assertEquals("55", decoded.modeId)
        assertEquals("BD", decoded.detectedRegion)
        assertEquals("JisanFF", decoded.accountName)
        assertFalse(decoded.accountUid.isNullOrBlank())
    }

    @Test
    fun payloadDecoder_and_filterEngine_suppressStandingStillUdpAndDecodeRudpIds() {
        FilterEngine.setGameOnlyFilter(true)
        FilterEngine.onCaptureStarted("Session_IdleTest", "Free Fire", "com.dts.freefireth")

        // 1. Non-0x5A unrecognized UDP packets (e.g. KCP/ENet ACKs 34B, 48B) must NOT become movement
        val non5aAck34 = ByteArray(34) { 0x11 }.apply { this[0] = 0x22 }
        val ackDecoded = PayloadDecoder.decode(non5aAck34, "UDP", 10001)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_KEEPALIVE, ackDecoded.hint)
        assertTrue(ackDecoded.isKeepAlive)

        val ackEvaluated = FilterEngine.evaluate(
            host = "34.126.10.20",
            protocol = "UDP",
            srcPort = 52000,
            dstPort = 10001,
            direction = PacketDirection.OUT,
            sizeBytes = non5aAck34.size,
            decoded = ackDecoded,
            fromAllowedGameApp = true
        )
        assertTrue(ackEvaluated.isEmpty())

        // 2. Alternating 0x5A idle frames: repeat signatures within 4s are suppressed cleanly
        val idleA = buildSvFrame(bodySize = 28, firstBodyByte = 0x10, cmdLo = 1)
        val idleB = buildSvFrame(bodySize = 32, firstBodyByte = 0x10, cmdLo = 2)
        val decA = PayloadDecoder.decode(idleA, "UDP", 10001)
        val decB = PayloadDecoder.decode(idleB, "UDP", 10001)
        // First time A passes, then after >= 240ms if A repeats again it MUST be dropped!
        FilterEngine.evaluate("34.126.10.20", "UDP", 52000, 10001, PacketDirection.OUT, idleA.size, decA, fromAllowedGameApp = true)
        Thread.sleep(260)
        FilterEngine.evaluate("34.126.10.20", "UDP", 52000, 10001, PacketDirection.OUT, idleB.size, decB, fromAllowedGameApp = true)
        Thread.sleep(260)
        val repeatA = FilterEngine.evaluate("34.126.10.20", "UDP", 52000, 10001, PacketDirection.OUT, idleA.size, decA, fromAllowedGameApp = true)
        assertTrue(repeatA.isEmpty())

        // 3. Explicit RUDP message IDs (e.g. 455 CSSO_TEAMELIMINATE, 642 C2S_REPORT) -> MATCH tab with rudpMsgId
        val rudp455 = buildSvFrame(bodySize = 36, firstBodyByte = 0x12, cmdLo = (455 and 0xFF), cmdHi = (455 ushr 8))
        val dec455 = PayloadDecoder.decode(rudp455, "UDP", 10001)
        assertEquals(455, dec455.rudpMsgId)
        assertEquals("CSSO_TEAMELIMINATE", dec455.rudpMsgName)
        assertEquals(PayloadDecoder.ProtocolHint.UDP_MATCH_ACTION, dec455.hint)
    }

    @Test
    fun deviceTelemetry_extractsUnityVersionFromApkZipHeader() {
        val tempApk = java.io.File.createTempFile("ff_test_", ".apk")
        try {
            java.util.zip.ZipOutputStream(tempApk.outputStream()).use { zos ->
                zos.putNextEntry(java.util.zip.ZipEntry("assets/bin/Data/globalgamemanagers"))
                val header = byteArrayOf(0x00, 0x00, 0x00, 0x15) + "2022.3.42f1\u0000".toByteArray(Charsets.US_ASCII)
                zos.write(header)
                zos.closeEntry()
            }
            val unity = DeviceTelemetryCollector.extractUnityVersionFromApk(tempApk.absolutePath)
            assertEquals("2022.3.42f1", unity)
        } finally {
            tempApk.delete()
        }
    }
}
