package com.firejisan.capture

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ExampleRobolectricTest {

    @Test
    fun `read string from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("Fire Jisan", appName)
    }

    @Test
    fun `session storage writes clean 4 files with unified major login and selective hex`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dir = SessionStorageManager.startNewSession(context)
        assertNotNull(dir)

        val chapter = MajorLoginChapter(
            gameVersion = "OB55",
            releaseVersion = "OB55",
            loginMethod = "Guest OAuth Token",
            majorLoginHost = "loginbp.ggpolarbear.com",
            region = "BD/ID",
            accountUid = "987654321",
            accountName = "JisanBot",
            onlineGatewayAddr = "34.87.170.230:39699",
            chatGatewayAddr = "34.87.170.230:39698",
            httpEndpoints = listOf("POST https://loginbp.ggpolarbear.com/MajorLogin"),
            packetCount = 3,
            lastUpdatedTime = "12:00:00"
        )

        val loginEntry = LogEntry(
            id = FilterEngine.MAJOR_LOGIN_ENTRY_ID,
            time = "12:00:00",
            tag = PacketTag.MAJOR_LOGIN,
            host = "loginbp.ggpolarbear.com",
            direction = PacketDirection.OUT,
            sizeBytes = 250,
            summary = "Ver: OB55 • Auth: Guest OAuth Token",
            decodedData = chapter.toFullChapterText(),
            requiresHex = false,
            protocol = "TCP"
        )

        val matchEntry = LogEntry(
            id = 12L,
            time = "12:00:05",
            tag = PacketTag.MATCH,
            host = "34.87.170.230",
            direction = PacketDirection.OUT,
            sizeBytes = 128,
            summary = "0319 • CS RANK Match Search (TCP:39699)",
            decodedData = "{\"1\": 1, \"2\": {\"19\": 6}}",
            fullHexCode = "031900000010aabbccddeeff0011223344556677",
            requiresHex = true,
            gameMode = "CS RANK",
            modeId = "6",
            actionLabel = "ম্যাচ স্টার্ট (CS RANK)",
            protocol = "TCP",
            prefixOrCmd = "0319 • CS RANK SEARCH",
            sessionMode = SessionMode.IN_MATCH
        )

        val movementEntry = LogEntry(
            id = 14L,
            time = "12:00:07",
            tag = PacketTag.MOVEMENT,
            host = "34.126.10.20",
            direction = PacketDirection.OUT,
            sizeBytes = 44,
            summary = "লাফ দেওয়া (Jump) (UDP:10001)",
            decodedData = "{\n  \"action\": \"লাফ দেওয়া (Jump)\",\n  \"bytes\": 44\n}",
            fullHexCode = "5a002800ccddee",
            requiresHex = true,
            actionLabel = "লাফ দেওয়া (Jump)",
            protocol = "UDP",
            prefixOrCmd = "JUMP • 44B",
            sessionMode = SessionMode.IN_MATCH
        )

        val guestEntry = LogEntry(
            id = 13L,
            time = "12:00:08",
            tag = PacketTag.GUEST_GEN,
            host = "100067.connect.garena.com",
            direction = PacketDirection.OUT,
            sizeBytes = 190,
            summary = "New Guest Creation (HTTP:443)",
            decodedData = "POST /oauth/guest:register",
            requiresHex = false,
            protocol = "HTTP"
        )

        val snap = BotUpdateSnapshot(
            sessionName = dir!!.name,
            targetAppName = "Free Fire",
            majorLoginHost = "loginbp.ggpolarbear.com",
            detectedVersion = "OB55",
            loginMethod = "Guest OAuth Token",
            detectedGameMode = "CS RANK",
            detectedModeId = "6",
            majorLoginCount = 3,
            matchCount = 1,
            movementCount = 1,
            guestGenCount = 1,
            vpnTurboActive = true
        )

        val rudpEntry = LogEntry(
            id = 15L,
            time = "12:00:09",
            tag = PacketTag.MATCH,
            host = "34.126.10.20",
            direction = PacketDirection.IN,
            sizeBytes = 40,
            summary = "RUDP CSSO_TEAMELIMINATE (455) (UDP:10001)",
            decodedData = "{\"rudp_msg_id\":455,\"rudp_name\":\"CSSO_TEAMELIMINATE\"}",
            fullHexCode = "5a0024001200c701",
            requiresHex = true,
            protocol = "UDP",
            prefixOrCmd = "RUDP:455 • CSSO_TEAMELIMINATE",
            rawHexPreview = "5a 00 24 00 12 00 c7 01",
            rudpMsgId = 455,
            rudpMsgName = "CSSO_TEAMELIMINATE",
            sessionMode = SessionMode.IN_MATCH
        )

        val fp = DeviceTelemetryCollector.collect(context, context.packageName)
        assertTrue(fp.deviceName.isNotBlank() && fp.deviceName != "—")
        assertTrue(fp.clientVersion.isNotBlank())
        assertTrue(fp.toMajorLoginSchemaJson(chapter).contains("\"3_event_time\""))
        assertTrue(fp.toMajorLoginSchemaJson(chapter).contains("\"100_unity_version\""))

        SessionStorageManager.syncDeviceTelemetry(fp, chapter)
        SessionStorageManager.recordEntry(loginEntry, snap, chapter)
        SessionStorageManager.recordEntry(matchEntry, snap, chapter)
        SessionStorageManager.recordEntry(movementEntry, snap, chapter)
        SessionStorageManager.recordEntry(guestEntry, snap, chapter)
        SessionStorageManager.recordEntry(rudpEntry, snap, chapter)

        Thread.sleep(350)
        val firstMajorSize = SessionStorageManager.listSessionFiles(context).second
            .first { it.displayName == "01_major_login.txt" }.sizeBytes

        val updatedChapter = chapter.copy(
            decodedProtoJson = "{\n  \"2\": 1,\n  \"8\": \"jwt-sample-token\"\n}",
            packetCount = 4
        )
        SessionStorageManager.recordEntry(loginEntry.copy(time = "12:00:10"), snap.copy(majorLoginCount = 4), updatedChapter)
        Thread.sleep(350)

        val (sessionName, files) = SessionStorageManager.listSessionFiles(context)
        assertTrue(sessionName.startsWith("Session_"))
        val fileNames = files.map { it.displayName }
        assertTrue(fileNames.contains("00_bot_update_config.txt"))
        assertTrue(fileNames.contains("01_major_login.txt"))
        assertTrue(fileNames.contains("02_lobby_actions.txt"))
        assertTrue(fileNames.contains("03_match_engine.txt"))
        assertTrue(fileNames.contains("04_movement_actions.txt"))
        assertTrue(fileNames.contains("05_guest_generator.txt"))
        assertTrue(fileNames.contains(SessionStorageManager.DEVICE_FINGERPRINT_FILE))
        assertTrue(fileNames.contains(SessionStorageManager.VERSION_PIN_FILE))
        assertTrue(fileNames.contains(SessionStorageManager.MAJOR_LOGIN_JSON_FILE))
        assertTrue(fileNames.contains(SessionStorageManager.TCP_SESSION_JSONL_FILE))
        assertTrue(fileNames.contains(SessionStorageManager.STARTMATCH_CAPTURE_FILE))
        assertTrue(fileNames.contains(SessionStorageManager.RUDP_IDS_CSV_FILE))

        val majorFileInfo = files.first { it.displayName == "01_major_login.txt" }
        assertTrue(majorFileInfo.sizeBytes > firstMajorSize)
        val majorFile = majorFileInfo.file.readText(Charsets.UTF_8)
        assertTrue(majorFile.contains("MAJOR LOGIN FULL CHAPTER"))
        assertTrue(majorFile.contains("34.87.170.230:39699"))
        assertTrue(majorFile.contains("jwt-sample-token"))
        assertFalse(majorFile.contains("HEX CODE    :"))

        val matchFile = files.first { it.displayName == "03_match_engine.txt" }.file.readText(Charsets.UTF_8)
        assertTrue(matchFile.contains("TEXT/DECODED:"))
        assertTrue(matchFile.contains("HEX CODE    : 031900000010aabbccddeeff0011223344556677"))
        assertTrue(matchFile.contains("[CS RANK] [ID:6]"))

        val moveFile = files.first { it.displayName == "04_movement_actions.txt" }.file.readText(Charsets.UTF_8)
        assertTrue(moveFile.contains("JUMP"))

        val rudpCsv = files.first { it.displayName == SessionStorageManager.RUDP_IDS_CSV_FILE }.file.readText(Charsets.UTF_8)
        assertTrue(rudpCsv.contains("time,msg_id,name,size,direction,hex_prefix"))
        assertTrue(rudpCsv.contains("455,CSSO_TEAMELIMINATE"))

        val tcpJsonl = files.first { it.displayName == SessionStorageManager.TCP_SESSION_JSONL_FILE }.file.readText(Charsets.UTF_8)
        assertTrue(tcpJsonl.contains("\"opcode\":\"0319\""))

        val startMatchJson = files.first { it.displayName == SessionStorageManager.STARTMATCH_CAPTURE_FILE }.file.readText(Charsets.UTF_8)
        assertTrue(startMatchJson.contains("\"mode_name\": \"CS RANK\""))

        val glowView = NeonBorderGlowView(context)
        glowView.isCircular = false
        glowView.cornerRadiusDp = 14f
        assertEquals(14f, glowView.cornerRadiusDp)
    }
}
