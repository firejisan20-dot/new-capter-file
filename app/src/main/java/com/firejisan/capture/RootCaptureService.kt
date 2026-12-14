package com.firejisan.capture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.provider.Settings
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.EOFException
import java.io.InputStream
import java.net.Inet4Address
import java.net.NetworkInterface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Passive Root Packet Sniffer Service (`su` + `tcpdump`).
 * Captures traffic on rooted devices without creating a local VPN tunnel, avoiding VPN routing overhead.
 * Checks honestly for `su` and `tcpdump` and reports unavailability without simulated packets.
 */
class RootCaptureService : Service() {

    private var serviceScope: CoroutineScope? = null
    private var snifferJob: Job? = null
    private var tcpdumpProcess: Process? = null
    private val dnsCache = ConcurrentHashMap<String, String>()
    private val localIpv4Set = HashSet<String>()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopRootCapture()
            return START_NOT_STICKY
        }

        if (_isRunning.value) {
            return START_STICKY
        }

        createNotificationChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        val targetAppName = intent?.getStringExtra(CaptureVpnService.EXTRA_TARGET_APP_NAME) ?: "Free Fire"
        val targetPackage = intent?.getStringExtra(CaptureVpnService.EXTRA_TARGET_PACKAGE).orEmpty()
        val modeName = intent?.getStringExtra(EXTRA_ENGINE_MODE)
        val engineMode = runCatching {
            if (modeName.isNullOrBlank()) CaptureEngineMode.ROOT_TCPDUMP else CaptureEngineMode.valueOf(modeName)
        }.getOrDefault(CaptureEngineMode.ROOT_TCPDUMP)

        startRootCapture(targetAppName, targetPackage, engineMode)
        return START_STICKY
    }

    override fun onDestroy() {
        stopRootCapture()
        super.onDestroy()
    }

    private fun startRootCapture(
        targetAppName: String,
        targetPackage: String,
        engineMode: CaptureEngineMode
    ) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        serviceScope = scope

        snifferJob = scope.launch {
            val resolved = findRootSnifferCommand(engineMode)
            if (resolved == null) {
                _rootErrorEvent.value = "${engineMode.label}: su or tcpdump not available on this device. Switching to Normal VPN."
                stopRootCapture()
                return@launch
            }

            val (suBin, suArg, tcpdumpBin) = resolved
            refreshLocalIpv4Addresses()
            _isRunning.value = true
            _rootErrorEvent.value = null
            CaptureVpnService.updateExternalRunningState(true, "${engineMode.label}: $targetAppName")

            val sessionDir = SessionStorageManager.startNewSession(this@RootCaptureService)
            val telemetry = DeviceTelemetryCollector.collect(
                this@RootCaptureService,
                targetPackage.ifBlank { null }
            )
            FilterEngine.onCaptureStarted(
                sessionName = sessionDir?.name.orEmpty(),
                targetAppName = targetAppName,
                targetPackage = targetPackage,
                telemetry = telemetry
            )

            if (Settings.canDrawOverlays(this@RootCaptureService)) {
                runCatching {
                    startService(
                        Intent(this@RootCaptureService, FloatingOverlayService::class.java).apply {
                            action = FloatingOverlayService.ACTION_SHOW
                        }
                    )
                }
            }

            launch(Dispatchers.Default) {
                while (isActive && _isRunning.value) {
                    delay(5_000L)
                    FilterEngine.checkIdleTransition()?.let { CaptureVpnService.appendLog(it) }
                }
            }

            try {
                val cmd = if (suArg == "0") {
                    arrayOf(suBin, "0", tcpdumpBin, "-i", "any", "-s", "0", "-U", "-w", "-", "tcp or udp")
                } else {
                    arrayOf(suBin, "-c", "$tcpdumpBin -i any -s 0 -U -w - \"tcp or udp\"")
                }
                val proc = ProcessBuilder(*cmd).start()
                tcpdumpProcess = proc
                parsePcapStream(BufferedInputStream(proc.inputStream, 32768))
            } catch (_: Exception) {
                _rootErrorEvent.value = "${engineMode.label} stream ended unexpectedly."
            } finally {
                stopRootCapture()
            }
        }
    }

    private fun parsePcapStream(stream: InputStream) {
        val globalHdr = readExact(stream, 24) ?: return
        val magicLE = ByteBuffer.wrap(globalHdr, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val magicBE = ByteBuffer.wrap(globalHdr, 0, 4).order(ByteOrder.BIG_ENDIAN).int
        val order = when {
            magicLE == -0x5e4d3c2c || magicLE == 0xA1B2C3D4.toInt() -> ByteOrder.LITTLE_ENDIAN
            magicBE == 0xA1B2C3D4.toInt() -> ByteOrder.BIG_ENDIAN
            else -> ByteOrder.LITTLE_ENDIAN
        }
        val linkType = ByteBuffer.wrap(globalHdr, 20, 4).order(order).int
        val linkHdrLen = when (linkType) {
            1 -> 14    // Ethernet
            101 -> 0   // Raw IP
            113 -> 16  // Linux SLL
            276 -> 20  // Linux SLL2
            else -> 16
        }

        val recHdr = ByteArray(16)
        while (_isRunning.value) {
            val got = readExactInto(stream, recHdr, 16)
            if (!got) break
            val inclLen = ByteBuffer.wrap(recHdr, 8, 4).order(order).int
            if (inclLen <= 0 || inclLen > 65535) break
            val frame = readExact(stream, inclLen) ?: break
            if (frame.size <= linkHdrLen + 20) continue
            processIpv4Frame(frame, linkHdrLen)
        }
    }

    private fun processIpv4Frame(frame: ByteArray, offset: Int) {
        val version = (frame[offset].toInt() ushr 4) and 0x0F
        if (version != 4) return
        val ihl = (frame[offset].toInt() and 0x0F) * 4
        if (ihl < 20 || offset + ihl > frame.size) return

        val totalLen = ((frame[offset + 2].toInt() and 0xFF) shl 8) or (frame[offset + 3].toInt() and 0xFF)
        val ipEnd = minOf(frame.size, offset + totalLen)
        val protoNum = frame[offset + 9].toInt() and 0xFF
        val srcIpStr = ipStr(frame, offset + 12)
        val dstIpStr = ipStr(frame, offset + 16)
        val isOutgoing = localIpv4Set.contains(srcIpStr) || isPrivateIpv4(srcIpStr)

        val transOff = offset + ihl
        when (protoNum) {
            6 -> { // TCP
                if (ipEnd < transOff + 20) return
                val srcPort = ((frame[transOff].toInt() and 0xFF) shl 8) or (frame[transOff + 1].toInt() and 0xFF)
                val dstPort = ((frame[transOff + 2].toInt() and 0xFF) shl 8) or (frame[transOff + 3].toInt() and 0xFF)
                val dataOff = ((frame[transOff + 12].toInt() ushr 4) and 0x0F) * 4
                val payloadOff = transOff + dataOff
                if (dataOff < 20 || payloadOff >= ipEnd) return
                val payload = frame.copyOfRange(payloadOff, ipEnd)
                analyzeCapturedPayload("TCP", srcIpStr, dstIpStr, srcPort, dstPort, isOutgoing, ipEnd - offset, payload)
            }
            17 -> { // UDP
                if (ipEnd < transOff + 8) return
                val srcPort = ((frame[transOff].toInt() and 0xFF) shl 8) or (frame[transOff + 1].toInt() and 0xFF)
                val dstPort = ((frame[transOff + 2].toInt() and 0xFF) shl 8) or (frame[transOff + 3].toInt() and 0xFF)
                val payloadOff = transOff + 8
                if (payloadOff >= ipEnd) return
                val payload = frame.copyOfRange(payloadOff, ipEnd)
                if (srcPort == 53) {
                    cacheDnsResponse(payload)
                    return
                }
                if (dstPort == 53) return
                analyzeCapturedPayload("UDP", srcIpStr, dstIpStr, srcPort, dstPort, isOutgoing, ipEnd - offset, payload)
            }
        }
    }

    private fun analyzeCapturedPayload(
        protocol: String,
        srcIp: String,
        dstIp: String,
        srcPort: Int,
        dstPort: Int,
        isOutgoing: Boolean,
        totalBytes: Int,
        payload: ByteArray
    ) {
        if (payload.isEmpty()) return
        val direction = if (isOutgoing) PacketDirection.OUT else PacketDirection.IN
        val remoteIp = if (isOutgoing) dstIp else srcIp
        val gatewayPort = if (isOutgoing) dstPort else srcPort

        if (FilterEngine.vpnTurboActive.value && protocol == "TCP" && (gatewayPort == 443 || gatewayPort == 80)) {
            return
        }

        val shouldSplitTcp = protocol == "TCP" && gatewayPort != 443 && gatewayPort != 80 && gatewayPort != 53
        val chunks = if (shouldSplitTcp) PayloadDecoder.splitTcpFrames(payload) else listOf(payload)
        for (chunk in chunks) {
            val decoded = PayloadDecoder.decode(chunk, protocol, gatewayPort)
            val resolvedHost = decoded.discoveredHost ?: dnsCache[remoteIp] ?: remoteIp
            FilterEngine.evaluate(
                host = resolvedHost,
                protocol = protocol,
                srcPort = srcPort,
                dstPort = dstPort,
                direction = direction,
                sizeBytes = if (chunks.size == 1) totalBytes else chunk.size,
                decoded = decoded,
                fromAllowedGameApp = false
            ).forEach { CaptureVpnService.appendLog(it) }
        }
    }

    private fun stopRootCapture() {
        val wasRunning = _isRunning.getAndSetFalse()
        if (wasRunning) {
            FilterEngine.onCaptureStopped()
            SessionStorageManager.refreshBotConfig(FilterEngine.botSnapshot.value)
        }
        CaptureVpnService.updateExternalRunningState(false, "Target: Ready")
        runCatching { tcpdumpProcess?.destroy() }
        tcpdumpProcess = null
        snifferJob?.cancel()
        snifferJob = null
        serviceScope?.cancel()
        serviceScope = null
        runCatching { stopService(Intent(this, FloatingOverlayService::class.java)) }
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun MutableStateFlow<Boolean>.getAndSetFalse(): Boolean {
        val cur = value
        value = false
        return cur
    }

    private fun refreshLocalIpv4Addresses() {
        localIpv4Set.clear()
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        addr.hostAddress?.let { localIpv4Set.add(it) }
                    }
                }
            }
        }
    }

    private fun isPrivateIpv4(ip: String): Boolean {
        return ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("172.16.") || ip.startsWith("100.")
    }

    private fun ipStr(buf: ByteArray, off: Int): String {
        return "${buf[off].toInt() and 0xFF}.${buf[off + 1].toInt() and 0xFF}.${buf[off + 2].toInt() and 0xFF}.${buf[off + 3].toInt() and 0xFF}"
    }

    private fun readExact(stream: InputStream, count: Int): ByteArray? {
        val out = ByteArray(count)
        return if (readExactInto(stream, out, count)) out else null
    }

    private fun readExactInto(stream: InputStream, dst: ByteArray, count: Int): Boolean {
        var pos = 0
        while (pos < count) {
            val n = try {
                stream.read(dst, pos, count - pos)
            } catch (_: EOFException) {
                return false
            } catch (_: Exception) {
                return false
            }
            if (n <= 0) return false
            pos += n
        }
        return true
    }

    private fun cacheDnsResponse(dns: ByteArray) {
        if (dns.size < 12) return
        val domain = PayloadDecoder.extractMeaningfulStrings(dns).firstOrNull { it.contains('.') } ?: return
        // Lightweight fallback mapping if A-record IPv4 is present at tail
        if (dns.size >= 16) {
            val tailIp = ipStr(dns, dns.size - 4)
            if (!tailIp.startsWith("0.") && !tailIp.startsWith("255.")) {
                dnsCache[tailIp] = domain
            }
        }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        )
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            3,
            Intent(this, RootCaptureService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Fire Jisan (Root Sniffer)")
            .setContentText("Passive tcpdump capture running without VPN")
            .setSmallIcon(R.drawable.ic_launcher)
            .setColor(getColor(R.color.accent_red))
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_media_pause, getString(R.string.action_stop), stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "com.firejisan.capture.ROOT_START"
        const val ACTION_STOP = "com.firejisan.capture.ROOT_STOP"
        const val EXTRA_ENGINE_MODE = "extra_engine_mode"
        private const val CHANNEL_ID = "fire_jisan_root_channel"
        private const val NOTIFICATION_ID = 1002

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _rootErrorEvent = MutableStateFlow<String?>(null)
        val rootErrorEvent: StateFlow<String?> = _rootErrorEvent.asStateFlow()

        fun clearRootError() {
            _rootErrorEvent.value = null
        }

        fun findRootSnifferCommand(mode: CaptureEngineMode): Triple<String, String, String>? {
            val suCandidates = when (mode) {
                CaptureEngineMode.TEMP_ROOT -> listOf(
                    "/debug_ramdisk/su",
                    "/sbin/su",
                    "/system/xbin/su",
                    "/system/bin/su",
                    "su"
                )
                CaptureEngineMode.SU_SHELL -> listOf("su", "/system/bin/su", "/system/xbin/su", "/debug_ramdisk/su")
                else -> listOf("su", "/system/bin/su", "/system/xbin/su", "/sbin/su")
            }

            val tcpdumpProbe = "command -v tcpdump || ls /data/local/tmp/tcpdump /system/bin/tcpdump /system/xbin/tcpdump /vendor/bin/tcpdump 2>/dev/null | head -n 1"
            for (suBin in suCandidates) {
                val argAttempts = if (mode == CaptureEngineMode.SU_SHELL) listOf("0", "-c") else listOf("-c")
                for (arg in argAttempts) {
                    val res = runCatching {
                        val cmd = if (arg == "0") {
                            arrayOf(suBin, "0", "sh", "-c", tcpdumpProbe)
                        } else {
                            arrayOf(suBin, "-c", tcpdumpProbe)
                        }
                        val proc = ProcessBuilder(*cmd).start()
                        if (!proc.waitFor(1200, TimeUnit.MILLISECONDS)) {
                            proc.destroy()
                            return@runCatching null
                        }
                        if (proc.exitValue() != 0) return@runCatching null
                        val path = proc.inputStream.bufferedReader().readText().trim().lines().firstOrNull()?.trim()
                        if (!path.isNullOrBlank()) Triple(suBin, arg, path) else null
                    }.getOrNull()
                    if (res != null) return res
                }
            }
            return null
        }
    }
}
