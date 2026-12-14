package com.firejisan.capture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.Settings
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class CaptureVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunOutput: FileOutputStream? = null
    private val tunWriteLock = Any()

    private var serviceScope: CoroutineScope? = null
    private var socketExecutor: ExecutorService? = null
    private var socketDispatcher: ExecutorCoroutineDispatcher? = null
    private var captureJob: Job? = null
    private var analysisChannel: Channel<PendingAnalysisPacket>? = null

    private val dnsCache = ConcurrentHashMap<String, String>()
    private val hostCache = ConcurrentHashMap<SessionKey, String>()
    private val udpSessions = ConcurrentHashMap<SessionKey, UdpSession>()
    private val tcpSessions = ConcurrentHashMap<SessionKey, TcpSession>()

    @Volatile
    private var scopedToFreeFireApp: Boolean = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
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

        val targetPkg = intent?.getStringExtra(EXTRA_TARGET_PACKAGE)
        val targetAppName = intent?.getStringExtra(EXTRA_TARGET_APP_NAME)
        startVpn(targetPkg, targetAppName)
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startVpn(targetPkgArg: String?, targetAppNameArg: String?) {
        val builder = Builder()
            .setSession("Fire Jisan")
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDnsServer("1.1.1.1")
            .setMtu(VPN_MTU)

        val effectivePkg = when {
            !targetPkgArg.isNullOrBlank() -> targetPkgArg
            FilterEngine.gameOnlyFilter.value -> findInstalledFreeFirePackage(this)
            else -> null
        }
        val effectiveName = when {
            !targetAppNameArg.isNullOrBlank() -> targetAppNameArg
            effectivePkg == "com.dts.freefiremax" -> "Free Fire MAX"
            effectivePkg == "com.dts.freefireth" -> "Free Fire"
            effectivePkg != null -> effectivePkg
            FilterEngine.gameOnlyFilter.value -> "Game Filter"
            else -> "All Apps"
        }

        scopedToFreeFireApp = false
        if (effectivePkg != null) {
            try {
                builder.addAllowedApplication(effectivePkg)
                scopedToFreeFireApp = true
                _captureTargetLabel.value = "Target: $effectiveName"
            } catch (_: Exception) {
                scopedToFreeFireApp = false
            }
        }

        if (!scopedToFreeFireApp) {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }
            _captureTargetLabel.value = if (FilterEngine.gameOnlyFilter.value) {
                "Target: Game Filter"
            } else {
                "Target: All Apps"
            }
        }

        val pfd = try {
            builder.establish()
        } catch (_: Exception) {
            null
        }

        if (pfd == null) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        vpnInterface = pfd
        tunOutput = FileOutputStream(pfd.fileDescriptor)
        _isRunning.value = true
        val sessionDir = SessionStorageManager.startNewSession(this)
        val telemetry = DeviceTelemetryCollector.collect(this, effectivePkg)
        FilterEngine.onCaptureStarted(
            sessionName = sessionDir?.name.orEmpty(),
            targetAppName = effectiveName,
            targetPackage = effectivePkg.orEmpty(),
            telemetry = telemetry
        )

        if (Settings.canDrawOverlays(this)) {
            runCatching {
                startService(
                    Intent(this, FloatingOverlayService::class.java).apply {
                        action = FloatingOverlayService.ACTION_SHOW
                    }
                )
            }
        }

        val exec = Executors.newCachedThreadPool()
        val sockDisp = exec.asCoroutineDispatcher()
        socketExecutor = exec
        socketDispatcher = sockDisp

        val scope = CoroutineScope(SupervisorJob() + sockDisp)
        serviceScope = scope

        // Bounded background analysis channel keeps TUN/TCP/UDP forwarding 100% non-blocking
        val channel = Channel<PendingAnalysisPacket>(
            capacity = 512,
            onBufferOverflow = BufferOverflow.DROP_OLDEST
        )
        analysisChannel = channel

        scope.launch(Dispatchers.Default) {
            for (item in channel) {
                if (!_isRunning.value) break
                processAnalysisPacket(item)
            }
        }

        // Session idle check & UDP cleanup loop
        scope.launch(Dispatchers.Default) {
            while (isActive && _isRunning.value) {
                delay(5_000L)
                FilterEngine.checkIdleTransition()?.let { appendLog(it) }

                val now = System.currentTimeMillis()
                udpSessions.entries.removeIf { (_, session) ->
                    if (now - session.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                        session.close()
                        true
                    } else {
                        false
                    }
                }
            }
        }

        captureJob = scope.launch(sockDisp) {
            runPacketLoop(pfd, scope)
        }
    }

    private fun processAnalysisPacket(item: PendingAnalysisPacket) {
        if (item.payload.isEmpty()) return

        // Turbo Match Pass-Through: skip background HTTPS/HTTP decoding during Match Load / In-Match
        if (FilterEngine.vpnTurboActive.value &&
            item.protocol == "TCP" &&
            (item.gatewayPort == 443 || item.gatewayPort == 80)
        ) {
            return
        }

        val shouldSplitTcpFrames = item.protocol == "TCP" &&
            item.gatewayPort != 443 &&
            item.gatewayPort != 80 &&
            item.gatewayPort != 53

        val chunks = if (shouldSplitTcpFrames) {
            PayloadDecoder.splitTcpFrames(item.payload)
        } else {
            listOf(item.payload)
        }

        for (chunk in chunks) {
            val decoded = PayloadDecoder.decode(chunk, item.protocol, item.gatewayPort)
            if (!decoded.discoveredHost.isNullOrBlank()) {
                hostCache[item.key] = decoded.discoveredHost
            }

            val resolvedHost = decoded.discoveredHost
                ?: hostCache[item.key]
                ?: dnsCache[item.remoteIpStr]
                ?: item.remoteIpStr

            FilterEngine.evaluate(
                host = resolvedHost,
                protocol = item.protocol,
                srcPort = item.srcPort,
                dstPort = item.dstPort,
                direction = item.direction,
                sizeBytes = if (chunks.size == 1) item.totalPacketBytes else chunk.size,
                decoded = decoded,
                fromAllowedGameApp = scopedToFreeFireApp
            ).forEach { appendLog(it) }
        }
    }

    private fun stopVpn() {
        _isRunning.value = false
        FilterEngine.onCaptureStopped()
        SessionStorageManager.refreshBotConfig(FilterEngine.botSnapshot.value)
        _captureTargetLabel.value = "Target: Ready"
        runCatching {
            stopService(Intent(this, FloatingOverlayService::class.java))
        }

        captureJob?.cancel()
        captureJob = null

        analysisChannel?.close()
        analysisChannel = null

        udpSessions.values.forEach { it.close() }
        udpSessions.clear()

        tcpSessions.values.forEach { it.close() }
        tcpSessions.clear()

        hostCache.clear()

        serviceScope?.cancel()
        serviceScope = null

        runCatching { socketDispatcher?.close() }
        socketDispatcher = null
        runCatching { socketExecutor?.shutdownNow() }
        socketExecutor = null

        try {
            tunOutput?.close()
        } catch (_: Exception) {
        }
        tunOutput = null

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        stopSelf()
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor, scope: CoroutineScope) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        while (_isRunning.value && scope.isActive) {
            val readLen = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }

            if (readLen <= 0) {
                if (readLen < 0) break
                continue
            }

            if (readLen < 20) continue
            val version = (buffer[0].toInt() ushr 4) and 0x0F
            if (version != 4) continue

            val ihl = (buffer[0].toInt() and 0x0F) * 4
            if (ihl < 20 || readLen < ihl) continue

            val totalLen = readUInt16(buffer, 2)
            if (totalLen < ihl || totalLen > readLen) continue

            val fragField = readUInt16(buffer, 6)
            val fragOffset = fragField and 0x1FFF
            val protocol = buffer[9].toInt() and 0xFF
            if (fragOffset != 0) continue

            val srcIp = buffer.copyOfRange(12, 16)
            val dstIp = buffer.copyOfRange(16, 20)

            when (protocol) {
                PROTO_UDP -> handleUdpPacket(buffer, ihl, totalLen, srcIp, dstIp, scope)
                PROTO_TCP -> handleTcpPacket(buffer, ihl, totalLen, srcIp, dstIp, scope)
            }
        }
    }

    private fun handleUdpPacket(
        packet: ByteArray,
        ihl: Int,
        totalLen: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        scope: CoroutineScope
    ) {
        if (totalLen < ihl + 8) return
        val srcPort = readUInt16(packet, ihl)
        val dstPort = readUInt16(packet, ihl + 2)
        val payloadOffset = ihl + 8
        val payloadLen = totalLen - payloadOffset
        if (payloadLen < 0) return

        val payload = packet.copyOfRange(payloadOffset, totalLen)
        val srcIpStr = ipToString(srcIp)
        val dstIpStr = ipToString(dstIp)
        val key = SessionKey(PROTO_UDP, ipToInt(srcIp), srcPort, ipToInt(dstIp), dstPort)

        val session = udpSessions.getOrPut(key) {
            createUdpSession(key, srcIp, srcPort, dstIp, dstPort, srcIpStr, dstIpStr, scope)
        }
        session.lastActiveMs = System.currentTimeMillis()
        session.outbound.trySend(payload)

        if (dstPort == 53) {
            // Fast domain hint cache only (DNS packets are excluded from UI log spam)
            if (payload.isNotEmpty()) {
                val dnsDomain = parseDnsQueryName(payload)
                if (!dnsDomain.isNullOrBlank()) {
                    hostCache[key] = dnsDomain
                }
            }
        } else if (payload.isNotEmpty()) {
            analysisChannel?.trySend(
                PendingAnalysisPacket(
                    key = key,
                    remoteIpStr = dstIpStr,
                    protocol = "UDP",
                    srcPort = srcPort,
                    dstPort = dstPort,
                    gatewayPort = dstPort,
                    direction = PacketDirection.OUT,
                    totalPacketBytes = totalLen,
                    payload = payload
                )
            )
        }
    }

    private fun createUdpSession(
        key: SessionKey,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        @Suppress("UNUSED_PARAMETER") srcIpStr: String,
        dstIpStr: String,
        scope: CoroutineScope
    ): UdpSession {
        val socket = DatagramSocket().apply {
            runCatching {
                receiveBufferSize = SOCKET_BUF_BYTES
                sendBufferSize = SOCKET_BUF_BYTES
            }
        }
        protect(socket)
        val outbound = Channel<ByteArray>(capacity = 1024, onBufferOverflow = BufferOverflow.DROP_OLDEST)
        val closed = AtomicBoolean(false)

        val session = UdpSession(socket, outbound, closed)

        val sockDisp = socketDispatcher ?: Dispatchers.IO

        scope.launch(sockDisp) {
            val remoteAddr = try {
                InetAddress.getByAddress(dstIp)
            } catch (_: Exception) {
                session.close()
                udpSessions.remove(key)
                return@launch
            }
            try {
                for (data in outbound) {
                    if (closed.get() || !_isRunning.value) break
                    try {
                        val dgram = DatagramPacket(data, data.size, remoteAddr, dstPort)
                        socket.send(dgram)
                    } catch (_: PortUnreachableException) {
                        // Ignore transient ICMP port unreachable on game UDP sockets
                    }
                }
            } catch (_: Exception) {
            } finally {
                session.close()
                udpSessions.remove(key)
            }
        }

        scope.launch(sockDisp) {
            val recvBuf = ByteArray(4096)
            try {
                while (!closed.get() && _isRunning.value && isActive) {
                    val dgram = DatagramPacket(recvBuf, recvBuf.size)
                    try {
                        socket.receive(dgram)
                    } catch (_: PortUnreachableException) {
                        continue
                    } catch (_: SocketTimeoutException) {
                        continue
                    }
                    session.lastActiveMs = System.currentTimeMillis()

                    val data = dgram.data.copyOfRange(0, dgram.length)
                    if (dstPort == 53) {
                        parseDnsResponseAndCache(data)
                    }

                    writeIpv4UdpPacketSafe(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        payload = data
                    )

                    if (dstPort != 53 && data.isNotEmpty()) {
                        analysisChannel?.trySend(
                            PendingAnalysisPacket(
                                key = key,
                                remoteIpStr = dstIpStr,
                                protocol = "UDP",
                                srcPort = dstPort,
                                dstPort = srcPort,
                                gatewayPort = dstPort,
                                direction = PacketDirection.IN,
                                totalPacketBytes = 28 + data.size,
                                payload = data
                            )
                        )
                    }
                }
            } catch (_: Exception) {
            } finally {
                session.close()
                udpSessions.remove(key)
            }
        }

        return session
    }

    private fun handleTcpPacket(
        packet: ByteArray,
        ihl: Int,
        totalLen: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        scope: CoroutineScope
    ) {
        if (totalLen < ihl + 20) return
        val srcPort = readUInt16(packet, ihl)
        val dstPort = readUInt16(packet, ihl + 2)
        val seqNum = readUInt32(packet, ihl + 4)
        val dataOffset = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOffset < 20 || totalLen < ihl + dataOffset) return

        val flags = packet[ihl + 13].toInt() and 0x3F
        val payloadOffset = ihl + dataOffset
        val payloadLen = totalLen - payloadOffset

        val isFin = (flags and TCP_FIN) != 0
        val isSyn = (flags and TCP_SYN) != 0
        val isRst = (flags and TCP_RST) != 0
        val isAck = (flags and TCP_ACK) != 0

        val dstIpStr = ipToString(dstIp)
        val key = SessionKey(PROTO_TCP, ipToInt(srcIp), srcPort, ipToInt(dstIp), dstPort)

        if (isRst) {
            tcpSessions.remove(key)?.close()
            hostCache.remove(key)
            return
        }

        if (isSyn && !isAck) {
            // Do NOT kill an in-progress or live session on Android SYN retransmission!
            val existing = tcpSessions[key]
            if (existing != null && !existing.closed.get() && existing.initialClientSeq == seqNum) {
                if (existing.handshakeSent) {
                    synchronized(existing.seqLock) {
                        val synAck = buildIpv4TcpPacket(
                            srcIp = dstIp,
                            dstIp = srcIp,
                            srcPort = dstPort,
                            dstPort = srcPort,
                            seqNum = existing.initialServerSeq,
                            ackNum = existing.theirSeq,
                            flags = TCP_SYN or TCP_ACK,
                            payload = ByteArray(0)
                        )
                        writeToTun(synAck)
                    }
                }
                return
            }

            tcpSessions.remove(key)?.close()
            val theirSeq = (seqNum + 1L) and 0xFFFFFFFFL
            val mySeq = ((System.nanoTime() xor (srcPort.toLong() shl 16)) and 0x7FFFFFFFL)
            val session = TcpSession(
                key = key,
                srcIp = srcIp,
                srcPort = srcPort,
                dstIp = dstIp,
                dstPort = dstPort,
                dstIpStr = dstIpStr,
                initialClientSeq = seqNum,
                initialServerSeq = mySeq,
                theirSeq = theirSeq,
                mySeq = mySeq
            )
            tcpSessions[key] = session
            startTcpSession(session, scope)
            return
        }

        val session = tcpSessions[key] ?: return

        if (payloadLen > 0) {
            val payload = packet.copyOfRange(payloadOffset, totalLen)
            val readyChunks = mutableListOf<ByteArray>()
            synchronized(session.seqLock) {
                if (seqNum == session.theirSeq) {
                    session.theirSeq = (session.theirSeq + payloadLen) and 0xFFFFFFFFL
                    readyChunks.add(payload)
                    while (session.oooSegments.isNotEmpty()) {
                        val queued = session.oooSegments.remove(session.theirSeq) ?: break
                        session.theirSeq = (session.theirSeq + queued.size) and 0xFFFFFFFFL
                        readyChunks.add(queued)
                    }
                    val ackPacket = buildIpv4TcpPacket(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        seqNum = session.mySeq,
                        ackNum = session.theirSeq,
                        flags = TCP_ACK,
                        payload = ByteArray(0)
                    )
                    writeToTun(ackPacket)
                } else {
                    val diff = (seqNum - session.theirSeq) and 0xFFFFFFFFL
                    if (diff in 1L..262_144L && session.oooSegments.size < 24) {
                        session.oooSegments.putIfAbsent(seqNum, payload)
                    }
                    val dupAck = buildIpv4TcpPacket(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        seqNum = session.mySeq,
                        ackNum = session.theirSeq,
                        flags = TCP_ACK,
                        payload = ByteArray(0)
                    )
                    writeToTun(dupAck)
                }
            }

            for (chunk in readyChunks) {
                session.outbound.trySend(chunk)
                analysisChannel?.trySend(
                    PendingAnalysisPacket(
                        key = key,
                        remoteIpStr = dstIpStr,
                        protocol = "TCP",
                        srcPort = srcPort,
                        dstPort = dstPort,
                        gatewayPort = dstPort,
                        direction = PacketDirection.OUT,
                        totalPacketBytes = totalLen,
                        payload = chunk
                    )
                )
            }
        }

        if (isFin) {
            synchronized(session.seqLock) {
                if (!session.clientFinReceived) {
                    session.clientFinReceived = true
                    session.theirSeq = (session.theirSeq + 1L) and 0xFFFFFFFFL
                    val ackForFin = buildIpv4TcpPacket(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        seqNum = session.mySeq,
                        ackNum = session.theirSeq,
                        flags = TCP_ACK,
                        payload = ByteArray(0)
                    )
                    writeToTun(ackForFin)
                }
            }
            session.outbound.close()
        }
    }

    private fun startTcpSession(session: TcpSession, scope: CoroutineScope) {
        val sockDisp = socketDispatcher ?: Dispatchers.IO
        scope.launch(sockDisp) {
            val socket = Socket()
            session.socket = socket
            try {
                protect(socket)
                socket.tcpNoDelay = true
                socket.keepAlive = true
                runCatching {
                    socket.receiveBufferSize = SOCKET_BUF_BYTES
                    socket.sendBufferSize = SOCKET_BUF_BYTES
                }
                socket.connect(
                    InetSocketAddress(InetAddress.getByAddress(session.dstIp), session.dstPort),
                    12_000
                )
            } catch (_: Exception) {
                val rstPacket = buildIpv4TcpPacket(
                    srcIp = session.dstIp,
                    dstIp = session.srcIp,
                    srcPort = session.dstPort,
                    dstPort = session.srcPort,
                    seqNum = 0L,
                    ackNum = session.theirSeq,
                    flags = TCP_RST or TCP_ACK,
                    payload = ByteArray(0)
                )
                writeToTun(rstPacket)
                tcpSessions.remove(session.key)?.close()
                return@launch
            }

            if (session.closed.get() || !_isRunning.value) {
                session.close()
                tcpSessions.remove(session.key)
                return@launch
            }

            synchronized(session.seqLock) {
                val synAck = buildIpv4TcpPacket(
                    srcIp = session.dstIp,
                    dstIp = session.srcIp,
                    srcPort = session.dstPort,
                    dstPort = session.srcPort,
                    seqNum = session.mySeq,
                    ackNum = session.theirSeq,
                    flags = TCP_SYN or TCP_ACK,
                    payload = ByteArray(0)
                )
                session.mySeq = (session.mySeq + 1L) and 0xFFFFFFFFL
                session.handshakeSent = true
                writeToTun(synAck)
            }

            launch(sockDisp) {
                try {
                    val out = socket.getOutputStream()
                    for (chunk in session.outbound) {
                        if (session.closed.get() || !_isRunning.value) break
                        out.write(chunk)
                        out.flush()
                    }
                    if (!session.closed.get()) {
                        try {
                            socket.shutdownOutput()
                        } catch (_: Exception) {
                        }
                    }
                } catch (_: Exception) {
                    session.close()
                    tcpSessions.remove(session.key)
                }
            }

            val readBuf = ByteArray(1400)
            try {
                val inp = socket.getInputStream()
                while (!session.closed.get() && _isRunning.value && isActive) {
                    val read = inp.read(readBuf)
                    if (read == -1) {
                        synchronized(session.seqLock) {
                            if (!session.finSent) {
                                val finAck = buildIpv4TcpPacket(
                                    srcIp = session.dstIp,
                                    dstIp = session.srcIp,
                                    srcPort = session.dstPort,
                                    dstPort = session.srcPort,
                                    seqNum = session.mySeq,
                                    ackNum = session.theirSeq,
                                    flags = TCP_FIN or TCP_ACK,
                                    payload = ByteArray(0)
                                )
                                session.mySeq = (session.mySeq + 1L) and 0xFFFFFFFFL
                                session.finSent = true
                                writeToTun(finAck)
                            }
                        }
                        break
                    }
                    if (read > 0) {
                        val payload = readBuf.copyOfRange(0, read)
                        val ipPacketSize: Int
                        synchronized(session.seqLock) {
                            val ipPacket = buildIpv4TcpPacket(
                                srcIp = session.dstIp,
                                dstIp = session.srcIp,
                                srcPort = session.dstPort,
                                dstPort = session.srcPort,
                                seqNum = session.mySeq,
                                ackNum = session.theirSeq,
                                flags = TCP_PSH or TCP_ACK,
                                payload = payload
                            )
                            session.mySeq = (session.mySeq + read) and 0xFFFFFFFFL
                            ipPacketSize = ipPacket.size
                            writeToTun(ipPacket)
                        }

                        analysisChannel?.trySend(
                            PendingAnalysisPacket(
                                key = session.key,
                                remoteIpStr = session.dstIpStr,
                                protocol = "TCP",
                                srcPort = session.dstPort,
                                dstPort = session.srcPort,
                                gatewayPort = session.dstPort,
                                direction = PacketDirection.IN,
                                totalPacketBytes = ipPacketSize,
                                payload = payload
                            )
                        )
                    }
                }
            } catch (_: Exception) {
            } finally {
                tcpSessions.remove(session.key)?.close()
            }
        }
    }

    private fun writeIpv4UdpPacketSafe(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ) {
        val fullUdpLen = 8 + payload.size
        if (20 + fullUdpLen <= VPN_MTU) {
            writeToTun(buildIpv4UdpPacket(srcIp, dstIp, srcPort, dstPort, payload))
            return
        }

        // Fragment oversized UDP packets cleanly across 1500B VPN MTU
        val udpDatagram = ByteArray(fullUdpLen)
        writeUInt16(udpDatagram, 0, srcPort)
        writeUInt16(udpDatagram, 2, dstPort)
        writeUInt16(udpDatagram, 4, fullUdpLen)
        System.arraycopy(payload, 0, udpDatagram, 8, payload.size)
        var udpSum = computeTransportChecksum(srcIp, dstIp, PROTO_UDP, udpDatagram, 0, fullUdpLen)
        if (udpSum == 0) udpSum = 0xFFFF
        writeUInt16(udpDatagram, 6, udpSum)

        val ipId = (System.nanoTime() and 0xFFFFL).toInt()
        val maxFragData = ((VPN_MTU - 20) / 8) * 8
        var offset = 0
        while (offset < fullUdpLen) {
            val remaining = fullUdpLen - offset
            val chunkLen = minOf(remaining, maxFragData)
            val moreFragments = (offset + chunkLen) < fullUdpLen
            val pkt = ByteArray(20 + chunkLen)
            pkt[0] = 0x45.toByte()
            pkt[1] = 0x00
            writeUInt16(pkt, 2, 20 + chunkLen)
            writeUInt16(pkt, 4, ipId)
            val fragField = ((if (moreFragments) 0x2000 else 0) or (offset / 8))
            writeUInt16(pkt, 6, fragField)
            pkt[8] = 64.toByte()
            pkt[9] = PROTO_UDP.toByte()
            System.arraycopy(srcIp, 0, pkt, 12, 4)
            System.arraycopy(dstIp, 0, pkt, 16, 4)
            writeUInt16(pkt, 10, computeIpChecksum(pkt, 20))
            System.arraycopy(udpDatagram, offset, pkt, 20, chunkLen)
            writeToTun(pkt)
            offset += chunkLen
        }
    }

    private fun writeToTun(packet: ByteArray) {
        val out = tunOutput ?: return
        synchronized(tunWriteLock) {
            try {
                out.write(packet)
            } catch (_: Exception) {
            }
        }
    }

    private fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        writeUInt16(pkt, 2, totalLen)
        writeUInt16(pkt, 4, (System.nanoTime() and 0xFFFFL).toInt())
        pkt[6] = 0x40.toByte()
        pkt[7] = 0x00
        pkt[8] = 64.toByte()
        pkt[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeUInt16(pkt, 10, computeIpChecksum(pkt, ipHeaderLen))

        writeUInt16(pkt, ipHeaderLen, srcPort)
        writeUInt16(pkt, ipHeaderLen + 2, dstPort)
        writeUInt16(pkt, ipHeaderLen + 4, udpLen)
        System.arraycopy(payload, 0, pkt, ipHeaderLen + 8, payload.size)

        var udpSum = computeTransportChecksum(srcIp, dstIp, PROTO_UDP, pkt, ipHeaderLen, udpLen)
        if (udpSum == 0) udpSum = 0xFFFF
        writeUInt16(pkt, ipHeaderLen + 6, udpSum)

        return pkt
    }

    private fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        payload: ByteArray
    ): ByteArray {
        val includeMssOption = (flags and TCP_SYN) != 0 && payload.isEmpty()
        val ipHeaderLen = 20
        val tcpHeaderLen = if (includeMssOption) 24 else 20
        val tcpLen = tcpHeaderLen + payload.size
        val totalLen = ipHeaderLen + tcpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        writeUInt16(pkt, 2, totalLen)
        writeUInt16(pkt, 4, (System.nanoTime() and 0xFFFFL).toInt())
        pkt[6] = 0x40.toByte()
        pkt[7] = 0x00
        pkt[8] = 64.toByte()
        pkt[9] = PROTO_TCP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeUInt16(pkt, 10, computeIpChecksum(pkt, ipHeaderLen))

        writeUInt16(pkt, ipHeaderLen, srcPort)
        writeUInt16(pkt, ipHeaderLen + 2, dstPort)
        writeUInt32(pkt, ipHeaderLen + 4, seqNum)
        writeUInt32(pkt, ipHeaderLen + 8, ackNum)
        pkt[ipHeaderLen + 12] = if (includeMssOption) 0x60.toByte() else 0x50.toByte()
        pkt[ipHeaderLen + 13] = (flags and 0x3F).toByte()
        writeUInt16(pkt, ipHeaderLen + 14, 65535)
        if (includeMssOption) {
            // TCP Option: Kind=2 (MSS), Len=4, Value=1440 (0x05A0)
            pkt[ipHeaderLen + 20] = 0x02
            pkt[ipHeaderLen + 21] = 0x04
            pkt[ipHeaderLen + 22] = 0x05
            pkt[ipHeaderLen + 23] = 0xA0.toByte()
        }
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, pkt, ipHeaderLen + tcpHeaderLen, payload.size)
        }

        val tcpSum = computeTransportChecksum(srcIp, dstIp, PROTO_TCP, pkt, ipHeaderLen, tcpLen)
        writeUInt16(pkt, ipHeaderLen + 16, tcpSum)

        return pkt
    }

    private fun computeIpChecksum(pkt: ByteArray, len: Int): Int {
        var sum = 0L
        var i = 0
        while (i < len) {
            if (i != 10) {
                val word = ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
                sum += word
            }
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeTransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        pkt: ByteArray,
        offset: Int,
        length: Int
    ): Int {
        var sum = 0L
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += protocol.toLong()
        sum += length.toLong()

        var i = 0
        while (i + 1 < length) {
            val word = ((pkt[offset + i].toInt() and 0xFF) shl 8) or (pkt[offset + i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < length) {
            sum += ((pkt[offset + i].toInt() and 0xFF) shl 8).toLong()
        }

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun parseDnsQueryName(dns: ByteArray): String? {
        if (dns.size < 13) return null
        val qdCount = readUInt16(dns, 4)
        if (qdCount < 1) return null
        return readDnsName(dns, 12)?.first
    }

    private fun parseDnsResponseAndCache(dns: ByteArray): Pair<String?, String?> {
        if (dns.size < 12) return null to null
        val qdCount = readUInt16(dns, 4)
        val anCount = readUInt16(dns, 6)
        var pos = 12
        var firstQueryName: String? = null
        var firstIp: String? = null

        for (q in 0 until qdCount) {
            val parsed = readDnsName(dns, pos) ?: return firstQueryName to firstIp
            if (q == 0) firstQueryName = parsed.first
            pos = parsed.second + 4
            if (pos > dns.size) return firstQueryName to firstIp
        }

        for (a in 0 until anCount) {
            val nameRes = readDnsName(dns, pos) ?: break
            pos = nameRes.second
            if (pos + 10 > dns.size) break
            val type = readUInt16(dns, pos)
            val rdLength = readUInt16(dns, pos + 8)
            pos += 10
            if (pos + rdLength > dns.size) break

            if (type == 1 && rdLength == 4) {
                val ipStr = "${dns[pos].toInt() and 0xFF}." +
                    "${dns[pos + 1].toInt() and 0xFF}." +
                    "${dns[pos + 2].toInt() and 0xFF}." +
                    "${dns[pos + 3].toInt() and 0xFF}"
                if (firstIp == null) firstIp = ipStr
                val targetName = firstQueryName ?: nameRes.first
                if (targetName.isNotBlank()) {
                    dnsCache[ipStr] = targetName
                }
            }
            pos += rdLength
        }
        return firstQueryName to firstIp
    }

    private fun readDnsName(data: ByteArray, startPos: Int): Pair<String, Int>? {
        var pos = startPos
        var nextPos = -1
        var jumps = 0
        val sb = StringBuilder()

        while (pos < data.size && jumps < 12) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) {
                if (nextPos == -1) nextPos = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= data.size) return null
                val ptr = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (nextPos == -1) nextPos = pos + 2
                pos = ptr
                jumps++
                continue
            }
            pos++
            if (pos + len > data.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(data, pos, len, Charsets.US_ASCII))
            pos += len
        }

        if (nextPos == -1) nextPos = pos
        return sb.toString() to nextPos
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notification_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, CaptureVpnService::class.java).apply {
                action = ACTION_STOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notification_text))
            .setSmallIcon(R.drawable.ic_launcher)
            .setColor(getColor(R.color.accent_red))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(
                android.R.drawable.ic_media_pause,
                getString(R.string.action_stop),
                stopIntent
            )
            .build()
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    private fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeUInt32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    private fun ipToInt(ip: ByteArray): Int {
        return ((ip[0].toInt() and 0xFF) shl 24) or
            ((ip[1].toInt() and 0xFF) shl 16) or
            ((ip[2].toInt() and 0xFF) shl 8) or
            (ip[3].toInt() and 0xFF)
    }

    private fun ipToString(ip: ByteArray): String {
        return "${ip[0].toInt() and 0xFF}." +
            "${ip[1].toInt() and 0xFF}." +
            "${ip[2].toInt() and 0xFF}." +
            "${ip[3].toInt() and 0xFF}"
    }

    private data class SessionKey(
        val protocol: Int,
        val srcIp: Int,
        val srcPort: Int,
        val dstIp: Int,
        val dstPort: Int
    )

    private class PendingAnalysisPacket(
        val key: SessionKey,
        val remoteIpStr: String,
        val protocol: String,
        val srcPort: Int,
        val dstPort: Int,
        val gatewayPort: Int,
        val direction: PacketDirection,
        val totalPacketBytes: Int,
        val payload: ByteArray
    )

    private class UdpSession(
        val socket: DatagramSocket,
        val outbound: Channel<ByteArray>,
        val closed: AtomicBoolean,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    ) {
        fun close() {
            if (closed.compareAndSet(false, true)) {
                outbound.close()
                try {
                    socket.close()
                } catch (_: Exception) {
                }
            }
        }
    }

    private class TcpSession(
        val key: SessionKey,
        val srcIp: ByteArray,
        val srcPort: Int,
        val dstIp: ByteArray,
        val dstPort: Int,
        val dstIpStr: String,
        val initialClientSeq: Long,
        val initialServerSeq: Long,
        var theirSeq: Long,
        var mySeq: Long
    ) {
        val seqLock = Any()
        val oooSegments = TreeMap<Long, ByteArray>()
        val outbound = Channel<ByteArray>(capacity = 2048, onBufferOverflow = BufferOverflow.DROP_OLDEST)
        val closed = AtomicBoolean(false)
        @Volatile var socket: Socket? = null
        @Volatile var handshakeSent: Boolean = false
        var finSent = false
        var clientFinReceived = false

        fun close() {
            if (closed.compareAndSet(false, true)) {
                outbound.close()
                try {
                    socket?.close()
                } catch (_: Exception) {
                }
            }
        }
    }

    companion object {
        const val ACTION_START = "com.firejisan.capture.START"
        const val ACTION_STOP = "com.firejisan.capture.STOP"
        const val EXTRA_TARGET_PACKAGE = "extra_target_package"
        const val EXTRA_TARGET_APP_NAME = "extra_target_app_name"

        val FREE_FIRE_PACKAGES = listOf(
            "com.dts.freefireth",
            "com.dts.freefiremax"
        )

        private const val CHANNEL_ID = "fire_jisan_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val MAX_LOGS = 500
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
        private const val VPN_MTU = 1500
        private const val SOCKET_BUF_BYTES = 262_144

        private const val PROTO_TCP = 6
        private const val PROTO_UDP = 17

        private const val TCP_FIN = 0x01
        private const val TCP_SYN = 0x02
        private const val TCP_RST = 0x04
        private const val TCP_PSH = 0x08
        private const val TCP_ACK = 0x10

        private val logLock = Any()
        private val logBuffer = ArrayDeque<LogEntry>(MAX_LOGS)

        private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
        val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _captureTargetLabel = MutableStateFlow("Target: Ready")
        val captureTargetLabel: StateFlow<String> = _captureTargetLabel.asStateFlow()

        fun findInstalledFreeFirePackage(context: Context): String? {
            val pm = context.packageManager
            return FREE_FIRE_PACKAGES.firstOrNull { pkg ->
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageInfo(pkg, 0)
                    }
                    true
                } catch (_: Exception) {
                    false
                }
            }
        }

        fun appendLog(entry: LogEntry) {
            synchronized(logLock) {
                if (entry.id == FilterEngine.MAJOR_LOGIN_ENTRY_ID) {
                    logBuffer.removeAll { it.id == FilterEngine.MAJOR_LOGIN_ENTRY_ID }
                } else if (logBuffer.size >= MAX_LOGS) {
                    logBuffer.removeLast()
                }
                logBuffer.addFirst(entry)
                _logs.value = logBuffer.toList()
            }
            SessionStorageManager.recordEntry(
                entry = entry,
                snapshot = FilterEngine.botSnapshot.value,
                majorChapter = FilterEngine.majorLoginChapter.value
            )
        }

        fun updateExternalRunningState(running: Boolean, targetLabel: String) {
            _isRunning.value = running
            _captureTargetLabel.value = targetLabel
        }

        fun clearLogs() {
            synchronized(logLock) {
                logBuffer.clear()
                _logs.value = emptyList()
            }
        }
    }
}
