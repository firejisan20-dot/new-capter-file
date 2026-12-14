package com.firejisan.capture

import android.app.ActivityManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.telephony.TelephonyManager
import java.io.File
import java.util.Locale
import java.util.zip.ZipFile
import javax.microedition.khronos.egl.EGL10
import javax.microedition.khronos.egl.EGLConfig
import javax.microedition.khronos.egl.EGLContext

/**
 * Collects genuine on-device hardware, OS, display, storage, network, and installed
 * Free Fire APK metadata (client_version, client_version_code, library_path, Unity engine)
 * using standard non-root Android APIs.
 */
object DeviceTelemetryCollector {

    data class DeviceFingerprint(
        val targetPackage: String = "",
        val appLabel: String = "Free Fire",
        val clientVersion: String = "—",
        val clientVersionCode: String = "—",
        val unityVersion: String = "—",
        val obBuild: String = "—",
        val libraryPath: String = "—",
        val deviceName: String = "—",
        val manufacturer: String = "",
        val model: String = "",
        val systemSoftware: String = "—",
        val systemHardware: String = "—",
        val processorDetails: String = "—",
        val cpuType: String = "—",
        val cpuArchitecture: String = "64",
        val screenWidth: Int = 0,
        val screenHeight: Int = 0,
        val screenDpi: Int = 0,
        val totalMemoryMb: Long = 0L,
        val availableMemoryMb: Long = 0L,
        val internalStorageTotalBytes: Long = 0L,
        val internalStorageAvailableBytes: Long = 0L,
        val externalStorageTotalBytes: Long = 0L,
        val externalStorageAvailableBytes: Long = 0L,
        val gpuRenderer: String = "Unknown",
        val gpuVersion: String = "Unknown",
        val language: String = "en",
        val telecomOperator: String = "Unknown",
        val networkType: String = "UNKNOWN",
        val isVpn: Boolean = false
    ) {
        fun toFingerprintJson(chapter: MajorLoginChapter? = null): String {
            val uid = chapter?.accountUid?.takeIf { it != "—" } ?: ""
            val accName = chapter?.accountName?.takeIf { it != "—" } ?: ""
            val region = chapter?.region?.takeIf { it != "—" } ?: ""
            val releaseVer = chapter?.releaseVersion?.takeIf { it != "—" } ?: obBuild

            return buildString {
                appendLine("{")
                appendLine("  \"target_package\": \"${esc(targetPackage)}\",")
                appendLine("  \"app_label\": \"${esc(appLabel)}\",")
                appendLine("  \"client_version\": \"${esc(clientVersion)}\",")
                appendLine("  \"client_version_code\": \"${esc(clientVersionCode)}\",")
                appendLine("  \"unity_version\": \"${esc(unityVersion)}\",")
                appendLine("  \"ob_build\": \"${esc(releaseVer)}\",")
                appendLine("  \"library_path\": \"${esc(libraryPath)}\",")
                appendLine("  \"device_type\": \"${esc(deviceName)}\",")
                appendLine("  \"system_software\": \"${esc(systemSoftware)}\",")
                appendLine("  \"system_hardware\": \"${esc(systemHardware)}\",")
                appendLine("  \"processor_details\": \"${esc(processorDetails)}\",")
                appendLine("  \"cpu_type\": \"${esc(cpuType)}\",")
                appendLine("  \"cpu_architecture\": \"${esc(cpuArchitecture)}\",")
                appendLine("  \"screen_width\": $screenWidth,")
                appendLine("  \"screen_height\": $screenHeight,")
                appendLine("  \"screen_dpi\": \"$screenDpi\",")
                appendLine("  \"memory_mb\": $totalMemoryMb,")
                appendLine("  \"memory_available_mb\": $availableMemoryMb,")
                appendLine("  \"internal_storage_total\": $internalStorageTotalBytes,")
                appendLine("  \"internal_storage_available\": $internalStorageAvailableBytes,")
                appendLine("  \"external_storage_total\": $externalStorageTotalBytes,")
                appendLine("  \"external_storage_available\": $externalStorageAvailableBytes,")
                appendLine("  \"gpu_renderer\": \"${esc(gpuRenderer)}\",")
                appendLine("  \"gpu_version\": \"${esc(gpuVersion)}\",")
                appendLine("  \"language\": \"${esc(language)}\",")
                appendLine("  \"telecom_operator\": \"${esc(telecomOperator)}\",")
                appendLine("  \"network_type\": \"${esc(networkType)}\",")
                appendLine("  \"is_vpn\": ${if (isVpn) 1 else 0},")
                appendLine("  \"observed_region\": \"${esc(region)}\",")
                appendLine("  \"observed_account_uid\": \"${esc(uid)}\",")
                appendLine("  \"observed_account_name\": \"${esc(accName)}\"")
                append("}")
            }
        }

        fun toVersionPinText(chapter: MajorLoginChapter): String {
            val relVer = chapter.releaseVersion.takeIf { it != "—" }
                ?: obBuild.takeIf { it != "—" }
                ?: clientVersion
            val cliVer = chapter.gameVersion.takeIf { it != "—" && !it.startsWith("OB") }
                ?: clientVersion
            val uniVer = chapter.unityVersion.takeIf { it != "—" } ?: unityVersion
            val reg = chapter.region.takeIf { it != "—" } ?: "AUTO"

            return buildString {
                appendLine("ReleaseVersion=$relVer")
                appendLine("client_version=$cliVer")
                appendLine("client_version_code=$clientVersionCode")
                appendLine("unity_version=$uniVer")
                appendLine("ob_build=${obBuild.takeIf { it != "—" } ?: relVer}")
                appendLine("device_model=$deviceName")
                appendLine("region=$reg")
                appendLine("account_uid=${chapter.accountUid}")
                appendLine("account_name=${chapter.accountName}")
            }.trimEnd()
        }

        /**
         * Generates a structured MajorLogin Protobuf field-numbered JSON matching fields 3..100+
         * backed by genuine on-device APK/hardware telemetry plus any live decoded packet claims.
         */
        fun toMajorLoginSchemaJson(chapter: MajorLoginChapter): String {
            val effClientVer = chapter.gameVersion.takeIf { it != "—" && !it.startsWith("OB") }
                ?: clientVersion
            val effRelVer = chapter.releaseVersion.takeIf { it != "—" } ?: obBuild
            val effUnity = chapter.unityVersion.takeIf { it != "—" } ?: unityVersion
            val effHost = chapter.majorLoginHost.takeIf { it != "—" } ?: ""
            val effRegion = chapter.region.takeIf { it != "—" } ?: ""
            val effUid = chapter.accountUid.takeIf { it != "—" } ?: ""
            val effName = chapter.accountName.takeIf { it != "—" } ?: ""
            val effJwt = chapter.jwtToken.takeIf { it != "—" } ?: ""
            val eventTime = System.currentTimeMillis() / 1000L

            return buildString {
                appendLine("{")
                appendLine("  \"capture_meta\": {")
                appendLine("    \"major_login_host\": \"${esc(effHost)}\",")
                appendLine("    \"login_method\": \"${esc(chapter.loginMethod)}\",")
                appendLine("    \"release_version\": \"${esc(effRelVer)}\",")
                appendLine("    \"unity_version\": \"${esc(effUnity)}\",")
                appendLine("    \"region\": \"${esc(effRegion)}\",")
                appendLine("    \"account_uid\": \"${esc(effUid)}\",")
                appendLine("    \"account_name\": \"${esc(effName)}\",")
                appendLine("    \"online_gateway\": \"${esc(chapter.onlineGatewayAddr)}\",")
                appendLine("    \"chat_gateway\": \"${esc(chapter.chatGatewayAddr)}\",")
                appendLine("    \"jwt_token\": \"${esc(effJwt)}\",")
                appendLine("    \"updated\": \"${esc(chapter.lastUpdatedTime)}\"")
                appendLine("  },")
                appendLine("  \"protobuf_fields\": {")
                appendLine("    \"3_event_time\": $eventTime,")
                appendLine("    \"4_game_name\": \"free fire\",")
                appendLine("    \"5_platform_id\": 1,")
                appendLine("    \"7_client_version\": \"${esc(effClientVer)}\",")
                appendLine("    \"8_system_software\": \"${esc(systemSoftware)}\",")
                appendLine("    \"9_system_hardware\": \"${esc(systemHardware)}\",")
                appendLine("    \"10_telecom_operator\": \"${esc(telecomOperator)}\",")
                appendLine("    \"11_network_type\": \"${esc(networkType)}\",")
                appendLine("    \"12_screen_width\": $screenWidth,")
                appendLine("    \"13_screen_height\": $screenHeight,")
                appendLine("    \"14_screen_dpi\": \"$screenDpi\",")
                appendLine("    \"15_processor_details\": \"${esc(processorDetails)}\",")
                appendLine("    \"16_memory\": $totalMemoryMb,")
                appendLine("    \"17_gpu_renderer\": \"${esc(gpuRenderer)}\",")
                appendLine("    \"18_gpu_version\": \"${esc(gpuVersion)}\",")
                appendLine("    \"19_unique_device_id\": \"DEVICE_LOCAL_PRIVATE\",")
                appendLine("    \"20_client_ip\": \"\",")
                appendLine("    \"21_language\": \"${esc(language)}\",")
                appendLine("    \"22_open_id\": \"${esc(effUid)}\",")
                appendLine("    \"23_open_id_type\": \"${esc(chapter.loginMethod)}\",")
                appendLine("    \"24_device_type\": \"${esc(deviceName)}\",")
                appendLine("    \"25_memory_available\": $availableMemoryMb,")
                appendLine("    \"29_access_token\": \"\",")
                appendLine("    \"30_platform_sdk_id\": 1,")
                appendLine("    \"41_network_operator_a\": \"${esc(telecomOperator)}\",")
                appendLine("    \"42_network_type_a\": \"${esc(networkType)}\",")
                appendLine("    \"57_client_using_version\": \"${esc(effClientVer)}\",")
                appendLine("    \"60_unknown60\": 1,")
                appendLine("    \"61_external_storage_total\": $externalStorageTotalBytes,")
                appendLine("    \"62_external_storage_available\": $externalStorageAvailableBytes,")
                appendLine("    \"63_internal_storage_total\": $internalStorageTotalBytes,")
                appendLine("    \"64_internal_storage_available\": $internalStorageAvailableBytes,")
                appendLine("    \"65_unknown65\": 0,")
                appendLine("    \"66_unknown66\": 0,")
                appendLine("    \"67_internal_storage_total2\": $internalStorageTotalBytes,")
                appendLine("    \"73_login_by\": 1,")
                appendLine("    \"74_library_path\": \"${esc(libraryPath)}\",")
                appendLine("    \"76_reg_avatar\": 1,")
                appendLine("    \"77_library_token\": \"\",")
                appendLine("    \"78_channel_type\": 3,")
                appendLine("    \"79_cpu_type\": \"${esc(cpuType)}\",")
                appendLine("    \"81_cpu_architecture\": \"${esc(cpuArchitecture)}\",")
                appendLine("    \"83_client_version_code\": \"${esc(clientVersionCode)}\",")
                appendLine("    \"86_graphics_api\": \"OpenGL ES\",")
                appendLine("    \"87_supported_astc_bitset\": 1,")
                appendLine("    \"88_login_open_id_type\": 4,")
                appendLine("    \"89_analytics_detail\": \"\",")
                appendLine("    \"90_loading_time\": 0,")
                appendLine("    \"91_release_channel\": \"${esc(effRelVer)}\",")
                appendLine("    \"92_extra_flag\": 0,")
                appendLine("    \"95_is_vpn\": ${if (isVpn) 1 else 0},")
                appendLine("    \"100_unity_version\": \"${esc(effUnity)}\"")
                appendLine("  },")
                val decodedBlock = chapter.decodedProtoJson.trim().takeIf { it.startsWith("{") } ?: "{}"
                appendLine("  \"decoded_packet_protobuf\": $decodedBlock")
                append("}")
            }
        }
    }

    fun collect(context: Context, preferredPackage: String? = null): DeviceFingerprint {
        val appCtx = context.applicationContext
        val pm = appCtx.packageManager

        val resolvedPkg = resolveTargetPackage(pm, preferredPackage)
        val pkgInfo = resolvedPkg?.let { getPackageInfoCompat(pm, it) }
        val appInfo = pkgInfo?.applicationInfo

        val label = if (appInfo != null) {
            runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault("Free Fire")
        } else {
            "Free Fire"
        }

        val clientVer = pkgInfo?.versionName?.takeIf { it.isNotBlank() } ?: "—"
        val versionCode = if (pkgInfo != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.longVersionCode.toString()
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.versionCode.toString()
            }
        } else {
            "—"
        }

        val libPath = appInfo?.nativeLibraryDir?.takeIf { it.isNotBlank() } ?: "—"
        val apkSource = appInfo?.sourceDir
        val unityVer = if (!apkSource.isNullOrBlank()) {
            extractUnityVersionFromApk(apkSource)
        } else {
            "—"
        }

        val obGuess = inferObBuild(clientVer, apkSource)

        val rawManufacturer = (Build.MANUFACTURER ?: "").trim()
        val rawModel = (Build.MODEL ?: "").trim()
        val deviceName = when {
            rawModel.isBlank() && rawManufacturer.isBlank() -> "Android Device"
            rawManufacturer.isBlank() -> rawModel
            rawModel.startsWith(rawManufacturer, ignoreCase = true) -> rawModel
            else -> "$rawManufacturer $rawModel"
        }

        val sysSoftware = "Android OS ${Build.VERSION.RELEASE ?: "?"} / API-${Build.VERSION.SDK_INT} (${Build.ID ?: "Build"})"
        val sysHardware = Build.HARDWARE?.takeIf { it.isNotBlank() } ?: "Unknown"
        val abis = Build.SUPPORTED_ABIS?.joinToString(",").orEmpty().ifBlank { "arm64-v8a" }
        val cores = Runtime.getRuntime().availableProcessors()
        val cpuHardwareLine = readCpuHardwareLine()
        val procDetails = buildString {
            append(cpuHardwareLine.ifBlank { Build.BOARD ?: sysHardware })
            append(" | ")
            append("$cores cores")
            append(" | ")
            append(abis)
        }
        val cpuArch = if (Build.SUPPORTED_64_BIT_ABIS?.isNotEmpty() == true) "64" else "32"
        val cpuType = Build.SUPPORTED_ABIS?.firstOrNull() ?: "arm64-v8a"

        val dm = appCtx.resources.displayMetrics
        val width = dm?.widthPixels ?: 0
        val height = dm?.heightPixels ?: 0
        val dpi = dm?.densityDpi ?: 0

        val memInfo = ActivityManager.MemoryInfo()
        runCatching {
            val am = appCtx.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            am?.getMemoryInfo(memInfo)
        }
        val totalMemMb = memInfo.totalMem / (1024L * 1024L)
        val availMemMb = memInfo.availMem / (1024L * 1024L)

        val (intTotal, intAvail) = queryStorageBytes(Environment.getDataDirectory())
        val extDir = appCtx.getExternalFilesDir(null) ?: Environment.getDataDirectory()
        val (extTotal, extAvail) = queryStorageBytes(extDir)

        val (gpuRen, gpuVer) = queryGlRendererSafe()
        val lang = Locale.getDefault().language.ifBlank { "en" }

        val operator = runCatching {
            val tm = appCtx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            tm?.networkOperatorName?.takeIf { it.isNotBlank() } ?: "Unknown"
        }.getOrDefault("Unknown")

        val (netType, vpnActive) = queryNetworkInfo(appCtx)

        return DeviceFingerprint(
            targetPackage = resolvedPkg.orEmpty(),
            appLabel = label,
            clientVersion = clientVer,
            clientVersionCode = versionCode,
            unityVersion = unityVer,
            obBuild = obGuess,
            libraryPath = libPath,
            deviceName = deviceName,
            manufacturer = rawManufacturer,
            model = rawModel,
            systemSoftware = sysSoftware,
            systemHardware = sysHardware,
            processorDetails = procDetails,
            cpuType = cpuType,
            cpuArchitecture = cpuArch,
            screenWidth = width,
            screenHeight = height,
            screenDpi = dpi,
            totalMemoryMb = totalMemMb,
            availableMemoryMb = availMemMb,
            internalStorageTotalBytes = intTotal,
            internalStorageAvailableBytes = intAvail,
            externalStorageTotalBytes = extTotal,
            externalStorageAvailableBytes = extAvail,
            gpuRenderer = gpuRen,
            gpuVersion = gpuVer,
            language = lang,
            telecomOperator = operator,
            networkType = netType,
            isVpn = vpnActive
        )
    }

    private fun resolveTargetPackage(pm: PackageManager, preferred: String?): String? {
        if (!preferred.isNullOrBlank() && getPackageInfoCompat(pm, preferred) != null) {
            return preferred
        }
        return CaptureVpnService.FREE_FIRE_PACKAGES.firstOrNull { pkg ->
            getPackageInfoCompat(pm, pkg) != null
        }
    }

    private fun getPackageInfoCompat(pm: PackageManager, pkg: String): PackageInfo? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_META_DATA.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_META_DATA)
            }
        }.getOrNull()
    }

    /**
     * Reads the exact Unity Engine version string (e.g. 2022.3.21f1) directly from the
     * installed Free Fire APK's Unity asset header (`globalgamemanagers` / `data.unity3d`).
     * Uses standard read-only ZipFile APK access; requires zero root and zero process hooking.
     */
    internal fun extractUnityVersionFromApk(apkPath: String): String {
        val file = File(apkPath)
        if (!file.exists() || !file.canRead()) return "—"
        val versionRegex = Regex("""\b(20\d{2}\.\d+\.\d+[fp]\d+)\b""")

        return runCatching {
            ZipFile(file).use { zip ->
                val candidateEntries = listOf(
                    "assets/bin/Data/globalgamemanagers",
                    "assets/bin/Data/data.unity3d",
                    "assets/bin/Data/mainData",
                    "assets/bin/Data/unity default resources"
                )
                for (entryName in candidateEntries) {
                    val entry = zip.getEntry(entryName) ?: continue
                    val head = zip.getInputStream(entry).use { input ->
                        val buf = ByteArray(512)
                        val n = input.read(buf)
                        if (n > 0) String(buf, 0, n, Charsets.US_ASCII) else ""
                    }
                    val match = versionRegex.find(head)?.groupValues?.getOrNull(1)
                    if (!match.isNullOrBlank()) {
                        return@use match
                    }
                }
                "—"
            }
        }.getOrDefault("—")
    }

    private fun inferObBuild(clientVersion: String, apkPath: String?): String {
        val obInVer = Regex("""\bOB\d{2,3}\b""", RegexOption.IGNORE_CASE).find(clientVersion)?.value
        if (!obInVer.isNullOrBlank()) return obInVer.uppercase(Locale.US)
        if (!apkPath.isNullOrBlank()) {
            val file = File(apkPath)
            if (file.exists() && file.canRead()) {
                val found = runCatching {
                    ZipFile(file).use { zip ->
                        val entry = zip.getEntry("assets/version.txt")
                            ?: zip.getEntry("assets/ReleaseVersion.txt")
                        if (entry != null) {
                            val txt = zip.getInputStream(entry).bufferedReader().use { it.readText() }
                            Regex("""\bOB\d{2,3}\b""", RegexOption.IGNORE_CASE).find(txt)?.value?.uppercase(Locale.US)
                        } else {
                            null
                        }
                    }
                }.getOrNull()
                if (!found.isNullOrBlank()) return found
            }
        }
        return if (clientVersion != "—") clientVersion else "—"
    }

    private fun readCpuHardwareLine(): String {
        return runCatching {
            File("/proc/cpuinfo").useLines { lines ->
                lines.firstOrNull {
                    it.startsWith("Hardware", ignoreCase = true) ||
                        it.startsWith("model name", ignoreCase = true)
                }?.substringAfter(':')?.trim().orEmpty()
            }
        }.getOrDefault("")
    }

    private fun queryStorageBytes(dir: File): Pair<Long, Long> {
        return runCatching {
            val sf = StatFs(dir.absolutePath)
            sf.totalBytes to sf.availableBytes
        }.getOrDefault(0L to 0L)
    }

    private fun queryNetworkInfo(context: Context): Pair<String, Boolean> {
        return runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return "UNKNOWN" to CaptureVpnService.isRunning.value
            val net = cm.activeNetwork
            val caps = cm.getNetworkCapabilities(net)
            val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true ||
                CaptureVpnService.isRunning.value
            val type = when {
                caps == null -> "UNKNOWN"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
                else -> "OTHER"
            }
            type to vpn
        }.getOrDefault("UNKNOWN" to CaptureVpnService.isRunning.value)
    }

    private fun queryGlRendererSafe(): Pair<String, String> {
        return runCatching {
            val egl = EGLContext.getEGL() as? EGL10 ?: return "Unknown" to "Unknown"
            val display = egl.eglGetDisplay(EGL10.EGL_DEFAULT_DISPLAY)
            if (display === EGL10.EGL_NO_DISPLAY) return "Unknown" to "Unknown"
            val version = IntArray(2)
            if (!egl.eglInitialize(display, version)) return "Unknown" to "Unknown"

            val configSpec = intArrayOf(
                EGL10.EGL_RENDERABLE_TYPE, 4,
                EGL10.EGL_SURFACE_TYPE, EGL10.EGL_PBUFFER_BIT,
                EGL10.EGL_RED_SIZE, 8,
                EGL10.EGL_GREEN_SIZE, 8,
                EGL10.EGL_BLUE_SIZE, 8,
                EGL10.EGL_NONE
            )
            val configs = arrayOfNulls<EGLConfig>(1)
            val numConfigs = IntArray(1)
            if (!egl.eglChooseConfig(display, configSpec, configs, 1, numConfigs) || numConfigs[0] <= 0) {
                egl.eglTerminate(display)
                return "Unknown" to "Unknown"
            }
            val cfg = configs[0] ?: run {
                egl.eglTerminate(display)
                return "Unknown" to "Unknown"
            }
            val ctxAttrs = intArrayOf(0x3098, 2, EGL10.EGL_NONE)
            val ctx = egl.eglCreateContext(display, cfg, EGL10.EGL_NO_CONTEXT, ctxAttrs)
            val surfAttrs = intArrayOf(EGL10.EGL_WIDTH, 1, EGL10.EGL_HEIGHT, 1, EGL10.EGL_NONE)
            val surf = egl.eglCreatePbufferSurface(display, cfg, surfAttrs)
            var ren = "Unknown"
            var ver = "Unknown"
            if (ctx != null && ctx !== EGL10.EGL_NO_CONTEXT && surf != null && surf !== EGL10.EGL_NO_SURFACE) {
                egl.eglMakeCurrent(display, surf, surf, ctx)
                ren = android.opengl.GLES20.glGetString(android.opengl.GLES20.GL_RENDERER) ?: "Unknown"
                ver = android.opengl.GLES20.glGetString(android.opengl.GLES20.GL_VERSION) ?: "Unknown"
                egl.eglMakeCurrent(display, EGL10.EGL_NO_SURFACE, EGL10.EGL_NO_SURFACE, EGL10.EGL_NO_CONTEXT)
            }
            if (surf != null && surf !== EGL10.EGL_NO_SURFACE) egl.eglDestroySurface(display, surf)
            if (ctx != null && ctx !== EGL10.EGL_NO_CONTEXT) egl.eglDestroyContext(display, ctx)
            egl.eglTerminate(display)
            ren to ver
        }.getOrDefault("Unknown" to "Unknown")
    }

    private fun esc(raw: String): String {
        return raw
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", " ")
            .replace("\r", " ")
    }
}
