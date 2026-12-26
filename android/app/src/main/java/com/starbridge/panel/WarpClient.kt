package com.starbridge.panel

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import android.util.Base64
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit
import kotlin.random.Random

object WarpClient {
    private const val DEFAULT_WARP_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    private const val MASQUE_EDGE_URI = "https://cloudflareaccess.com"
    private const val MASQUE_EDGE_PUBKEY_FALLBACK =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w=="

    private val P256_SEC1_HEAD = byteArrayOf(0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20)
    private val P256_SEC1_MID = byteArrayOf(
        0xa0.toByte(), 0x0a, 0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(),
        0x3d, 0x03, 0x01, 0x07, 0xa1.toByte(), 0x44, 0x03, 0x42, 0x00
    )

    private val WARP_PREFIXES = listOf(
        "162.159.192", "162.159.193", "162.159.195",
        "188.114.96", "188.114.97", "188.114.98", "188.114.99",
        "8.6.112", "8.34.70", "8.34.146", "8.35.211",
        "8.39.125", "8.39.204", "8.39.214", "8.47.69"
    )
    private val WARP_PORTS = listOf(2408, 500, 1701, 4500, 894, 908, 942, 1018)

    private val MASQUE_H2_PREFIXES = listOf("162.159.198", "162.159.199")
    private val MASQUE_H2_PORTS = listOf(443, 4443, 8443, 8095, 500, 1701, 4500)
    private val MASQUE_H3_HOSTS = listOf("162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2")
    private val MASQUE_H3_PORTS = listOf(443, 4443, 8443, 8095)

    private val MASQUE_SNI_POOL = listOf(
        "www.temu.com", "us.temu.com", "eu.temu.com",
        "www.cloudflare.com", "www.shopify.com", "www.canva.com",
        "www.paypal.com", "www.digitalocean.com", "www.shein.com"
    )

    private val AWG_I1_PROFILES = listOf(
        "www.cloudflare.com" to listOf("104.16.123.96", "104.16.124.96"),
        "www.ifanr.com" to listOf("172.66.132.166", "172.66.140.72"),
        "www.made-in-china.com" to listOf("104.18.15.186", "104.18.14.186"),
        "www.shopify.com" to listOf("104.18.42.163", "172.64.145.93"),
        "www.canva.com" to listOf("104.16.102.112", "104.16.103.112"),
        "www.udemy.com" to listOf("104.16.142.237", "104.16.143.237"),
        "www.paypal.com" to listOf("104.18.6.168", "104.18.7.168"),
        "www.digitalocean.com" to listOf("104.19.174.68", "104.19.173.68"),
        "www.namecheap.com" to listOf("104.19.251.10", "104.19.250.10"),
        "www.gitlab.com" to listOf("172.65.251.78"),
        "www.shein.com" to listOf("104.18.0.237", "104.18.1.237")
    )
    private val AWG_I1_TTL = listOf(60, 120, 300, 600, 900, 1800, 3600)

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(12, TimeUnit.SECONDS)
        .callTimeout(15, TimeUnit.SECONDS)
        .build()

    private fun bigIntTo32(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        val out = ByteArray(32)
        if (raw.size >= 32) {
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        }
        return out
    }

    fun generateMasqueKeypair(): Pair<String, String> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val spki = kp.public.encoded
        val point65 = spki.copyOfRange(spki.size - 65, spki.size)
        val seed32 = bigIntTo32((kp.private as ECPrivateKey).s)
        val sec1 = P256_SEC1_HEAD + seed32 + P256_SEC1_MID + point65
        return Base64.encodeToString(sec1, Base64.NO_WRAP) to Base64.encodeToString(spki, Base64.NO_WRAP)
    }

    private fun parseWgReserved(clientId: String?): JSONArray {
        val fallback = JSONArray(listOf(0, 0, 0))
        val s = clientId?.trim().orEmpty()
        if (s.isEmpty()) return fallback
        return try {
            val bytes = Base64.decode(s, Base64.DEFAULT)
            if (bytes.size == 3) {
                JSONArray(listOf(bytes[0].toInt() and 0xFF, bytes[1].toInt() and 0xFF, bytes[2].toInt() and 0xFF))
            } else {
                fallback
            }
        } catch (_: Exception) {
            fallback
        }
    }

    private fun pemToB64Der(pem: String?): String {
        val s = pem.orEmpty()
        if (!s.contains("-----")) return s.replace(Regex("\\s+"), "")
        return s.lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("-----") }
            .joinToString("")
    }

    fun deriveAwgObfs(privateKey: String, host: String, port: Int): Map<String, Any> {
        val digest = MessageDigest.getInstance("MD5")
            .digest("$privateKey|$host|$port|awg-obfs".toByteArray(Charsets.UTF_8))
        val seed = digest.joinToString("") { "%02x".format(it) }
        fun pick(start: Int, span: Int): Int = seed.substring(start, start + 4).toInt(16) % span

        val jc = 4 + pick(0, 3)
        val jmin = 10 + pick(4, 41)
        val jmax = jmin + 20 + pick(8, (81 - jmin).coerceAtLeast(1))

        val (domain, ips) = AWG_I1_PROFILES[pick(12, AWG_I1_PROFILES.size)]
        val ipParts = ips[pick(16, ips.size)].split(".").map { it.toInt() }
        val ttl = AWG_I1_TTL[pick(20, AWG_I1_TTL.size)]

        val pkt = ArrayList<Byte>(48)
        pkt.addAll(listOf(0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split(".")) {
            val enc = label.toByteArray(Charsets.US_ASCII)
            pkt.add(enc.size.toByte())
            enc.forEach { pkt.add(it) }
        }
        pkt.addAll(listOf(0x00, 0x00, 0x01, 0x00, 0x01))
        pkt.addAll(listOf(0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01))
        pkt.add(((ttl ushr 24) and 0xFF).toByte())
        pkt.add(((ttl ushr 16) and 0xFF).toByte())
        pkt.add(((ttl ushr 8) and 0xFF).toByte())
        pkt.add((ttl and 0xFF).toByte())
        pkt.addAll(listOf(0x00, 0x04, ipParts[0].toByte(), ipParts[1].toByte(), ipParts[2].toByte(), ipParts[3].toByte()))

        val hex = pkt.joinToString("") { "%02x".format(it) }
        return mapOf(
            "jc" to jc,
            "jmin" to jmin,
            "jmax" to jmax,
            "s1" to 0,
            "s2" to 0,
            "h1" to 1,
            "h2" to 2,
            "h3" to 3,
            "h4" to 4,
            "i1" to "<r 2><b 0x$hex>"
        )
    }

    private fun regPayload(pubKey: String): JSONObject {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val serial = ByteArray(8).also { Random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        return JSONObject()
            .put("key", pubKey)
            .put("install_id", "")
            .put("fcm_token", "")
            .put("tos", fmt.format(Date()))
            .put("model", "Android")
            .put("serial_number", serial)
            .put("key_type", "curve25519")
            .put("tunnel_type", "wireguard")
            .put("locale", "en_US")
            .put("warp_enabled", true)
    }

    fun registerMasqueAccount(proxyPort: Int? = null): JSONObject {
        val http = if (proxyPort != null && proxyPort > 0) {
            client.newBuilder()
                .proxy(java.net.Proxy(java.net.Proxy.Type.HTTP, java.net.InetSocketAddress("127.0.0.1", proxyPort)))
                .build()
        } else {
            client
        }
        val (_, throwawayPub) = CryptoX25519.generateWgKeypair()
        val (sec1Priv, spkiPub) = generateMasqueKeypair()
        val bases = listOf(
            "https://api.cloudflareclient.com/v0a4005/reg",
            "https://edge-client-api.vercel.app/v0a4005/reg"
        )
        val jsonType = "application/json; charset=UTF-8".toMediaType()
        var lastErr: Exception? = null
        for (base in bases) {
            try {
                val req1 = Request.Builder()
                    .url(base)
                    .post(regPayload(throwawayPub).toString().toRequestBody(jsonType))
                    .header("CF-Client-Version", "a-6.11-2223")
                    .header("User-Agent", "okhttp/3.12.1")
                    .build()
                val reg1Text = http.newCall(req1).execute().use { resp ->
                    if (!resp.isSuccessful) error("HTTP ${resp.code}")
                    resp.body?.string() ?: error("Empty response")
                }
                val reg1 = JSONObject(reg1Text)
                val accId = reg1.getString("id")
                val token = reg1.getString("token")

                val patchBody = JSONObject()
                    .put("key", spkiPub)
                    .put("key_type", "secp256r1")
                    .put("tunnel_type", "masque")
                    .toString()
                    .toRequestBody(jsonType)
                val req2 = Request.Builder()
                    .url("$base/$accId")
                    .patch(patchBody)
                    .header("Authorization", "Bearer $token")
                    .header("CF-Client-Version", "a-6.11-2223")
                    .header("User-Agent", "okhttp/3.12.1")
                    .build()
                val reg2Text = http.newCall(req2).execute().use { resp ->
                    if (!resp.isSuccessful) error("HTTP ${resp.code}")
                    resp.body?.string() ?: error("Empty response")
                }
                val reg2 = JSONObject(reg2Text)
                val cfg = reg2.optJSONObject("config") ?: JSONObject()
                val peers = cfg.optJSONArray("peers")
                val peer = if (peers != null && peers.length() > 0) peers.getJSONObject(0) else JSONObject()
                val addrs = cfg.optJSONObject("interface")?.optJSONObject("addresses") ?: JSONObject()
                val edgePub = pemToB64Der(peer.optString("public_key", "")).ifBlank { MASQUE_EDGE_PUBKEY_FALLBACK }
                return JSONObject()
                    .put("id", reg2.optString("id", accId))
                    .put("private_key", sec1Priv)
                    .put("public_key", edgePub)
                    .put("ipv4", addrs.optString("v4", "172.16.0.2"))
                    .put("ipv6", addrs.optString("v6", ""))
            } catch (e: Exception) {
                lastErr = e
            }
        }
        throw RuntimeException("MASQUE 账号注册失败: ${lastErr?.message}")
    }

    fun ensureMasqueOnAccount(acct: JSONObject, proxyPort: Int? = null): Boolean {
        val m = acct.optJSONObject("masque")
        if (m != null && m.optString("private_key").isNotBlank()) return false
        return runCatching {
            val masque = registerMasqueAccount(proxyPort)
            acct.put("masque", masque)
            true
        }.getOrDefault(false)
    }

    fun registerAccount(proxyPort: Int? = null): JSONObject {
        val http = if (proxyPort != null && proxyPort > 0) {
            client.newBuilder()
                .proxy(java.net.Proxy(java.net.Proxy.Type.HTTP, java.net.InetSocketAddress("127.0.0.1", proxyPort)))
                .build()
        } else {
            client
        }
        val (priv, pub) = CryptoX25519.generateWgKeypair()
        val bases = listOf(
            "https://api.cloudflareclient.com/v0a4005/reg",
            "https://edge-client-api.vercel.app/v0a4005/reg"
        )
        val jsonType = "application/json; charset=UTF-8".toMediaType()
        var lastErr: Exception? = null
        for (base in bases) {
            try {
                val req = Request.Builder()
                    .url(base)
                    .post(regPayload(pub).toString().toRequestBody(jsonType))
                    .header("CF-Client-Version", "a-6.11-2223")
                    .header("User-Agent", "okhttp/3.12.1")
                    .build()
                val regText = http.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) error("HTTP ${resp.code}")
                    resp.body?.string() ?: error("Empty response")
                }
                val reg = JSONObject(regText)
                val accId = reg.getString("id")
                val token = reg.getString("token")

                if (!reg.optBoolean("warp_enabled", false)) {
                    val patchBody = JSONObject().put("warp_enabled", true).toString().toRequestBody(jsonType)
                    val patchReq = Request.Builder()
                        .url("$base/$accId")
                        .patch(patchBody)
                        .header("Authorization", "Bearer $token")
                        .header("CF-Client-Version", "a-6.11-2223")
                        .header("User-Agent", "okhttp/3.12.1")
                        .build()
                    runCatching { http.newCall(patchReq).execute().close() }
                }

                val cfg = reg.optJSONObject("config") ?: JSONObject()
                val peers = cfg.optJSONArray("peers")
                val peerPub = if (peers != null && peers.length() > 0) {
                    peers.getJSONObject(0).optString("public_key", DEFAULT_WARP_PUBKEY)
                } else DEFAULT_WARP_PUBKEY
                val addrs = cfg.optJSONObject("interface")?.optJSONObject("addresses") ?: JSONObject()
                val acct = JSONObject()
                    .put("id", accId)
                    .put("token", token)
                    .put("private_key", priv)
                    .put("peer_public_key", peerPub)
                    .put("reserved", parseWgReserved(cfg.optString("client_id", "")))
                    .put("ipv4", addrs.optString("v4", "172.16.0.2"))
                    .put("ipv6", addrs.optString("v6", ""))
                runCatching {
                    acct.put("masque", registerMasqueAccount(proxyPort))
                }
                return acct
            } catch (e: Exception) {
                lastErr = e
            }
        }
        throw RuntimeException("WARP 账号注册失败: ${lastErr?.message}")
    }

    fun sampleEndpoints(count: Int = 14): List<JSONObject> {
        val out = ArrayList<JSONObject>()
        val seen = HashSet<String>()
        val h2Target = if (count >= 10) 4 else 1
        val h3Target = if (count >= 10) 2 else 1
        val wgTarget = (count - h2Target - h3Target).coerceAtLeast(1)

        var guard = 0
        while (out.size < wgTarget && guard < wgTarget * 20) {
            guard++
            val prefix = WARP_PREFIXES[Random.nextInt(WARP_PREFIXES.size)]
            val host = "$prefix.${Random.nextInt(1, 255)}"
            val port = WARP_PORTS[Random.nextInt(WARP_PORTS.size)]
            val key = "wg:$host:$port"
            if (seen.add(key)) {
                out.add(
                    JSONObject()
                        .put("ip", host)
                        .put("port", port)
                        .put("mode", "wg")
                        .put("delay_ms", JSONObject.NULL)
                        .put("speed_mbps", JSONObject.NULL)
                )
            }
        }

        var h2Added = 0
        var h2Guard = 0
        while (h2Added < h2Target && h2Guard < h2Target * 20 && out.size < count) {
            h2Guard++
            val prefix = MASQUE_H2_PREFIXES[h2Guard % MASQUE_H2_PREFIXES.size]
            val host = "$prefix.${Random.nextInt(2, 255)}"
            val port = MASQUE_H2_PORTS[h2Guard % MASQUE_H2_PORTS.size]
            val key = "masque_h2:$host:$port"
            if (seen.add(key)) {
                out.add(
                    JSONObject()
                        .put("ip", host)
                        .put("port", port)
                        .put("mode", "masque_h2")
                        .put("delay_ms", JSONObject.NULL)
                        .put("speed_mbps", JSONObject.NULL)
                )
                h2Added++
            }
        }

        val h3Pairs = MASQUE_H3_PORTS.flatMap { p -> MASQUE_H3_HOSTS.map { h -> h to p } }.shuffled()
        var h3Added = 0
        for ((host, port) in h3Pairs) {
            if (h3Added >= h3Target || out.size >= count) break
            val key = "masque_h3:$host:$port"
            if (seen.add(key)) {
                out.add(
                    JSONObject()
                        .put("ip", host)
                        .put("port", port)
                        .put("mode", "masque_h3")
                        .put("delay_ms", JSONObject.NULL)
                        .put("speed_mbps", JSONObject.NULL)
                )
                h3Added++
            }
        }
        return out
    }

    fun assignEndpointNames(endpoints: List<JSONObject>, useAwg: Boolean) {
        var wgIdx = 0
        var h2Idx = 0
        var h3Idx = 0
        for (ep in endpoints) {
            val mode = ep.optString("mode", "wg").ifBlank { "wg" }
            val name = when (mode) {
                "masque_h2" -> {
                    h2Idx++
                    "WARP-H2-${h2Idx.toString().padStart(2, '0')}"
                }
                "masque_h3" -> {
                    h3Idx++
                    "WARP-H3-${h3Idx.toString().padStart(2, '0')}"
                }
                else -> {
                    wgIdx++
                    "WARP-${if (useAwg) "AWG" else "WG"}-${wgIdx.toString().padStart(2, '0')}"
                }
            }
            ep.put("mode", mode)
            ep.put("name", name)
        }
    }

    fun buildWarpProxies(
        account: JSONObject,
        endpoints: List<JSONObject>,
        useAwg: Boolean
    ): List<Map<String, Any?>> {
        return buildWarpProxiesIndexed(account, endpoints, useAwg).map { it.second }
    }

    fun buildWarpProxiesIndexed(
        account: JSONObject,
        endpoints: List<JSONObject>,
        useAwg: Boolean
    ): List<Pair<Int, Map<String, Any?>>> {
        val priv = account.optString("private_key")
        if (priv.isBlank()) return emptyList()
        val peerPub = account.optString("peer_public_key", DEFAULT_WARP_PUBKEY)
        val ipv4 = account.optString("ipv4", "172.16.0.2")
        val resArr = account.optJSONArray("reserved")
        val reserved = if (resArr != null && resArr.length() == 3) {
            listOf(resArr.optInt(0, 0), resArr.optInt(1, 0), resArr.optInt(2, 0))
        } else {
            listOf(0, 0, 0)
        }
        val masque = account.optJSONObject("masque")
        val masquePriv = masque?.optString("private_key").orEmpty()
        val hasMasque = masquePriv.isNotBlank()

        val list = ArrayList<Pair<Int, Map<String, Any?>>>()
        var wgCount = 0
        var h2Count = 0
        var h3Count = 0

        endpoints.forEachIndexed { origIdx, ep ->
            val mode = ep.optString("mode", "wg").ifBlank { "wg" }
            val host = ep.getString("ip")
            val port = ep.getInt("port")

            if (mode == "masque_h2" || mode == "masque_h3") {
                if (!hasMasque) return@forEachIndexed
                val isH2 = mode == "masque_h2"
                val nm = if (isH2) {
                    h2Count++
                    "WARP-H2-${h2Count.toString().padStart(2, '0')}"
                } else {
                    h3Count++
                    "WARP-H3-${h3Count.toString().padStart(2, '0')}"
                }
                val digest = MessageDigest.getInstance("MD5")
                    .digest("$masquePriv|$host|$port".toByteArray(Charsets.UTF_8))
                val sniSeed = digest.slice(0..2).fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                val mp = LinkedHashMap<String, Any?>()
                mp["name"] = nm
                mp["type"] = "masque"
                mp["server"] = host
                mp["port"] = port
                if (isH2) mp["network"] = "h2"
                mp["uri"] = MASQUE_EDGE_URI
                mp["sni"] = MASQUE_SNI_POOL[sniSeed % MASQUE_SNI_POOL.size]
                mp["private-key"] = masquePriv
                mp["public-key"] = masque?.optString("public_key").orEmpty().ifBlank { MASQUE_EDGE_PUBKEY_FALLBACK }
                val mv4 = masque?.optString("ipv4").orEmpty().ifBlank { "172.16.0.2" }.substringBefore("/")
                mp["ip"] = "$mv4/32"
                mp["congestion-controller"] = "bbr"
                mp["ip-stack"] = mapOf("mode" to "auto")
                mp["handshake-timeout"] = 5
                mp["mtu"] = 1280
                mp["udp"] = true
                mp["remote-dns-resolve"] = true
                mp["dns"] = listOf("1.1.1.1", "8.8.8.8")
                list.add(origIdx to mp)
                return@forEachIndexed
            }

            wgCount++
            val name = "WARP-${if (useAwg) "AWG" else "WG"}-${wgCount.toString().padStart(2, '0')}"
            val p = LinkedHashMap<String, Any?>()
            p["name"] = name
            p["type"] = "wireguard"
            p["private-key"] = priv
            p["ip"] = ipv4
            p["peers"] = listOf(
                mapOf(
                    "server" to host,
                    "port" to port,
                    "public-key" to peerPub,
                    "reserved" to reserved,
                    "allowed-ips" to listOf("0.0.0.0/0"),
                    "persistent-keepalive" to 25
                )
            )
            p["mtu"] = 1280
            p["udp"] = true
            p["remote-dns-resolve"] = true
            p["dns"] = listOf("1.1.1.1", "1.0.0.1", "8.8.8.8")
            if (useAwg) {
                p["amnezia-wg-option"] = deriveAwgObfs(priv, host, port)
            }
            list.add(origIdx to p)
        }
        return list
    }
}
