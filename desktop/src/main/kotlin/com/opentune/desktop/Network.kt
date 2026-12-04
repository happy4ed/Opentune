package com.opentune.desktop

import com.opentune.data.Http
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Credentials
import okhttp3.Request
import okhttp3.Response
import okhttp3.Route
import java.io.File
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.PasswordAuthentication
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * How the computer reaches the internet: on a company network, through a proxy that may ask for a
 * sign-in and may inspect HTTPS with the company's own certificate.
 *
 * Java ignores the system's proxy and trusts only the certificates bundled with its runtime, so on
 * such a network nothing loads. This reads the system's proxy and certificate store by itself and
 * lets the listener set both by hand (Settings › Network). Every client the app builds takes the
 * proxy, its sign-in and the trusted certificates through [Http.configure]; each request asks for
 * them again, so a change applies at once, with no restart.
 */
internal object Network {
    enum class Mode { AUTO, MANUAL, OFF }
    enum class Kind { HTTP, SOCKS }

    @Serializable
    data class Settings(
        val mode: Mode = Mode.AUTO,
        val kind: Kind = Kind.HTTP,
        val host: String = "",
        val port: Int = 8080,
        /** Hosts reached without the proxy, separated by `;`. `<local>` means names without a dot. */
        val bypass: String = DEFAULT_BYPASS,
        /** The proxy sign-in; its password is kept apart, readable by this user only. */
        val user: String = "",
        val systemCertificates: Boolean = true,
    )

    /** A certificate the listener added (Settings › Network), kept in ~/.opentune/certs. */
    class Trusted(val file: File, val cert: X509Certificate) {
        val subject = commonName(cert.subjectX500Principal.name)
        val issuer = commonName(cert.issuerX500Principal.name)
        val fingerprint = fingerprint(cert)
        val expired get() = cert.notAfter.before(Date())
    }

    /** What the system says, for the settings to show. */
    data class Detected(
        /** The proxy the system picks for YouTube Music, as host:port; null when it connects directly. */
        val proxy: String?,
        /** Where that came from: Windows' settings, an environment variable, … */
        val source: String?,
        /** Windows' automatic configuration script, when it has one. */
        val script: String?,
    )

    sealed interface Test {
        data object Idle : Test
        data object Running : Test
        data class Connected(val via: String?, val millis: Long) : Test
        /** The proxy asked for a sign-in: [schemes] as it offered them; [refused] when one was sent and turned down. */
        data class SignIn(val schemes: List<String>, val refused: Boolean) : Test {
            val basic get() = schemes.isEmpty() || schemes.any { it.equals("Basic", ignoreCase = true) }
        }
        /** HTTPS was checked by a certificate nothing trusted. [authority] is false for a site's own certificate. */
        data class Untrusted(val cert: X509Certificate, val authority: Boolean) : Test {
            val subject = commonName(cert.subjectX500Principal.name)
            val issuer = commonName(cert.issuerX500Principal.name)
            val fingerprint = fingerprint(cert)
        }
        data class Failed(val reason: String) : Test
    }

    const val DEFAULT_BYPASS = "localhost;127.*;<local>"
    private const val TEST_URL = "https://music.youtube.com/"

    private val _settings = MutableStateFlow(Settings())
    val settings: StateFlow<Settings> = _settings.asStateFlow()
    private val _trusted = MutableStateFlow<List<Trusted>>(emptyList())
    val trusted: StateFlow<List<Trusted>> = _trusted.asStateFlow()
    private val _test = MutableStateFlow<Test>(Test.Idle)
    val test: StateFlow<Test> = _test.asStateFlow()
    /** How many certificates the system store gave; null where the app can't read one. */
    private val _systemCount = MutableStateFlow<Int?>(null)
    val systemCount: StateFlow<Int?> = _systemCount.asStateFlow()

    val isWindows = System.getProperty("os.name").orEmpty().startsWith("Windows", ignoreCase = true)
    /** What the system store is called in the settings: "Windows", "this computer", or null. */
    val systemStoreName: String? = when {
        isWindows -> "Windows"
        System.getProperty("os.name").orEmpty().startsWith("Linux", ignoreCase = true) -> "this computer"
        else -> null
    }

    private lateinit var dir: File
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = true; encodeDefaults = true }
    private var system: ProxySelector? = null
    @Volatile private var password: String? = null
    @Volatile private var lastSchemes: List<String> = emptyList()
    @Volatile private var started = false
    private var context: SSLContext? = null
    private var runtimeRoots: List<X509Certificate> = emptyList()
    private var systemRoots: List<X509Certificate>? = null

    val hasPassword get() = !password.isNullOrEmpty()

    /** First thing in main, before anything connects. */
    fun start(dataDir: File) {
        dir = dataDir
        // The system's proxy, PAC script included where the runtime can read it. Also a JVM option
        // in the installers (build.gradle.kts), which covers anything loaded before main.
        if (System.getProperty("java.net.useSystemProxies") == null) System.setProperty("java.net.useSystemProxies", "true")
        system = ProxySelector.getDefault()
        _settings.value = runCatching { json.decodeFromString(Settings.serializer(), settingsFile.readText()) }.getOrDefault(Settings())
        password = runCatching { passwordFile.readText() }.getOrNull()?.takeIf { it.isNotEmpty() }
        runtimeRoots = runCatching { trustManager(null).acceptedIssuers.toList() }.getOrDefault(emptyList())
        _trusted.value = readTrusted()
        rebuildTrust()

        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(Trust), null) }
        this.context = context
        // Anything in the runtime that doesn't go through OkHttp gets the same proxy, sign-in and trust.
        ProxySelector.setDefault(Selector)
        java.net.Authenticator.setDefault(SocksSignIn)
        SSLContext.setDefault(context)
        HttpsURLConnection.setDefaultSSLSocketFactory(context.socketFactory)
        Http.configure = { builder ->
            builder.proxySelector(Selector).proxyAuthenticator(ProxySignIn).sslSocketFactory(context.socketFactory, Trust)
        }
        started = true
    }

    // ---- Changes from the settings ------------------------------------------------------------

    fun update(next: Settings) {
        val before = _settings.value
        _settings.value = next
        save(next)
        if (next.systemCertificates != before.systemCertificates) rebuildTrust()
        reconnect()
    }

    /** Sets the proxy sign-in; an empty [user] removes it. A null [newPassword] keeps the saved one. */
    fun setSignIn(user: String, newPassword: String?) {
        if (user.isBlank()) {
            password = null
            passwordFile.delete()
        } else if (newPassword != null) {
            password = newPassword
            writePrivate(passwordFile, newPassword)
        }
        update(_settings.value.copy(user = user.trim()))
    }

    /** The certificates in a file: PEM (one or several) or DER. */
    fun read(file: File): List<X509Certificate> =
        file.inputStream().buffered().use { CertificateFactory.getInstance("X.509").generateCertificates(it).filterIsInstance<X509Certificate>() }

    fun trust(certs: List<X509Certificate>) {
        val folder = File(dir, "certs").apply { mkdirs() }
        for (cert in certs) {
            val pem = "-----BEGIN CERTIFICATE-----\n" +
                Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded) +
                "\n-----END CERTIFICATE-----\n"
            File(folder, fingerprint(cert).replace(":", "").lowercase() + ".pem").writeText(pem)
        }
        _trusted.value = readTrusted()
        rebuildTrust()
        reconnect()
    }

    fun remove(entry: Trusted) {
        entry.file.delete()
        _trusted.value = readTrusted()
        rebuildTrust()
        reconnect()
    }

    // ---- What the system says -------------------------------------------------------------

    suspend fun detect(): Detected = withContext(Dispatchers.IO) {
        val uri = URI(TEST_URL)
        environment(uri)?.let { found ->
            return@withContext Detected(found.firstOrNull()?.let(::describe), "the ${environmentName()} environment variable", null)
        }
        val windows = if (isWindows) windowsSettings() else null
        val proxy = runCatching { system?.select(uri) }.getOrNull().orEmpty().firstOrNull { it.type() != Proxy.Type.DIRECT }
        Detected(
            proxy = proxy?.let(::describe),
            source = if (isWindows) "Windows settings" else "the system settings",
            script = windows?.get("AutoConfigURL"),
        )
    }

    /** Asks YouTube Music for its front page the way every request goes, and says what stood in the way. */
    suspend fun runTest() {
        _test.value = Test.Running
        _test.value = withContext(Dispatchers.IO) { attempt() }
    }

    private fun attempt(): Test {
        val via = Selector.select(URI(TEST_URL)).firstOrNull { it.type() != Proxy.Type.DIRECT }?.let(::describe)
        Trust.rejected = emptyList()
        lastSchemes = emptyList()
        // A fresh connection and TLS session, so the proxy and the certificates are tried again rather than an old one reused.
        reconnect()
        val client = Http.client.newBuilder().callTimeout(20, TimeUnit.SECONDS).followRedirects(false).build()
        val start = System.nanoTime()
        return try {
            client.newCall(Request.Builder().url(TEST_URL).head().build()).execute().use { response ->
                if (response.code == 407) Test.SignIn(lastSchemes, refused = hasPassword)
                else Test.Connected(via, (System.nanoTime() - start) / 1_000_000)
            }
        } catch (e: SSLException) {
            val chain = Trust.rejected
            if (chain.isEmpty()) Test.Failed("The secure connection failed: ${e.message ?: e.javaClass.simpleName}")
            else chain.last().let { Test.Untrusted(it, authority = it.basicConstraints >= 0) }
        } catch (e: IOException) {
            val message = e.message.orEmpty()
            when {
                lastSchemes.isNotEmpty() || (message.contains("proxy", ignoreCase = true) && message.contains("authenticat", ignoreCase = true)) ->
                    Test.SignIn(lastSchemes, refused = hasPassword)
                e is UnknownHostException -> Test.Failed(
                    if (via == null) "Couldn't find ${e.message ?: "the server"}. The network may only allow the internet through a proxy."
                    else "Couldn't find the proxy $via. Check its address.",
                )
                e is SocketTimeoutException || e is ConnectException || e is NoRouteToHostException -> Test.Failed(
                    if (via == null) "Couldn't connect. The network may only allow the internet through a proxy."
                    else "Couldn't connect through $via. Check the address and port.",
                )
                else -> Test.Failed(message.ifBlank { e.javaClass.simpleName })
            }
        }
    }

    // ---- The proxy ------------------------------------------------------------------------

    private object Selector : ProxySelector() {
        override fun select(uri: URI): List<Proxy> {
            val host = uri.host ?: return listOf(Proxy.NO_PROXY)
            // The app's own relay and music servers on this computer never go through a proxy.
            if (loopback(host)) return listOf(Proxy.NO_PROXY)
            val s = _settings.value
            return when (s.mode) {
                Mode.OFF -> listOf(Proxy.NO_PROXY)
                Mode.MANUAL ->
                    if (s.host.isBlank() || bypassed(host, s.bypass)) listOf(Proxy.NO_PROXY)
                    else listOf(Proxy(if (s.kind == Kind.SOCKS) Proxy.Type.SOCKS else Proxy.Type.HTTP, InetSocketAddress.createUnresolved(s.host.trim(), s.port)))
                Mode.AUTO -> environment(uri)
                    ?: runCatching { system?.select(uri) }.getOrNull()?.takeIf { it.isNotEmpty() }
                    ?: listOf(Proxy.NO_PROXY)
            }
        }

        override fun connectFailed(uri: URI?, sa: SocketAddress?, ioe: IOException?) {
            if (_settings.value.mode == Mode.AUTO && uri != null && sa != null && ioe != null) runCatching { system?.connectFailed(uri, sa, ioe) }
        }
    }

    /** The proxy's sign-in for HTTP and HTTPS. Basic only: OkHttp can't do Windows sign-in (NTLM, Kerberos). */
    private object ProxySignIn : okhttp3.Authenticator {
        override fun authenticate(route: Route?, response: Response): Request? {
            val schemes = response.challenges().map { it.scheme }.filterNot { it.equals("OkHttp-Preemptive", ignoreCase = true) }
            if (schemes.isNotEmpty()) lastSchemes = schemes
            // Sent once already and turned down: asking again would only loop.
            if (response.request.header("Proxy-Authorization") != null) return null
            val s = _settings.value
            val secret = password
            if (s.mode == Mode.OFF || s.user.isBlank() || secret.isNullOrEmpty()) return null
            if (schemes.none { it.equals("Basic", ignoreCase = true) }) return null
            return response.request.newBuilder().header("Proxy-Authorization", Credentials.basic(s.user, secret)).build()
        }
    }

    /** The same sign-in for a SOCKS proxy, which the runtime asks for through java.net.Authenticator. */
    private object SocksSignIn : java.net.Authenticator() {
        override fun getPasswordAuthentication(): PasswordAuthentication? {
            if (requestorType != RequestorType.PROXY && requestingProtocol?.startsWith("SOCKS", ignoreCase = true) != true) return null
            val s = _settings.value
            val secret = password ?: return null
            if (s.mode == Mode.OFF || s.user.isBlank()) return null
            return PasswordAuthentication(s.user, secret.toCharArray())
        }
    }

    private fun environmentName(): String? =
        listOf("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy").firstOrNull { !System.getenv(it).isNullOrBlank() }

    /** HTTPS_PROXY and its kin, as command-line tools use them, with NO_PROXY. */
    private fun environment(uri: URI): List<Proxy>? {
        val raw = environmentName()?.let(System::getenv) ?: return null
        val exceptions = (System.getenv("NO_PROXY") ?: System.getenv("no_proxy")).orEmpty().replace(',', ';')
        if (uri.host != null && bypassed(uri.host, exceptions)) return listOf(Proxy.NO_PROXY)
        val parsed = runCatching { URI(if ("://" in raw) raw.trim() else "http://${raw.trim()}") }.getOrNull() ?: return null
        val host = parsed.host ?: return null
        val socks = parsed.scheme?.startsWith("socks", ignoreCase = true) == true
        val port = if (parsed.port > 0) parsed.port else if (socks) 1080 else 8080
        return listOf(Proxy(if (socks) Proxy.Type.SOCKS else Proxy.Type.HTTP, InetSocketAddress.createUnresolved(host, port)))
    }

    private fun loopback(host: String) = host.equals("localhost", ignoreCase = true) || host.startsWith("127.") || host == "::1" || host == "[::1]"

    /** Whether [host] is in a `;`-separated list: `*` as a wildcard, `.example.com` for its subdomains, `<local>` for names without a dot. */
    fun bypassed(host: String, list: String): Boolean = list.split(';', ',', ' ', '\n').map(String::trim).filter(String::isNotEmpty).any { entry ->
        when {
            entry.equals("<local>", ignoreCase = true) -> '.' !in host
            entry.startsWith(".") -> host.endsWith(entry, ignoreCase = true) || host.equals(entry.drop(1), ignoreCase = true)
            '*' in entry -> Regex(entry.split('*').joinToString(".*") { Regex.escape(it) }, RegexOption.IGNORE_CASE).matches(host)
            else -> host.equals(entry, ignoreCase = true)
        }
    }

    private fun describe(proxy: Proxy): String = when (val a = proxy.address()) {
        is InetSocketAddress -> (if (proxy.type() == Proxy.Type.SOCKS) "SOCKS " else "") + "${a.hostString}:${a.port}"
        else -> proxy.toString()
    }

    /** Windows' proxy settings for this user, as Internet Options keeps them. */
    private fun windowsSettings(): Map<String, String> = runCatching {
        val process = ProcessBuilder("reg", "query", """HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings""")
            .redirectErrorStream(true).start()
        val out = process.inputStream.bufferedReader().readText()
        process.waitFor(5, TimeUnit.SECONDS)
        out.lines().mapNotNull { line ->
            val parts = line.trim().split(Regex("\\s{2,}|\\t"), limit = 3)
            if (parts.size == 3 && parts[1].startsWith("REG_")) parts[0] to parts[2].trim() else null
        }.toMap()
    }.getOrDefault(emptyMap())

    // ---- Certificates ---------------------------------------------------------------------

    /** Trusts the runtime's roots, the system's (when on) and the listener's, and keeps what a server sent when none did. */
    private object Trust : X509TrustManager {
        @Volatile var delegate: X509TrustManager = trustManager(null)
        @Volatile var rejected: List<X509Certificate> = emptyList()
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = delegate.checkClientTrusted(chain, authType)
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            try {
                delegate.checkServerTrusted(chain, authType)
            } catch (e: CertificateException) {
                rejected = chain.toList()
                throw e
            }
        }
        override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
    }

    private fun rebuildTrust() {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
        var n = 0
        fun add(certs: Iterable<X509Certificate>) = certs.forEach { if (store.getCertificateAlias(it) == null) store.setCertificateEntry("c${n++}", it) }
        add(runtimeRoots)
        if (_settings.value.systemCertificates) {
            val roots = systemRoots ?: readSystemRoots().also { systemRoots = it }
            _systemCount.value = roots.size.takeIf { systemStoreName != null }
            add(roots)
        } else {
            _systemCount.value = systemRoots?.size?.takeIf { systemStoreName != null }
        }
        add(_trusted.value.map { it.cert })
        Trust.delegate = trustManager(store)
    }

    /** Windows' root store (with what a company pushes by policy), or the CA bundle Linux keeps. */
    private fun readSystemRoots(): List<X509Certificate> = runCatching {
        when {
            isWindows -> KeyStore.getInstance("Windows-ROOT").apply { load(null, null) }.let { ks ->
                ks.aliases().toList().mapNotNull { ks.getCertificate(it) as? X509Certificate }
            }
            systemStoreName != null -> listOf("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem")
                .map(::File).firstOrNull(File::isFile)?.let(::read).orEmpty()
            else -> emptyList()
        }
    }.onFailure {
        System.err.println("OpenTune: couldn't read the system's certificates (${it.javaClass.simpleName}: ${it.message})")
    }.getOrDefault(emptyList())

    private fun readTrusted(): List<Trusted> =
        File(dir, "certs").listFiles { f -> f.isFile && f.name.endsWith(".pem") }.orEmpty()
            .mapNotNull { file -> runCatching { read(file).firstOrNull()?.let { Trusted(file, it) } }.getOrNull() }
            .sortedBy { it.subject.lowercase() }

    private fun trustManager(store: KeyStore?): X509TrustManager =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
            .trustManagers.filterIsInstance<X509TrustManager>().first()

    // ---- Keeping it --------------------------------------------------------------------------

    private val settingsFile get() = File(dir, "network.json")
    private val passwordFile get() = File(dir, "network-password")

    private fun save(value: Settings) {
        dir.mkdirs()
        settingsFile.writeText(json.encodeToString(Settings.serializer(), value))
    }

    /** Written readable by this user only from the start: a POSIX mode where there is one; on Windows the profile folder's own access rules. */
    private fun writePrivate(file: File, text: String) {
        dir.mkdirs()
        val temp = File(dir, file.name + ".tmp").apply { delete() }
        val path = temp.toPath()
        runCatching { Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))) }
            .onFailure { Files.createFile(path); temp.setReadable(false, false); temp.setReadable(true, true) }
        temp.writeText(text)
        Files.move(path, file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    /**
     * New connections for what follows: the pooled ones were made with the old proxy and certificates.
     * The remembered TLS sessions go too: a resumed session skips the certificate check, so a
     * certificate just removed would otherwise go on being trusted.
     */
    private fun reconnect() {
        if (!started) return
        if (_test.value != Test.Running) _test.value = Test.Idle
        runCatching { Http.client.connectionPool.evictAll() }
        runCatching { context?.clientSessionContext?.let { c -> c.ids.toList().forEach { id -> c.getSession(id)?.invalidate() } } }
    }

    private fun fingerprint(cert: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString(":") { "%02X".format(it) }

    /** The CN of a distinguished name, or the whole name when it has none. */
    private fun commonName(dn: String): String =
        Regex("""(?:^|,)\s*CN=((?:\\.|[^,])*)""").find(dn)?.groupValues?.get(1)?.replace("\\", "")?.trim()?.ifEmpty { null } ?: dn
}
