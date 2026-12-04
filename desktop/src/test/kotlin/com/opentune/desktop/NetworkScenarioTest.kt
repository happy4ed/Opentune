package com.opentune.desktop

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.Proxy
import java.net.URI
import java.nio.file.Files

/**
 * Settings › Network against a pretend company network (src/test/corpnet: make-certs.sh, then corpnet.py): a proxy that wants a
 * Basic sign-in and inspects HTTPS with its own root, and a plain proxy. Runs only when pointed at it:
 * OPENTUNE_CORPNET=/path/to/folder/with/ca.crt
 */
class NetworkScenarioTest {
    @Test
    fun companyNetwork() = runBlocking {
        val certs = System.getenv("OPENTUNE_CORPNET")?.takeIf { it.isNotBlank() }
        assumeTrue("set OPENTUNE_CORPNET to run", certs != null)
        val dir = Files.createTempDirectory("opentune-network").toFile()
        Network.start(dir)
        fun step(name: String): Network.Test = runBlocking { Network.runTest(); Network.test.value.also { println("$name -> $it") } }

        // No proxy at all on this machine: Automatic finds nothing and connects directly.
        assertEquals(listOf(Proxy.NO_PROXY), ProxyProbe.select("https://music.youtube.com/"))

        // Manual, through the inspecting proxy, without a sign-in: it asks for one.
        Network.update(Network.settings.value.copy(mode = Network.Mode.MANUAL, host = "127.0.0.1", port = 18080))
        val ask = step("no sign-in")
        assertTrue(ask is Network.Test.SignIn && ask.basic && !ask.refused)

        // A wrong password is turned down.
        Network.setSignIn("alice", "wrong")
        val refused = step("wrong password")
        assertTrue(refused is Network.Test.SignIn && refused.refused)

        // The right one gets through, to the company's certificate, which nothing trusts yet.
        Network.setSignIn("alice", "secret")
        val untrusted = step("signed in")
        assertTrue(untrusted is Network.Test.Untrusted && untrusted.authority)
        untrusted as Network.Test.Untrusted
        assertEquals("Test Company Root CA", untrusted.subject)

        // Trusting it from the test result connects, through the proxy.
        Network.trust(listOf(untrusted.cert))
        val connected = step("trusted")
        assertTrue(connected is Network.Test.Connected && connected.via == "127.0.0.1:18080")

        // Removing it fails again, at once, with no restart.
        Network.remove(Network.trusted.value.single())
        assertTrue(step("removed") is Network.Test.Untrusted)

        // The same root added from its file, as IT would hand it out.
        val fromFile = Network.read(File(certs, "ca.crt"))
        assertEquals(1, fromFile.size)
        Network.trust(fromFile)
        assertTrue(step("from file") is Network.Test.Connected)

        // A plain proxy with no sign-in, to the real YouTube Music.
        Network.setSignIn("", null)
        Network.update(Network.settings.value.copy(port = 18081))
        val real = step("plain proxy, real site")
        assertTrue(real is Network.Test.Connected)

        // Exceptions skip the proxy; loopback always does.
        assertTrue(Network.bypassed("intranet", "<local>"))
        assertTrue(Network.bypassed("wiki.company.com", "*.company.com"))
        assertTrue(!Network.bypassed("music.youtube.com", Network.DEFAULT_BYPASS))
        assertEquals(listOf(Proxy.NO_PROXY), ProxyProbe.select("http://127.0.0.1:4533/"))

        // No proxy: straight out again.
        Network.update(Network.settings.value.copy(mode = Network.Mode.OFF))
        assertEquals(listOf(Proxy.NO_PROXY), ProxyProbe.select("https://music.youtube.com/"))

        // The password file is this user's only, and kept apart from the settings.
        Network.setSignIn("alice", "secret")
        val password = File(dir, "network-password")
        assertTrue(password.isFile)
        // On Windows the profile folder's own access rules keep it to this user instead.
        if ("posix" in password.toPath().fileSystem.supportedFileAttributeViews()) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(password.toPath())))
        }
        assertTrue("secret" !in File(dir, "network.json").readText())
    }
}

/** The default selector, as every client in the app sees it. */
private object ProxyProbe {
    fun select(url: String): List<Proxy> = java.net.ProxySelector.getDefault().select(URI(url))
}
