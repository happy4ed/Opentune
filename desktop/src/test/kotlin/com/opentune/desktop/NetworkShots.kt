package com.opentune.desktop

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.opentune.data.settings.AppSettings
import com.opentune.data.settings.ThemeMode
import kotlinx.coroutines.runBlocking
import org.jetbrains.skia.EncodedImageFormat
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Settings › Network drawn offscreen in its states, for looking at it without a display.
 * Needs the pretend company network (OPENTUNE_CORPNET) for real test results:
 * OPENTUNE_CORPNET=… ./gradlew :desktop:test --tests '*NetworkShots*' -Dopentune.shots=/some/folder
 */
class NetworkShots {
    private val folder = System.getProperty("opentune.shots")?.takeIf { it.isNotBlank() }?.let(::File)
    private val corpnet = System.getenv("OPENTUNE_CORPNET")?.takeIf { it.isNotBlank() }

    private fun shoot(name: String, width: Int, height: Int, content: @Composable () -> Unit) {
        val scene = ImageComposeScene(width, height, Density(1.5f)) { content() }
        val start = System.nanoTime()
        while ((System.nanoTime() - start) / 1_000_000 < 1_500) { scene.render(System.nanoTime() - start); Thread.sleep(50) }
        File(folder, "$name.png").writeBytes(scene.render(System.nanoTime() - start).encodeToData(EncodedImageFormat.PNG)!!.bytes)
        scene.close()
    }

    @Composable
    private fun Card(content: @Composable () -> Unit) = DesktopTheme {
        Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize()) {
            // The settings column: 32 at the sides, up to 880 wide, in the middle.
            Box(Modifier.fillMaxSize().padding(horizontal = 32.dp, vertical = 24.dp), contentAlignment = Alignment.TopCenter) {
                Box(Modifier.widthIn(max = 880.dp)) { content() }
            }
        }
    }

    @Test fun network() = runBlocking {
        assumeTrue(folder != null && corpnet != null)
        folder!!.mkdirs()
        AppSettings.init(appContext)
        Network.start(Files.createTempDirectory("network-shots").toFile())

        // As it starts: Automatic, no proxy on this machine, not tested.
        for (mode in listOf(ThemeMode.LIGHT, ThemeMode.DARK)) {
            AppSettings.updateTheme { it.copy(mode = mode) }
            shoot("network-auto-${mode.name.lowercase()}", 1440, 1300) { Card { NetworkSection() } }
        }

        // Full: Manual through the inspecting proxy, signed in, a certificate kept, and the test
        // stopped at the company's certificate.
        AppSettings.updateTheme { it.copy(mode = ThemeMode.LIGHT) }
        Network.update(Network.settings.value.copy(mode = Network.Mode.MANUAL, host = "proxy.company.example", port = 8080, bypass = "localhost;127.*;<local>;*.company.example"))
        Network.update(Network.settings.value.copy(host = "127.0.0.1", port = 18080))
        Network.setSignIn("alice", "secret")
        Network.runTest()
        shoot("network-manual-untrusted-light", 1440, 2300) { Card { NetworkSection() } }
        shoot("network-manual-untrusted-narrow", 900, 2900) { Card { NetworkSection() } }
        AppSettings.updateTheme { it.copy(mode = ThemeMode.DARK) }
        shoot("network-manual-untrusted-dark", 1440, 2300) { Card { NetworkSection() } }

        // Asked for a sign-in.
        AppSettings.updateTheme { it.copy(mode = ThemeMode.LIGHT) }
        Network.setSignIn("", null)
        Network.runTest()
        shoot("network-signin-light", 1440, 2300) { Card { NetworkSection() } }

        // Connected, after trusting the company's root.
        Network.setSignIn("alice", "secret")
        Network.trust(Network.read(File(corpnet, "ca.crt")))
        Network.runTest()
        shoot("network-connected-light", 1440, 2300) { Card { NetworkSection() } }

        // The question before trusting.
        shoot("network-trust-dialog-light", 1440, 1000) { Card { TrustDialog(Network.read(File(corpnet, "ca.crt")), {}, {}) } }
    }
}
