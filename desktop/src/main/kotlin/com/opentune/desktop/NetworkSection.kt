package com.opentune.desktop

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat

/**
 * Settings › Network: the proxy the app goes through and the certificates it trusts, for a company
 * network. What the system says is read by itself ([Network]); everything here is for when it isn't
 * enough, with a test that says what stood in the way.
 */
@Composable
internal fun NetworkSection() {
    val settings by Network.settings.collectAsState()
    val trusted by Network.trusted.collectAsState()
    val test by Network.test.collectAsState()
    val systemCount by Network.systemCount.collectAsState()
    val scope = rememberCoroutineScope()
    var detected by remember { mutableStateOf<Network.Detected?>(null) }
    var signInOpen by remember { mutableStateOf(false) }
    // Certificates from a file, waiting for "Trust", and one from a failed test, waiting the same.
    var pending by remember { mutableStateOf<List<X509Certificate>?>(null) }
    var fileProblem by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf<Network.Trusted?>(null) }
    val retest: () -> Unit = { scope.launch { Network.runTest() } }

    LaunchedEffect(settings.mode) { detected = Network.detect() }
    // The proxy asked for a sign-in: show where it goes.
    LaunchedEffect(test) { if (test is Network.Test.SignIn) signInOpen = true }

    val pickFile: () -> Unit = {
        fileProblem = null
        scope.launch {
            val file = chooseCertificateFile() ?: return@launch
            val certs = withContext(Dispatchers.IO) { runCatching { Network.read(file) }.getOrNull() }
            if (certs.isNullOrEmpty()) fileProblem = "No certificate found in ${file.name}." else pending = certs
        }
    }

    Section("Network") {
        Hint("For a company network: the proxy the app connects through and the certificates it trusts. Each setting applies as soon as you choose or save it.")

        // ---- Proxy
        Heading("Proxy")
        Choices(
            "How the app connects", Network.Mode.entries, settings.mode,
            label = { when (it) { Network.Mode.AUTO -> "Automatic"; Network.Mode.MANUAL -> "Manual"; Network.Mode.OFF -> "No proxy" } },
        ) { Network.update(settings.copy(mode = it)); retest() }

        when (settings.mode) {
            Network.Mode.AUTO -> Hint(autoStatus(detected))
            Network.Mode.OFF -> Hint("Connecting directly, without a proxy.")
            Network.Mode.MANUAL -> ManualProxy(settings) { Network.update(it); retest() }
        }

        if (settings.mode != Network.Mode.OFF) {
            if (!signInOpen && settings.user.isBlank()) {
                TextButton(onClick = { signInOpen = true }, contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp)) { Text("Add a proxy sign-in") }
            } else {
                ProxySignIn(settings.user, Network.hasPassword) { user, password ->
                    Network.setSignIn(user, password)
                    if (user.isBlank()) signInOpen = false
                    retest()
                }
            }
        }

        Divider()

        // ---- Certificates
        Heading("Certificates")
        val store = Network.systemStoreName
        SwitchRow(
            if (store == "Windows") "Trust Windows' certificates" else "Trust this computer's certificates",
            when {
                store == null -> "This system's certificate store can't be read; add the company's certificate below."
                systemCount != null -> "$systemCount from $store, including any your company installed"
                else -> "Your company's certificates, as $store has them"
            },
            settings.systemCertificates,
        ) { Network.update(settings.copy(systemCertificates = it)); retest() }

        if (trusted.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                trusted.forEach { entry -> TrustedRow(entry) { removing = entry } }
            }
        }
        OutlinedButton(onClick = pickFile) { Text("Add certificate file…") }
        fileProblem?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }

        Divider()

        // ---- Test
        Heading("Connection test")
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Button(onClick = retest, enabled = test != Network.Test.Running) {
                Text(if (test == Network.Test.Running) "Testing…" else "Test connection")
            }
            if (test == Network.Test.Idle) Hint("Tries YouTube Music the way the app connects.")
        }
        TestResult(test, onTrust = { pending = listOf(it) }, onAddFile = pickFile)
    }

    pending?.let { certs ->
        TrustDialog(certs, onDismiss = { pending = null }) {
            Network.trust(certs)
            pending = null
            retest()
        }
    }
    removing?.let { entry ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove this certificate?") },
            text = { Text("${entry.subject} won't be trusted any more. Connections it checks will fail.") },
            confirmButton = { TextButton(onClick = { Network.remove(entry); removing = null; retest() }) { Text("Remove") } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Cancel") } },
        )
    }
}

private fun autoStatus(detected: Network.Detected?): String = when {
    detected == null -> "Looking for the system's proxy…"
    detected.proxy != null -> "Using ${detected.proxy}, from ${detected.source}."
    detected.script != null -> "Windows uses an automatic configuration script (${detected.script}) that gave no proxy here. " +
        "If pages don't load, ask IT for the proxy's address and enter it under Manual."
    else -> "No proxy set on this computer: connecting directly."
}

@Composable
private fun ManualProxy(settings: Network.Settings, onSave: (Network.Settings) -> Unit) {
    var kind by remember(settings) { mutableStateOf(settings.kind) }
    var host by remember(settings) { mutableStateOf(settings.host) }
    var port by remember(settings) { mutableStateOf(settings.port.toString()) }
    var bypass by remember(settings) { mutableStateOf(settings.bypass) }
    val portNumber = port.trim().toIntOrNull()?.takeIf { it in 1..65535 }
    val hostOk = host.isNotBlank() && host.none { it.isWhitespace() || it == '/' }
    Choices("Type", Network.Kind.entries, kind, label = { if (it == Network.Kind.HTTP) "HTTP" else "SOCKS5" }) {
        kind = it
        if (it == Network.Kind.SOCKS && port == "8080") port = "1080" else if (it == Network.Kind.HTTP && port == "1080") port = "8080"
    }
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        OutlinedTextField(
            host, { host = it.trim() }, label = { Text("Proxy address") }, placeholder = { Text("proxy.company.com") },
            singleLine = true, isError = host.isNotEmpty() && !hostOk, modifier = Modifier.weight(1f),
        )
        OutlinedTextField(
            port, { port = it.filter(Char::isDigit).take(5) }, label = { Text("Port") }, singleLine = true,
            isError = port.isNotEmpty() && portNumber == null,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.width(120.dp),
        )
    }
    OutlinedTextField(
        bypass, { bypass = it }, label = { Text("Don't use the proxy for") }, singleLine = true,
        supportingText = { Text("Separate entries with a semicolon (;)  ·  *.company.com for its sites  ·  <local> for plain names") },
        modifier = Modifier.fillMaxWidth(),
    )
    val changed = kind != settings.kind || host != settings.host || portNumber != settings.port || bypass != settings.bypass
    Button(onClick = { onSave(settings.copy(kind = kind, host = host, port = portNumber ?: settings.port, bypass = bypass.trim())) }, enabled = hostOk && portNumber != null && changed) {
        Text("Save")
    }
}

@Composable
private fun ProxySignIn(savedUser: String, hasPassword: Boolean, onSave: (String, String?) -> Unit) {
    var user by remember(savedUser) { mutableStateOf(savedUser) }
    var password by remember(savedUser, hasPassword) { mutableStateOf("") }
    Text("Proxy sign-in", style = MaterialTheme.typography.bodyLarge)
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        OutlinedTextField(user, { user = it }, label = { Text("User") }, singleLine = true, modifier = Modifier.weight(1f))
        OutlinedTextField(
            password, { password = it }, label = { Text(if (hasPassword) "Password (saved)" else "Password") }, singleLine = true,
            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.weight(1f),
        )
    }
    Hint("Basic sign-in only. Proxies that sign in with your Windows account (NTLM, Kerberos) aren't supported. The password is kept on this computer, readable only by you.")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Button(
            onClick = { onSave(user.trim(), password.ifEmpty { null }) },
            enabled = user.isNotBlank() && (password.isNotEmpty() || (hasPassword && user.trim() != savedUser)),
        ) { Text("Save sign-in") }
        if (savedUser.isNotBlank()) TextButton(onClick = { onSave("", null) }) { Text("Remove") }
    }
}

@Composable
private fun TrustedRow(entry: Network.Trusted, onRemove: () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(entry.subject, style = MaterialTheme.typography.bodyLarge)
            Text(
                "Issued by ${entry.issuer}  ·  " + if (entry.expired) "Expired" else "Valid until ${DATE.format(entry.cert.notAfter)}",
                style = MaterialTheme.typography.bodyMedium,
                color = if (entry.expired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        TextButton(onClick = onRemove) { Text("Remove") }
    }
}

@Composable
private fun TestResult(test: Network.Test, onTrust: (X509Certificate) -> Unit, onAddFile: () -> Unit) {
    val ok = MaterialTheme.colorScheme.primary
    val bad = MaterialTheme.colorScheme.error
    when (test) {
        Network.Test.Idle, Network.Test.Running -> Unit
        is Network.Test.Connected -> Status(
            "Connected" + (test.via?.let { " through $it" } ?: " directly") + "  ·  " + if (test.millis < 1000) "${test.millis} ms" else "%.1f s".format(test.millis / 1000.0), ok,
        )
        is Network.Test.SignIn -> when {
            !test.basic -> Status(
                "The proxy asks to sign in with your Windows account (${test.schemes.joinToString()}), which the app can't do. " +
                    "Ask IT to let OpenTune through without a sign-in, or for a Basic sign-in.", bad,
            )
            test.refused -> Status("The proxy turned down the sign-in. Check the user and password above.", bad)
            else -> Status("The proxy asks for a sign-in. Enter it under Proxy sign-in above and save.", bad)
        }
        is Network.Test.Untrusted -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (test.authority) {
                Status(
                    "The connection is checked by ${test.subject}, a certificate this computer doesn't have" +
                        (if (test.subject != test.issuer) " (issued by ${test.issuer})" else "") + ". " +
                        "If your company inspects HTTPS, this is its certificate: ask IT for its SHA-256 fingerprint and trust it only if it matches this one.",
                    bad,
                )
                Fingerprint(test.fingerprint)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onTrust(test.cert) }) { Text("Trust this certificate…") }
                    OutlinedButton(onClick = onAddFile) { Text("Add certificate file…") }
                }
            } else {
                Status(
                    "The connection is checked by ${test.issuer}, but the proxy didn't send that certificate itself. " +
                        "Ask IT for the company's root certificate file and add it.", bad,
                )
                OutlinedButton(onClick = onAddFile) { Text("Add certificate file…") }
            }
        }
        is Network.Test.Failed -> Status(test.reason, bad)
    }
}

@Composable
internal fun TrustDialog(certs: List<X509Certificate>, onDismiss: () -> Unit, onTrust: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (certs.size == 1) "Trust this certificate?" else "Trust these ${certs.size} certificates?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                certs.forEach { cert ->
                    val entry = Network.Trusted(File(""), cert)
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(entry.subject, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
                        Hint("Issued by ${entry.issuer}  ·  valid until ${DATE.format(cert.notAfter)}")
                        Fingerprint(entry.fingerprint)
                    }
                }
                Text(
                    "Only trust your company's own certificate: compare the fingerprint with the one IT gives you. " +
                        "A certificate trusted here can read everything the app sends over HTTPS.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface,
                )
            }
        },
        confirmButton = { TextButton(onClick = onTrust) { Text("Trust") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun Fingerprint(value: String) {
    val bytes = value.split(':')
    Text(
        "SHA-256\n" + bytes.chunked(16).joinToString("\n") { it.joinToString(":") },
        style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 4.dp))
}

@Composable
private fun Hint(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Status(text: String, color: Color) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = color)
}

@Composable
private fun Divider() {
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
}

private val DATE = SimpleDateFormat("yyyy-MM-dd")

/** The system's own file dialog, over the app's window. */
private suspend fun chooseCertificateFile(): File? = withContext(Dispatchers.Main) {
    val dialog = java.awt.FileDialog(DesktopWindow.window, "Add certificate file", java.awt.FileDialog.LOAD)
    dialog.setFilenameFilter { _, name -> name.substringAfterLast('.').lowercase() in setOf("crt", "cer", "pem", "der", "p7b") }
    if (Network.isWindows) dialog.file = "*.crt;*.cer;*.pem;*.der"
    dialog.isVisible = true
    val name = dialog.file ?: return@withContext null
    File(dialog.directory, name)
}
