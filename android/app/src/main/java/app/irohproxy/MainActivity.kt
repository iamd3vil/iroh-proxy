package app.irohproxy

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        }
        Native.init(applicationContext)
        setContent {
            val dark = isSystemInDarkTheme()
            val colors = when {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
                    if (dark) dynamicDarkColorScheme(this) else dynamicLightColorScheme(this)
                dark -> darkColorScheme()
                else -> lightColorScheme()
            }
            MaterialTheme(colorScheme = colors) {
                Surface(Modifier.fillMaxSize()) { App() }
            }
        }
    }
}

/** A server code (an iroh endpoint id) anywhere in [text], e.g. a pasted message. */
private val SERVER_CODE = Regex("[0-9a-fA-F]{64}")

@Composable
fun App() {
    val ctx = LocalContext.current
    val prefs = remember { Prefs(ctx) }
    val scope = rememberCoroutineScope()
    var clientId by remember { mutableStateOf("") }
    var servers by remember { mutableStateOf(prefs.servers) }
    val services = remember { mutableStateMapOf<String, List<Svc>>() } // by server id
    val loading = remember { mutableStateMapOf<String, Boolean>() }
    val errors = remember { mutableStateMapOf<String, String>() }
    val advertised = remember { mutableStateMapOf<String, String>() } // servers' own names, by id
    val ports = remember { mutableStateMapOf<String, String>() } // port text field per Svc.key
    val enabled = remember { mutableStateMapOf<String, Boolean>() }
    var paths by remember { mutableStateOf<Map<String, PathInfo>>(emptyMap()) } // by server id
    var error by remember { mutableStateOf<String?>(null) }
    var adding by remember { mutableStateOf(false) }
    var relay by remember { mutableStateOf(prefs.relay) }
    var editingRelay by remember { mutableStateOf(false) }
    var excluded by remember { mutableStateOf(prefs.excludedApps) }
    var pickingApps by remember { mutableStateOf(false) }
    var explainVpn by remember { mutableStateOf<Intent?>(null) } // Android's consent screen, after ours
    val state = ProxyService.State
    var pending by remember { mutableStateOf<String?>(null) } // spec waiting for VPN consent
    val vpnConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val spec = pending
        pending = null
        if (r.resultCode == android.app.Activity.RESULT_OK && spec != null) ProxyService.start(ctx, spec, vpn = true)
        else error = "Some services need the VPN permission to work by name. Tap the button again to allow it."
    }

    fun refresh(server: String) {
        loading[server] = true
        errors.remove(server)
        scope.launch {
            val r = withContext(Dispatchers.IO) { runCatching { Native.services(prefs.keyPath, server) } }
            loading.remove(server)
            r.onSuccess { out ->
                serverName(out)?.let { advertised[server] = it }
                val list = Svc.parse(out, server)
                services[server] = list
                for (s in list) {
                    ports.getOrPut(s.key) { (prefs.port(s) ?: s.port).toString() }
                    enabled.getOrPut(s.key) { prefs.enabled(s) }
                }
            }.onFailure {
                services.remove(server)
                errors[server] = it.message ?: it.toString()
            }
        }
    }

    fun saveServers(list: List<Server>) {
        servers = list
        prefs.servers = list
    }

    val all = servers.flatMap { services[it.id].orEmpty() }
    // A UDP service next to a TCP one of the same name (e.g. HTTP/3 for a web proxy) isn't shown
    // separately; it follows the TCP one's switch.
    val twinOf = { s: Svc -> if (s.udp) all.firstOrNull { !it.udp && it.server == s.server && it.name == s.name } else null }
    val chosen = all.filter { enabled[(twinOf(it) ?: it).key] ?: !it.exit }
    val dns = chosen.firstOrNull { it.dns } // the first server (in list order) offering DNS handles it
    val dnsServer = dns?.let { d -> servers.firstOrNull { it.id == d.server }?.label(advertised[d.server]) }
    val exit = chosen.firstOrNull { it.exit } // likewise the first chosen exit node
    val exitServer = exit?.let { x -> servers.firstOrNull { it.id == x.server }?.label(advertised[x.server]) }
    val serviceCount = chosen.count { twinOf(it) == null && !it.exit }

    fun connect() {
        error = null
        val spec = Svc.spec(chosen) { s ->
            val port = ports[s.key]?.toIntOrNull()?.takeIf { it in 0..65535 } ?: s.port
            prefs.setPort(s, port)
            port
        }
        val vpn = chosen.any { it.needsVpn }
        val consent = if (vpn) VpnService.prepare(ctx) else null
        if (consent != null) {
            pending = spec
            explainVpn = consent
        } else {
            ProxyService.start(ctx, spec, vpn)
        }
    }

    LaunchedEffect(Unit) {
        clientId = withContext(Dispatchers.IO) {
            runCatching { Native.setRelay(prefs.relay) } // a no-op while connected: the service set it
            Native.clientId(prefs.keyPath)
        }
        servers.forEach { refresh(it.id) }
    }

    LaunchedEffect(Unit) { // how each connection travels; changes as iroh finds a direct path
        while (true) {
            paths = withContext(Dispatchers.IO) { runCatching { PathInfo.parse(Native.paths()) }.getOrDefault(emptyMap()) }
            delay(2000)
        }
    }

    Column(
        Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Text("iroh proxy", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)

        if (servers.isEmpty()) {
            Welcome(clientId, onAdd = { adding = true })
        } else {
            Status(
                running = state.running,
                connecting = state.connecting,
                canConnect = chosen.isNotEmpty(),
                loading = loading.isNotEmpty(),
                summary = "$serviceCount service${if (serviceCount == 1) "" else "s"} from " +
                    "${servers.size} server${if (servers.size == 1) "" else "s"}" +
                    (dnsServer?.let { "\nDNS through $it" } ?: "") +
                    (exitServer?.let { "\nAll traffic through $it" } ?: ""),
                error = state.error ?: error,
                onToggle = { if (state.running) ProxyService.stop(ctx) else connect() },
            )
            for (srv in servers) {
                ServerServices(
                    label = srv.label(advertised[srv.id]),
                    services = services[srv.id]?.filter { twinOf(it) == null },
                    loading = loading[srv.id] == true,
                    error = errors[srv.id],
                    running = state.running,
                    ports = ports,
                    enabled = enabled,
                    forwards = state.forwards,
                    dnsKey = dns?.key,
                    exitKey = exit?.key,
                    path = paths[srv.id],
                    onEnabled = { s, on -> enabled[s.key] = on; prefs.setEnabled(s, on) },
                    onRetry = { refresh(srv.id) },
                )
            }
            Manage(
                servers = servers,
                advertised = advertised,
                clientId = clientId,
                running = state.running,
                relay = relay,
                excluded = excluded.size,
                onAdd = { adding = true },
                onRelay = { editingRelay = true },
                onExclude = { pickingApps = true },
                onRemove = { srv ->
                    saveServers(servers - srv)
                    services.remove(srv.id)
                    errors.remove(srv.id)
                },
            )
        }
    }

    explainVpn?.let { consent ->
        AlertDialog(
            onDismissRequest = { explainVpn = null; pending = null },
            title = { Text("One more step") },
            text = {
                Text(
                    if (exit != null) {
                        "To send this phone's traffic through $exitServer, this app sets up a VPN on your phone." +
                            "\n\nAndroid will ask you to confirm."
                    } else {
                        "To open services by their usual web address, this app sets up a VPN on your phone. " +
                            "It only carries traffic for your servers. Everything else goes through your normal " +
                            "connection, untouched.\n\nAndroid will ask you to confirm."
                    },
                )
            },
            confirmButton = {
                Button(onClick = { explainVpn = null; vpnConsent.launch(consent) }) { Text("Continue") }
            },
            dismissButton = { TextButton(onClick = { explainVpn = null; pending = null }) { Text("Not now") } },
        )
    }

    if (adding) {
        AddServer(
            existing = servers.map { it.id }.toSet(),
            onDismiss = { adding = false },
            onAdd = { srv ->
                adding = false
                relay = prefs.relay // an invite may have set it
                saveServers(servers + srv)
                refresh(srv.id)
            },
        )
    }

    if (pickingApps) {
        AppPicker(
            current = excluded,
            onDismiss = { pickingApps = false },
            onSave = { apps ->
                pickingApps = false
                prefs.excludedApps = apps
                excluded = apps
            },
        )
    }

    if (editingRelay) {
        RelayDialog(
            current = relay,
            onDismiss = { editingRelay = false },
            onSave = { url ->
                editingRelay = false
                prefs.relay = url
                relay = url
                servers.forEach { refresh(it.id) } // the old session closed
            },
        )
    }
}

/** First run: an invite is one step; without one, swap codes with the server's owner. */
@Composable
private fun Welcome(clientId: String, onAdd: () -> Unit) {
    val ctx = LocalContext.current
    Text(
        "Reach the services someone shares with you, from anywhere.",
        style = MaterialTheme.typography.bodyLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Step(1, "Got an invite?", "Paste the invite the server's owner sent you, and you're in.") {
        Button(onClick = onAdd) { Text("Paste invite") }
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("No invite?", style = MaterialTheme.typography.titleMedium)
            Text(
                "Send your device code to the person who runs the server. Once they've added you, add their " +
                    "server code with the button above.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(onClick = { shareDeviceCode(ctx, clientId) }, enabled = clientId.isNotEmpty()) {
                Text("Share device code")
            }
        }
    }
}

@Composable
private fun Step(n: Int, title: String, body: String, action: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(20.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Surface(shape = CircleShape, color = MaterialTheme.colorScheme.primary, modifier = Modifier.size(32.dp)) {
                Box(contentAlignment = Alignment.Center) {
                    Text("$n", color = MaterialTheme.colorScheme.onPrimary, fontWeight = FontWeight.Bold)
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                action()
            }
        }
    }
}

/** The big on/off button and what it means right now. */
@Composable
private fun Status(
    running: Boolean,
    connecting: Boolean,
    canConnect: Boolean,
    loading: Boolean,
    summary: String,
    error: String?,
    onToggle: () -> Unit,
) {
    val on = running || connecting
    val ring by animateColorAsState(if (running) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.primaryContainer)
    val glyph = if (running) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onPrimaryContainer
    val clickable = !connecting && (running || canConnect)
    Card(Modifier.fillMaxWidth()) {
        Column(
            Modifier.fillMaxWidth().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Surface(
                shape = CircleShape,
                color = ring,
                modifier = Modifier.size(112.dp).clickable(enabled = clickable, onClick = onToggle),
                shadowElevation = if (running) 6.dp else 0.dp,
            ) {
                Box(contentAlignment = Alignment.Center) {
                    if (connecting) {
                        CircularProgressIndicator(Modifier.size(48.dp))
                    } else {
                        Icon(
                            painterResource(R.drawable.ic_power),
                            contentDescription = if (on) "Disconnect" else "Connect",
                            tint = if (clickable) glyph else glyph.copy(alpha = 0.4f),
                            modifier = Modifier.size(48.dp),
                        )
                    }
                }
            }
            Text(
                when {
                    connecting -> "Connecting…"
                    running -> "Connected"
                    else -> "Not connected"
                },
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                when {
                    running -> summary
                    loading && !canConnect -> "Looking for services…"
                    canConnect -> "Tap to connect"
                    else -> "No services to connect to yet"
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            error?.let { Text(it, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center) }
        }
    }
}

/** One server's services, or why they aren't shown. */
@Composable
private fun ServerServices(
    label: String,
    services: List<Svc>?,
    loading: Boolean,
    error: String?,
    running: Boolean,
    ports: MutableMap<String, String>,
    enabled: Map<String, Boolean>,
    forwards: Map<String, String?>,
    dnsKey: String?,
    exitKey: String?,
    path: PathInfo?,
    onEnabled: (Svc, Boolean) -> Unit,
    onRetry: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                label,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.weight(1f),
            )
            if (loading) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
        }
        if (path != null && error == null) PathLine(path)
        if (error != null) {
            Problem(
                "Can't reach this server right now. It may be offline, or it hasn't let this phone in yet.",
                details = error,
                onRetry = onRetry,
            )
        }
        if (services != null && services.isEmpty()) {
            Text("This server isn't sharing anything yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (!services.isNullOrEmpty()) {
            Card(Modifier.fillMaxWidth()) {
                services.forEachIndexed { i, s ->
                    if (i > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                    ServiceRow(
                        svc = s,
                        port = ports[s.key] ?: "",
                        onPort = { ports[s.key] = it.filter(Char::isDigit).take(5) },
                        enabled = enabled[s.key] ?: true,
                        onEnabled = { onEnabled(s, it) },
                        running = running,
                        forward = forwards[s.key],
                        dnsInUse = s.key == dnsKey,
                        exitInUse = s.key == exitKey,
                    )
                }
            }
        }
    }
}

/** "Direct · 192.168.1.5:41641 · 3 ms" or "Relayed via relay.example.com · 180 ms". */
@Composable
private fun PathLine(path: PathInfo) {
    val rtt = if (path.rttMs < 1) "<1 ms" else "${path.rttMs} ms"
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Surface(
            shape = CircleShape,
            color = if (path.relay) Color(0xFFF9A825) else Color(0xFF2E7D32),
            modifier = Modifier.size(8.dp),
        ) {}
        Text(
            if (path.relay) "Relayed via ${path.addr} · $rtt" else "Direct · ${path.addr} · $rtt",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** A service: how to use it when connected; tap for its settings when not. */
@Composable
private fun ServiceRow(
    svc: Svc,
    port: String,
    onPort: (String) -> Unit,
    enabled: Boolean,
    onEnabled: (Boolean) -> Unit,
    running: Boolean,
    forward: String?,
    dnsInUse: Boolean,
    exitInUse: Boolean,
) {
    val ctx = LocalContext.current
    var open by remember { mutableStateOf(false) }
    Column(
        Modifier.fillMaxWidth()
            .clickable(enabled = !running) { open = !open }
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    if (svc.exit) "Exit node" else svc.name.replaceFirstChar { it.uppercase() },
                    style = MaterialTheme.typography.titleMedium,
                    color = if (enabled) Color.Unspecified else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    usage(svc, enabled, running, forward, dnsInUse, exitInUse),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (running && enabled) {
                val link = link(svc, forward)
                if (link != null) FilledTonalButton(onClick = { openLink(ctx, link) }) { Text("Open") }
                if (link == null && forward != null && !svc.needsVpn && !svc.dns) TextButton(onClick = { copy(ctx, forward) }) { Text("Copy") }
            } else if (!running) {
                val turn by animateFloatAsState(if (open) 180f else 0f)
                Icon(
                    painterResource(R.drawable.ic_expand),
                    contentDescription = if (open) "Hide settings" else "Settings",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.rotate(turn),
                )
            }
        }
        AnimatedVisibility(open && !running) {
            Column(Modifier.padding(top = 8.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val label = when {
                        svc.exit -> "Send all traffic through this server"
                        svc.dns -> "Use it for this phone's DNS"
                        else -> "Use this service"
                    }
                    Text(label, Modifier.weight(1f))
                    Switch(checked = enabled, onCheckedChange = onEnabled)
                }
                if (!svc.needsVpn) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Port on this phone")
                            Text(
                                "Only change this if another app needs a specific port.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        OutlinedTextField(
                            value = port,
                            onValueChange = onPort,
                            singleLine = true,
                            enabled = enabled,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.width(104.dp),
                        )
                    }
                }
                Text(
                    if (svc.exit) "TCP and UDP over IPv4. IPv6 is blocked while it's on."
                    else "${if (svc.udp) "UDP" else "TCP"} · port ${svc.port} on the server",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/** One line on how to reach [svc]. */
private fun usage(svc: Svc, enabled: Boolean, running: Boolean, forward: String?, dnsInUse: Boolean, exitInUse: Boolean): String = when {
    !enabled -> "Turned off"
    svc.exit && !exitInUse -> "Not in use: another server is the exit node"
    svc.exit && running -> "All of this phone's traffic goes through this server"
    svc.exit -> "Will send all of this phone's traffic through this server"
    svc.dns && !dnsInUse -> "Not in use: another server handles DNS"
    svc.dns && running -> "Handles this phone's DNS (e.g. ad blocking)"
    svc.dns -> "Will handle this phone's DNS (e.g. ad blocking)"
    svc.needsVpn -> svc.hostnames.joinToString(", ") { it.replace("*.", "any address ending in .") }
    !running -> "Ready"
    forward == null -> "Couldn't start on this phone"
    else -> forward
}

/** A browser link for [svc], when there is one to open. */
private fun link(svc: Svc, forward: String?): String? = when {
    svc.udp || svc.dns -> null
    svc.needsVpn -> svc.hostnames.firstOrNull { !it.startsWith("*.") }?.let { host ->
        when (svc.port) {
            443 -> "https://$host"
            80 -> "http://$host"
            else -> "http://$host:${svc.port}"
        }
    }
    forward != null -> "http://$forward"
    else -> null
}

@Composable
private fun Problem(message: String, details: String, onRetry: () -> Unit) {
    var show by remember { mutableStateOf(false) }
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(message, color = MaterialTheme.colorScheme.onErrorContainer)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onRetry) { Text("Try again") }
                TextButton(onClick = { show = !show }) { Text(if (show) "Hide details" else "Details") }
            }
            if (show) Text(details, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer)
        }
    }
}

/** Servers and this device's code, below the everyday stuff. */
@Composable
private fun Manage(
    servers: List<Server>,
    advertised: Map<String, String>,
    clientId: String,
    running: Boolean,
    relay: String,
    excluded: Int,
    onAdd: () -> Unit,
    onRelay: () -> Unit,
    onExclude: () -> Unit,
    onRemove: (Server) -> Unit,
) {
    val ctx = LocalContext.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Servers", style = MaterialTheme.typography.titleMedium)
        Card(Modifier.fillMaxWidth()) {
            servers.forEachIndexed { i, srv ->
                if (i > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                Row(Modifier.padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(srv.label(advertised[srv.id]))
                        Text(
                            srv.id,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    TextButton(onClick = { onRemove(srv) }, enabled = !running) { Text("Remove") }
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onAdd, enabled = !running) { Text("Add server") }
            OutlinedButton(onClick = { shareDeviceCode(ctx, clientId) }, enabled = clientId.isNotEmpty()) { Text("Share device code") }
        }
        if (running) {
            Text(
                "Disconnect to add or remove servers.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text("Relay", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp))
        Text(
            if (relay.isBlank()) "Public relays (n0), for when a direct connection isn't possible."
            else "$relay, falling back to the public relays (n0) while it's down.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedButton(onClick = onRelay, enabled = !running) { Text("Change relay") }
        Text("Stay connected", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp))
        Text(
            "To connect automatically, even after a restart, turn on \"Always-on VPN\" for iroh proxy " +
                "in Android's VPN settings. (Leave \"Block connections without VPN\" off.)",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedButton(onClick = {
            runCatching { ctx.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }
        }) { Text("Open VPN settings") }
        Text("Apps that skip the VPN", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp))
        Text(
            "Some apps, like Android Auto, misbehave while any VPN is on. Apps chosen here use your normal " +
                "connection and DNS, so they can't reach services by name. " +
                when (excluded) {
                    0 -> "None chosen."
                    1 -> "1 app chosen."
                    else -> "$excluded apps chosen."
                },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedButton(onClick = onExclude, enabled = !running) { Text("Choose apps") }
        if (running) {
            Text(
                "Disconnect to change the relay or these apps.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** An installed app, for [AppPicker]. */
private data class AppEntry(val pkg: String, val label: String)

/** Picks the apps to keep off the VPN; [current] are their package names. */
@Composable
private fun AppPicker(current: Set<String>, onDismiss: () -> Unit, onSave: (Set<String>) -> Unit) {
    val ctx = LocalContext.current
    var apps by remember { mutableStateOf<List<AppEntry>?>(null) }
    var chosen by remember { mutableStateOf(current) }
    var query by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val pm = ctx.packageManager
            pm.getInstalledApplications(0)
                .filter { it.packageName != ctx.packageName }
                .map { AppEntry(it.packageName, pm.getApplicationLabel(it).toString()) }
                // Chosen ones first; sorted once so rows don't jump around while ticking them.
                .sortedWith(compareBy({ it.pkg !in current }, { it.label.lowercase() }))
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Apps that skip the VPN") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Search, e.g. Android Auto") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                val list = apps
                if (list == null) {
                    CircularProgressIndicator(Modifier.size(24.dp))
                } else {
                    val q = query.trim()
                    val shown = list.filter { q.isEmpty() || it.label.contains(q, true) || it.pkg.contains(q, true) }
                    LazyColumn(Modifier.heightIn(max = 360.dp)) {
                        items(shown, key = { it.pkg }) { app ->
                            val on = app.pkg in chosen
                            Row(
                                Modifier.fillMaxWidth().clickable { chosen = if (on) chosen - app.pkg else chosen + app.pkg },
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(checked = on, onCheckedChange = null, modifier = Modifier.padding(12.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(
                                        app.pkg,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { Button(onClick = { onSave(chosen) }) { Text("Save") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun AddServer(existing: Set<String>, onDismiss: () -> Unit, onAdd: (Server) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var joining by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf<String?>(null) }
    val invite = Invite.server(text)
    val code = invite ?: SERVER_CODE.find(text)?.value?.lowercase()
    val problem = failed ?: when {
        text.isBlank() -> null
        code == null -> "That doesn't look like an invite or a server code. It's a long run of letters and numbers."
        code in existing -> "You've already added this server."
        else -> null
    }
    AlertDialog(
        onDismissRequest = { if (!joining) onDismiss() },
        title = { Text("Add a server") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Paste the invite (or server code) you were sent. You can paste the whole message.")
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it; failed = null },
                    label = { Text("Invite or server code") },
                    isError = problem != null,
                    supportingText = problem?.let { { Text(it) } },
                    maxLines = 3,
                    enabled = !joining,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(onClick = { text = paste(ctx); failed = null }, enabled = !joining) { Text("Paste") }
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name it (optional), e.g. Home") },
                    singleLine = true,
                    enabled = !joining,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (joining) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                        Text("Joining…")
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (invite == null) {
                        onAdd(Server(code!!, name.trim()))
                        return@Button
                    }
                    joining = true
                    scope.launch {
                        val prefs = Prefs(ctx)
                        val r = withContext(Dispatchers.IO) {
                            runCatching {
                                val id = Native.redeem(prefs.keyPath, text)
                                // The server's own relay, unless the user already picked one.
                                Invite.relay(text)?.takeIf { prefs.relay.isBlank() }?.let { url ->
                                    runCatching { Native.setRelay(url) }.onSuccess { prefs.relay = url }
                                }
                                id
                            }
                        }
                        joining = false
                        r.onSuccess { onAdd(Server(it, name.trim())) }
                            .onFailure { failed = it.message ?: "Couldn't join. Check your connection and try again." }
                    }
                },
                enabled = code != null && problem == null && !joining,
            ) { Text(if (invite != null) "Join" else "Add") }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !joining) { Text("Cancel") } },
    )
}

/** Edits the relay to prefer over n0's; blank for n0's only. */
@Composable
private fun RelayDialog(current: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf(current) }
    var failed by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Relay") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    "Your own iroh relay, used when a direct connection isn't possible. While it's down, " +
                        "the public relays (n0) are used instead. Leave empty to use only the public ones.",
                )
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it; failed = null },
                    label = { Text("e.g. relay.example.com") },
                    isError = failed != null,
                    supportingText = failed?.let { { Text(it) } },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(onClick = {
                scope.launch {
                    val url = text.trim()
                    withContext(Dispatchers.IO) { runCatching { Native.setRelay(url) } }
                        .onSuccess { onSave(url) }
                        .onFailure { failed = it.message ?: "That isn't a valid relay address." }
                }
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

private fun shareDeviceCode(ctx: Context, clientId: String) {
    val text = "Please let my phone into your iroh proxy server. My device code is:\n$clientId"
    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
    ctx.startActivity(Intent.createChooser(send, "Share device code"))
}

private fun openLink(ctx: Context, url: String) {
    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
}

private fun copy(ctx: Context, text: String) {
    ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("iroh proxy", text))
}

private fun paste(ctx: Context): String =
    ctx.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
