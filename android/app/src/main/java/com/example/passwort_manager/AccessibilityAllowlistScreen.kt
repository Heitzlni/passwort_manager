@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package com.example.passwort_manager

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Per-app allowlist for the accessibility-fill fallback. Browsers are
 * always allowed (hardcoded in [PasswortAccessibilityService
 * .BROWSER_PACKAGES]); this screen lets the user explicitly opt in
 * any other app where they want autofill chips / save prompts.
 *
 * Default-deny is what KeePassDX, Bitwarden, and 1Password do — pure
 * heuristics misfire too often in chat apps, search bars, etc. The
 * user picks once, the misfires stop forever.
 */
@Composable
fun AccessibilityAllowlistScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val pm = remember { context.packageManager }
    val scope = androidx.compose.runtime.rememberCoroutineScope()

    var allInstalled by remember { mutableStateOf<List<AppEntry>>(emptyList()) }
    var search by remember { mutableStateOf("") }
    var allowed by remember { mutableStateOf(AppSettings.accessibilityAllowedApps) }
    var loading by remember { mutableStateOf(true) }

    LaunchedEffect(Unit) {
        scope.launch {
            allInstalled = withContext(Dispatchers.IO) { loadInstalledApps(pm) }
            loading = false
        }
    }

    val filtered = remember(allInstalled, search, allowed) {
        val q = search.trim().lowercase()
        val base = if (q.isEmpty()) allInstalled
        else allInstalled.filter {
            it.label.lowercase().contains(q) || it.packageName.contains(q)
        }
        // Allowed apps float to the top so the user can see what's
        // enabled at a glance.
        base.sortedWith(
            compareByDescending<AppEntry> { it.packageName in allowed }
                .thenBy { it.label.lowercase() },
        )
    }

    // "Suggested" — common apps that need login and benefit from the
    // accessibility fallback, intersected with what's actually
    // installed on this phone. One tap toggles the lot on.
    val suggested = remember(allInstalled, allowed) {
        val installedPkgs = allInstalled.map { it.packageName }.toHashSet()
        SUGGESTED_LOGIN_APPS.filter { it in installedPkgs }
            .mapNotNull { pkg -> allInstalled.firstOrNull { it.packageName == pkg } }
    }
    val anySuggestedUnallowed = suggested.any { it.packageName !in allowed }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Accessibility-fill apps") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.Default.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).fillMaxSize()) {
            Surface(
                color = MaterialTheme.colorScheme.secondaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    "Browsers always work. For other apps, enable only the " +
                        "ones where you want our accessibility-fill fallback " +
                        "(e.g. Discord, banking apps that block the system " +
                        "Autofill Framework). Everything else stays silent — " +
                        "no chips, no save prompts.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                    modifier = Modifier.padding(12.dp),
                )
            }
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                singleLine = true,
                placeholder = { Text("Search apps") },
                trailingIcon = {
                    if (search.isNotEmpty()) {
                        IconButton(onClick = { search = "" }) {
                            Icon(Icons.Default.Close, contentDescription = "Clear")
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )
            HorizontalDivider()
            if (loading) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    // Suggested section — known login apps installed on
                    // this device. Empty when search is active so the
                    // filter-shows-what-you-typed mental model holds.
                    if (search.isEmpty() && suggested.isNotEmpty()) {
                        item {
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(
                                        horizontal = 16.dp,
                                        vertical = 10.dp,
                                    ),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            "Suggested",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.primary,
                                        )
                                        Text(
                                            "Common login apps you have installed",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    if (anySuggestedUnallowed) {
                                        TextButton(onClick = {
                                            val cur = AppSettings.accessibilityAllowedApps.toMutableSet()
                                            cur.addAll(suggested.map { it.packageName })
                                            AppSettings.accessibilityAllowedApps = cur
                                            allowed = cur
                                        }) {
                                            Text("Enable all")
                                        }
                                    }
                                }
                            }
                        }
                        items(suggested.size) { i ->
                            val entry = suggested[i]
                            val isAllowed = entry.packageName in allowed
                            AppRow(
                                entry = entry,
                                allowed = isAllowed,
                                onToggle = { wantOn ->
                                    if (wantOn) AppSettings.addAccessibilityAllowedApp(entry.packageName)
                                    else AppSettings.removeAccessibilityAllowedApp(entry.packageName)
                                    allowed = AppSettings.accessibilityAllowedApps
                                },
                            )
                            HorizontalDivider()
                        }
                        item {
                            Surface(
                                color = MaterialTheme.colorScheme.surface,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    "All apps",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.padding(
                                        horizontal = 16.dp,
                                        vertical = 10.dp,
                                    ),
                                )
                            }
                        }
                    }
                    items(filtered.size) { i ->
                        val entry = filtered[i]
                        val isAllowed = entry.packageName in allowed
                        AppRow(
                            entry = entry,
                            allowed = isAllowed,
                            onToggle = { wantOn ->
                                if (wantOn) {
                                    AppSettings.addAccessibilityAllowedApp(entry.packageName)
                                } else {
                                    AppSettings.removeAccessibilityAllowedApp(entry.packageName)
                                }
                                allowed = AppSettings.accessibilityAllowedApps
                            },
                        )
                        HorizontalDivider()
                    }
                    item { Spacer(Modifier.height(40.dp)) }
                }
            }
        }
    }
}

@Composable
private fun AppRow(entry: AppEntry, allowed: Boolean, onToggle: (Boolean) -> Unit) {
    Surface(
        onClick = { onToggle(!allowed) },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (entry.icon != null) {
                androidx.compose.foundation.Image(
                    painter = entry.icon,
                    contentDescription = null,
                    modifier = Modifier.size(36.dp),
                )
                Spacer(Modifier.width(12.dp))
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    entry.label,
                    style = MaterialTheme.typography.bodyLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    entry.packageName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Switch(checked = allowed, onCheckedChange = onToggle)
        }
    }
}

private data class AppEntry(
    val packageName: String,
    val label: String,
    val icon: Painter?,
)

/** Curated list of common Android apps users frequently log into and
 *  for which the accessibility fallback adds real value. We intersect
 *  this with the apps actually installed on the device, then show the
 *  result in a "Suggested" section at the top of the allowlist screen
 *  with an "Enable all" shortcut. Same idea as Bitwarden's "Linked
 *  apps" suggestions. */
private val SUGGESTED_LOGIN_APPS = setOf(
    // Email / messaging — these frequently embed WebViews for OAuth
    // sign-in flows (e.g. clicking a "log in to PS / Battle.net" link
    // in an email opens it in the email app's in-app browser).
    "com.google.android.gm",          // Gmail
    "com.microsoft.office.outlook",   // Outlook
    "com.fastmail.fastmail",
    "com.fsck.k9",                    // K-9 Mail
    "ch.protonmail.android",          // Proton Mail
    // Chat / social
    "com.discord",
    "com.snapchat.android",
    "com.reddit.frontpage",
    "com.twitter.android",
    "com.zhiliaoapp.musically",
    "com.instagram.android",
    "org.telegram.messenger",
    "org.thoughtcrime.securesms", // Signal
    "com.whatsapp",
    // Streaming / media
    "com.spotify.music",
    "tv.twitch.android.app",
    "com.netflix.mediaclient",
    // Productivity / collaboration
    "com.microsoft.teams",
    "com.Slack",
    "com.google.android.apps.docs",
    "com.linkedin.android",
    "com.github.android",
    "com.pinterest",
    // Gaming
    "com.valvesoftware.android.steam.community", // Steam
    "com.blizzard.bma",                          // Battle.net authenticator
    "com.blizzard.messenger",                    // Battle.net app
    "com.scee.psxandroid",                       // PlayStation app
    "com.playstation.mobilemessenger",
    "com.microsoft.xboxone.smartglass",          // Xbox
    "com.nintendo.znca",                          // Nintendo Switch Online
    "com.epicgames.fortnite",
    "com.epicgames.portal",
    // Banking / finance — common ones in DE/EU
    "de.dkb.portalapp",
    "de.commerzbanking.mobil",
    "de.postbank.finanzassistent",
    "com.paypal.android.p2pmobile",
)

private fun loadInstalledApps(pm: PackageManager): List<AppEntry> {
    // Only user-launchable apps — filters out system services that
    // would never have a login form anyway.
    val launcherIntent = android.content.Intent(android.content.Intent.ACTION_MAIN).apply {
        addCategory(android.content.Intent.CATEGORY_LAUNCHER)
    }
    val flags = if (android.os.Build.VERSION.SDK_INT >= 33) {
        PackageManager.ResolveInfoFlags.of(0L)
    } else null
    val resolved = if (flags != null) {
        pm.queryIntentActivities(launcherIntent, flags)
    } else {
        @Suppress("DEPRECATION")
        pm.queryIntentActivities(launcherIntent, 0)
    }
    val seen = HashSet<String>()
    val out = mutableListOf<AppEntry>()
    for (info in resolved) {
        val pkg = info.activityInfo?.packageName.orEmpty()
        if (pkg.isEmpty() || pkg in seen) continue
        seen.add(pkg)
        val appInfo = info.activityInfo.applicationInfo
        val label = pm.getApplicationLabel(appInfo).toString()
        val icon: Painter? = try {
            val drawable = pm.getApplicationIcon(appInfo)
            val bitmap = drawable.toBitmap(96, 96)
            BitmapPainter(bitmap.asImageBitmap())
        } catch (_: Throwable) {
            null
        }
        out += AppEntry(packageName = pkg, label = label, icon = icon)
    }
    return out
}

