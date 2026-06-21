package com.example.passwort_manager

import android.accessibilityservice.AccessibilityService
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.text.InputType
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.core.app.NotificationCompat

/**
 * Accessibility-based autofill — the same fallback Bitwarden / 1Password
 * use when Android's official Autofill Framework drops the request on
 * the floor (50–70% of real apps, including most modern Material 3
 * apps with custom field markup).
 *
 * Why a second autofill engine: AutofillService relies on apps
 * declaring `autofillHints` or using EditText with sensible inputType.
 * Lots of apps don't do either — Compose fields without
 * `Modifier.semantics`, WebViews that swallow the events, banking
 * apps that fight autofill on purpose. AccessibilityService bypasses
 * all of that: we watch the live UI tree directly.
 *
 * Privacy trade-off (genuine): this service can observe everything
 * the user sees and types. We're careful to:
 *   - Only react to events from the app that has the password field
 *   - Never log or persist field contents anywhere except the vault
 *     (and only when the user explicitly confirms save)
 *   - Skip events when the vault is locked (nothing to suggest)
 *
 * The user has to explicitly enable us under:
 *   Einstellungen → Bedienungshilfen → Installierte Dienste →
 *   Password Manager → toggle on
 * and confirm the system warning.
 */
class PasswortAccessibilityService : AccessibilityService() {

    companion object {
        private const val TAG = "PasswortA11y"
        // The channel IDs are versioned ("…_v2") because notification
        // channel settings (lockscreen visibility, importance, sound)
        // are immutable after creation. Bumping the suffix is the only
        // way to ship a new default — old channels are deleted in
        // ensureNotificationChannels.
        private const val FILL_CHANNEL = "fill_suggestions_v2"
        private const val SAVE_CHANNEL = "save_suggestions_v2"
        private val LEGACY_CHANNELS = listOf("fill_suggestions", "save_suggestions")
        /** Characters Android substitutes for hidden password chars in
         *  AccessibilityNodeInfo.getText() — '•', '●', '*', '·', '○',
         *  plus a couple of other common bullets seen in the wild. */
        private val MASK_GLYPHS = setOf('•', '●', '*', '·', '○', '∙', '◌', '⬤')

        /** Words that signal "this field is specifically a password" —
         *  matched against hintText, contentDescription, and resource
         *  IDs. Used by the login-form heuristic so a password node
         *  with no sibling username can still qualify as a login form
         *  if its own metadata mentions password. */
        private val PASSWORD_KEYWORDS = listOf(
            "password", "passwort", "pwd", "pass_word", "passw", "passcode",
        )

        /** Words that signal a field is *specifically* a username /
         *  email / user-identifier input. A plain "is editable text"
         *  isn't enough — Spotify's search bar and WhatsApp's caption
         *  field would qualify under the loose version and cause false
         *  positives. We only count siblings that match one of these. */
        private val USERNAME_KEYWORDS = listOf(
            "user", "email", "e_mail", "e-mail", "mail",
            "login", "identifier", "account", "phone",
            "benutzer", "nutzer", "anmelde",
        )

        /** Phrases that, when present in a *short* visible text node
         *  near the password field, signal "this is a login screen".
         *  Kept conservative on purpose — long generic words like
         *  "login" or "register" trip on app menu items ("Logout",
         *  "Register your phone in WhatsApp settings") that aren't
         *  login forms. Pair this with the short-text guard in
         *  treeHasLoginContext. */
        private val LOGIN_CONTEXT_PHRASES = listOf(
            "sign in", "sign-in",
            "log in", "log-in",
            "anmelden", "einloggen",
            "welcome back", "willkommen zurück",
            "se connecter", "iniciar sesión",
            "create account", "konto erstellen",
        )

        /** Lowercase substrings we treat as "this clickable was the
         *  Login / Sign-in button". Used to fire save-on-submit even
         *  when the form doesn't disappear immediately after the
         *  click (apps with a "logging in…" spinner before transition,
         *  Compose apps that keep the form composed during navigation). */
        private val LOGIN_KEYWORDS = listOf(
            "login", "log in", "log-in",
            "sign in", "sign-in", "signin",
            "anmelden", "einloggen", "weiter",
            "se connecter", "iniciar sesión",
            "submit", "continue", "next",
        )

        /** Browsers — always allowed for accessibility autofill since
         *  they're the canonical use case (the system Autofill Framework
         *  can't see web form content reliably in all of them). Users
         *  don't need to opt in to browsers individually. */
        val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "com.chrome.beta", "com.chrome.canary", "com.chrome.dev",
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "org.mozilla.fenix",
            "org.mozilla.fennec_fdroid",
            "org.mozilla.focus",
            "org.mozilla.klar",
            "com.brave.browser",
            "com.brave.browser_beta",
            "com.brave.browser_nightly",
            "com.duckduckgo.mobile.android",
            "com.microsoft.emmx", // Edge
            "com.opera.browser",
            "com.opera.browser.beta",
            "com.opera.mini.native",
            "com.opera.gx",
            "com.sec.android.app.sbrowser", // Samsung Internet
            "com.sec.android.app.sbrowser.beta",
            "com.vivaldi.browser",
            "com.kiwibrowser.browser",
            "acr.browser.lightning",
            "us.spotco.fennec_dos",
            "io.github.huskydg.fmd", // Fennec-based forks
        )

        const val ACTION_FILL = "com.example.passwort_manager.ACTION_A11Y_FILL"
        const val ACTION_SAVE = "com.example.passwort_manager.ACTION_A11Y_SAVE"
        const val EXTRA_ACCOUNT_NAME = "pwm_a11y_account_name"
        const val EXTRA_USERNAME = "pwm_a11y_username"
        const val EXTRA_PASSWORD = "pwm_a11y_password"
        const val EXTRA_HOST = "pwm_a11y_host"

        /** Active service instance, used by FillTriggerActivity to push
         *  text into the field tree without rebuilding the lookup. */
        @Volatile
        var instance: PasswortAccessibilityService? = null
    }

    /** What we last saw on screen — used to detect "form gone → save". */
    private var lastPackageWithPassword: String? = null
    private var lastTypedUsername: String? = null
    private var lastTypedPassword: String? = null
    /** The password-input node IDs we last surfaced a fill prompt for —
     *  prevents the notification from re-firing on every UI event in
     *  the same screen state. */
    private var lastFillKey: String? = null
    /** Hard-block list — packages where we ALWAYS skip the accessibility
     *  service, even if the user added them to their allowlist. Limited
     *  to genuine system surfaces whose "password" field is the device
     *  PIN / SIM PIN / lock-pattern, not a user-domain credential.
     *
     *  Noisy consumer apps (chat composers, music search bars, etc.)
     *  used to live here too, but that meant a user who DID want
     *  accessibility autofill for, say, Spotify couldn't get it. They're
     *  now handled by the default-deny + allowlist flow: silent until
     *  the user opts the app in via Settings → Accessibility-fill apps. */
    private val systemPackageBlocklist = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.keyguard",
        "com.android.inputmethod.latin",
        "com.android.permissioncontroller",
        "com.google.android.gms",
        "com.google.android.googlequicksearchbox",
        "com.google.android.apps.nexuslauncher",
        "com.nothing.launcher",
        "com.nothing.systemui",
    )

    /** "Quick-fill" pending request: when the user picks an account in
     *  our picker activity, we stash its (username, password) here so
     *  the next AccessibilityEvent firing on a password field will
     *  inject them, regardless of host match. Cleared as soon as it
     *  fires or 30s elapse — we don't want stale credentials lurking. */
    @Volatile
    private var pendingFillRequest: PendingFill? = null

    private data class PendingFill(
        val username: String,
        val password: String,
        val expiresAtMillis: Long,
    )

    /** Active notification IDs by package, so we can cancel a stale
     *  "Tap to fill" once the user has clearly moved past it (typed
     *  something themselves, navigated to a different app, etc.). */
    private val activeFillNotifByPkg = mutableMapOf<String, Int>()

    /** Main-looper handler used by [handleClicked]'s short
     *  "wait-for-the-last-text-change" delay before firing save. */
    private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        ensureNotificationChannels()
        Log.i(TAG, "accessibility service connected")
    }

    override fun onUnbind(intent: Intent?): Boolean {
        instance = null
        return super.onUnbind(intent)
    }

    override fun onInterrupt() {
        // Required override — nothing to do.
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val ev = event ?: return
        // We process events regardless of vault lock state — when
        // locked we still want to surface an "Unlock to fill" chip so
        // the user can act on it. Per-stage lock checks below decide
        // which notification we actually post.

        val pkg = ev.packageName?.toString().orEmpty()
        if (pkg.isEmpty() || pkg == packageName) return // skip ourselves
        // SystemUI / lockscreen / launcher passcodes are not credentials
        // we should save — they're the device PIN itself.
        if (pkg in systemPackageBlocklist) return

        // Default-deny: only fire for browsers (hardcoded) or apps the
        // user explicitly added to the allowlist in Settings. This is
        // the architectural fix for false-positive chips / save prompts
        // in chat apps, search bars, photo composers, etc. Mirrors the
        // approach KeePassDX / Bitwarden / 1Password use.
        //
        // Exception: when the user has explicitly initiated a Quick-Fill
        // request via the QS tile, we honor it regardless of allowlist —
        // they showed clear intent by tapping the tile and picking an
        // account. Without this exception Discord (etc.) wouldn't even
        // receive the inject after the picker closes.
        val hasPendingQuickFill = pendingFillRequest != null
        if (!hasPendingQuickFill &&
            pkg !in BROWSER_PACKAGES &&
            pkg !in AppSettings.accessibilityAllowedApps
        ) {
            return
        }

        // Window switch — the prior package's "Tap to fill" prompt is
        // about a screen that's no longer in front of the user. Drop it.
        // Also reset the de-dupe key so that re-entering a login screen
        // (close Discord → reopen Discord) re-fires the chip instead of
        // silently swallowing it as a "we already showed this" event.
        if (ev.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            cancelStaleFillNotifs(currentPkg = pkg)
            lastFillKey = null
        }

        when (ev.eventType) {
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            AccessibilityEvent.TYPE_VIEW_FOCUSED -> {
                handleEvent(pkg)
            }
            AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED -> {
                handleTextChanged(ev, pkg)
            }
            AccessibilityEvent.TYPE_VIEW_CLICKED -> {
                handleClicked(ev, pkg)
            }
        }
    }

    /** Heuristic submit detector. Apps that show a "logging in…"
     *  spinner before navigating, or apps that simply leave the form
     *  composed while transitioning, don't reliably fire a
     *  TYPE_WINDOW_STATE_CHANGED when the user submits. Catching the
     *  click on a button labeled Login / Sign in / Anmelden tells us
     *  the user pressed submit — fire save unconditionally (after a
     *  small delay so the password's last TEXT_CHANGED can land). */
    private fun handleClicked(event: AccessibilityEvent, pkg: String) {
        if (lastPackageWithPassword != pkg) return
        val src = event.source ?: return
        val label = (src.text?.toString() ?: src.contentDescription?.toString() ?: "")
            .lowercase()
            .trim()
        if (label.isEmpty() || label.length > 40) return // not a button label
        if (LOGIN_KEYWORDS.none { label.contains(it) }) return
        val pw = lastTypedPassword.orEmpty()
        val user = lastTypedUsername.orEmpty()
        if (pw.isEmpty() && user.isEmpty()) return
        mainHandler.postDelayed({
            if (lastPackageWithPassword != pkg) return@postDelayed
            if (lastTypedPassword.isNullOrEmpty() && lastTypedUsername.isNullOrEmpty()) {
                return@postDelayed
            }
            offerSave(pkg)
            clearCaptureTracking()
        }, 600L)
    }

    /** Cancels active fill notifications for every package except
     *  the one currently in front. Called on window changes so a
     *  "Tap to fill (Discord)" prompt doesn't survive the user
     *  switching to Maps. */
    private fun cancelStaleFillNotifs(currentPkg: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val stale = activeFillNotifByPkg.entries.filter { it.key != currentPkg }
        for ((pkg, id) in stale) {
            nm.cancel(id)
            activeFillNotifByPkg.remove(pkg)
        }
    }

    /** Scan the active window's UI tree for a password field. If
     *  found, look up matching credentials and surface a fill
     *  notification. If we previously saw a password field for [pkg]
     *  and it's gone now, treat that as a submit and offer save. */
    private fun handleEvent(pkg: String) {
        val root = rootInActiveWindow ?: return
        val pwNode = findPasswordField(root)

        if (pwNode != null) {
            // Quick-fill priority: user picked an account in our
            // picker and bounced back to the original app — silently
            // inject without showing a notification.
            consumePendingFillRequest(root, pwNode)
            checkForFillSuggestion(root, pwNode, pkg)
        } else if (
            lastPackageWithPassword == pkg &&
            !lastTypedPassword.isNullOrEmpty()
        ) {
            offerSave(pkg)
            clearCaptureTracking()
        }
    }

    private fun consumePendingFillRequest(
        root: AccessibilityNodeInfo,
        pwNode: AccessibilityNodeInfo,
    ) {
        val req = pendingFillRequest ?: return
        if (System.currentTimeMillis() > req.expiresAtMillis) {
            pendingFillRequest = null
            return
        }
        val userNode = findUsernameField(root, pwNode)
        if (userNode != null && req.username.isNotEmpty()) {
            setText(userNode, req.username)
        }
        setText(pwNode, req.password)
        pendingFillRequest = null
        Log.i(TAG, "consumed pending quick-fill request")
    }

    /** Public entry point — the picker activity calls this when the
     *  user selects an account. The credentials are queued for the
     *  next visible password field across any app. */
    fun queueQuickFill(username: String, password: String) {
        if (password.isEmpty()) return
        pendingFillRequest = PendingFill(
            username = username,
            password = password,
            // 30s gives the user time to dismiss the picker, swap
            // apps, focus the field, etc. — beyond that the request
            // is almost certainly forgotten and should not autofill
            // some other form by accident.
            expiresAtMillis = System.currentTimeMillis() + 30_000L,
        )
    }

    private fun handleTextChanged(event: AccessibilityEvent, pkg: String) {
        val source = event.source ?: return
        val text = source.text?.toString().orEmpty()
        if (text.isEmpty()) return

        if (isPasswordNode(source)) {
            // Skip pure-mask strings (the framework occasionally
            // dispatches "•••••" mid-flight) so we don't clobber a
            // real value already captured. Otherwise store whatever
            // we got — perfect characters when the OS doesn't mask
            // event-time text, partial mask when it does (the user
            // can fix it in SaveActivity).
            if (!looksLikePasswordMask(text)) {
                lastTypedPassword = text
            }
            lastPackageWithPassword = pkg
            // The user is actively typing — they don't need our
            // "Tap to fill" suggestion anymore.
            cancelFillNotifFor(pkg)
            return
        }

        // Adjacent text input — treat as the username if we've already
        // seen a password field for this package.
        if (lastPackageWithPassword == pkg && isTextLikeNode(source)) {
            lastTypedUsername = text
        }
    }

    /** True if [s] consists entirely of a single mask glyph the OS
     *  substitutes for hidden password characters. We use this to
     *  skip events that would otherwise overwrite a real value with
     *  bullets. Non-all-mask strings (e.g. "•••••3") are still
     *  stored — the user can correct them in the save form. */
    private fun looksLikePasswordMask(s: String): Boolean {
        if (s.length < 2) return false
        val first = s[0]
        if (first !in MASK_GLYPHS) return false
        return s.all { it == first }
    }

    private fun cancelFillNotifFor(pkg: String) {
        val id = activeFillNotifByPkg.remove(pkg) ?: return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.cancel(id)
    }

    private fun checkForFillSuggestion(
        root: AccessibilityNodeInfo,
        pwNode: AccessibilityNodeInfo,
        pkg: String,
    ) {
        // Find the username field in the same form.
        val userNode = findUsernameField(root, pwNode)
        val webDomain = extractWebDomain(root)

        // Branch on vault lock state. When unlocked we can look up
        // matches and propose a specific account. When locked we
        // post a generic "Unlock to fill" chip; tapping it opens
        // LockedFillActivity which prompts for the master, unlocks,
        // looks up matches, queues a fill, and returns the user to
        // the source app.
        if (VaultState.isUnlocked) {
            val matches = VaultState.findByHostOrPackage(
                webDomain = webDomain,
                packageName = pkg,
            )
            Log.i(
                TAG,
                "checkForFillSuggestion: pkg=$pkg host=$webDomain matches=${matches.size}",
            )
            val key = "$pkg|${pwNode.viewIdResourceName}|${matches.firstOrNull()?.name.orEmpty()}"
            if (key != lastFillKey) {
                lastFillKey = key
                if (matches.isNotEmpty()) {
                    showFillNotification(matches.first(), webDomain.ifEmpty { pkg })
                }
            }
        } else {
            val key = "LOCKED|$pkg|${pwNode.viewIdResourceName}"
            if (key != lastFillKey) {
                lastFillKey = key
                showLockedFillNotification(webDomain.ifEmpty { pkg }, pkg)
            }
        }

        // Track the capture target for later save AND re-read the
        // username from the live tree. This recovers the truncation
        // case where TYPE_VIEW_TEXT_CHANGED events arrived partially
        // ("test.test2" → "test."). We deliberately do NOT re-read
        // the password field's .text: Android returns its masked form
        // ("•••••") which would clobber the real characters we got
        // off the text-change events. The password stays whatever we
        // last captured from TEXT_CHANGED.
        lastPackageWithPassword = pkg
        val userText = userNode?.text?.toString().orEmpty()
        if (
            userText.isNotEmpty() &&
            !looksLikePasswordMask(userText) &&
            userText != lastTypedPassword
        ) {
            lastTypedUsername = userText
        }
    }

    /** Push the saved (username, password) into the focused fields
     *  via ACTION_SET_TEXT. Called from [FillTriggerActivity] when
     *  the user taps our notification. */
    fun fillCurrentForm(username: String, password: String) {
        val root = rootInActiveWindow ?: return
        val pwNode = findPasswordField(root) ?: return
        val userNode = findUsernameField(root, pwNode)

        if (userNode != null && username.isNotEmpty()) {
            setText(userNode, username)
        }
        setText(pwNode, password)
        Log.i(TAG, "filled (user=${username.isNotEmpty()}, pw=true)")
    }

    private fun setText(node: AccessibilityNodeInfo, text: String) {
        val args = android.os.Bundle().apply {
            putCharSequence(
                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                text,
            )
        }
        node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    private fun clearCaptureTracking() {
        lastPackageWithPassword = null
        lastTypedUsername = null
        lastTypedPassword = null
        lastFillKey = null
    }

    /** True if [s] contains any mask glyph anywhere — distinct from
     *  [looksLikePasswordMask] which only matches strings entirely made
     *  of one mask char. A typical partial capture is "•••••3" — most
     *  chars masked, last one through; this returns true for it. */
    private fun containsMaskGlyph(s: String): Boolean =
        s.any { it in MASK_GLYPHS }

    // ===================== Tree walking =====================

    private fun findPasswordField(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        // Only accept nodes that explicitly carry the AccessibilityNodeInfo
        // .isPassword flag. The inputType-fallback heuristic was the
        // source of most false positives — Spotify's search bar,
        // WhatsApp's caption field, and various Compose inputs trip the
        // inputType-variation check without being passwords. The
        // isPassword flag has been reliable since API 18; modern Android
        // apps and Compose set it correctly.
        val candidate = findFirst(root) {
            it.isPassword && it.isEditable && it.isVisibleToUser
        } ?: return null
        // Even the strong isPassword flag isn't enough by itself —
        // Compose apps mark PIN entries, "delete account" prompts,
        // settings password-change fields and the like with the same
        // flag. Require corroborating signals that this is a real
        // login form (KeePassDX / Bitwarden's approach).
        val ok = looksLikeLoginForm(root, candidate)
        if (!ok) {
            // Diagnostic: log which corroborating signals we did /
            // didn't find so we can tell why a legitimate login form
            // (e.g. PS / Battle.net in a webview) might be rejected.
            val hasUser = findUsernameField(root, candidate) != null
            val pwMention = nodeMentionsPassword(candidate)
            val ctx = treeHasLoginContext(root)
            Log.i(
                TAG,
                "REJECT password field — userLike=$hasUser pwMention=$pwMention loginPhrase=$ctx",
            )
        }
        return if (ok) candidate else null
    }

    /** Multi-signal login-form heuristic. Strict 2-of-3 rule — single
     *  signals aren't reliable enough on real-world Android UIs.
     *
     *  Why a single signal isn't enough:
     *    - Spotify's playlist search bar has a sibling filter input,
     *      so a "lone sibling text editable" check would pass.
     *    - WhatsApp's photo caption sits next to a search field.
     *    - Tons of apps have "Sign in" in their settings sidebar,
     *      so a plain "tree contains login phrase" check is loose.
     *
     *  Signals (need at least two):
     *    1. A *username-like* sibling field — text-editable whose
     *       hintText / resource-id / contentDescription contains
     *       email / user / login / etc. Plain text inputs don't count.
     *    2. The password node's own hintText, resource-id, or
     *       contentDescription mentions password / pwd / passwort.
     *    3. Visible non-editable text on the screen contains a login
     *       phrase like "Sign in", "Log in", "Anmelden", "Welcome back". */
    private fun looksLikeLoginForm(
        root: AccessibilityNodeInfo,
        pwNode: AccessibilityNodeInfo,
    ): Boolean {
        var signals = 0
        if (findUsernameField(root, pwNode) != null) signals++
        if (nodeMentionsPassword(pwNode)) signals++
        if (treeHasLoginContext(root)) signals++
        return signals >= 2
    }

    private fun nodeMentionsPassword(node: AccessibilityNodeInfo): Boolean {
        val id = node.viewIdResourceName.orEmpty().lowercase()
        val hint = node.hintText?.toString()?.lowercase().orEmpty()
        val desc = node.contentDescription?.toString()?.lowercase().orEmpty()
        return PASSWORD_KEYWORDS.any { kw ->
            id.contains(kw) || hint.contains(kw) || desc.contains(kw)
        }
    }

    /** True if any visible non-editable text node anywhere in [root]
     *  contains a login-page indicator phrase. Cheap: just walks the
     *  tree once and string-matches. Bounded by tree size, which is
     *  small for app screens (a few hundred nodes). */
    private fun treeHasLoginContext(root: AccessibilityNodeInfo): Boolean {
        var found = false
        walkPreorder(root) { node ->
            val txt = node.text?.toString()?.lowercase().orEmpty()
            if (txt.isNotEmpty() && txt.length <= 80) {
                if (LOGIN_CONTEXT_PHRASES.any { txt.contains(it) }) {
                    found = true
                    return@walkPreorder false
                }
            }
            true
        }
        return found
    }

    /** The username field for a real login form is a text-editable
     *  whose metadata (hint / resource-id / content-description)
     *  identifies it as an email / user / login input. Plain text
     *  editables (search bars, message composers, caption fields)
     *  do NOT qualify — that's how we used to misfire in Spotify
     *  and WhatsApp.
     *
     *  Returns the username-LIKE editable nearest above the password
     *  field (i.e. the most recent one in pre-order tree walking). */
    private fun findUsernameField(
        root: AccessibilityNodeInfo,
        pwNode: AccessibilityNodeInfo,
    ): AccessibilityNodeInfo? {
        val pwId = pwNode.uniqueIdSafe()
        val candidates = mutableListOf<AccessibilityNodeInfo>()
        var foundPw = false
        walkPreorder(root) { node ->
            if (node.uniqueIdSafe() == pwId) {
                foundPw = true
                return@walkPreorder !foundPw
            }
            if (isTextLikeNode(node) && node.isEditable && node.isVisibleToUser &&
                isUsernameLikeNode(node)
            ) {
                candidates += node
            }
            true
        }
        return candidates.lastOrNull()
    }

    /** True if [node]'s metadata identifies it as an email / username /
     *  account-identifier field. Plain text editables (search bars,
     *  message composers, captions) are deliberately excluded. */
    private fun isUsernameLikeNode(node: AccessibilityNodeInfo): Boolean {
        val id = node.viewIdResourceName.orEmpty().lowercase()
        val hint = node.hintText?.toString()?.lowercase().orEmpty()
        val desc = node.contentDescription?.toString()?.lowercase().orEmpty()
        return USERNAME_KEYWORDS.any { kw ->
            id.contains(kw) || hint.contains(kw) || desc.contains(kw)
        }
    }

    private fun extractWebDomain(root: AccessibilityNodeInfo): String {
        // Browsers expose the URL bar's current address via accessibility,
        // but the resource ID varies per browser. Cover the common ones:
        //   - Chrome / Brave / Edge: "url_bar"
        //   - generic AOSP fork:     "location_bar", "address_bar"
        //   - Firefox (Fenix):       "mozac_browser_toolbar_url_view"
        //   - DuckDuckGo:            "omnibarTextInput"
        //   - misc forks:            "toolbar_url", "browser_url_text"
        // Without these aliases, Firefox falls back to package name
        // (org.mozilla.firefox) which doesn't match any vault host.
        var found = ""
        walkPreorder(root) { node ->
            val id = node.viewIdResourceName.orEmpty().lowercase()
            val matches = id.contains("url_bar") ||
                id.contains("location_bar") ||
                id.contains("address_bar") ||
                id.contains("url_view") ||
                id.contains("mozac_browser_toolbar") ||
                id.contains("omnibar") ||
                id.contains("toolbar_url") ||
                id.contains("browser_url")
            if (matches) {
                val text = node.text?.toString().orEmpty()
                if (text.isNotEmpty()) {
                    found = text
                    return@walkPreorder false
                }
            }
            true
        }
        return hostFromUrlString(found)
    }

    private fun hostFromUrlString(s: String): String {
        if (s.isBlank()) return ""
        val trimmed = s.trim()
        val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        return try {
            android.net.Uri.parse(withScheme).host.orEmpty()
        } catch (_: Throwable) { "" }
    }

    private fun walkPreorder(
        node: AccessibilityNodeInfo,
        visitor: (AccessibilityNodeInfo) -> Boolean,
    ) {
        if (!visitor(node)) return
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            walkPreorder(child, visitor)
        }
    }

    private fun findFirst(
        root: AccessibilityNodeInfo,
        predicate: (AccessibilityNodeInfo) -> Boolean,
    ): AccessibilityNodeInfo? {
        var found: AccessibilityNodeInfo? = null
        walkPreorder(root) { node ->
            if (predicate(node)) { found = node; false } else true
        }
        return found
    }

    private fun isPasswordNode(node: AccessibilityNodeInfo): Boolean {
        // Newer API: AccessibilityNodeInfo.isPassword().
        if (node.isPassword) return true
        // Older fallback via input type.
        val it = node.inputType
        val variation = it and InputType.TYPE_MASK_VARIATION
        val cls = it and InputType.TYPE_MASK_CLASS
        if (cls != InputType.TYPE_CLASS_TEXT) return false
        return variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
            variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
            variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
    }

    private fun isTextLikeNode(node: AccessibilityNodeInfo): Boolean {
        if (node.isPassword) return false
        val it = node.inputType
        val cls = it and InputType.TYPE_MASK_CLASS
        if (cls == 0) {
            // No input type — but className says EditText / TextInput.
            val cn = node.className?.toString().orEmpty()
            return cn.contains("EditText", ignoreCase = true) ||
                cn.contains("TextInput", ignoreCase = true)
        }
        return cls == InputType.TYPE_CLASS_TEXT
    }

    // ===================== Notification UX =====================

    private fun ensureNotificationChannels() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // Drop pre-v2 channels so they stop appearing in the system
            // notification settings list as orphans.
            for (legacy in LEGACY_CHANNELS) nm.deleteNotificationChannel(legacy)
            if (nm.getNotificationChannel(FILL_CHANNEL) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        FILL_CHANNEL,
                        "Autofill suggestions",
                        NotificationManager.IMPORTANCE_HIGH,
                    ).apply {
                        description = "Tap to autofill saved credentials into the focused form."
                        // Hide content on the lockscreen — we never want
                        // "Fill account@host" to show before the phone is
                        // unlocked.
                        lockscreenVisibility = Notification.VISIBILITY_SECRET
                    },
                )
            }
            if (nm.getNotificationChannel(SAVE_CHANNEL) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        SAVE_CHANNEL,
                        "Save credential prompts",
                        NotificationManager.IMPORTANCE_DEFAULT,
                    ).apply {
                        description = "Tap to save a newly-entered credential to the vault."
                        lockscreenVisibility = Notification.VISIBILITY_SECRET
                    },
                )
            }
        }
    }

    private fun showFillNotification(account: Account, host: String) {
        // Broadcast (not Activity) so the target app keeps focus while
        // the inject happens — no transparent-Activity flicker.
        val intent = Intent(this, FillBroadcastReceiver::class.java).apply {
            action = ACTION_FILL
            putExtra(EXTRA_ACCOUNT_NAME, account.name)
            putExtra(EXTRA_USERNAME, account.username)
            putExtra(EXTRA_PASSWORD, account.password)
            putExtra(EXTRA_HOST, host)
        }
        val pi = PendingIntent.getBroadcast(
            this, account.hashCode(), intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(this, FILL_CHANNEL)
            .setSmallIcon(R.drawable.ic_lock_status)
            .setColor(0xFF9C82FF.toInt())
            .setContentTitle("Fill ${account.name}")
            .setContentText(if (account.username.isNotEmpty())
                "Tap to fill ${account.username}@$host"
            else "Tap to fill credentials for $host")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setAutoCancel(true)
            // Auto-dismiss after 20s — by then the user has either
            // tapped, started typing (which cancels via the text-change
            // path), or moved on.
            .setTimeoutAfter(20_000L)
            .setContentIntent(pi)
            .build()
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val notifId = ("fill_" + host + "_" + account.hashCode()).hashCode()
        // Track so we can cancel proactively when the user is clearly
        // past needing this suggestion.
        activeFillNotifByPkg[lastPackageWithPassword.orEmpty().ifEmpty { host }] = notifId
        nm.notify(notifId, notif)
    }

    /** Locked-vault counterpart to [showFillNotification]. Tapping
     *  this chip opens [LockedFillActivity] which prompts for the
     *  master password / biometric, unlocks the vault, looks up
     *  matching accounts for the captured (host, pkg), queues a
     *  Quick-Fill via [queueQuickFill], and finishes back to the
     *  source app. */
    private fun showLockedFillNotification(host: String, pkg: String) {
        val intent = Intent(this, LockedFillActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
            putExtra(LockedFillActivity.EXTRA_HOST, host)
            putExtra(LockedFillActivity.EXTRA_PACKAGE, pkg)
        }
        val pi = PendingIntent.getActivity(
            this, ("locked_" + pkg).hashCode(), intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(this, FILL_CHANNEL)
            .setSmallIcon(R.drawable.ic_lock_status)
            .setColor(0xFF9C82FF.toInt())
            .setContentTitle("Unlock to fill")
            .setContentText("Tap to unlock and fill credentials for $host")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setAutoCancel(true)
            .setTimeoutAfter(20_000L)
            .setContentIntent(pi)
            .build()
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val notifId = ("fillLocked_" + host).hashCode()
        activeFillNotifByPkg[pkg] = notifId
        nm.notify(notifId, notif)
    }

    private fun offerSave(pkg: String) {
        // Form's gone — any "Tap to fill" prompt from before submit is
        // now stale (the field it was filling no longer exists).
        cancelFillNotifFor(pkg)
        val username = lastTypedUsername.orEmpty()
        val rawPassword = lastTypedPassword.orEmpty()
        // Nothing typed at all — not a real form submit, just a
        // window churn. Skip.
        if (rawPassword.isEmpty() && username.isEmpty()) return

        // Partial capture: the OS masked some characters before our
        // event handler saw them ("•••••3"). Don't try to save garbage —
        // open the form with the password blanked + a "type it" banner
        // so the user can correct it. Username is preserved (never
        // masked) and host matching still drives Update-vs-New.
        val partial = rawPassword.isEmpty() || containsMaskGlyph(rawPassword)
        val password = if (partial) "" else rawPassword

        if (!partial) {
            // Skip the prompt entirely if we already have an exact
            // match in the vault — no point asking the user to "save"
            // the same credential they just used to log in. Only valid
            // when we have a real password to compare; partial-capture
            // skips this shortcut so the user can still pick Update.
            val matches = VaultState.findByHostOrPackage(
                webDomain = "",
                packageName = pkg,
            )
            val exactMatch = matches.any { acc ->
                acc.username.trim().equals(username.trim(), ignoreCase = true) &&
                    acc.password == password
            }
            if (exactMatch) return
        }

        val intent = Intent(this, SaveActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
            putExtra(SaveActivity.EXTRA_CAPTURED_USERNAME, username)
            putExtra(SaveActivity.EXTRA_CAPTURED_PASSWORD, password)
            putExtra(SaveActivity.EXTRA_HOST, pkg)
            putExtra(SaveActivity.EXTRA_PACKAGE, pkg)
            putExtra(SaveActivity.EXTRA_CAPTURE_PARTIAL, partial)
        }
        val pi = PendingIntent.getActivity(
            this, pkg.hashCode(), intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(this, SAVE_CHANNEL)
            .setSmallIcon(R.drawable.ic_lock_status)
            .setColor(0xFF9C82FF.toInt())
            .setContentTitle("Save credential?")
            .setContentText("Save ${if (username.isNotEmpty()) "$username " else ""}for $pkg")
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setAutoCancel(true)
            // Auto-dismiss after 30s — if the user hasn't tapped by
            // then they've moved on; the shade should stay clean.
            .setTimeoutAfter(30_000L)
            .setContentIntent(pi)
            .build()
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(("save_" + pkg).hashCode(), notif)
    }
}

private fun AccessibilityNodeInfo.uniqueIdSafe(): String {
    return viewIdResourceName?.takeIf { it.isNotEmpty() } ?: hashCode().toString()
}
