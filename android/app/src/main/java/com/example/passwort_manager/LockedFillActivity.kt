@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package com.example.passwort_manager

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import com.example.passwort_manager.ui.theme.Passwort_ManagerTheme

/**
 * Locked-vault counterpart to [FillBroadcastReceiver]. Tapping the
 * accessibility "Unlock to fill" chip launches this activity, which:
 *
 *   1. Prompts for the master password / biometric (re-uses the
 *      [UnlockForAutofill] composable from the Autofill Framework
 *      flow — identical UI, fewer paths to maintain).
 *   2. On success, looks up the captured (host, package) against the
 *      now-unlocked vault.
 *   3. If a match exists, queues a Quick-Fill via
 *      [PasswortAccessibilityService.queueQuickFill] — the
 *      accessibility service consumes it on the next event after
 *      the user is bounced back to the source app.
 *   4. Calls [finishAndRemoveTask] so Android puts the source app
 *      (Discord, Firefox, …) back in the foreground rather than
 *      leaving the manager on screen.
 *
 * Runs in its own task (`taskAffinity=""` in the manifest) so the
 * finish-and-remove cleanly returns to the source app rather than
 * uncovering MainActivity behind us.
 */
class LockedFillActivity : FragmentActivity() {

    companion object {
        const val EXTRA_HOST = "pwm_locked_fill_host"
        const val EXTRA_PACKAGE = "pwm_locked_fill_package"
    }

    private var host: String = ""
    private var sourcePackage: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        host = intent.getStringExtra(EXTRA_HOST).orEmpty()
        sourcePackage = intent.getStringExtra(EXTRA_PACKAGE).orEmpty()
        if (host.isEmpty() && sourcePackage.isEmpty()) {
            // No context — nothing useful we can do.
            finishToSourceApp(); return
        }

        setContent {
            Passwort_ManagerTheme(darkTheme = true) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    UnlockForAutofill(
                        host = host.ifEmpty { sourcePackage },
                        onCancel = ::finishToSourceApp,
                        onUnlocked = { accounts ->
                            queueFillForBestMatch(accounts)
                            finishToSourceApp()
                        },
                    )
                }
            }
        }
    }

    /** Pick the best vault match for the captured (host, package) and
     *  queue its credentials in the accessibility service. The service
     *  consumes the queue on its next event after focus returns to the
     *  source app. */
    private fun queueFillForBestMatch(accounts: List<Account>) {
        // VaultState.findByHostOrPackage handles the precedence (URL
        // host match > package-derived match) the same way the
        // unlocked-path chip does.
        val matches = VaultState.findByHostOrPackage(
            webDomain = host,
            packageName = sourcePackage,
        )
        val pick = matches.firstOrNull() ?: accounts.firstOrNull() ?: return
        PasswortAccessibilityService.instance?.queueQuickFill(
            username = pick.username,
            password = pick.password,
        )
    }

    /** Close this activity and drop its task so the user is returned
     *  to whatever app they were trying to log into. */
    private fun finishToSourceApp() {
        finishAndRemoveTask()
    }
}
