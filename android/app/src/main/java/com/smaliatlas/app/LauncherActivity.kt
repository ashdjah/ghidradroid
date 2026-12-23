package com.smaliatlas.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log

/**
 * Invisible trampoline started by the launcher aliases (.LauncherDefault / .LauncherClassic).
 *
 * The aliases target this activity instead of MainActivity, so switching the launcher icon
 * never disables or finishes the activity the user is looking at. Disabling an alias that
 * targets the running task directly removes that task on some launchers (for example
 * HyperOS / POCO Launcher); MainActivity stays the task root with this trampoline.
 */
class LauncherActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED)
            }
            startActivity(intent)
        } catch (e: Exception) {
            Log.e(TAG, "Could not start MainActivity", e)
        } finally {
            // Theme.NoDisplay requires finish() before onResume completes.
            finish()
        }
    }

    companion object {
        private const val TAG = "SmaliAtlas"
    }
}
