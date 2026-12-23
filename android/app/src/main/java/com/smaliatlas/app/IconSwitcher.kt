package com.smaliatlas.app
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
/**
 * Switches the launcher icon between the two activity-alias entries declared in
 * AndroidManifest.xml (.LauncherDefault and .LauncherClassic). Both aliases target
 * the invisible LauncherActivity trampoline, not MainActivity: disabling an alias
 * that targets the running task directly removes that task on some launchers
 * (HyperOS / POCO Launcher). Launchers cache icons per component name, so enabling
 * a different alias is what makes a different icon visible without reinstalling.
 */
class IconSwitcher(context: Context) {
private val appContext = context.applicationContext
private val packageManager = appContext.packageManager
private val aliases = mapOf(
STYLE_DEFAULT to ComponentName(appContext.packageName, appContext.packageName + ".LauncherDefault"),
STYLE_CLASSIC to ComponentName(appContext.packageName, appContext.packageName + ".LauncherClassic")
)
/** Returns "classic" when the classic alias is enabled, otherwise "default". */
fun current(): String {
if (state(aliases.getValue(STYLE_CLASSIC)) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) return STYLE_CLASSIC
return STYLE_DEFAULT
}
/**
 * Enables the alias for [style] and disables the other alias. Unknown styles are rejected.
 * The wanted alias is enabled before the other one is disabled, so at least one launcher
 * entry stays enabled throughout the switch.
 */
@Synchronized
fun apply(style: String): Boolean {
val wanted = aliases[style] ?: return false
return try {
setState(wanted, PackageManager.COMPONENT_ENABLED_STATE_ENABLED)
for ((name, component) in aliases) {
if (name != style) {
setState(component, PackageManager.COMPONENT_ENABLED_STATE_DISABLED)
}
}
true
} catch (e: Exception) {
Log.e(TAG, "Could not switch the launcher icon to " + style, e)
false
}
}
private fun setState(component: ComponentName, enabledState: Int) {
if (state(component) != enabledState) {
packageManager.setComponentEnabledSetting(component, enabledState, PackageManager.DONT_KILL_APP)
}
}
private fun state(component: ComponentName): Int = packageManager.getComponentEnabledSetting(component)
companion object {
private const val TAG = "SmaliAtlas"
const val STYLE_DEFAULT = "default"
const val STYLE_CLASSIC = "classic"
}
}
