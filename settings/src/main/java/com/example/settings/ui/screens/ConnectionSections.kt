package com.example.settings.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.ConnectionPicker
import com.example.settings.ui.components.HintText
import com.example.settings.ui.components.SectionCard

/** Everything the connection pickers can do, so screens pass one object instead of four callbacks. */
class ConnectionActions(
    val setGlobal: (Set<String>) -> Unit,
    val setForApp: (packageName: String, Set<String>) -> Unit,
    /** Adds a Wi-Fi network by name; returns its key so the caller can select it. */
    val addWifi: (String) -> String?,
    val forget: (String) -> Unit
)

/** Dashboard card: the global "browse only through these connections" list. */
@Composable
internal fun AllowedConnectionsCard(state: FirewallUiState, actions: ConnectionActions) {
    val net = state.networkContext
    SectionCard(modifier = Modifier.testTag("allowed_connections_card"), spacing = 6.dp) {
        Text("גלישה רק דרך חיבור מסוים", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        HintText(
            "בחר רשתות Wi-Fi או SIM שדרכם מותר לגלוש. מחוץ אליהם כל התעבורה חסומה. " +
                "לאפליקציה אפשר להגדיר רשימה משלה, והיא מחליפה את הרשימה הזו."
        )
        ConnectionPicker(
            scope = "global",
            known = state.settings.knownConnections,
            selected = state.settings.allowedConnections,
            currentKey = net.connectionKey,
            currentLabel = net.connectionLabel,
            emptyMeaning = "הרשימה ריקה: אין הגבלה, גלישה מותרת בכל חיבור.",
            onChange = actions.setGlobal,
            onAddWifi = actions.addWifi,
            onForget = actions.forget
        )
        if (state.settings.allowedConnections.isNotEmpty() && net.connectionKey.isEmpty()) {
            HintText(
                "שים לב: החיבור הנוכחי אינו מזוהה, ולכן הגלישה חסומה עד שיזוהה.",
                color = MaterialTheme.colorScheme.error
            )
        }
    }
}

/** Per-app section of the detail sheet: this app's own list (empty = follow the global list). */
@Composable
internal fun AppAllowedConnections(
    packageName: String,
    state: FirewallUiState,
    actions: ConnectionActions
) {
    val net = state.networkContext
    val own = state.settings.appAllowedConnections[packageName].orEmpty()
    Column(verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.testTag("app_allowed_connections")) {
        Text("גלישה רק דרך חיבור מסוים לאפליקציה זו:", style = MaterialTheme.typography.titleMedium)
        val global = state.settings.allowedConnections
        ConnectionPicker(
            scope = "app",
            known = state.settings.knownConnections,
            selected = own,
            currentKey = net.connectionKey,
            currentLabel = net.connectionLabel,
            emptyMeaning = if (global.isEmpty()) "הרשימה ריקה: אין הגבלה לאפליקציה זו."
            else "הרשימה ריקה: האפליקציה פועלת לפי הרשימה הגלובלית (${global.size} חיבורים).",
            onChange = { actions.setForApp(packageName, it) },
            onAddWifi = actions.addWifi,
            onForget = actions.forget
        )
    }
}
