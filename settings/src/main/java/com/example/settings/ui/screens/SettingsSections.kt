package com.example.settings.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.settings.ui.BackupFeedback
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.HintText
import com.example.settings.ui.components.SectionCard
import com.example.settings.ui.components.StatusPill

/** The "settings and detection" tab: a column of independent sections. */
@Composable
internal fun SettingsContent(
    state: FirewallUiState,
    backupFeedback: BackupFeedback?,
    onSetLoggingEnabled: (Boolean) -> Unit,
    onSetAutoProbe: (Boolean) -> Unit,
    onSetAdvancedSignatureProtection: (Boolean) -> Unit,
    onUpdateProbeConfig: (String, String, String) -> Unit,
    onRequestExport: () -> Unit,
    onRequestImport: () -> Unit,
    onDismissBackupFeedback: () -> Unit,
    onInstallCaCert: () -> Unit,
    onSaveCaCert: () -> Unit,
    onOpenVpnSettings: () -> Unit,
    onOpenBatterySettings: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        BackupSection(backupFeedback, onRequestExport, onRequestImport, onDismissBackupFeedback)
        CaCertSection(state.networkContext.localCaInstalled, onInstallCaCert, onSaveCaCert)
        SystemSettingsSection(onOpenVpnSettings, onOpenBatterySettings)
        TogglesSection(state, onSetLoggingEnabled, onSetAutoProbe)
        SignatureSection(state, onSetAdvancedSignatureProtection)
        ProbeConfigSection(state, onUpdateProbeConfig)
        Spacer(Modifier.size(12.dp))
    }
}

@Composable
private fun SettingsCard(content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) =
    SectionCard(corner = 14.dp, padding = 12.dp, content = content)

@Composable
private fun RowScope.SectionButton(text: String, tag: String? = null, outlined: Boolean, icon: androidx.compose.ui.graphics.vector.ImageVector? = null, onClick: () -> Unit) {
    val modifier = Modifier
        .weight(1f)
        .defaultMinSize(minHeight = 48.dp)
        .let { if (tag != null) it.testTag(tag) else it }
    val body: @Composable androidx.compose.foundation.layout.RowScope.() -> Unit = {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.size(6.dp))
        }
        Text(text, maxLines = 1)
    }
    if (outlined) OutlinedButton(onClick = onClick, modifier = modifier, content = body)
    else Button(onClick = onClick, modifier = modifier, content = body)
}

@Composable
private fun BackupSection(
    feedback: BackupFeedback?,
    onExport: () -> Unit,
    onImport: () -> Unit,
    onDismissFeedback: () -> Unit
) = SettingsCard {
    Text("גיבוי ושחזור הגדרות", style = MaterialTheme.typography.titleMedium)
    HintText("שמור את כל ההגדרות, חוקי האפליקציות ורשימות הכתובות לקובץ JSON, או שחזר מקובץ קיים.")
    if (feedback != null) {
        val background = if (feedback.isSuccess) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer
        val content = if (feedback.isSuccess) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .background(background)
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            HintText(feedback.message, color = content, modifier = Modifier.weight(1f))
            IconButton(onClick = onDismissFeedback, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Default.Close, contentDescription = "סגור הודעה", tint = content)
            }
        }
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        SectionButton("ייצוא לקובץ", "export_backup_button", outlined = false, icon = Icons.Default.UploadFile, onClick = onExport)
        SectionButton("ייבוא מקובץ", "import_backup_button", outlined = true, icon = Icons.Default.FolderOpen, onClick = onImport)
    }
}

@Composable
private fun CaCertSection(installed: Boolean, onInstall: () -> Unit, onSaveFile: () -> Unit) = SettingsCard {
    val tint = if (installed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Icon(Icons.Default.Security, contentDescription = null, tint = tint, modifier = Modifier.size(18.dp))
            Text("תעודת אבטחה לסינון נתיב (URL)", style = MaterialTheme.typography.titleMedium)
        }
        StatusPill(text = if (installed) "מותקנת ✓" else "לא מותקנת", color = tint)
    }
    HintText("נדרשת אך ורק כאשר מוגדר כלל לפי נתיב מדויק ב-HTTPS (למשל S.H/GG/RR). שאר האתרים אינם מפוענחים כלל.")
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        SectionButton("התקן תעודה", "install_ca_cert_settings_btn", outlined = false, onClick = onInstall)
        SectionButton("שמור קובץ .crt", "save_ca_cert_settings_btn", outlined = true, onClick = onSaveFile)
    }
}

@Composable
private fun SystemSettingsSection(onOpenVpnSettings: () -> Unit, onOpenBatterySettings: () -> Unit) = SettingsCard {
    Text("הגדרות מערכת אנדרואיד 16", style = MaterialTheme.typography.titleMedium)
    SystemButton(Icons.Default.Lock, "VPN תמידי + חסימת חיבורים ללא VPN", onOpenVpnSettings)
    SystemButton(Icons.Default.BatteryChargingFull, "החרגה מחיסכון בסוללה ליציבות VPN", onOpenBatterySettings)
}

@Composable
private fun SystemButton(icon: androidx.compose.ui.graphics.vector.ImageVector, text: String, onClick: () -> Unit) {
    OutlinedButton(onClick = onClick, modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp)) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.size(8.dp))
        Text(text)
    }
}

@Composable
private fun TogglesSection(
    state: FirewallUiState,
    onSetLoggingEnabled: (Boolean) -> Unit,
    onSetAutoProbe: (Boolean) -> Unit
) = SettingsCard {
    SwitchRow("רישום תעבורה ליומן", state.settings.loggingEnabled, onSetLoggingEnabled)
    SwitchRow("בדיקת נטפרי/אתרוג אוטומטית במעבר רשת", state.settings.autoProbeOnNetworkChange, onSetAutoProbe)
}

@Composable
private fun SwitchRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun SignatureSection(state: FirewallUiState, onSet: (Boolean) -> Unit) = SettingsCard {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text("הגנה מתקדמת — אימות חתימת אפליקציות", style = MaterialTheme.typography.titleMedium)
            if (state.settings.advancedSignatureProtection) {
                StatusPill(
                    text = "פעיל • ${state.protectedSignaturePackages.size} אפליקציות שמורות",
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
        Switch(
            checked = state.settings.advancedSignatureProtection,
            onCheckedChange = onSet,
            modifier = Modifier.testTag("advanced_signature_protection_switch")
        )
    }
    HintText(
        "רושם את החתימה הקריפטוגרפית (SHA-256) של כל אפליקציה עם הגדרות. בהתקנה מחדש עם אותה חתימה ההגדרות נשמרות; " +
            "אם החתימה שונה — ההגדרות של האפליקציה מתאפסות לברירת מחדל (הכל חסום)."
    )
}

@Composable
private fun ProbeConfigSection(state: FirewallUiState, onUpdate: (String, String, String) -> Unit) = SettingsCard {
    var netfreeUrl by remember(state.settings.netfreeProbeUrl) { mutableStateOf(state.settings.netfreeProbeUrl) }
    var etrogHost by remember(state.settings.etrogProbeHost) { mutableStateOf(state.settings.etrogProbeHost) }
    var etrogKeywords by remember(state.settings.etrogKeywords) { mutableStateOf(state.settings.etrogKeywords) }

    Text("התאמת בדיקות זיהוי נטפרי / אתרוג", style = MaterialTheme.typography.titleMedium)
    ProbeField(netfreeUrl, "כתובת בדיקת נטפרי") { netfreeUrl = it }
    ProbeField(etrogHost, "שרת בדיקת אתרוג/רימון") { etrogHost = it }
    ProbeField(etrogKeywords, "מילות מפתח בתעודה/DNS לאתרוג") { etrogKeywords = it }
    Button(
        onClick = { onUpdate(netfreeUrl, etrogHost, etrogKeywords) },
        modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp)
    ) { Text("שמור הגדרות זיהוי") }
}

@Composable
private fun ProbeField(value: String, label: String, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )
}
