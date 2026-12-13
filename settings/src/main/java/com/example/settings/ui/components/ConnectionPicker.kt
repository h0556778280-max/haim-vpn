package com.example.settings.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.settings.model.ConnectionIdentity
import com.example.settings.model.KnownConnection

/** One choice in the picker: a known connection, or a selected key that is no longer in the known list. */
internal data class ConnectionChoice(val key: String, val label: String, val known: Boolean)

/** Known connections first, then any selected key the device has not reported (so nothing selected is ever hidden). */
internal fun connectionChoices(known: List<KnownConnection>, selected: Set<String>): List<ConnectionChoice> {
    val knownKeys = known.mapTo(HashSet()) { it.key }
    val orphans = selected.filter { it !in knownKeys }.map { ConnectionChoice(it, ConnectionIdentity.fallbackLabel(it), false) }
    return known.map { ConnectionChoice(it.key, it.label, true) }.sortedBy { it.label.lowercase() } + orphans.sortedBy { it.label }
}

/**
 * Chooser for a list of allowed connections (Wi-Fi networks / SIMs). An empty selection means "no restriction" for
 * the global list and "use the global list" for an app.
 */
@Composable
internal fun ConnectionPicker(
    scope: String,
    known: List<KnownConnection>,
    selected: Set<String>,
    currentKey: String,
    currentLabel: String,
    emptyMeaning: String,
    onChange: (Set<String>) -> Unit,
    onAddWifi: (String) -> String?,
    onForget: (String) -> Unit
) {
    val choices = connectionChoices(known, selected)
    var typed by remember { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        HintText(
            if (currentKey.isNotEmpty()) "החיבור הנוכחי: $currentLabel"
            else "החיבור הנוכחי אינו מזוהה${if (currentLabel.isNotBlank()) " ($currentLabel)" else ""}. " +
                "לזיהוי שם Wi-Fi יש לאשר הרשאת מיקום באפליקציית ה-VPN."
        )
        if (selected.isEmpty()) HintText(emptyMeaning, color = MaterialTheme.colorScheme.secondary)

        choices.forEach { c ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = 48.dp)
                    .clickable(role = Role.Checkbox) {
                        onChange(if (c.key in selected) selected - c.key else selected + c.key)
                    }
                    .testTag("conn_${scope}_row_${c.key}"),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Checkbox(checked = c.key in selected, onCheckedChange = null)
                Text(
                    text = c.label + if (c.key == currentKey) " (נוכחי)" else "",
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f).padding(start = 8.dp)
                )
                if (c.known) {
                    IconButton(onClick = { onForget(c.key); if (c.key in selected) onChange(selected - c.key) }, modifier = Modifier.size(48.dp)) {
                        Icon(Icons.Default.Delete, contentDescription = "הסר מהרשימה", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        if (choices.isEmpty()) HintText("עדיין לא זוהו חיבורים. התחבר לרשת, או הוסף שם Wi-Fi ידנית.")

        if (currentKey.isNotEmpty() && currentKey !in selected) {
            OutlinedButton(
                onClick = { onChange(selected + currentKey) },
                modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp).testTag("conn_${scope}_add_current_btn")
            ) { Text("הוסף את החיבור הנוכחי") }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = typed,
                onValueChange = { typed = it },
                placeholder = { Text("שם רשת Wi-Fi") },
                textStyle = TextStyle(textDirection = TextDirection.Content),
                singleLine = true,
                modifier = Modifier.weight(1f).testTag("conn_${scope}_add_input")
            )
            IconButton(
                onClick = {
                    onAddWifi(typed)?.let { key -> onChange(selected + key) }
                    typed = ""
                },
                modifier = Modifier.size(48.dp).testTag("conn_${scope}_add_btn")
            ) { Icon(Icons.Default.Add, contentDescription = "הוסף רשת Wi-Fi") }
        }
    }
}
