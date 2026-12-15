package com.example.data.managed

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat
import com.example.R

/** Tells the person at the device (and the admin) that part of the managed configuration was not understood. */
internal object ManagedConfigNotifier {
    private const val CHANNEL_ID = "netwall_managed_channel"
    private const val NOTIFICATION_ID = 1002

    fun update(context: Context, invalidKeys: List<String>) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        if (invalidKeys.isEmpty()) {
            manager.cancel(NOTIFICATION_ID)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "הגדרות מנוהלות", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        // Only key names are shown, never values.
        val notification: Notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle("ערך לא תקין בהגדרות המנוהלות")
            .setContentText("המפתחות שהתעלמנו מהם: ${invalidKeys.joinToString(", ")}")
            .setStyle(NotificationCompat.BigTextStyle().bigText("מנהל המכשיר שלח ערך שהאפליקציה לא מכירה במפתחות: ${invalidKeys.joinToString(", ")}. הם לא הוחלו, וההגדרות האחרות פועלות כרגיל."))
            .setAutoCancel(true)
            .build()
        runCatching { manager.notify(NOTIFICATION_ID, notification) }
    }
}
