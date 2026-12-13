package com.example.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.net.NetworkCapabilities
import android.net.TransportInfo
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.telephony.TelephonyNetworkSpecifier
import com.example.data.model.ConnectionIdentity
import com.example.data.model.NetworkTransport

/** Which Wi-Fi network / SIM the current connection is, for "browse only through these connections". */
internal class ConnectionResolver(private val context: Context) {

    class Identified(val key: String, val label: String)

    private val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager

    /** Null key = the connection cannot be identified (for Wi-Fi: no location permission / hidden name). */
    fun identify(transport: NetworkTransport, caps: NetworkCapabilities?): Identified = when (transport) {
        NetworkTransport.WIFI -> wifiConnection(caps)
        NetworkTransport.CELLULAR -> simConnection(caps)
        NetworkTransport.ETHERNET -> Identified(ConnectionIdentity.ETHERNET, ConnectionIdentity.fallbackLabel(ConnectionIdentity.ETHERNET))
        NetworkTransport.UNKNOWN -> Identified("", "")
    }

    @SuppressLint("MissingPermission")
    private fun wifiConnection(caps: NetworkCapabilities?): Identified {
        var ssid: String? = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info: TransportInfo? = caps?.transportInfo
            ssid = (info as? WifiInfo)?.ssid
        }
        if (ConnectionIdentity.wifiKey(ssid) == null) {
            @Suppress("DEPRECATION")
            ssid = runCatching { wifi?.connectionInfo?.ssid }.getOrNull()
        }
        val key = ConnectionIdentity.wifiKey(ssid) ?: return Identified("", "Wi-Fi (שם הרשת אינו זמין)")
        return Identified(key, ConnectionIdentity.fallbackLabel(key))
    }

    @SuppressLint("MissingPermission")
    private fun simConnection(caps: NetworkCapabilities?): Identified {
        var subId = -1
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            subId = (caps?.networkSpecifier as? TelephonyNetworkSpecifier)?.subscriptionId ?: -1
        }
        if (subId < 0) subId = runCatching { SubscriptionManager.getDefaultDataSubscriptionId() }.getOrDefault(-1)
        val key = ConnectionIdentity.simKey(subId) ?: return Identified("", "SIM (לא זוהה)")

        val operator = runCatching { telephony?.createForSubscriptionId(subId)?.networkOperatorName }
            .getOrNull().orEmpty()
        val slot = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { SubscriptionManager.getSlotIndex(subId) }.getOrDefault(-1)
        } else {
            -1
        }
        val name = buildString {
            append("SIM")
            if (slot >= 0) append(" ").append(slot + 1)
            if (operator.isNotBlank()) append(" · ").append(operator)
        }
        return Identified(key, name)
    }
}
