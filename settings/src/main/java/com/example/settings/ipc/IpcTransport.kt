package com.example.settings.ipc

import android.content.ContentProviderClient
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import com.example.settings.model.ConnectionState

/** Result of one provider interaction. Failures carry both the banner text and the "not saved" message. */
internal sealed interface IpcOutcome<out T> {
    data class Ok<T>(val value: T) : IpcOutcome<T>

    data class Failed(
        val state: ConnectionState,
        val banner: String,
        val saveMessage: String
    ) : IpcOutcome<Nothing>
}

/**
 * Low-level access to the VPN app's content provider: acquires the provider, runs queries/calls and
 * translates every failure mode (app missing, signature mismatch, provider silent) into [IpcOutcome.Failed].
 */
internal class IpcTransport(private val context: Context) {

    private val resolver get() = context.contentResolver

    fun isVpnAppInstalled(): Boolean = runCatching {
        context.packageManager.getPackageInfo(FirewallIpcContract.VPN_APP_PACKAGE, 0)
        true
    }.getOrDefault(false)

    private fun failureFor(t: Throwable?): IpcOutcome.Failed {
        if (t is SecurityException) {
            return IpcOutcome.Failed(
                ConnectionState.SIGNATURE_MISMATCH,
                "חוסר תאימות בחתימה בין אפליקציית ה-VPN להגדרות. התקן את שתי האפליקציות מאותה חתימה.",
                "אי התאמת חתימה מול אפליקציית ה-VPN — ההגדרה לא נשמרה."
            )
        }
        if (!isVpnAppInstalled()) {
            return IpcOutcome.Failed(
                ConnectionState.VPN_APP_MISSING,
                "אפליקציית ה-VPN (חומת רשת) אינה מותקנת במכשיר.",
                "אפליקציית חומת הרשת אינה מותקנת — ההגדרה לא נשמרה."
            )
        }
        val banner = if (t == null) {
            "מנוע ה-VPN אינו זמין כרגע או לא החזיר תשובה."
        } else {
            "חלה שגיאת תקשורת מול אפליקציית ה-VPN (${t.javaClass.simpleName})"
        }
        return IpcOutcome.Failed(ConnectionState.ERROR, banner, "חלה שגיאת תקשורת — ההגדרה לא נשמרה.")
    }

    /** Runs [block] against the provider; a null result from [block] counts as "provider did not answer". */
    private fun <T : Any> withProvider(block: (ContentProviderClient) -> T?): IpcOutcome<T> {
        var client: ContentProviderClient? = null
        return try {
            client = resolver.acquireUnstableContentProviderClient(FirewallIpcContract.AUTHORITY)
                ?: return failureFor(null)
            block(client)?.let { IpcOutcome.Ok(it) } ?: failureFor(null)
        } catch (t: Throwable) {
            failureFor(t)
        } finally {
            runCatching { client?.close() }
        }
    }

    /** Single, unpaged query mapped by [read] while the cursor is open. */
    fun <T : Any> query(uri: Uri, read: (Cursor) -> T): IpcOutcome<T> = withProvider { client ->
        client.query(uri, null, null, null, null)?.use(read)
    }

    /**
     * Reads a list URI page by page (offset/limit) so a single cursor never exceeds the binder window.
     * A page with a different row count than requested ends the loop (also handles providers without paging).
     */
    fun <T : Any> queryAll(uri: Uri, pageSize: Int = 300, readPage: (Cursor) -> List<T>): IpcOutcome<List<T>> {
        val all = ArrayList<T>()
        var offset = 0
        repeat(MAX_PAGES) {
            val pageUri = uri.buildUpon()
                .appendQueryParameter(FirewallIpcContract.QUERY_OFFSET, offset.toString())
                .appendQueryParameter(FirewallIpcContract.QUERY_LIMIT, pageSize.toString())
                .build()
            when (val page = query(pageUri) { c -> c.count to readPage(c) }) {
                is IpcOutcome.Failed -> return page
                is IpcOutcome.Ok -> {
                    all.addAll(page.value.second)
                    if (page.value.first != pageSize) return IpcOutcome.Ok(all)
                }
            }
            offset += pageSize
        }
        return IpcOutcome.Ok(all)
    }

    fun call(method: String, extras: Bundle = Bundle()): IpcOutcome<Bundle> = withProvider { client ->
        client.call(method, null, extras)
    }

    private companion object {
        const val MAX_PAGES = 1000
    }
}
