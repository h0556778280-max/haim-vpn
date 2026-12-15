package com.example.settings.ipc

import android.database.Cursor

/** Reads typed values from a cursor by column name; indices are resolved once per cursor. */
internal class RowReader(private val cursor: Cursor) {
    private val indices = HashMap<String, Int>()

    private fun index(column: String): Int = indices.getOrPut(column) { cursor.getColumnIndex(column) }

    fun string(column: String): String? = index(column).takeIf { it >= 0 && !cursor.isNull(it) }?.let(cursor::getString)
    fun int(column: String, default: Int = 0): Int = index(column).takeIf { it >= 0 && !cursor.isNull(it) }?.let(cursor::getInt) ?: default
    fun long(column: String, default: Long = 0L): Long = index(column).takeIf { it >= 0 && !cursor.isNull(it) }?.let(cursor::getLong) ?: default
    fun bool(column: String, default: Boolean = false): Boolean = int(column, if (default) 1 else 0) == 1

    inline fun <reified E : Enum<E>> enum(column: String, fallback: E): E {
        val raw = string(column)
        if (raw.isNullOrBlank()) return fallback
        return runCatching { enumValueOf<E>(raw) }.getOrDefault(fallback)
    }

    /** Maps every remaining row; the cursor is advanced with moveToNext. */
    fun <T> rows(map: RowReader.() -> T): List<T> {
        val out = ArrayList<T>(cursor.count)
        while (cursor.moveToNext()) out.add(map())
        return out
    }
}
