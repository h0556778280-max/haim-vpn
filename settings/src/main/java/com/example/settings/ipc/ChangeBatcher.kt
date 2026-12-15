package com.example.settings.ipc

import java.util.concurrent.ConcurrentHashMap

/**
 * Collects change notifications that arrive in a burst so none of them is lost. A notification without a
 * specific target (null) means "everything may have changed".
 */
internal class ChangeBatcher<T : Any> {
    class Batch<T>(val items: Set<T>, val refreshAll: Boolean)

    private val items = ConcurrentHashMap.newKeySet<T>()
    @Volatile private var refreshAll = false

    fun add(item: T?) {
        if (item == null) refreshAll = true else items.add(item)
    }

    /** Takes everything collected so far and starts a new batch. */
    fun drain(): Batch<T> {
        val all = refreshAll
        refreshAll = false
        val taken = LinkedHashSet<T>()
        val it = items.iterator()
        while (it.hasNext()) {
            taken.add(it.next())
            it.remove()
        }
        return Batch(taken, all)
    }
}
