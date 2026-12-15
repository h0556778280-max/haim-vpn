package com.example.data.db

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport

/** One decided connection. Indexed by time because every read is "newest first, limited". */
@Entity(tableName = "connection_logs", indices = [Index("timestamp")])
data class ConnectionLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestamp: Long = System.currentTimeMillis(),
    val uid: Int,
    val packageName: String,
    val appLabel: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String,
    val domain: String?,
    val allowed: Boolean,
    val reason: String,
    val transport: NetworkTransport,
    val provider: FilterProvider
)
