package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

/** Recorded signing-certificate digest; only kept for apps that have settings. */
@Entity(tableName = "app_signatures")
data class AppSignatureEntity(
    @PrimaryKey val packageName: String,
    val signatureSha256: String,
    val recordedAt: Long = System.currentTimeMillis()
)
