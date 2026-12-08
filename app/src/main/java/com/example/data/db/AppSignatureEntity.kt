package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "app_signatures")
data class AppSignatureEntity(
    @PrimaryKey
    val packageName: String,
    val signatureSha256: String,
    val recordedAt: Long = System.currentTimeMillis()
)
