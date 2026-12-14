package com.example.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters

/**
 * Schema version 1 of the clean rewrite. The app is installed fresh, so there are no legacy
 * migrations; a future schema change must add a real Migration (rules must never be wiped).
 */
@Database(
    entities = [
        AppRuleEntity::class,
        DomainRuleEntity::class,
        ConnectionLogEntity::class,
        AppSignatureEntity::class
    ],
    version = 1,
    exportSchema = false
)
@TypeConverters(FirewallConverters::class)
abstract class AppDatabase : RoomDatabase() {

    abstract fun firewallDao(): FirewallDao

    companion object {
        private const val DB_NAME = "netwall_rewrite.db"

        @Volatile
        private var instance: AppDatabase? = null

        fun getInstance(context: Context): AppDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, DB_NAME)
                    .build()
                    .also { instance = it }
            }
    }
}
