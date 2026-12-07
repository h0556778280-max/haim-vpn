package com.example.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters

@Database(
    entities = [
        AppRuleEntity::class,
        DomainRuleEntity::class,
        ConnectionLogEntity::class
    ],
    version = 1,
    exportSchema = false
)
@TypeConverters(FirewallConverters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun firewallDao(): FirewallDao

    companion object {
        @Volatile
        private var instance: AppDatabase? = null

        fun getInstance(context: Context): AppDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "netwall_firewall.db"
                ).build().also { instance = it }
            }
        }
    }
}
