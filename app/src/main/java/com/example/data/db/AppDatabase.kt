package com.example.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/** Schema version 4. Table and column names are a stable contract: never rename them. */
@Database(
    entities = [
        AppRuleEntity::class,
        DomainRuleEntity::class,
        ConnectionLogEntity::class,
        AppSignatureEntity::class
    ],
    version = 4,
    exportSchema = false
)
@TypeConverters(FirewallConverters::class)
abstract class AppDatabase : RoomDatabase() {

    abstract fun firewallDao(): FirewallDao

    companion object {
        private const val DB_NAME = "netwall_firewall.db"

        @Volatile
        private var instance: AppDatabase? = null

        private fun migration(from: Int, to: Int, vararg statements: String) =
            object : Migration(from, to) {
                override fun migrate(db: SupportSQLiteDatabase) = statements.forEach(db::execSQL)
            }

        val MIGRATION_1_2 = migration(
            1, 2,
            "ALTER TABLE domain_rules ADD COLUMN matchMode TEXT NOT NULL DEFAULT 'FLEXIBLE'"
        )

        val MIGRATION_2_3 = migration(
            2, 3,
            "ALTER TABLE domain_rules ADD COLUMN pathPattern TEXT",
            "ALTER TABLE domain_rules ADD COLUMN includeSubpaths INTEGER NOT NULL DEFAULT 1"
        )

        val MIGRATION_3_4 = migration(
            3, 4,
            """
            CREATE TABLE IF NOT EXISTS `app_signatures` (
                `packageName` TEXT NOT NULL,
                `signatureSha256` TEXT NOT NULL,
                `recordedAt` INTEGER NOT NULL,
                PRIMARY KEY(`packageName`)
            )
            """.trimIndent()
        )

        fun getInstance(context: Context): AppDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, DB_NAME)
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                    .build()
                    .also { instance = it }
            }
    }
}
