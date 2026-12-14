package com.example.data.db

import androidx.room.TypeConverter
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport

/**
 * Room stores every enum as its [Enum.name]. An unknown stored string (for example a value
 * written by a newer build) decodes to a fixed fallback instead of crashing the database read.
 */
class FirewallConverters {

    @TypeConverter fun fromAppRuleAction(value: AppRuleAction): String = value.name
    @TypeConverter fun toAppRuleAction(value: String): AppRuleAction =
        decode(value, AppRuleAction.ALLOW)

    @TypeConverter fun fromDomainFilterMode(value: DomainFilterMode): String = value.name
    @TypeConverter fun toDomainFilterMode(value: String): DomainFilterMode =
        decode(value, DomainFilterMode.USE_GLOBAL)

    @TypeConverter fun fromConditionScope(value: ConditionScope): String = value.name
    @TypeConverter fun toConditionScope(value: String): ConditionScope =
        decode(value, ConditionScope.ALWAYS)

    @TypeConverter fun fromDomainListType(value: DomainListType): String = value.name
    @TypeConverter fun toDomainListType(value: String): DomainListType =
        decode(value, DomainListType.BLACKLIST)

    @TypeConverter fun fromDomainMatchMode(value: DomainMatchMode): String = value.name
    @TypeConverter fun toDomainMatchMode(value: String): DomainMatchMode =
        decode(value, DomainMatchMode.FLEXIBLE)

    @TypeConverter fun fromNetworkTransport(value: NetworkTransport): String = value.name
    @TypeConverter fun toNetworkTransport(value: String): NetworkTransport =
        decode(value, NetworkTransport.UNKNOWN)

    @TypeConverter fun fromFilterProvider(value: FilterProvider): String = value.name
    @TypeConverter fun toFilterProvider(value: String): FilterProvider =
        decode(value, FilterProvider.UNKNOWN)

    private inline fun <reified E : Enum<E>> decode(value: String, fallback: E): E =
        enumValues<E>().firstOrNull { it.name == value } ?: fallback
}
