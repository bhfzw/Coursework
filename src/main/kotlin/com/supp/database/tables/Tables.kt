package com.supp.database.tables

import org.jetbrains.exposed.dao.id.UUIDTable
import org.jetbrains.exposed.sql.Column
import org.jetbrains.exposed.sql.ReferenceOption
import org.jetbrains.exposed.sql.Table
import org.jetbrains.exposed.sql.javatime.CurrentTimestamp
import org.jetbrains.exposed.sql.javatime.timestamp
import org.jetbrains.exposed.sql.json.jsonb
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.time.Instant
import java.util.UUID

/**
 * Таблица отделов/департаментов.
 * Поддерживает иерархическую структуру через parent_department_id
 */
object Departments : UUIDTable("departments") {
    val name = varchar("name", 200)
    val code = varchar("code", 50).uniqueIndex()
    val parentDepartmentId = reference(
        "parent_department_id",
        Departments,
        onDelete = ReferenceOption.SET_NULL
    ).nullable()
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
}

/**
 * Таблица пользователей/сотрудников.
 * Основная сущность системы, содержит данные о сотрудниках
 */
object Users : UUIDTable("users") {
    val employeeId = varchar("employee_id", 50).uniqueIndex()  // Табельный номер
    val email = varchar("email", 255).uniqueIndex()
    val firstName = varchar("first_name", 100)
    val lastName = varchar("last_name", 100)
    val departmentId = reference(
        "department_id",
        Departments,
        onDelete = ReferenceOption.SET_NULL
    ).nullable()
    val position = varchar("position", 100).nullable()
    val isActive = bool("is_active").default(true)
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val updatedAt = timestamp("updated_at").defaultExpression(CurrentTimestamp)
}

/**
 * Таблица парольных политик.
 * Политики могут быть привязаны к отделам или быть глобальными (department_id = null)
 */
object PasswordPolicies : UUIDTable("password_policies") {
    val name = varchar("name", 100)
    val departmentId = reference(
        "department_id",
        Departments,
        onDelete = ReferenceOption.CASCADE
    ).nullable()
    val minLength = integer("min_length").default(8)
    val requireUppercase = bool("require_uppercase").default(true)
    val requireLowercase = bool("require_lowercase").default(true)
    val requireNumbers = bool("require_numbers").default(true)
    val requireSpecialChars = bool("require_special_chars").default(true)
    val maxAgeDays = integer("max_age_days").default(90)  // Срок действия пароля
    val historySize = integer("history_size").default(5)   // Сколько предыдущих паролей хранить
    val preventCommonPasswords = bool("prevent_common_passwords").default(true)
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
}
/**
 * Таблица текущих паролей пользователей.
 * Хранит bcrypt-хеш текущего пароля
 */
object UserPasswords : UUIDTable("user_passwords") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.CASCADE
    )
    val passwordHash = varchar("password_hash", 255)  // bcrypt hash
    val salt = varchar("salt", 255).nullable()
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val expiresAt = timestamp("expires_at").nullable()
    val isCompromised = bool("is_compromised").default(false)

    init {
        index(false, userId)
    }
}

/**
 * Таблица истории паролей.
 * Используется для предотвращения повторного использования старых паролей
 */
object PasswordHistory : UUIDTable("password_history") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.CASCADE
    )
    val passwordHash = varchar("password_hash", 255)
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val changedAt = timestamp("changed_at").defaultExpression(CurrentTimestamp)

    init {
        index(false, userId)
    }
}
/**
 * Таблица сессий и токенов.
 * Хранит информацию об активных сессиях пользователей
 */
object UserSessions : UUIDTable("user_sessions") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.CASCADE
    )
    val deviceId = varchar("device_id", 255).nullable()
    val deviceType = varchar("device_type", 50).nullable()  // mobile, web, desktop
    val accessToken = text("access_token").nullable()
    val refreshToken = text("refresh_token").nullable()
    val ipAddress = varchar("ip_address", 45).nullable()  // Поддержка IPv6
    val userAgent = text("user_agent").nullable()
    val location = varchar("location", 100).nullable()
    val isActive = bool("is_active").default(true)
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)
    val expiresAt = timestamp("expires_at").nullable()
    val lastActivity = timestamp("last_activity").defaultExpression(CurrentTimestamp)

    init {
        index(false, userId)
        index(false, refreshToken)
    }
}

object SecurityEvents : UUIDTable("security_events") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.SET_NULL
    ).nullable()
    val eventType = varchar("event_type", 100)  // password_change, login, logout, password_reset
    val eventStatus = varchar("event_status", 50)  // success, failed, suspicious
    val ipAddress = varchar("ip_address", 45).nullable()
    val userAgent = text("user_agent").nullable()
    val deviceId = varchar("device_id", 255).nullable()
    val location = varchar("location", 100).nullable()
    val details = jsonb<JsonObject>("details", Json).nullable()  // Дополнительные детали события
    val riskScore = integer("risk_score").default(0)  // Оценка риска 0-100
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)

    init {
        index(false, userId)
        index(false, createdAt)
        index(false, eventType)
    }
}

object LockedAccounts : UUIDTable("locked_accounts") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.CASCADE
    )
    val reason = varchar("reason", 200)  // too_many_attempts, suspicious_activity
    val lockedUntil = timestamp("locked_until").nullable()
    val unlockedBy = reference(
        "unlocked_by",
        Users,
        onDelete = ReferenceOption.SET_NULL
    ).nullable()
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)

    init {
        index(false, userId)
    }
}

object UserDevices : UUIDTable("user_devices") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.CASCADE
    )
    val deviceId = varchar("device_id", 255).uniqueIndex()  // Уникальный идентификатор устройства
    val deviceName = varchar("device_name", 100).nullable()
    val deviceType = varchar("device_type", 50).nullable()  // android, ios
    val osVersion = varchar("os_version", 50).nullable()
    val appVersion = varchar("app_version", 50).nullable()
    val pushToken = text("push_token").nullable()  // Для push-уведомлений
    val isTrusted = bool("is_trusted").default(false)
    val lastUsed = timestamp("last_used").defaultExpression(CurrentTimestamp)
    val createdAt = timestamp("created_at").defaultExpression(CurrentTimestamp)

    init {
        index(false, userId)
    }
}

object LoginAttempts : UUIDTable("login_attempts") {
    val userId = reference(
        "user_id",
        Users,
        onDelete = ReferenceOption.CASCADE
    ).nullable()
    val email = varchar("email", 255)  // Также отслеживаем попытки по email (даже если пользователь не найден)
    val ipAddress = varchar("ip_address", 45)
    val attemptCount = integer("attempt_count").default(0)
    val lastAttempt = timestamp("last_attempt").defaultExpression(CurrentTimestamp)
    val resetAt = timestamp("reset_at").nullable()  // Когда сбросить счетчик

    init {
        index(false, email)
        index(false, ipAddress)
    }
}
