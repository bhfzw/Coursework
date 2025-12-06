package com.supp.models

import java.time.Instant
import java.util.UUID

/**
 * Модель отдела/департамента.
 * Поддерживает иерархическую структуру организации.
 */
data class Department(
    val id: UUID,
    val name: String,
    val code: String,
    val parentDepartmentId: UUID? = null,
    val createdAt: Instant = Instant.now()
)

/**
 * Модель пользователя/сотрудника.
 * Основная сущность системы управления паролями.
 */
data class User(
    val id: UUID,
    val employeeId: String,      // Табельный номер
    val email: String,
    val firstName: String,
    val lastName: String,
    val departmentId: UUID? = null,
    val position: String? = null,
    val isActive: Boolean = true,
    val createdAt: Instant = Instant.now(),
    val updatedAt: Instant = Instant.now()
) {
    /**
     * Полное имя сотрудника
     */
    val fullName: String
        get() = "$firstName $lastName"
}

/**
 * Модель парольной политики.
 * Определяет требования к паролям для отдела или всей организации.
 */
data class PasswordPolicy(
    val id: UUID,
    val name: String,
    val departmentId: UUID? = null,  // null = глобальная политика
    val minLength: Int = 8,
    val requireUppercase: Boolean = true,
    val requireLowercase: Boolean = true,
    val requireNumbers: Boolean = true,
    val requireSpecialChars: Boolean = true,
    val maxAgeDays: Int = 90,
    val historySize: Int = 5,
    val preventCommonPasswords: Boolean = true,
    val createdAt: Instant = Instant.now()
)

/**
 * Модель текущего пароля пользователя.
 */
data class UserPassword(
    val id: UUID,
    val userId: UUID,
    val passwordHash: String,
    val salt: String? = null,
    val createdAt: Instant = Instant.now(),
    val expiresAt: Instant? = null,
    val isCompromised: Boolean = false
) {
    /**
     * Проверка, истёк ли срок действия пароля
     */
    fun isExpired(): Boolean {
        return expiresAt?.let { Instant.now().isAfter(it) } ?: false
    }
}

/**
 * Модель записи истории паролей.
 * Используется для предотвращения повторного использования.
 */
data class PasswordHistoryEntry(
    val id: UUID,
    val userId: UUID,
    val passwordHash: String,
    val createdAt: Instant = Instant.now(),
    val changedAt: Instant = Instant.now()
)

/**
 * Модель сессии пользователя.
 */
data class UserSession(
    val id: UUID,
    val userId: UUID,
    val deviceId: String? = null,
    val deviceType: DeviceType? = null,
    val accessToken: String? = null,
    val refreshToken: String? = null,
    val ipAddress: String? = null,
    val userAgent: String? = null,
    val location: String? = null,
    val isActive: Boolean = true,
    val createdAt: Instant = Instant.now(),
    val expiresAt: Instant? = null,
    val lastActivity: Instant = Instant.now()
)

/**
 * Типы устройств для сессий
 */
enum class DeviceType(val value: String) {
    MOBILE("mobile"),
    WEB("web"),
    DESKTOP("desktop"),
    ANDROID("android"),
    IOS("ios");

    companion object {
        fun fromString(value: String): DeviceType? {
            return entries.find { it.value.equals(value, ignoreCase = true) }
        }
    }
}

/**
 * Модель события безопасности (аудит).
 */
data class SecurityEvent(
    val id: UUID,
    val userId: UUID? = null,
    val eventType: SecurityEventType,
    val eventStatus: EventStatus,
    val ipAddress: String? = null,
    val userAgent: String? = null,
    val deviceId: String? = null,
    val location: String? = null,
    val details: Map<String, Any?>? = null,
    val riskScore: Int = 0,
    val createdAt: Instant = Instant.now()
)

/**
 * Типы событий безопасности
 */
enum class SecurityEventType(val value: String) {
    // События аутентификации
    LOGIN("login"),
    LOGOUT("logout"),
    LOGIN_FAILED("login_failed"),

    // События паролей
    PASSWORD_CHANGE("password_change"),
    PASSWORD_RESET("password_reset"),
    PASSWORD_EXPIRED("password_expired"),

    // События сессий
    SESSION_CREATED("session_created"),
    SESSION_TERMINATED("session_terminated"),
    TOKEN_REFRESH("token_refresh"),

    // События блокировки
    ACCOUNT_LOCKED("account_locked"),
    ACCOUNT_UNLOCKED("account_unlocked"),

    // События устройств
    DEVICE_REGISTERED("device_registered"),
    DEVICE_TRUSTED("device_trusted"),
    DEVICE_REMOVED("device_removed"),

    // Подозрительная активность
    SUSPICIOUS_ACTIVITY("suspicious_activity"),
    BRUTE_FORCE_DETECTED("brute_force_detected");

    companion object {
        fun fromString(value: String): SecurityEventType? {
            return entries.find { it.value.equals(value, ignoreCase = true) }
        }
    }
}

/**
 * Статус события безопасности
 */
enum class EventStatus(val value: String) {
    SUCCESS("success"),
    FAILED("failed"),
    SUSPICIOUS("suspicious"),
    BLOCKED("blocked");

    companion object {
        fun fromString(value: String): EventStatus? {
            return entries.find { it.value.equals(value, ignoreCase = true) }
        }
    }
}

/**
 * Модель заблокированного аккаунта.
 */
data class LockedAccount(
    val id: UUID,
    val userId: UUID,
    val reason: LockReason,
    val lockedUntil: Instant? = null,
    val unlockedBy: UUID? = null,
    val createdAt: Instant = Instant.now()
) {
    /**
     * Проверка, активна ли блокировка
     */
    fun isLockActive(): Boolean {
        return lockedUntil?.let { Instant.now().isBefore(it) } ?: true
    }
}

/**
 * Причины блокировки аккаунта
 */
enum class LockReason(val value: String, val description: String) {
    TOO_MANY_ATTEMPTS("too_many_attempts", "Превышено количество попыток входа"),
    SUSPICIOUS_ACTIVITY("suspicious_activity", "Обнаружена подозрительная активность"),
    COMPROMISED_PASSWORD("compromised_password", "Пароль скомпрометирован"),
    ADMIN_ACTION("admin_action", "Заблокировано администратором"),
    POLICY_VIOLATION("policy_violation", "Нарушение политики безопасности");

    companion object {
        fun fromString(value: String): LockReason? {
            return entries.find { it.value.equals(value, ignoreCase = true) }
        }
    }
}

/**
 * Модель устройства пользователя.
 */
data class UserDevice(
    val id: UUID,
    val userId: UUID,
    val deviceId: String,
    val deviceName: String? = null,
    val deviceType: DeviceType? = null,
    val osVersion: String? = null,
    val appVersion: String? = null,
    val pushToken: String? = null,
    val isTrusted: Boolean = false,
    val lastUsed: Instant = Instant.now(),
    val createdAt: Instant = Instant.now()
)

/**
 * Модель попыток входа.
 * Используется для защиты от брутфорса.
 */
data class LoginAttempt(
    val id: UUID,
    val userId: UUID? = null,
    val email: String,
    val ipAddress: String,
    val attemptCount: Int = 0,
    val lastAttempt: Instant = Instant.now(),
    val resetAt: Instant? = null
)

/**
 * Информация о JWT токене (claims).
 */
data class TokenClaims(
    val userId: UUID,
    val email: String,
    val employeeId: String,
    val sessionId: UUID,
    val deviceId: String? = null,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val tokenType: TokenType
)

/**
 * Типы токенов
 */
enum class TokenType(val value: String) {
    ACCESS("access"),
    REFRESH("refresh");

    companion object {
        fun fromString(value: String): TokenType? {
            return entries.find { it.value.equals(value, ignoreCase = true) }
        }
    }
}

/**
 * Результат валидации пароля.
 */
data class PasswordValidationResult(
    val isValid: Boolean,
    val errors: List<PasswordValidationError> = emptyList(),
    val strength: PasswordStrength = PasswordStrength.WEAK
)

/**
 * Ошибка валидации пароля
 */
data class PasswordValidationError(
    val code: String,
    val message: String
)

/**
 * Уровень надёжности пароля
 */
enum class PasswordStrength(val value: String, val score: Int) {
    VERY_WEAK("very_weak", 0),
    WEAK("weak", 1),
    FAIR("fair", 2),
    STRONG("strong", 3),
    VERY_STRONG("very_strong", 4);

    companion object {
        fun fromScore(score: Int): PasswordStrength {
            return entries.find { it.score == score.coerceIn(0, 4) } ?: WEAK
        }
    }
}

/**
 * Пара токенов (access + refresh).
 */
data class TokenPair(
    val accessToken: String,
    val refreshToken: String,
    val accessTokenExpiresAt: Instant,
    val refreshTokenExpiresAt: Instant,
    val tokenType: String = "Bearer"
)

/**
 * Результат аутентификации.
 */
data class AuthResult(
    val user: User,
    val tokens: TokenPair,
    val session: UserSession
)

/**
 * Контекст запроса с информацией об устройстве.
 */
data class RequestContext(
    val ipAddress: String,
    val userAgent: String? = null,
    val deviceId: String? = null,
    val deviceType: DeviceType? = null,
    val location: String? = null
)

/**
 * Информация о пользователе с расширенными данными.
 */
data class UserWithDetails(
    val user: User,
    val department: Department? = null,
    val passwordExpiresAt: Instant? = null,
    val isPasswordExpired: Boolean = false,
    val activeSessions: Int = 0,
    val lastLoginAt: Instant? = null
)
