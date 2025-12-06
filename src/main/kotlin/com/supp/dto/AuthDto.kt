package com.supp.dto

import kotlinx.serialization.Serializable
import java.time.Instant

/**
 * DTO для запроса регистрации сотрудника.
 */
@Serializable
data class RegisterRequest(
    val employeeId: String,           // Табельный номер
    val email: String,
    val firstName: String,
    val lastName: String,
    val password: String,
    val departmentCode: String? = null,  // Код отдела
    val position: String? = null,
    val deviceId: String? = null,        // ID устройства для мобильного клиента
    val deviceType: String? = null,      // Тип устройства (android, ios, web)
    val deviceName: String? = null       // Название устройства
)

/**
 * DTO для запроса входа в систему.
 */
@Serializable
data class LoginRequest(
    val email: String,
    val password: String,
    val deviceId: String? = null,
    val deviceType: String? = null,
    val deviceName: String? = null,
    val rememberMe: Boolean = false    // Продлённый срок refresh token
)

/**
 * DTO для запроса обновления токенов.
 */
@Serializable
data class RefreshTokenRequest(
    val refreshToken: String,
    val deviceId: String? = null
)

/**
 * DTO для запроса выхода из системы.
 */
@Serializable
data class LogoutRequest(
    val allDevices: Boolean = false,   // Выйти со всех устройств
    val sessionId: String? = null      // ID конкретной сессии для завершения
)



/**
 * DTO для ответа с токенами.
 */
@Serializable
data class TokenResponse(
    val accessToken: String,
    val refreshToken: String,
    val tokenType: String = "Bearer",
    val accessTokenExpiresIn: Long,    // Секунды до истечения access token
    val refreshTokenExpiresIn: Long,   // Секунды до истечения refresh token
    val sessionId: String
)

/**
 * DTO для ответа аутентификации.
 */
@Serializable
data class AuthResponse(
    val user: UserResponse,
    val tokens: TokenResponse,

    val passwordExpiresSoon: Boolean = false,  // Пароль скоро истечёт
    val daysUntilPasswordExpires: Int? = null
)

/**
 * DTO пользователя в ответах.
 */
@Serializable
data class UserResponse(
    val id: String,
    val employeeId: String,
    val email: String,
    val firstName: String,
    val lastName: String,
    val fullName: String,
    val departmentId: String? = null,
    val departmentName: String? = null,
    val position: String? = null,
    val isActive: Boolean,
    val createdAt: String,
    val updatedAt: String
)

/**
 * DTO для информации о сессии.
 */
@Serializable
data class SessionResponse(
    val id: String,
    val deviceId: String? = null,
    val deviceType: String? = null,
    val deviceName: String? = null,
    val ipAddress: String? = null,
    val location: String? = null,
    val isActive: Boolean,
    val isCurrent: Boolean = false,
    val createdAt: String,
    val lastActivity: String
)

/**
 * DTO для списка активных сессий.
 */
@Serializable
data class SessionsListResponse(
    val sessions: List<SessionResponse>,
    val totalCount: Int,
    val currentSessionId: String
)

/**
 * DTO для запроса завершения сессии.
 */
@Serializable
data class TerminateSessionRequest(
    val sessionId: String
)

/**
 * DTO для стандартного успешного ответа.
 */
@Serializable
data class SuccessResponse(
    val success: Boolean = true,
    val message: String? = null
)

/**
 * DTO для ответа с ошибкой.
 */
@Serializable
data class ErrorResponse(
    val success: Boolean = false,
    val error: ErrorDetail
)

/**
 * Детали ошибки.
 */
@Serializable
data class ErrorDetail(
    val code: String,
    val message: String,
    val details: Map<String, String>? = null,
    val timestamp: String? = null
)

/**
 * DTO для информации об устройстве в запросах.
 */
@Serializable
data class DeviceInfo(
    val deviceId: String,
    val deviceName: String? = null,
    val deviceType: String? = null,    // android, ios, web, desktop
    val osVersion: String? = null,
    val appVersion: String? = null,
    val pushToken: String? = null      // Для push-уведомлений
)

/**
 * DTO для запроса регистрации/обновления устройства.
 */
@Serializable
data class RegisterDeviceRequest(
    val deviceId: String,
    val deviceName: String? = null,
    val deviceType: String,
    val osVersion: String? = null,
    val appVersion: String? = null,
    val pushToken: String? = null
)

/**
 * DTO для ответа об устройстве.
 */
@Serializable
data class DeviceResponse(
    val id: String,
    val deviceId: String,
    val deviceName: String? = null,
    val deviceType: String? = null,
    val osVersion: String? = null,
    val appVersion: String? = null,
    val isTrusted: Boolean,
    val lastUsed: String,
    val createdAt: String
)

/**
 * DTO для списка устройств.
 */
@Serializable
data class DevicesListResponse(
    val devices: List<DeviceResponse>,
    val totalCount: Int
)

/**
 * DTO для Health Check ответа.
 */
@Serializable
data class HealthCheckResponse(
    val status: String,                // healthy, degraded, unhealthy
    val version: String,
    val timestamp: String,
    val database: ComponentStatus,
    val uptime: Long                   // Секунды с момента запуска
)

/**
 * Статус компонента системы.
 */
@Serializable
data class ComponentStatus(
    val status: String,                // up, down
    val latencyMs: Long? = null,
    val details: String? = null
)
