package com.supp.dto

import kotlinx.serialization.Serializable

/**
 * DTO для полного профиля пользователя.
 */
@Serializable
data class ProfileResponse(
    val user: UserResponse,
    val department: DepartmentResponse?,
    val security: SecuritySettingsResponse,
    val passwordStatus: PasswordStatusSummary,
    val devices: DevicesSummary,
    val sessions: SessionsSummary
)

/**
 * DTO для информации об отделе.
 */
@Serializable
data class DepartmentResponse(
    val id: String,
    val name: String,
    val code: String,
    val parentDepartmentId: String? = null,
    val parentDepartmentName: String? = null
)

/**
 * DTO для настроек безопасности профиля.
 */
@Serializable
data class SecuritySettingsResponse(
    val trustedDevicesCount: Int,
    val lastPasswordChange: String?,
    val lastLogin: String?,
    val lastLoginIp: String?,
    val lastLoginLocation: String?
)

/**
 * DTO для краткой информации о статусе пароля.
 */
@Serializable
data class PasswordStatusSummary(
    val isExpired: Boolean,
    val isExpiringSoon: Boolean,
    val daysUntilExpiration: Int?,
    val lastChangedAt: String?,
    val requiresChange: Boolean
)

/**
 * DTO для краткой информации об устройствах.
 */
@Serializable
data class DevicesSummary(
    val totalCount: Int,
    val trustedCount: Int,
    val currentDeviceId: String?
)

/**
 * DTO для краткой информации о сессиях.
 */
@Serializable
data class SessionsSummary(
    val activeCount: Int,
    val currentSessionId: String
)

/**
 * DTO для запроса обновления профиля.
 */
@Serializable
data class UpdateProfileRequest(
    val firstName: String? = null,
    val lastName: String? = null,
    val position: String? = null
    // email и employeeId нельзя изменить через этот endpoint
)

/**
 * DTO для ответа обновления профиля.
 */
@Serializable
data class UpdateProfileResponse(
    val success: Boolean,
    val user: UserResponse,
    val message: String? = null
)

/**
 * DTO для управления доверенными устройствами.
 */
@Serializable
data class TrustDeviceRequest(
    val deviceId: String,
    val trust: Boolean               // true - добавить в доверенные, false - убрать
)

/**
 * DTO для ответа управления устройством.
 */
@Serializable
data class TrustDeviceResponse(
    val success: Boolean,
    val device: DeviceResponse,
    val message: String
)

/**
 * DTO для удаления устройства.
 */
@Serializable
data class RemoveDeviceRequest(
    val deviceId: String,
    val terminateSessions: Boolean = true  // Завершить сессии на этом устройстве
)

/**
 * DTO для ответа удаления устройства.
 */
@Serializable
data class RemoveDeviceResponse(
    val success: Boolean,
    val terminatedSessions: Int,
    val message: String
)

/**
 * DTO для истории активности пользователя.
 */
@Serializable
data class ActivityHistoryResponse(
    val activities: List<ActivityEntry>,
    val totalCount: Int,
    val page: Int,
    val pageSize: Int,
    val hasMore: Boolean
)

/**
 * DTO для записи активности.
 */
@Serializable
data class ActivityEntry(
    val id: String,
    val eventType: String,
    val eventStatus: String,
    val ipAddress: String?,
    val location: String?,
    val deviceType: String?,
    val userAgent: String?,
    val details: String?,
    val riskScore: Int,
    val createdAt: String
)

/**
 * DTO для запроса истории активности.
 */
@Serializable
data class ActivityHistoryRequest(
    val page: Int = 1,
    val pageSize: Int = 20,
    val eventTypes: List<String>? = null,  // Фильтр по типам событий
    val startDate: String? = null,
    val endDate: String? = null
)

/**
 * DTO для уведомлений пользователя.
 */
@Serializable
data class NotificationPreferencesRequest(
    val emailOnLogin: Boolean = true,
    val emailOnPasswordChange: Boolean = true,
    val emailOnNewDevice: Boolean = true,
    val emailOnSuspiciousActivity: Boolean = true,
    val pushNotifications: Boolean = true
)

/**
 * DTO для ответа настроек уведомлений.
 */
@Serializable
data class NotificationPreferencesResponse(
    val emailOnLogin: Boolean,
    val emailOnPasswordChange: Boolean,
    val emailOnNewDevice: Boolean,
    val emailOnSuspiciousActivity: Boolean,
    val pushNotifications: Boolean,
    val updatedAt: String?
)

/**
 * DTO для экспорта данных профиля (GDPR compliance).
 */
@Serializable
data class ExportProfileDataResponse(
    val user: UserResponse,
    val department: DepartmentResponse?,
    val devices: List<DeviceResponse>,
    val sessions: List<SessionResponse>,
    val securityEvents: List<ActivityEntry>,
    val exportedAt: String,
    val format: String = "json"
)



/**
 * DTO для запроса удаления аккаунта.
 */
@Serializable
data class DeleteAccountRequest(
    val password: String,
    val confirmationPhrase: String,  // Должно быть "DELETE MY ACCOUNT"
    val reason: String? = null
)

/**
 * DTO для ответа удаления аккаунта.
 */
@Serializable
data class DeleteAccountResponse(
    val success: Boolean,
    val message: String,
    val scheduledDeletionDate: String?  // Если есть период ожидания перед удалением
)
