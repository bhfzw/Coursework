package com.supp.dto

import kotlinx.serialization.Serializable

/**
 * DTO для запроса списка пользователей с пагинацией и фильтрацией.
 */
@Serializable
data class UsersListRequest(
    val page: Int = 1,
    val pageSize: Int = 20,
    val searchQuery: String? = null,           // Поиск по имени, email, табельному номеру
    val departmentId: String? = null,          // Фильтр по отделу
    val isActive: Boolean? = null,             // Фильтр по статусу активности
    val sortBy: String = "lastName",           // Поле для сортировки
    val sortOrder: String = "asc"              // asc или desc
)

/**
 * DTO для ответа списка пользователей.
 */
@Serializable
data class UsersListResponse(
    val users: List<AdminUserResponse>,
    val totalCount: Int,
    val page: Int,
    val pageSize: Int,
    val totalPages: Int,
    val hasMore: Boolean
)

/**
 * DTO пользователя для администратора (расширенная информация).
 */
@Serializable
data class AdminUserResponse(
    val id: String,
    val employeeId: String,
    val email: String,
    val firstName: String,
    val lastName: String,
    val fullName: String,
    val departmentId: String?,
    val departmentName: String?,
    val position: String?,
    val isActive: Boolean,
    val isLocked: Boolean,
    val lockReason: String?,
    val lockedUntil: String?,
    val passwordExpiresAt: String?,
    val isPasswordExpired: Boolean,
    val lastLoginAt: String?,
    val lastLoginIp: String?,
    val activeSessionsCount: Int,
    val createdAt: String,
    val updatedAt: String
)

/**
 * DTO для создания пользователя администратором.
 */
@Serializable
data class CreateUserRequest(
    val employeeId: String,
    val email: String,
    val firstName: String,
    val lastName: String,
    val departmentId: String? = null,
    val position: String? = null,
    val temporaryPassword: String? = null,     // Если не указан, будет сгенерирован
    val requirePasswordChange: Boolean = true,
    val sendWelcomeEmail: Boolean = true,
    val isActive: Boolean = true
)

/**
 * DTO для ответа создания пользователя.
 */
@Serializable
data class CreateUserResponse(
    val success: Boolean,
    val user: AdminUserResponse,
    val temporaryPassword: String?,            // Только если был сгенерирован
    val welcomeEmailSent: Boolean,
    val message: String
)

/**
 * DTO для обновления пользователя администратором.
 */
@Serializable
data class UpdateUserRequest(
    val firstName: String? = null,
    val lastName: String? = null,
    val email: String? = null,
    val departmentId: String? = null,
    val position: String? = null,
    val isActive: Boolean? = null
)

/**
 * DTO для ответа обновления пользователя.
 */
@Serializable
data class UpdateUserResponse(
    val success: Boolean,
    val user: AdminUserResponse,
    val message: String
)

/**
 * DTO для блокировки/разблокировки пользователя.
 */
@Serializable
data class LockUserRequest(
    val userId: String,
    val lock: Boolean,                         // true - заблокировать, false - разблокировать
    val reason: String? = null,                // Причина блокировки
    val lockDurationMinutes: Int? = null,      // null = бессрочно
    val notifyUser: Boolean = true,
    val terminateSessions: Boolean = true      // Завершить активные сессии
)

/**
 * DTO для ответа блокировки пользователя.
 */
@Serializable
data class LockUserResponse(
    val success: Boolean,
    val userId: String,
    val isLocked: Boolean,
    val lockedUntil: String?,
    val terminatedSessions: Int,
    val userNotified: Boolean,
    val message: String
)

/**
 * DTO для создания парольной политики.
 */
@Serializable
data class CreatePasswordPolicyRequest(
    val name: String,
    val departmentId: String? = null,          // null = глобальная политика
    val minLength: Int = 8,
    val maxLength: Int = 128,
    val requireUppercase: Boolean = true,
    val requireLowercase: Boolean = true,
    val requireNumbers: Boolean = true,
    val requireSpecialChars: Boolean = true,
    val maxAgeDays: Int = 90,
    val historySize: Int = 5,
    val preventCommonPasswords: Boolean = true
)

/**
 * DTO для ответа создания парольной политики.
 */
@Serializable
data class CreatePasswordPolicyResponse(
    val success: Boolean,
    val policy: PasswordPolicyAdminResponse,
    val message: String
)

/**
 * DTO парольной политики для администратора.
 */
@Serializable
data class PasswordPolicyAdminResponse(
    val id: String,
    val name: String,
    val departmentId: String?,
    val departmentName: String?,
    val minLength: Int,
    val maxLength: Int,
    val requireUppercase: Boolean,
    val requireLowercase: Boolean,
    val requireNumbers: Boolean,
    val requireSpecialChars: Boolean,
    val maxAgeDays: Int,
    val historySize: Int,
    val preventCommonPasswords: Boolean,
    val affectedUsersCount: Int,               // Количество пользователей под этой политикой
    val createdAt: String
)

/**
 * DTO для обновления парольной политики.
 */
@Serializable
data class UpdatePasswordPolicyRequest(
    val name: String? = null,
    val minLength: Int? = null,
    val maxLength: Int? = null,
    val requireUppercase: Boolean? = null,
    val requireLowercase: Boolean? = null,
    val requireNumbers: Boolean? = null,
    val requireSpecialChars: Boolean? = null,
    val maxAgeDays: Int? = null,
    val historySize: Int? = null,
    val preventCommonPasswords: Boolean? = null
)

/**
 * DTO для списка парольных политик.
 */
@Serializable
data class PasswordPoliciesListResponse(
    val policies: List<PasswordPolicyAdminResponse>,
    val totalCount: Int
)

/**
 * DTO для запроса событий безопасности с фильтрацией.
 */
@Serializable
data class SecurityEventsRequest(
    val page: Int = 1,
    val pageSize: Int = 50,
    val userId: String? = null,                // Фильтр по пользователю
    val eventTypes: List<String>? = null,      // Фильтр по типам событий
    val eventStatuses: List<String>? = null,   // Фильтр по статусам
    val startDate: String? = null,             // ISO 8601 формат
    val endDate: String? = null,
    val ipAddress: String? = null,             // Фильтр по IP
    val minRiskScore: Int? = null,             // Минимальный уровень риска
    val sortBy: String = "createdAt",
    val sortOrder: String = "desc"
)

/**
 * DTO для ответа списка событий безопасности.
 */
@Serializable
data class SecurityEventsResponse(
    val events: List<SecurityEventAdminResponse>,
    val totalCount: Int,
    val page: Int,
    val pageSize: Int,
    val totalPages: Int,
    val hasMore: Boolean,
    val statistics: SecurityEventsStatistics?
)

/**
 * DTO события безопасности для администратора.
 */
@Serializable
data class SecurityEventAdminResponse(
    val id: String,
    val userId: String?,
    val userEmail: String?,
    val userFullName: String?,
    val eventType: String,
    val eventStatus: String,
    val ipAddress: String?,
    val userAgent: String?,
    val deviceId: String?,
    val location: String?,
    val details: Map<String, String>?,
    val riskScore: Int,
    val createdAt: String
)

/**
 * DTO для статистики событий безопасности.
 */
@Serializable
data class SecurityEventsStatistics(
    val totalEvents: Int,
    val successfulLogins: Int,
    val failedLogins: Int,
    val passwordChanges: Int,
    val suspiciousActivities: Int,
    val accountLocks: Int,
    val averageRiskScore: Double,
    val topRiskUsers: List<RiskUserSummary>
)

/**
 * DTO для пользователя с повышенным риском.
 */
@Serializable
data class RiskUserSummary(
    val userId: String,
    val email: String,
    val fullName: String,
    val totalEvents: Int,
    val failedAttempts: Int,
    val averageRiskScore: Double
)

/**
 * DTO для управления отделами.
 */
@Serializable
data class CreateDepartmentRequest(
    val name: String,
    val code: String,
    val parentDepartmentId: String? = null
)

/**
 * DTO для ответа создания отдела.
 */
@Serializable
data class CreateDepartmentResponse(
    val success: Boolean,
    val department: DepartmentAdminResponse,
    val message: String
)

/**
 * DTO отдела для администратора.
 */
@Serializable
data class DepartmentAdminResponse(
    val id: String,
    val name: String,
    val code: String,
    val parentDepartmentId: String?,
    val parentDepartmentName: String?,
    val usersCount: Int,
    val childDepartmentsCount: Int,
    val hasPasswordPolicy: Boolean,
    val passwordPolicyId: String?,
    val passwordPolicyName: String?,
    val createdAt: String
)

/**
 * DTO для списка отделов.
 */
@Serializable
data class DepartmentsListResponse(
    val departments: List<DepartmentAdminResponse>,
    val totalCount: Int
)

/**
 * DTO для обновления отдела.
 */
@Serializable
data class UpdateDepartmentRequest(
    val name: String? = null,
    val code: String? = null,
    val parentDepartmentId: String? = null
)

/**
 * DTO для дашборда администратора.
 */
@Serializable
data class AdminDashboardResponse(
    val usersStatistics: UsersStatistics,
    val passwordsStatistics: PasswordsStatistics,
    val securityStatistics: SecurityStatistics,
    val systemHealth: SystemHealthResponse
)

/**
 * DTO статистики пользователей.
 */
@Serializable
data class UsersStatistics(
    val totalUsers: Int,
    val activeUsers: Int,
    val inactiveUsers: Int,
    val lockedUsers: Int,
    val usersWithExpiredPassword: Int,
    val usersWithExpiringSoonPassword: Int,
    val newUsersThisMonth: Int
)

/**
 * DTO статистики паролей.
 */
@Serializable
data class PasswordsStatistics(
    val passwordChangesToday: Int,
    val passwordChangesThisWeek: Int,
    val passwordChangesThisMonth: Int,
    val averagePasswordAge: Double,            // В днях
    val usersWithWeakPasswords: Int,
    val compromisedPasswords: Int
)

/**
 * DTO статистики безопасности.
 */
@Serializable
data class SecurityStatistics(
    val loginAttemptsToday: Int,
    val failedLoginsToday: Int,
    val suspiciousActivitiesToday: Int,
    val accountLocksToday: Int,
    val averageRiskScoreToday: Double,
    val uniqueIpsToday: Int
)

/**
 * DTO для здоровья системы.
 */
@Serializable
data class SystemHealthResponse(
    val status: String,                        // healthy, degraded, unhealthy
    val uptime: Long,                          // В секундах
    val version: String,
    val databaseStatus: String,
    val databaseLatencyMs: Long,
    val activeConnections: Int,
    val memoryUsage: MemoryUsage,
    val lastBackup: String?
)

/**
 * DTO для использования памяти.
 */
@Serializable
data class MemoryUsage(
    val used: Long,                            // В байтах
    val free: Long,
    val total: Long,
    val usagePercent: Double
)

/**
 * DTO для массовых операций над пользователями.
 */
@Serializable
data class BulkUserOperationRequest(
    val userIds: List<String>,
    val operation: String,                     // activate, deactivate, lock, unlock, reset_password
    val reason: String? = null,
    val notifyUsers: Boolean = true
)

/**
 * DTO для ответа массовых операций.
 */
@Serializable
data class BulkUserOperationResponse(
    val success: Boolean,
    val totalProcessed: Int,
    val successCount: Int,
    val failedCount: Int,
    val failures: List<BulkOperationFailure>,
    val message: String
)

/**
 * DTO для ошибки в массовой операции.
 */
@Serializable
data class BulkOperationFailure(
    val userId: String,
    val email: String?,
    val error: String
)

/**
 * DTO для экспорта аудит-логов.
 */
@Serializable
data class ExportAuditLogsRequest(
    val startDate: String,
    val endDate: String,
    val eventTypes: List<String>? = null,
    val format: String = "csv"                 // csv, json, xlsx
)

/**
 * DTO для ответа экспорта.
 */
@Serializable
data class ExportResponse(
    val success: Boolean,
    val downloadUrl: String?,
    val fileName: String,
    val recordsCount: Int,
    val expiresAt: String,                     // Когда ссылка станет недействительной
    val message: String
)

/**
 * DTO для настроек системы.
 */
@Serializable
data class SystemSettingsRequest(
    val defaultPasswordPolicy: CreatePasswordPolicyRequest? = null,
    val maxLoginAttempts: Int? = null,
    val accountLockDuration: Int? = null,      // В минутах
    val sessionTimeout: Int? = null,           // В минутах
    val allowPasswordReset: Boolean? = null
)

/**
 * DTO для ответа настроек системы.
 */
@Serializable
data class SystemSettingsResponse(
    val defaultPasswordPolicy: PasswordPolicyAdminResponse,
    val maxLoginAttempts: Int,
    val accountLockDuration: Int,
    val sessionTimeout: Int,
    val allowPasswordReset: Boolean,
    val updatedAt: String?,
    val updatedBy: String?
)
