package com.supp.dto

import kotlinx.serialization.Serializable

/**
 * DTO для запроса смены пароля.
 */
@Serializable
data class ChangePasswordRequest(
    val currentPassword: String,
    val newPassword: String,
    val confirmPassword: String,
    val logoutOtherSessions: Boolean = true  // Завершить другие сессии после смены пароля
)

/**
 * DTO для запроса валидации пароля (проверка на соответствие политике).
 */
@Serializable
data class ValidatePasswordRequest(
    val password: String,
    val userId: String? = null  // Опционально для проверки истории паролей
)

/**
 * DTO для ответа валидации пароля.
 */
@Serializable
data class ValidatePasswordResponse(
    val isValid: Boolean,
    val strength: PasswordStrengthInfo,
    val errors: List<PasswordValidationErrorDto> = emptyList(),
    val suggestions: List<String> = emptyList()
)

/**
 * Информация о надёжности пароля.
 */
@Serializable
data class PasswordStrengthInfo(
    val level: String,           // very_weak, weak, fair, strong, very_strong
    val score: Int,              // 0-4
    val description: String,     // Человекочитаемое описание
    val color: String            // Цвет для отображения в UI (red, orange, yellow, green, darkgreen)
)

/**
 * Ошибка валидации пароля.
 */
@Serializable
data class PasswordValidationErrorDto(
    val code: String,
    val message: String,
    val field: String = "password"
)

/**
 * DTO для ответа парольной политики.
 */
@Serializable
data class PasswordPolicyResponse(
    val id: String,
    val name: String,
    val requirements: PasswordRequirements,
    val expirationSettings: PasswordExpirationSettings,
    val historySettings: PasswordHistorySettings
)

/**
 * Требования к паролю.
 */
@Serializable
data class PasswordRequirements(
    val minLength: Int,
    val maxLength: Int,
    val requireUppercase: Boolean,
    val requireLowercase: Boolean,
    val requireNumbers: Boolean,
    val requireSpecialChars: Boolean,
    val allowedSpecialChars: String? = null,  // Разрешённые спецсимволы
    val preventCommonPasswords: Boolean,
    val preventUserInfo: Boolean = true       // Запрет использования имени/email в пароле
)

/**
 * Настройки истечения срока действия пароля.
 */
@Serializable
data class PasswordExpirationSettings(
    val maxAgeDays: Int,
    val warningDays: Int = 14,          // За сколько дней предупреждать об истечении
    val graceLoginCount: Int = 3        // Количество входов после истечения до принудительной смены
)

/**
 * Настройки истории паролей.
 */
@Serializable
data class PasswordHistorySettings(
    val historySize: Int,               // Сколько паролей хранить в истории
    val minAgeDays: Int = 1             // Минимальный возраст пароля перед сменой
)

/**
 * DTO для ответа о статусе пароля пользователя.
 */
@Serializable
data class PasswordStatusResponse(
    val userId: String,
    val passwordSetAt: String,
    val passwordExpiresAt: String?,
    val isExpired: Boolean,
    val isExpiringSoon: Boolean,
    val daysUntilExpiration: Int?,
    val lastChangedAt: String?,
    val requiresChange: Boolean,        // Требуется смена (например, после сброса)
    val isCompromised: Boolean          // Пароль найден в утечках
)

/**
 * DTO для запроса сброса пароля (инициация).
 */
@Serializable
data class PasswordResetRequest(
    val email: String
)

/**
 * DTO для подтверждения сброса пароля.
 */
@Serializable
data class PasswordResetConfirmRequest(
    val token: String,                  // Токен из email/SMS
    val newPassword: String,
    val confirmPassword: String
)

/**
 * DTO для ответа сброса пароля.
 */
@Serializable
data class PasswordResetResponse(
    val success: Boolean,
    val message: String,
    val expiresIn: Long? = null         // Время жизни токена сброса в секундах
)

/**
 * DTO для ответа о смене пароля.
 */
@Serializable
data class ChangePasswordResponse(
    val success: Boolean,
    val message: String,
    val passwordExpiresAt: String?,
    val terminatedSessions: Int = 0     // Количество завершённых сессий
)

/**
 * DTO для администраторского запроса сброса пароля пользователя.
 */
@Serializable
data class AdminResetPasswordRequest(
    val userId: String,
    val temporaryPassword: String? = null,  // Если не указан, будет сгенерирован
    val requireChangeOnLogin: Boolean = true,
    val notifyUser: Boolean = true,         // Отправить уведомление пользователю
    val reason: String? = null              // Причина сброса (для аудита)
)

/**
 * DTO для ответа администраторского сброса пароля.
 */
@Serializable
data class AdminResetPasswordResponse(
    val success: Boolean,
    val userId: String,
    val temporaryPassword: String?,         // Временный пароль (только если был сгенерирован)
    val message: String,
    val userNotified: Boolean
)

/**
 * DTO для проверки, использовался ли пароль ранее.
 */
@Serializable
data class CheckPasswordHistoryRequest(
    val password: String
)

/**
 * DTO для ответа проверки истории паролей.
 */
@Serializable
data class CheckPasswordHistoryResponse(
    val wasUsedBefore: Boolean,
    val message: String? = null
)

/**
 * DTO со списком распространённых паролей (для информирования).
 */
@Serializable
data class CommonPasswordsInfo(
    val totalCount: Int,
    val examples: List<String>,             // Примеры запрещённых паролей
    val lastUpdated: String
)

/**
 * DTO для массовой проверки на компрометацию (Have I Been Pwned и т.п.).
 */
@Serializable
data class PasswordCompromiseCheckResponse(
    val isCompromised: Boolean,
    val breachCount: Int? = null,           // Количество утечек, где найден пароль
    val message: String,
    val recommendation: String? = null
)

/**
 * DTO для проверки пароля через HIBP (Have I Been Pwned).
 */
@Serializable
data class CheckBreachRequest(
    val password: String
)

/**
 * DTO для ответа проверки HIBP.
 */
@Serializable
data class CheckBreachResponse(
    val isCompromised: Boolean,
    val breachCount: Int,
    val checked: Boolean,
    val riskLevel: String,              // unknown, safe, low, medium, high, critical
    val riskScore: Int,                 // 0-100
    val message: String,
    val recommendation: String,
    val error: String? = null
)

/**
 * DTO для полной валидации пароля (политика + HIBP).
 */
@Serializable
data class FullPasswordValidationResponse(
    val isValid: Boolean,
    val policyValidation: ValidatePasswordResponse,
    val breachCheck: CheckBreachResponse?,
    val errors: List<PasswordValidationErrorDto>,
    val overallMessage: String
)

/**
 * DTO для запроса полной валидации пароля.
 */
@Serializable
data class FullValidatePasswordRequest(
    val password: String,
    val userId: String? = null,
    val checkHibp: Boolean = true           // Проверять ли через HIBP
)

/**
 * DTO для статуса HIBP API.
 */
@Serializable
data class HibpStatusResponse(
    val available: Boolean,
    val message: String,
    val apiUrl: String = "https://api.pwnedpasswords.com"
)

/**
 * DTO для генерации безопасного пароля.
 */
@Serializable
data class GeneratePasswordRequest(
    val length: Int = 16,
    val includeUppercase: Boolean = true,
    val includeLowercase: Boolean = true,
    val includeNumbers: Boolean = true,
    val includeSpecialChars: Boolean = true,
    val excludeAmbiguous: Boolean = true,   // Исключить похожие символы (0, O, l, 1)
    val customSpecialChars: String? = null
)

/**
 * DTO для ответа генерации пароля.
 */
@Serializable
data class GeneratePasswordResponse(
    val password: String,
    val strength: PasswordStrengthInfo,
    val entropy: Double                     // Энтропия пароля в битах
)
