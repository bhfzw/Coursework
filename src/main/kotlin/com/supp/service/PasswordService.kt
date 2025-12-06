package com.supp.service

import com.supp.config.AppConfig
import com.supp.dto.*
import com.supp.models.*
import com.supp.repository.*
import com.supp.security.*
import org.slf4j.LoggerFactory
import java.security.SecureRandom
import java.time.Instant
import java.util.UUID

/**
 * Сервис управления паролями.
 * Отвечает за смену паролей, валидацию, проверку политик и генерацию паролей.
 * Включает интеграцию с Have I Been Pwned для проверки скомпрометированных паролей.
 */
class PasswordService(
    private val config: AppConfig,
    private val userRepository: UserRepository,
    private val passwordRepository: PasswordRepository,
    private val sessionRepository: SessionRepository,
    private val securityEventRepository: SecurityEventRepository,
    private val passwordPolicyRepository: PasswordPolicyRepository,
    private val passwordHasher: PasswordHasher,
    private val passwordValidator: PasswordValidator,
    private val hibpClient: HibpClient = HibpClient()
) {
    private val logger = LoggerFactory.getLogger(PasswordService::class.java)
    private val secureRandom = SecureRandom()

    companion object {
        // Символы для генерации паролей
        private const val UPPERCASE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        private const val LOWERCASE_CHARS = "abcdefghijklmnopqrstuvwxyz"
        private const val DIGIT_CHARS = "0123456789"
        private const val SPECIAL_CHARS = "!@#\$%^&*()_+-=[]{}|;':\",./<>?"

        // Похожие символы для исключения
        private const val AMBIGUOUS_CHARS = "0O1lI"
    }

    /**
     * Смена пароля пользователя.
     *
     * @param userId ID пользователя
     * @param request Запрос на смену пароля
     * @param requestContext Контекст запроса
     * @return Результат смены пароля
     */
    suspend fun changePassword(
        userId: UUID,
        request: ChangePasswordRequest,
        requestContext: RequestContext
    ): Result<ChangePasswordResponse> {
        logger.info("Попытка смены пароля для пользователя: $userId")

        // Получаем пользователя
        val user = userRepository.findById(userId)
            ?: return Result.failure(PasswordException("Пользователь не найден", PasswordErrorCode.USER_NOT_FOUND))

        // Проверяем совпадение нового пароля и подтверждения
        if (request.newPassword != request.confirmPassword) {
            return Result.failure(PasswordException("Пароли не совпадают", PasswordErrorCode.PASSWORDS_DO_NOT_MATCH))
        }

        // Получаем текущий пароль
        val currentPassword = passwordRepository.findCurrentPassword(userId)
            ?: return Result.failure(PasswordException("Текущий пароль не найден", PasswordErrorCode.PASSWORD_NOT_FOUND))

        // Проверяем текущий пароль
        if (!passwordHasher.verify(request.currentPassword, currentPassword.passwordHash)) {
            securityEventRepository.logEvent(
                eventType = SecurityEventType.PASSWORD_CHANGE,
                eventStatus = EventStatus.FAILED,
                userId = userId,
                ipAddress = requestContext.ipAddress,
                userAgent = requestContext.userAgent,
                details = mapOf("reason" to "invalid_current_password"),
                riskScore = 30
            )
            logger.warn("Неверный текущий пароль для пользователя: ${user.email}")
            return Result.failure(PasswordException("Неверный текущий пароль", PasswordErrorCode.INVALID_CURRENT_PASSWORD))
        }

        // Получаем применимую парольную политику
        val policy = getApplicablePolicy(user.departmentId)

        // Валидируем новый пароль
        val historyHashes = passwordRepository.getPasswordHistoryHashes(userId, policy.historySize)
        val allHistoryHashes = listOf(currentPassword.passwordHash) + historyHashes

        val validationResult = passwordValidator.validate(
            password = request.newPassword,
            policy = policy,
            userInfo = UserInfo(
                email = user.email,
                firstName = user.firstName,
                lastName = user.lastName,
                employeeId = user.employeeId
            ),
            passwordHistory = allHistoryHashes,
            passwordHasher = passwordHasher
        )

        if (!validationResult.isValid) {
            logger.warn("Новый пароль не соответствует политике: ${validationResult.errors}")
            return Result.failure(
                PasswordException(
                    "Пароль не соответствует требованиям: ${validationResult.errors.first().message}",
                    PasswordErrorCode.POLICY_VIOLATION
                )
            )
        }

        // Проверяем пароль через Have I Been Pwned
        val hibpResult = hibpClient.checkPassword(request.newPassword)
        if (hibpResult.isCompromised) {
            logger.warn("Попытка установить скомпрометированный пароль: ${user.email} (утечек: ${hibpResult.breachCount})")

            securityEventRepository.logEvent(
                eventType = SecurityEventType.PASSWORD_CHANGE,
                eventStatus = EventStatus.FAILED,
                userId = userId,
                ipAddress = requestContext.ipAddress,
                userAgent = requestContext.userAgent,
                details = mapOf(
                    "reason" to "breached_password",
                    "breach_count" to hibpResult.breachCount.toString(),
                    "risk_level" to hibpResult.riskLevel.value
                ),
                riskScore = hibpResult.riskLevel.score
            )

            return Result.failure(
                PasswordException(
                    "Этот пароль найден в ${hibpResult.breachCount} утечках данных. ${hibpResult.recommendation}",
                    PasswordErrorCode.PASSWORD_COMPROMISED
                )
            )
        }

        // Хешируем новый пароль
        val newPasswordHash = passwordHasher.hash(request.newPassword)
        val passwordExpiresAt = Instant.now().plusSeconds(policy.maxAgeDays.toLong() * 24 * 60 * 60)

        // Обновляем пароль
        passwordRepository.updatePassword(userId, newPasswordHash, passwordExpiresAt)

        // Очищаем старую историю паролей
        passwordRepository.cleanupPasswordHistory(userId, policy.historySize)

        // Завершаем другие сессии, если требуется
        var terminatedSessions = 0
        if (request.logoutOtherSessions) {
            // Получаем текущую сессию из контекста (предполагаем, что она передана)
            terminatedSessions = sessionRepository.deactivateAllByUserId(userId)
        }

        // Логируем событие
        securityEventRepository.logEvent(
            eventType = SecurityEventType.PASSWORD_CHANGE,
            eventStatus = EventStatus.SUCCESS,
            userId = userId,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            details = mapOf(
                "logout_other_sessions" to request.logoutOtherSessions.toString(),
                "terminated_sessions" to terminatedSessions.toString()
            )
        )

        logger.info("Пароль успешно изменён для пользователя: ${user.email}")

        return Result.success(
            ChangePasswordResponse(
                success = true,
                message = "Пароль успешно изменён",
                passwordExpiresAt = passwordExpiresAt.toString(),
                terminatedSessions = terminatedSessions
            )
        )
    }

    /**
     * Валидация пароля на соответствие политике (без сохранения).
     *
     * @param request Запрос на валидацию
     * @param userId ID пользователя (опционально, для проверки истории)
     * @return Результат валидации
     */
    suspend fun validatePassword(
        request: ValidatePasswordRequest,
        userId: UUID? = null
    ): ValidatePasswordResponse {
        logger.debug("Валидация пароля")

        // Получаем пользователя и политику
        val user = userId?.let { userRepository.findById(it) }
        val policy = user?.departmentId?.let { getApplicablePolicy(it) }
            ?: getDefaultPolicy()

        // Получаем историю паролей, если есть пользователь
        val historyHashes = userId?.let { uid ->
            val currentPassword = passwordRepository.findCurrentPassword(uid)
            val history = passwordRepository.getPasswordHistoryHashes(uid, policy.historySize)
            if (currentPassword != null) {
                listOf(currentPassword.passwordHash) + history
            } else {
                history
            }
        }

        // Валидируем пароль
        val validationResult = passwordValidator.validate(
            password = request.password,
            policy = policy,
            userInfo = user?.let { u ->
                UserInfo(
                    email = u.email,
                    firstName = u.firstName,
                    lastName = u.lastName,
                    employeeId = u.employeeId
                )
            },
            passwordHistory = historyHashes,
            passwordHasher = if (historyHashes != null) passwordHasher else null
        )

        // Получаем рекомендации по улучшению
        val suggestions = passwordValidator.getSuggestions(request.password, policy)

        return ValidatePasswordResponse(
            isValid = validationResult.isValid,
            strength = toPasswordStrengthInfo(validationResult.strength),
            errors = validationResult.errors.map { error ->
                PasswordValidationErrorDto(
                    code = error.code,
                    message = error.message
                )
            },
            suggestions = suggestions
        )
    }

    /**
     * Получение текущей парольной политики для пользователя.
     *
     * @param userId ID пользователя
     * @return Парольная политика
     */
    suspend fun getPasswordPolicy(userId: UUID): PasswordPolicyResponse {
        val user = userRepository.findById(userId)
        val policy = user?.departmentId?.let { getApplicablePolicy(it) }
            ?: getDefaultPolicy()

        return toPasswordPolicyResponse(policy)
    }

    /**
     * Получение статуса пароля пользователя.
     *
     * @param userId ID пользователя
     * @return Статус пароля
     */
    suspend fun getPasswordStatus(userId: UUID): Result<PasswordStatusResponse> {
        val userPassword = passwordRepository.findCurrentPassword(userId)
            ?: return Result.failure(PasswordException("Пароль не найден", PasswordErrorCode.PASSWORD_NOT_FOUND))

        val now = Instant.now()
        val isExpired = userPassword.expiresAt?.let { now.isAfter(it) } ?: false
        val daysUntilExpiration = userPassword.expiresAt?.let { expiresAt ->
            ((expiresAt.epochSecond - now.epochSecond) / (24 * 60 * 60)).toInt()
        }
        val isExpiringSoon = daysUntilExpiration?.let { it in 0..14 } ?: false

        return Result.success(
            PasswordStatusResponse(
                userId = userId.toString(),
                passwordSetAt = userPassword.createdAt.toString(),
                passwordExpiresAt = userPassword.expiresAt?.toString(),
                isExpired = isExpired,
                isExpiringSoon = isExpiringSoon,
                daysUntilExpiration = daysUntilExpiration,
                lastChangedAt = userPassword.createdAt.toString(),
                requiresChange = isExpired || userPassword.isCompromised,
                isCompromised = userPassword.isCompromised
            )
        )
    }

    /**
     * Генерация безопасного пароля.
     *
     * @param request Параметры генерации
     * @return Сгенерированный пароль
     */
    fun generatePassword(request: GeneratePasswordRequest): GeneratePasswordResponse {
        logger.debug("Генерация пароля длиной ${request.length}")

        val password = buildString {
            val charPool = StringBuilder()

            if (request.includeUppercase) {
                val chars = if (request.excludeAmbiguous) {
                    UPPERCASE_CHARS.filter { it !in AMBIGUOUS_CHARS }
                } else {
                    UPPERCASE_CHARS
                }
                charPool.append(chars)
                // Гарантируем минимум один символ каждого типа
                append(chars[secureRandom.nextInt(chars.length)])
            }

            if (request.includeLowercase) {
                val chars = if (request.excludeAmbiguous) {
                    LOWERCASE_CHARS.filter { it !in AMBIGUOUS_CHARS }
                } else {
                    LOWERCASE_CHARS
                }
                charPool.append(chars)
                append(chars[secureRandom.nextInt(chars.length)])
            }

            if (request.includeNumbers) {
                val chars = if (request.excludeAmbiguous) {
                    DIGIT_CHARS.filter { it !in AMBIGUOUS_CHARS }
                } else {
                    DIGIT_CHARS
                }
                charPool.append(chars)
                append(chars[secureRandom.nextInt(chars.length)])
            }

            if (request.includeSpecialChars) {
                val chars = request.customSpecialChars ?: SPECIAL_CHARS
                charPool.append(chars)
                append(chars[secureRandom.nextInt(chars.length)])
            }

            // Заполняем оставшуюся длину случайными символами
            val remainingLength = request.length - length
            repeat(remainingLength) {
                append(charPool[secureRandom.nextInt(charPool.length)])
            }
        }

        // Перемешиваем символы
        val shuffledPassword = password.toList().shuffled(secureRandom).joinToString("")

        // Оцениваем надёжность
        val strength = passwordValidator.calculateStrength(shuffledPassword)
        val entropy = passwordValidator.calculateEntropy(shuffledPassword)

        return GeneratePasswordResponse(
            password = shuffledPassword,
            strength = toPasswordStrengthInfo(strength),
            entropy = entropy
        )
    }

    /**
     * Проверка пароля на использование в истории.
     *
     * @param userId ID пользователя
     * @param request Запрос на проверку
     * @return Результат проверки
     */
    suspend fun checkPasswordHistory(
        userId: UUID,
        request: CheckPasswordHistoryRequest
    ): CheckPasswordHistoryResponse {
        val user = userRepository.findById(userId)
        val policy = user?.departmentId?.let { getApplicablePolicy(it) }
            ?: getDefaultPolicy()

        // Получаем текущий пароль и историю
        val currentPassword = passwordRepository.findCurrentPassword(userId)
        val historyHashes = passwordRepository.getPasswordHistoryHashes(userId, policy.historySize)

        val allHashes = if (currentPassword != null) {
            listOf(currentPassword.passwordHash) + historyHashes
        } else {
            historyHashes
        }

        // Проверяем пароль против истории
        val wasUsedBefore = allHashes.any { hash ->
            passwordHasher.verify(request.password, hash)
        }

        return CheckPasswordHistoryResponse(
            wasUsedBefore = wasUsedBefore,
            message = if (wasUsedBefore) {
                "Этот пароль использовался ранее. Выберите другой пароль."
            } else {
                "Пароль не найден в истории."
            }
        )
    }

    /**
     * Административный сброс пароля пользователя.
     *
     * @param adminUserId ID администратора
     * @param request Запрос на сброс
     * @param requestContext Контекст запроса
     * @return Результат сброса
     */
    suspend fun adminResetPassword(
        adminUserId: UUID,
        request: AdminResetPasswordRequest,
        requestContext: RequestContext
    ): Result<AdminResetPasswordResponse> {
        val targetUserId = UUID.fromString(request.userId)
        logger.info("Административный сброс пароля для пользователя: $targetUserId (админ: $adminUserId)")

        // Получаем целевого пользователя
        val targetUser = userRepository.findById(targetUserId)
            ?: return Result.failure(PasswordException("Пользователь не найден", PasswordErrorCode.USER_NOT_FOUND))

        // Генерируем или используем предоставленный временный пароль
        val temporaryPassword = request.temporaryPassword ?: run {
            generatePassword(
                GeneratePasswordRequest(
                    length = 16,
                    includeUppercase = true,
                    includeLowercase = true,
                    includeNumbers = true,
                    includeSpecialChars = true,
                    excludeAmbiguous = true
                )
            ).password
        }

        // Хешируем пароль
        val passwordHash = passwordHasher.hash(temporaryPassword)

        // Устанавливаем срок действия - 24 часа для временного пароля
        val passwordExpiresAt = if (request.requireChangeOnLogin) {
            Instant.now().plusSeconds(24 * 60 * 60) // 24 часа
        } else {
            val policy = getApplicablePolicy(targetUser.departmentId)
            Instant.now().plusSeconds(policy.maxAgeDays.toLong() * 24 * 60 * 60)
        }

        // Обновляем пароль
        passwordRepository.updatePassword(targetUserId, passwordHash, passwordExpiresAt)

        // Завершаем все сессии пользователя
        val terminatedSessions = sessionRepository.deactivateAllByUserId(targetUserId)

        // Логируем событие
        securityEventRepository.logEvent(
            eventType = SecurityEventType.PASSWORD_RESET,
            eventStatus = EventStatus.SUCCESS,
            userId = targetUserId,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            details = mapOf(
                "admin_id" to adminUserId.toString(),
                "reason" to (request.reason ?: "administrative_reset"),
                "require_change" to request.requireChangeOnLogin.toString(),
                "terminated_sessions" to terminatedSessions.toString()
            )
        )

        logger.info("Пароль сброшен для пользователя: ${targetUser.email} (админ: $adminUserId)")

        // TODO: Отправить уведомление пользователю, если request.notifyUser == true

        return Result.success(
            AdminResetPasswordResponse(
                success = true,
                userId = targetUserId.toString(),
                temporaryPassword = if (request.temporaryPassword == null) temporaryPassword else null,
                message = "Пароль успешно сброшен",
                userNotified = false // TODO: реализовать отправку уведомлений
            )
        )
    }

    /**
     * Пометка пароля как скомпрометированного.
     *
     * @param userId ID пользователя
     * @param reason Причина
     */
    suspend fun markPasswordAsCompromised(userId: UUID, reason: String) {
        logger.warn("Пароль помечен как скомпрометированный: $userId, причина: $reason")

        passwordRepository.markAsCompromised(userId)

        securityEventRepository.logEvent(
            eventType = SecurityEventType.SUSPICIOUS_ACTIVITY,
            eventStatus = EventStatus.SUSPICIOUS,
            userId = userId,
            details = mapOf(
                "action" to "password_compromised",
                "reason" to reason
            ),
            riskScore = 90
        )
    }

    // ==================== Have I Been Pwned Integration ====================

    /**
     * Проверка пароля через Have I Been Pwned API.
     * Использует k-Anonymity модель - полный пароль не отправляется на сервер.
     *
     * @param password Пароль для проверки
     * @return Результат проверки с информацией об утечках
     */
    suspend fun checkPasswordBreach(password: String): CheckBreachResponse {
        logger.debug("Проверка пароля через HIBP")

        val result = hibpClient.checkPassword(password)

        return CheckBreachResponse(
            isCompromised = result.isCompromised,
            breachCount = result.breachCount,
            checked = result.checked,
            riskLevel = result.riskLevel.value,
            riskScore = result.riskLevel.score,
            message = result.message,
            recommendation = result.recommendation,
            error = result.error
        )
    }

    /**
     * Проверка пароля через HIBP с логированием события безопасности.
     *
     * @param userId ID пользователя (для логирования)
     * @param password Пароль для проверки
     * @param requestContext Контекст запроса
     * @return Результат проверки
     */
    suspend fun checkPasswordBreachWithAudit(
        userId: UUID,
        password: String,
        requestContext: RequestContext
    ): CheckBreachResponse {
        val result = checkPasswordBreach(password)

        // Логируем только если пароль скомпрометирован
        if (result.isCompromised) {
            logger.warn("Обнаружен скомпрометированный пароль для пользователя $userId (утечки: ${result.breachCount})")

            securityEventRepository.logEvent(
                eventType = SecurityEventType.SUSPICIOUS_ACTIVITY,
                eventStatus = EventStatus.SUSPICIOUS,
                userId = userId,
                ipAddress = requestContext.ipAddress,
                userAgent = requestContext.userAgent,
                details = mapOf(
                    "action" to "password_breach_check",
                    "breach_count" to result.breachCount.toString(),
                    "risk_level" to result.riskLevel
                ),
                riskScore = result.riskScore
            )
        }

        return result
    }

    /**
     * Полная валидация пароля включая проверку HIBP.
     * Комбинирует локальную валидацию по политике и проверку на утечки.
     *
     * @param password Пароль для проверки
     * @param userId ID пользователя (опционально)
     * @param checkHibp Проверять ли через HIBP
     * @return Результат валидации с информацией об утечках
     */
    suspend fun validatePasswordFull(
        password: String,
        userId: UUID? = null,
        checkHibp: Boolean = true
    ): FullPasswordValidationResponse {
        // Локальная валидация по политике
        val policyValidation = validatePassword(
            ValidatePasswordRequest(password = password, userId = userId?.toString()),
            userId
        )

        // Проверка через HIBP
        val breachCheck = if (checkHibp) {
            checkPasswordBreach(password)
        } else {
            null
        }

        // Объединяем результаты
        val allErrors = policyValidation.errors.toMutableList()
        if (breachCheck?.isCompromised == true) {
            allErrors.add(
                PasswordValidationErrorDto(
                    code = "BREACHED_PASSWORD",
                    message = "Пароль найден в ${breachCheck.breachCount} утечках данных. ${breachCheck.recommendation}"
                )
            )
        }

        val isFullyValid = policyValidation.isValid && (breachCheck?.isCompromised != true)

        return FullPasswordValidationResponse(
            isValid = isFullyValid,
            policyValidation = policyValidation,
            breachCheck = breachCheck,
            errors = allErrors,
            overallMessage = when {
                !policyValidation.isValid -> "Пароль не соответствует политике безопасности"
                breachCheck?.isCompromised == true -> "Пароль найден в базах утечек"
                else -> "Пароль соответствует всем требованиям безопасности"
            }
        )
    }

    /**
     * Проверка доступности HIBP API.
     *
     * @return true если API доступен
     */
    suspend fun isHibpAvailable(): Boolean {
        return hibpClient.isApiAvailable()
    }

    // ==================== Вспомогательные методы ====================

    /**
     * Получение применимой парольной политики для отдела.
     */
    private suspend fun getApplicablePolicy(departmentId: UUID?): PasswordPolicy {
        // Сначала ищем политику для конкретного отдела
        departmentId?.let { deptId ->
            passwordPolicyRepository.findByDepartmentId(deptId)?.let { return it }
        }

        // Если не найдена, возвращаем глобальную политику
        return passwordPolicyRepository.findGlobalPolicy() ?: getDefaultPolicy()
    }

    /**
     * Получение политики по умолчанию из конфигурации.
     */
    private fun getDefaultPolicy(): PasswordPolicy {
        return PasswordPolicy(
            id = UUID.randomUUID(),
            name = "Default Policy",
            departmentId = null,
            minLength = config.defaultPasswordPolicy.minLength,
            requireUppercase = config.defaultPasswordPolicy.requireUppercase,
            requireLowercase = config.defaultPasswordPolicy.requireLowercase,
            requireNumbers = config.defaultPasswordPolicy.requireNumbers,
            requireSpecialChars = config.defaultPasswordPolicy.requireSpecialChars,
            maxAgeDays = config.defaultPasswordPolicy.maxAgeDays,
            historySize = config.defaultPasswordPolicy.historySize,
            preventCommonPasswords = config.defaultPasswordPolicy.preventCommonPasswords
        )
    }

    /**
     * Преобразование PasswordStrength в DTO.
     */
    private fun toPasswordStrengthInfo(strength: PasswordStrength): PasswordStrengthInfo {
        val (description, color) = when (strength) {
            PasswordStrength.VERY_WEAK -> "Очень слабый" to "red"
            PasswordStrength.WEAK -> "Слабый" to "orange"
            PasswordStrength.FAIR -> "Средний" to "yellow"
            PasswordStrength.STRONG -> "Надёжный" to "green"
            PasswordStrength.VERY_STRONG -> "Очень надёжный" to "darkgreen"
        }

        return PasswordStrengthInfo(
            level = strength.value,
            score = strength.score,
            description = description,
            color = color
        )
    }

    /**
     * Преобразование PasswordPolicy в DTO ответа.
     */
    private fun toPasswordPolicyResponse(policy: PasswordPolicy): PasswordPolicyResponse {
        return PasswordPolicyResponse(
            id = policy.id.toString(),
            name = policy.name,
            requirements = PasswordRequirements(
                minLength = policy.minLength,
                maxLength = config.defaultPasswordPolicy.maxLength,
                requireUppercase = policy.requireUppercase,
                requireLowercase = policy.requireLowercase,
                requireNumbers = policy.requireNumbers,
                requireSpecialChars = policy.requireSpecialChars,
                allowedSpecialChars = SPECIAL_CHARS,
                preventCommonPasswords = policy.preventCommonPasswords,
                preventUserInfo = true
            ),
            expirationSettings = PasswordExpirationSettings(
                maxAgeDays = policy.maxAgeDays,
                warningDays = 14,
                graceLoginCount = 3
            ),
            historySettings = PasswordHistorySettings(
                historySize = policy.historySize,
                minAgeDays = 1
            )
        )
    }
}

/**
 * Исключение управления паролями.
 */
class PasswordException(
    message: String,
    val errorCode: PasswordErrorCode,
    cause: Throwable? = null
) : RuntimeException(message, cause)

/**
 * Коды ошибок управления паролями.
 */
enum class PasswordErrorCode(val code: String) {
    USER_NOT_FOUND("USER_NOT_FOUND"),
    PASSWORD_NOT_FOUND("PASSWORD_NOT_FOUND"),
    PASSWORDS_DO_NOT_MATCH("PASSWORDS_DO_NOT_MATCH"),
    INVALID_CURRENT_PASSWORD("INVALID_CURRENT_PASSWORD"),
    POLICY_VIOLATION("POLICY_VIOLATION"),
    PASSWORD_EXPIRED("PASSWORD_EXPIRED"),
    PASSWORD_COMPROMISED("PASSWORD_COMPROMISED"),
    PASSWORD_REUSED("PASSWORD_REUSED"),
    INTERNAL_ERROR("INTERNAL_ERROR")
}
