package com.supp.service

import com.supp.config.AppConfig
import com.supp.dto.*
import com.supp.models.*
import com.supp.repository.*
import com.supp.security.*
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Сервис аутентификации.
 * Отвечает за регистрацию, вход, выход, обновление токенов.
 */
class AuthService(
    private val config: AppConfig,
    private val userRepository: UserRepository,
    private val passwordRepository: PasswordRepository,
    private val sessionRepository: SessionRepository,
    private val securityEventRepository: SecurityEventRepository,
    private val departmentRepository: DepartmentRepository,
    private val passwordHasher: PasswordHasher,
    private val jwtManager: JwtManager,
    private val passwordValidator: PasswordValidator
) {
    private val logger = LoggerFactory.getLogger(AuthService::class.java)

    /**
     * Регистрация нового сотрудника.
     *
     * @param request Данные для регистрации
     * @param requestContext Контекст запроса (IP, User-Agent и т.д.)
     * @return Результат регистрации
     */
    suspend fun register(
        request: RegisterRequest,
        requestContext: RequestContext
    ): Result<AuthResponse> {
        logger.info("Попытка регистрации: ${request.email}")

        // Проверяем, не существует ли уже пользователь
        if (userRepository.existsByEmail(request.email)) {
            logger.warn("Email уже зарегистрирован: ${request.email}")
            return Result.failure(AuthException("Email уже зарегистрирован", AuthErrorCode.EMAIL_EXISTS))
        }

        if (userRepository.existsByEmployeeId(request.employeeId)) {
            logger.warn("Табельный номер уже зарегистрирован: ${request.employeeId}")
            return Result.failure(AuthException("Табельный номер уже зарегистрирован", AuthErrorCode.EMPLOYEE_ID_EXISTS))
        }

        // Валидируем пароль
        val validationResult = passwordValidator.validate(
            password = request.password,
            userInfo = UserInfo(
                email = request.email,
                firstName = request.firstName,
                lastName = request.lastName,
                employeeId = request.employeeId
            )
        )

        if (!validationResult.isValid) {
            logger.warn("Пароль не соответствует политике: ${validationResult.errors}")
            return Result.failure(
                AuthException(
                    "Пароль не соответствует требованиям безопасности: ${validationResult.errors.first().message}",
                    AuthErrorCode.WEAK_PASSWORD
                )
            )
        }

        // Получаем отдел, если указан
        val departmentId = request.departmentCode?.let { code ->
            departmentRepository.findByCode(code)?.id
        }

        // Создаём пользователя
        val user = User(
            id = UUID.randomUUID(),
            employeeId = request.employeeId,
            email = request.email.lowercase(),
            firstName = request.firstName,
            lastName = request.lastName,
            departmentId = departmentId,
            position = request.position,
            isActive = true
        )

        val createdUser = userRepository.create(user)

        // Хешируем и сохраняем пароль
        val passwordHash = passwordHasher.hash(request.password)
        val passwordExpiresAt = Instant.now().plusSeconds(config.defaultPasswordPolicy.maxAgeDays.toLong() * 24 * 60 * 60)

        val userPassword = UserPassword(
            id = UUID.randomUUID(),
            userId = createdUser.id,
            passwordHash = passwordHash,
            expiresAt = passwordExpiresAt
        )
        passwordRepository.createPassword(userPassword)

        // Создаём сессию и генерируем токены
        val tokenPair = jwtManager.generateTokenPair(
            userId = createdUser.id,
            email = createdUser.email,
            employeeId = createdUser.employeeId,
            sessionId = UUID.randomUUID(),
            deviceId = request.deviceId
        )

        val session = UserSession(
            id = UUID.randomUUID(),
            userId = createdUser.id,
            deviceId = request.deviceId,
            deviceType = request.deviceType?.let { DeviceType.fromString(it) },
            accessToken = tokenPair.accessToken,
            refreshToken = tokenPair.refreshToken,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            isActive = true,
            expiresAt = tokenPair.refreshTokenExpiresAt
        )
        val createdSession = sessionRepository.create(session)

        // Логируем событие
        securityEventRepository.logEvent(
            eventType = SecurityEventType.LOGIN,
            eventStatus = EventStatus.SUCCESS,
            userId = createdUser.id,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            deviceId = request.deviceId,
            details = mapOf("action" to "registration")
        )

        logger.info("Успешная регистрация: ${createdUser.email}")

        return Result.success(
            AuthResponse(
                user = toUserResponse(createdUser),
                tokens = toTokenResponse(tokenPair, createdSession.id),
                passwordExpiresSoon = false,
                daysUntilPasswordExpires = config.defaultPasswordPolicy.maxAgeDays
            )
        )
    }

    /**
     * Вход в систему.
     *
     * @param request Данные для входа
     * @param requestContext Контекст запроса
     * @return Результат входа
     */
    suspend fun login(
        request: LoginRequest,
        requestContext: RequestContext
    ): Result<AuthResponse> {
        logger.info("Попытка входа: ${request.email}")

        // Находим пользователя
        val user = userRepository.findByEmail(request.email)
        if (user == null) {
            // Логируем неудачную попытку
            securityEventRepository.logEvent(
                eventType = SecurityEventType.LOGIN_FAILED,
                eventStatus = EventStatus.FAILED,
                ipAddress = requestContext.ipAddress,
                userAgent = requestContext.userAgent,
                details = mapOf("email" to request.email, "reason" to "user_not_found"),
                riskScore = 30
            )
            logger.warn("Пользователь не найден: ${request.email}")
            return Result.failure(AuthException("Неверный email или пароль", AuthErrorCode.INVALID_CREDENTIALS))
        }

        // Проверяем, активен ли пользователь
        if (!user.isActive) {
            securityEventRepository.logEvent(
                eventType = SecurityEventType.LOGIN_FAILED,
                eventStatus = EventStatus.BLOCKED,
                userId = user.id,
                ipAddress = requestContext.ipAddress,
                userAgent = requestContext.userAgent,
                details = mapOf("reason" to "account_inactive"),
                riskScore = 20
            )
            logger.warn("Попытка входа в неактивный аккаунт: ${user.email}")
            return Result.failure(AuthException("Учётная запись деактивирована", AuthErrorCode.ACCOUNT_INACTIVE))
        }

        // TODO: Проверить блокировку аккаунта

        // Получаем и проверяем пароль
        val userPassword = passwordRepository.findCurrentPassword(user.id)
        if (userPassword == null || !passwordHasher.verify(request.password, userPassword.passwordHash)) {
            // Логируем неудачную попытку
            securityEventRepository.logEvent(
                eventType = SecurityEventType.LOGIN_FAILED,
                eventStatus = EventStatus.FAILED,
                userId = user.id,
                ipAddress = requestContext.ipAddress,
                userAgent = requestContext.userAgent,
                deviceId = request.deviceId,
                details = mapOf("reason" to "invalid_password"),
                riskScore = 40
            )
            logger.warn("Неверный пароль для пользователя: ${user.email}")
            return Result.failure(AuthException("Неверный email или пароль", AuthErrorCode.INVALID_CREDENTIALS))
        }

        // Создаём сессию
        return completeLogin(user, userPassword, request, requestContext)
    }

    /**
     * Завершение входа после успешной аутентификации.
     */
    private suspend fun completeLogin(
        user: User,
        userPassword: UserPassword,
        request: LoginRequest,
        requestContext: RequestContext
    ): Result<AuthResponse> {
        val sessionId = UUID.randomUUID()
        val tokenPair = jwtManager.generateTokenPair(
            userId = user.id,
            email = user.email,
            employeeId = user.employeeId,
            sessionId = sessionId,
            deviceId = request.deviceId
        )

        val session = UserSession(
            id = sessionId,
            userId = user.id,
            deviceId = request.deviceId,
            deviceType = request.deviceType?.let { DeviceType.fromString(it) },
            accessToken = tokenPair.accessToken,
            refreshToken = tokenPair.refreshToken,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            isActive = true,
            expiresAt = tokenPair.refreshTokenExpiresAt
        )
        sessionRepository.create(session)

        // Логируем успешный вход
        securityEventRepository.logEvent(
            eventType = SecurityEventType.LOGIN,
            eventStatus = EventStatus.SUCCESS,
            userId = user.id,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            deviceId = request.deviceId
        )

        logger.info("Успешный вход: ${user.email}")

        // Проверяем срок действия пароля
        val passwordExpiresSoon = userPassword.expiresAt?.let { expiresAt ->
            val daysUntilExpiration = (expiresAt.epochSecond - Instant.now().epochSecond) / (24 * 60 * 60)
            daysUntilExpiration <= 14
        } ?: false

        val daysUntilExpiration = userPassword.expiresAt?.let { expiresAt ->
            ((expiresAt.epochSecond - Instant.now().epochSecond) / (24 * 60 * 60)).toInt()
        }

        return Result.success(
            AuthResponse(
                user = toUserResponse(user),
                tokens = toTokenResponse(tokenPair, sessionId),
                passwordExpiresSoon = passwordExpiresSoon,
                daysUntilPasswordExpires = daysUntilExpiration
            )
        )
    }

    /**
     * Обновление токенов по refresh токену.
     *
     * @param request Запрос на обновление токенов
     * @param requestContext Контекст запроса
     */
    suspend fun refreshTokens(
        request: RefreshTokenRequest,
        requestContext: RequestContext
    ): Result<TokenResponse> {
        logger.debug("Попытка обновления токенов")

        // Валидируем refresh токен
        val claims = try {
            jwtManager.validateRefreshToken(request.refreshToken)
        } catch (e: TokenValidationException) {
            logger.warn("Невалидный refresh токен: ${e.message}")
            return Result.failure(AuthException("Недействительный refresh токен", AuthErrorCode.INVALID_REFRESH_TOKEN))
        }

        // Проверяем сессию
        val session = sessionRepository.findById(claims.sessionId)
        if (session == null || !session.isActive) {
            logger.warn("Сессия не найдена или неактивна: ${claims.sessionId}")
            return Result.failure(AuthException("Сессия не найдена или завершена", AuthErrorCode.SESSION_NOT_FOUND))
        }

        // Проверяем, что refresh токен совпадает
        if (session.refreshToken != request.refreshToken) {
            logger.warn("Refresh токен не совпадает для сессии: ${claims.sessionId}")
            // Возможно компрометация - деактивируем сессию
            sessionRepository.deactivate(claims.sessionId)
            securityEventRepository.logEvent(
                eventType = SecurityEventType.SUSPICIOUS_ACTIVITY,
                eventStatus = EventStatus.SUSPICIOUS,
                userId = claims.userId,
                ipAddress = requestContext.ipAddress,
                details = mapOf("reason" to "refresh_token_mismatch"),
                riskScore = 80
            )
            return Result.failure(AuthException("Недействительный refresh токен", AuthErrorCode.INVALID_REFRESH_TOKEN))
        }

        // Получаем пользователя
        val user = userRepository.findById(claims.userId)
        if (user == null || !user.isActive) {
            logger.warn("Пользователь не найден или неактивен: ${claims.userId}")
            sessionRepository.deactivate(claims.sessionId)
            return Result.failure(AuthException("Пользователь не найден или деактивирован", AuthErrorCode.USER_NOT_FOUND))
        }

        // Генерируем новые токены
        val newTokenPair = jwtManager.generateTokenPair(
            userId = user.id,
            email = user.email,
            employeeId = user.employeeId,
            sessionId = claims.sessionId,
            deviceId = request.deviceId ?: claims.deviceId
        )

        // Обновляем сессию
        sessionRepository.updateTokens(
            sessionId = claims.sessionId,
            accessToken = newTokenPair.accessToken,
            refreshToken = newTokenPair.refreshToken,
            expiresAt = newTokenPair.refreshTokenExpiresAt
        )

        // Логируем событие
        securityEventRepository.logEvent(
            eventType = SecurityEventType.TOKEN_REFRESH,
            eventStatus = EventStatus.SUCCESS,
            userId = user.id,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            deviceId = request.deviceId
        )

        logger.debug("Токены обновлены для: ${user.email}")

        return Result.success(toTokenResponse(newTokenPair, claims.sessionId))
    }

    /**
     * Выход из системы.
     *
     * @param userId ID пользователя
     * @param sessionId ID текущей сессии
     * @param request Запрос на выход
     * @param requestContext Контекст запроса
     */
    suspend fun logout(
        userId: UUID,
        sessionId: UUID,
        request: LogoutRequest,
        requestContext: RequestContext
    ): Result<SuccessResponse> {
        logger.info("Выход из системы: userId=$userId, allDevices=${request.allDevices}")

        val terminatedCount = if (request.allDevices) {
            // Завершаем все сессии
            sessionRepository.deactivateAllByUserId(userId)
        } else if (request.sessionId != null) {
            // Завершаем конкретную сессию
            val targetSessionId = UUID.fromString(request.sessionId)
            if (sessionRepository.deactivate(targetSessionId)) 1 else 0
        } else {
            // Завершаем текущую сессию
            if (sessionRepository.deactivate(sessionId)) 1 else 0
        }

        // Логируем событие
        securityEventRepository.logEvent(
            eventType = SecurityEventType.LOGOUT,
            eventStatus = EventStatus.SUCCESS,
            userId = userId,
            ipAddress = requestContext.ipAddress,
            userAgent = requestContext.userAgent,
            details = mapOf(
                "all_devices" to request.allDevices.toString(),
                "terminated_sessions" to terminatedCount.toString()
            )
        )

        logger.info("Выход выполнен: userId=$userId, завершено сессий: $terminatedCount")

        return Result.success(
            SuccessResponse(
                success = true,
                message = if (request.allDevices) {
                    "Выход выполнен со всех устройств"
                } else {
                    "Выход выполнен успешно"
                }
            )
        )
    }

    /**
     * Валидация access токена и получение информации о пользователе.
     *
     * @param token Access токен
     * @return Claims токена
     */
    suspend fun validateToken(token: String): Result<TokenClaims> {
        return try {
            val claims = jwtManager.validateAccessToken(token)

            // Проверяем, что сессия всё ещё активна
            if (!sessionRepository.isSessionValid(claims.sessionId)) {
                return Result.failure(AuthException("Сессия недействительна", AuthErrorCode.SESSION_INVALID))
            }

            // Обновляем время последней активности
            sessionRepository.updateLastActivity(claims.sessionId)

            Result.success(claims)
        } catch (e: TokenValidationException) {
            Result.failure(AuthException("Недействительный токен: ${e.message}", AuthErrorCode.INVALID_TOKEN))
        }
    }

    // ==================== Вспомогательные методы ====================

    private fun toUserResponse(user: User): UserResponse {
        return UserResponse(
            id = user.id.toString(),
            employeeId = user.employeeId,
            email = user.email,
            firstName = user.firstName,
            lastName = user.lastName,
            fullName = user.fullName,
            departmentId = user.departmentId?.toString(),
            departmentName = null, // TODO: получить из репозитория
            position = user.position,
            isActive = user.isActive,
            createdAt = user.createdAt.toString(),
            updatedAt = user.updatedAt.toString()
        )
    }

    private fun toTokenResponse(tokenPair: TokenPair, sessionId: UUID): TokenResponse {
        val now = Instant.now()
        return TokenResponse(
            accessToken = tokenPair.accessToken,
            refreshToken = tokenPair.refreshToken,
            tokenType = tokenPair.tokenType,
            accessTokenExpiresIn = tokenPair.accessTokenExpiresAt.epochSecond - now.epochSecond,
            refreshTokenExpiresIn = tokenPair.refreshTokenExpiresAt.epochSecond - now.epochSecond,
            sessionId = sessionId.toString()
        )
    }
}

/**
 * Исключение аутентификации.
 */
class AuthException(
    message: String,
    val errorCode: AuthErrorCode,
    cause: Throwable? = null
) : RuntimeException(message, cause)

/**
 * Коды ошибок аутентификации.
 */
enum class AuthErrorCode(val code: String) {
    EMAIL_EXISTS("EMAIL_EXISTS"),
    EMPLOYEE_ID_EXISTS("EMPLOYEE_ID_EXISTS"),
    WEAK_PASSWORD("WEAK_PASSWORD"),
    INVALID_CREDENTIALS("INVALID_CREDENTIALS"),
    ACCOUNT_INACTIVE("ACCOUNT_INACTIVE"),
    ACCOUNT_LOCKED("ACCOUNT_LOCKED"),
    USER_NOT_FOUND("USER_NOT_FOUND"),
    PASSWORD_EXPIRED("PASSWORD_EXPIRED"),
    INVALID_TOKEN("INVALID_TOKEN"),
    INVALID_REFRESH_TOKEN("INVALID_REFRESH_TOKEN"),
    SESSION_NOT_FOUND("SESSION_NOT_FOUND"),
    SESSION_INVALID("SESSION_INVALID"),
    INTERNAL_ERROR("INTERNAL_ERROR")
}
