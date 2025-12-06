package com.supp.security

import com.auth0.jwt.JWT
import com.auth0.jwt.JWTVerifier
import com.auth0.jwt.algorithms.Algorithm
import com.auth0.jwt.exceptions.JWTVerificationException
import com.auth0.jwt.exceptions.TokenExpiredException
import com.auth0.jwt.interfaces.DecodedJWT
import com.supp.config.JwtConfig
import com.supp.models.TokenClaims
import com.supp.models.TokenPair
import com.supp.models.TokenType
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.*

/**
 * Менеджер JWT токенов.
 * Отвечает за создание, валидацию и парсинг access и refresh токенов.
 */
class JwtManager(private val config: JwtConfig) {

    companion object {
        private val logger = LoggerFactory.getLogger(JwtManager::class.java)

        // Названия claims в токене
        const val CLAIM_USER_ID = "userId"
        const val CLAIM_EMAIL = "email"
        const val CLAIM_EMPLOYEE_ID = "employeeId"
        const val CLAIM_SESSION_ID = "sessionId"
        const val CLAIM_DEVICE_ID = "deviceId"
        const val CLAIM_TOKEN_TYPE = "tokenType"
    }

    private val algorithm: Algorithm = Algorithm.HMAC256(config.secret)

    /**
     * Верификатор для access токенов
     */
    val accessTokenVerifier: JWTVerifier = JWT
        .require(algorithm)
        .withIssuer(config.issuer)
        .withAudience(config.audience)
        .withClaim(CLAIM_TOKEN_TYPE, TokenType.ACCESS.value)
        .build()

    /**
     * Верификатор для refresh токенов
     */
    val refreshTokenVerifier: JWTVerifier = JWT
        .require(algorithm)
        .withIssuer(config.issuer)
        .withAudience(config.audience)
        .withClaim(CLAIM_TOKEN_TYPE, TokenType.REFRESH.value)
        .build()

    /**
     * Создание пары токенов (access + refresh).
     *
     * @param userId UUID пользователя
     * @param email Email пользователя
     * @param employeeId Табельный номер
     * @param sessionId UUID сессии
     * @param deviceId ID устройства (опционально)
     * @return Пара токенов с временем истечения
     */
    fun generateTokenPair(
        userId: UUID,
        email: String,
        employeeId: String,
        sessionId: UUID,
        deviceId: String? = null
    ): TokenPair {
        val now = Instant.now()
        val accessTokenExpiresAt = now.plusSeconds(config.accessTokenExpiration * 60)
        val refreshTokenExpiresAt = now.plusSeconds(config.refreshTokenExpiration * 60)

        val accessToken = createToken(
            userId = userId,
            email = email,
            employeeId = employeeId,
            sessionId = sessionId,
            deviceId = deviceId,
            tokenType = TokenType.ACCESS,
            issuedAt = now,
            expiresAt = accessTokenExpiresAt
        )

        val refreshToken = createToken(
            userId = userId,
            email = email,
            employeeId = employeeId,
            sessionId = sessionId,
            deviceId = deviceId,
            tokenType = TokenType.REFRESH,
            issuedAt = now,
            expiresAt = refreshTokenExpiresAt
        )

        logger.debug("Сгенерированы токены для пользователя: $email, сессия: $sessionId")

        return TokenPair(
            accessToken = accessToken,
            refreshToken = refreshToken,
            accessTokenExpiresAt = accessTokenExpiresAt,
            refreshTokenExpiresAt = refreshTokenExpiresAt
        )
    }

    /**
     * Создание отдельного токена.
     */
    private fun createToken(
        userId: UUID,
        email: String,
        employeeId: String,
        sessionId: UUID,
        deviceId: String?,
        tokenType: TokenType,
        issuedAt: Instant,
        expiresAt: Instant
    ): String {
        val builder = JWT.create()
            .withIssuer(config.issuer)
            .withAudience(config.audience)
            .withIssuedAt(Date.from(issuedAt))
            .withExpiresAt(Date.from(expiresAt))
            .withJWTId(UUID.randomUUID().toString())
            .withClaim(CLAIM_USER_ID, userId.toString())
            .withClaim(CLAIM_EMAIL, email)
            .withClaim(CLAIM_EMPLOYEE_ID, employeeId)
            .withClaim(CLAIM_SESSION_ID, sessionId.toString())
            .withClaim(CLAIM_TOKEN_TYPE, tokenType.value)

        deviceId?.let { builder.withClaim(CLAIM_DEVICE_ID, it) }

        return builder.sign(algorithm)
    }

    /**
     * Валидация и декодирование access токена.
     *
     * @param token Access токен для проверки
     * @return TokenClaims если токен валиден
     * @throws TokenValidationException если токен невалиден
     */
    fun validateAccessToken(token: String): TokenClaims {
        return validateToken(token, accessTokenVerifier, TokenType.ACCESS)
    }

    /**
     * Валидация и декодирование refresh токена.
     *
     * @param token Refresh токен для проверки
     * @return TokenClaims если токен валиден
     * @throws TokenValidationException если токен невалиден
     */
    fun validateRefreshToken(token: String): TokenClaims {
        return validateToken(token, refreshTokenVerifier, TokenType.REFRESH)
    }

    /**
     * Общая логика валидации токена.
     */
    private fun validateToken(
        token: String,
        verifier: JWTVerifier,
        expectedType: TokenType
    ): TokenClaims {
        try {
            val decodedJwt = verifier.verify(token)
            return extractClaims(decodedJwt, expectedType)
        } catch (e: TokenExpiredException) {
            logger.debug("Токен истёк: ${e.message}")
            throw TokenValidationException("Токен истёк", TokenValidationError.EXPIRED)
        } catch (e: JWTVerificationException) {
            logger.warn("Ошибка валидации токена: ${e.message}")
            throw TokenValidationException("Невалидный токен", TokenValidationError.INVALID)
        } catch (e: Exception) {
            logger.error("Непредвиденная ошибка при валидации токена: ${e.message}")
            throw TokenValidationException("Ошибка обработки токена", TokenValidationError.PROCESSING_ERROR)
        }
    }

    /**
     * Извлечение claims из декодированного токена.
     */
    private fun extractClaims(decodedJwt: DecodedJWT, expectedType: TokenType): TokenClaims {
        val userId = decodedJwt.getClaim(CLAIM_USER_ID).asString()
            ?: throw TokenValidationException("Отсутствует userId в токене", TokenValidationError.INVALID_CLAIMS)

        val email = decodedJwt.getClaim(CLAIM_EMAIL).asString()
            ?: throw TokenValidationException("Отсутствует email в токене", TokenValidationError.INVALID_CLAIMS)

        val employeeId = decodedJwt.getClaim(CLAIM_EMPLOYEE_ID).asString()
            ?: throw TokenValidationException("Отсутствует employeeId в токене", TokenValidationError.INVALID_CLAIMS)

        val sessionId = decodedJwt.getClaim(CLAIM_SESSION_ID).asString()
            ?: throw TokenValidationException("Отсутствует sessionId в токене", TokenValidationError.INVALID_CLAIMS)

        val tokenTypeStr = decodedJwt.getClaim(CLAIM_TOKEN_TYPE).asString()
            ?: throw TokenValidationException("Отсутствует tokenType в токене", TokenValidationError.INVALID_CLAIMS)

        val tokenType = TokenType.fromString(tokenTypeStr)
            ?: throw TokenValidationException("Неизвестный тип токена: $tokenTypeStr", TokenValidationError.INVALID_CLAIMS)

        if (tokenType != expectedType) {
            throw TokenValidationException(
                "Неверный тип токена: ожидался ${expectedType.value}, получен ${tokenType.value}",
                TokenValidationError.WRONG_TOKEN_TYPE
            )
        }

        val deviceId = decodedJwt.getClaim(CLAIM_DEVICE_ID).asString()

        return TokenClaims(
            userId = UUID.fromString(userId),
            email = email,
            employeeId = employeeId,
            sessionId = UUID.fromString(sessionId),
            deviceId = deviceId,
            issuedAt = decodedJwt.issuedAt.toInstant(),
            expiresAt = decodedJwt.expiresAt.toInstant(),
            tokenType = tokenType
        )
    }

    /**
     * Декодирование токена без валидации (для отладки или получения информации из истёкшего токена).
     * ВНИМАНИЕ: Не использовать для аутентификации!
     *
     * @param token JWT токен
     * @return DecodedJWT или null если токен невозможно декодировать
     */
    fun decodeWithoutValidation(token: String): DecodedJWT? {
        return try {
            JWT.decode(token)
        } catch (e: Exception) {
            logger.debug("Не удалось декодировать токен: ${e.message}")
            null
        }
    }

    /**
     * Проверка, истёк ли токен.
     *
     * @param token JWT токен
     * @return true если токен истёк
     */
    fun isTokenExpired(token: String): Boolean {
        val decoded = decodeWithoutValidation(token) ?: return true
        return decoded.expiresAt.toInstant().isBefore(Instant.now())
    }

    /**
     * Получение времени до истечения токена в секундах.
     *
     * @param token JWT токен
     * @return Количество секунд до истечения (отрицательное если истёк)
     */
    fun getSecondsUntilExpiration(token: String): Long {
        val decoded = decodeWithoutValidation(token) ?: return -1
        val expiresAt = decoded.expiresAt.toInstant()
        return expiresAt.epochSecond - Instant.now().epochSecond
    }


}

/**
 * Ошибки валидации токена.
 */
enum class TokenValidationError {
    EXPIRED,            // Токен истёк
    INVALID,            // Невалидная подпись или формат
    INVALID_CLAIMS,     // Отсутствуют или некорректны claims
    WRONG_TOKEN_TYPE,   // Неверный тип токена
    REVOKED,            // Токен отозван
    PROCESSING_ERROR    // Ошибка обработки
}

/**
 * Исключение при ошибке валидации токена.
 */
class TokenValidationException(
    message: String,
    val error: TokenValidationError,
    cause: Throwable? = null
) : RuntimeException(message, cause)
