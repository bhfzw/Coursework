package com.supp.routes

import com.supp.dto.*
import com.supp.models.DeviceType
import com.supp.models.RequestContext
import com.supp.service.AuthException
import com.supp.service.AuthService
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Маршруты аутентификации.
 * Обрабатывает регистрацию, вход, выход и обновление токенов.
 */
fun Route.authRoutes(authService: AuthService) {
    val logger = LoggerFactory.getLogger("AuthRoutes")
    route("/auth") {
        post("/register") {
            try {
                val request = call.receive<RegisterRequest>()
                val requestContext = call.extractRequestContext()

                logger.info("Запрос на регистрацию: ${request.email}")

                val result = authService.register(request, requestContext)

                result.fold(
                    onSuccess = { response ->
                        call.respond(HttpStatusCode.Created, response)
                    },
                    onFailure = { error ->
                        val authError = error as? AuthException
                        val statusCode = when (authError?.errorCode?.code) {
                            "EMAIL_EXISTS" -> HttpStatusCode.Conflict
                            "EMPLOYEE_ID_EXISTS" -> HttpStatusCode.Conflict
                            "WEAK_PASSWORD" -> HttpStatusCode.BadRequest
                            else -> HttpStatusCode.InternalServerError
                        }
                        call.respond(
                            statusCode,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = authError?.errorCode?.code ?: "INTERNAL_ERROR",
                                    message = error.message ?: "Внутренняя ошибка сервера",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }
                )
            } catch (e: Exception) {
                logger.error("Ошибка регистрации: ${e.message}", e)
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "INVALID_REQUEST",
                            message = "Некорректный запрос: ${e.message}",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        /**
         * POST /auth/login
         * Вход в систему
         */
        post("/login") {
            try {
                val request = call.receive<LoginRequest>()
                val requestContext = call.extractRequestContext()

                logger.info("Запрос на вход: ${request.email}")

                val result = authService.login(request, requestContext)

                result.fold(
                    onSuccess = { response ->
                        call.respond(HttpStatusCode.OK, response)
                    },
                    onFailure = { error ->
                        val authError = error as? AuthException
                        val statusCode = when (authError?.errorCode?.code) {
                            "INVALID_CREDENTIALS" -> HttpStatusCode.Unauthorized
                            "ACCOUNT_INACTIVE" -> HttpStatusCode.Forbidden
                            "ACCOUNT_LOCKED" -> HttpStatusCode.Forbidden
                            else -> HttpStatusCode.InternalServerError
                        }
                        call.respond(
                            statusCode,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = authError?.errorCode?.code ?: "INTERNAL_ERROR",
                                    message = error.message ?: "Ошибка аутентификации",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }
                )
            } catch (e: Exception) {
                logger.error("Ошибка входа: ${e.message}", e)
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "INVALID_REQUEST",
                            message = "Некорректный запрос: ${e.message}",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        /**
         * POST /auth/refresh
         * Обновление токенов
         */
        post("/refresh") {
            try {
                val request = call.receive<RefreshTokenRequest>()
                val requestContext = call.extractRequestContext()

                logger.debug("Запрос на обновление токенов")

                val result = authService.refreshTokens(request, requestContext)

                result.fold(
                    onSuccess = { response ->
                        call.respond(HttpStatusCode.OK, response)
                    },
                    onFailure = { error ->
                        val authError = error as? AuthException
                        val statusCode = when (authError?.errorCode?.code) {
                            "INVALID_REFRESH_TOKEN" -> HttpStatusCode.Unauthorized
                            "SESSION_NOT_FOUND" -> HttpStatusCode.Unauthorized
                            "USER_NOT_FOUND" -> HttpStatusCode.Unauthorized
                            else -> HttpStatusCode.InternalServerError
                        }
                        call.respond(
                            statusCode,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = authError?.errorCode?.code ?: "INTERNAL_ERROR",
                                    message = error.message ?: "Ошибка обновления токенов",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }
                )
            } catch (e: Exception) {
                logger.error("Ошибка обновления токенов: ${e.message}", e)
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "INVALID_REQUEST",
                            message = "Некорректный запрос: ${e.message}",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        /**
         * POST /auth/logout
         * Выход из системы
         */
        // Защищённые маршруты (требуют аутентификации)
        authenticate("jwt-auth") {
            post("/logout") {
                try {
                    val principal = call.principal<JWTPrincipal>()
                    val userId = principal?.payload?.getClaim("userId")?.asString()
                        ?: return@post call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    val sessionId = principal.payload.getClaim("sessionId")?.asString()
                        ?: return@post call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "INVALID_SESSION",
                                    message = "Недействительная сессия",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    val request = try {
                        call.receive<LogoutRequest>()
                    } catch (e: Exception) {
                        LogoutRequest()
                    }
                    val requestContext = call.extractRequestContext()
                    val result = authService.logout(
                        userId = UUID.fromString(userId),
                        sessionId = UUID.fromString(sessionId),
                        request = request,
                        requestContext = requestContext
                    )
                    result.fold(
                        onSuccess = { response ->
                            call.respond(HttpStatusCode.OK, response)
                        },
                        onFailure = { error ->
                            call.respond(
                                HttpStatusCode.InternalServerError,
                                ErrorResponse(
                                    error = ErrorDetail(
                                        code = "LOGOUT_FAILED",
                                        message = error.message ?: "Ошибка выхода",
                                        timestamp = Instant.now().toString()
                                    )
                                )
                            )
                        }
                    )
                } catch (e: Exception) {
                    logger.error("Ошибка выхода: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.InternalServerError,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INTERNAL_ERROR",
                                message = "Внутренняя ошибка сервера",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }
        }
    }
}

/**
 * Извлечение контекста запроса из ApplicationCall.
 */
fun ApplicationCall.extractRequestContext(): RequestContext {
    val ipAddress = request.header("X-Forwarded-For")?.split(",")?.firstOrNull()?.trim()
        ?: request.header("X-Real-IP")
        ?: request.local.remoteAddress

    val userAgent = request.userAgent()
    val deviceId = request.header("X-Device-ID")
    val deviceType = request.header("X-Device-Type")?.let { DeviceType.fromString(it) }
    val location = request.header("X-Location")

    return RequestContext(
        ipAddress = ipAddress,
        userAgent = userAgent,
        deviceId = deviceId,
        deviceType = deviceType,
        location = location
    )
}

/**
 * Получение ID пользователя из JWT токена.
 */
fun ApplicationCall.getUserId(): UUID? {
    val principal = principal<JWTPrincipal>()
    val userIdStr = principal?.payload?.getClaim("userId")?.asString()
    return userIdStr?.let { UUID.fromString(it) }
}

/**
 * Получение ID сессии из JWT токена.
 */
fun ApplicationCall.getSessionId(): UUID? {
    val principal = principal<JWTPrincipal>()
    val sessionIdStr = principal?.payload?.getClaim("sessionId")?.asString()
    return sessionIdStr?.let { UUID.fromString(it) }
}
