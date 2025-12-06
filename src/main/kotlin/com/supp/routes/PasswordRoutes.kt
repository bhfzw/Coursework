package com.supp.routes

import com.supp.dto.*
import com.supp.models.RequestContext
import com.supp.service.PasswordException
import com.supp.service.PasswordService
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
 * Маршруты управления паролями.
 * Обрабатывает смену пароля, валидацию, получение политики и генерацию паролей.
 */
fun Route.passwordRoutes(passwordService: PasswordService) {
    val logger = LoggerFactory.getLogger("PasswordRoutes")
    route("/password") {
        /**
         * POST /password/validate
         * Проверка пароля на соответствие политике (публичный эндпоинт)
         */
        post("/validate") {
            try {
                val request = call.receive<ValidatePasswordRequest>()
                val userId = request.userId?.let { UUID.fromString(it) }

                logger.debug("Запрос на валидацию пароля")

                val response = passwordService.validatePassword(request, userId)
                call.respond(HttpStatusCode.OK, response)

            } catch (e: Exception) {
                logger.error("Ошибка валидации пароля: ${e.message}", e)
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
         * POST /password/check-breach
         * Проверка пароля в базе утечек Have I Been Pwned (публичный эндпоинт)
         * Использует k-Anonymity - полный пароль не отправляется на внешний сервер
         */
        post("/check-breach") {
            try {
                val request = call.receive<CheckBreachRequest>()

                logger.debug("Запрос на проверку пароля через HIBP")

                val response = passwordService.checkPasswordBreach(request.password)
                call.respond(HttpStatusCode.OK, response)

            } catch (e: Exception) {
                logger.error("Ошибка проверки HIBP: ${e.message}", e)
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "HIBP_CHECK_FAILED",
                            message = "Ошибка проверки: ${e.message}",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        /**
         * POST /password/validate-full
         * Полная проверка пароля: политика + HIBP (публичный эндпоинт)
         */
        post("/validate-full") {
            try {
                val request = call.receive<FullValidatePasswordRequest>()
                val userId = request.userId?.let { UUID.fromString(it) }

                logger.debug("Запрос на полную валидацию пароля")

                val response = passwordService.validatePasswordFull(
                    password = request.password,
                    userId = userId,
                    checkHibp = request.checkHibp
                )
                call.respond(HttpStatusCode.OK, response)

            } catch (e: Exception) {
                logger.error("Ошибка полной валидации: ${e.message}", e)
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "VALIDATION_FAILED",
                            message = "Ошибка валидации: ${e.message}",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        /**
         * GET /password/hibp-status
         * Проверка доступности Have I Been Pwned API
         */
        get("/hibp-status") {
            try {
                val isAvailable = passwordService.isHibpAvailable()

                val response = HibpStatusResponse(
                    available = isAvailable,
                    message = if (isAvailable) "HIBP API доступен" else "HIBP API недоступен"
                )
                call.respond(HttpStatusCode.OK, response)

            } catch (e: Exception) {
                logger.error("Ошибка проверки HIBP статуса: ${e.message}", e)
                call.respond(
                    HttpStatusCode.OK,
                    HibpStatusResponse(
                        available = false,
                        message = "Ошибка проверки: ${e.message}"
                    )
                )
            }
        }

        /**
         * POST /password/generate
         * Генерация безопасного пароля (публичный эндпоинт)
         */
        post("/generate") {
            try {
                val request = try {
                    call.receive<GeneratePasswordRequest>()
                } catch (e: Exception) {
                    GeneratePasswordRequest()
                }

                logger.debug("Запрос на генерацию пароля длиной ${request.length}")

                val response = passwordService.generatePassword(request)
                call.respond(HttpStatusCode.OK, response)

            } catch (e: Exception) {
                logger.error("Ошибка генерации пароля: ${e.message}", e)
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "GENERATION_FAILED",
                            message = "Ошибка генерации пароля: ${e.message}",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        // Защищённые маршруты (требуют аутентификации)
        authenticate("jwt-auth") {

            /**
             * POST /password/change
             * Смена пароля текущего пользователя
             */
            post("/change") {
                try {
                    val userId = call.getUserId()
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

                    val request = call.receive<ChangePasswordRequest>()
                    val requestContext = call.extractRequestContext()

                    logger.info("Запрос на смену пароля для пользователя: $userId")

                    val result = passwordService.changePassword(userId, request, requestContext)

                    result.fold(
                        onSuccess = { response ->
                            call.respond(HttpStatusCode.OK, response)
                        },
                        onFailure = { error ->
                            val passwordError = error as? PasswordException
                            val statusCode = when (passwordError?.errorCode?.code) {
                                "INVALID_CURRENT_PASSWORD" -> HttpStatusCode.Unauthorized
                                "PASSWORDS_DO_NOT_MATCH" -> HttpStatusCode.BadRequest
                                "POLICY_VIOLATION" -> HttpStatusCode.BadRequest
                                "PASSWORD_REUSED" -> HttpStatusCode.BadRequest
                                "USER_NOT_FOUND" -> HttpStatusCode.NotFound
                                else -> HttpStatusCode.InternalServerError
                            }
                            call.respond(
                                statusCode,
                                ErrorResponse(
                                    error = ErrorDetail(
                                        code = passwordError?.errorCode?.code ?: "INTERNAL_ERROR",
                                        message = error.message ?: "Ошибка смены пароля",
                                        timestamp = Instant.now().toString()
                                    )
                                )
                            )
                        }
                    )
                } catch (e: Exception) {
                    logger.error("Ошибка смены пароля: ${e.message}", e)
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
             * GET /password/policy
             * Получение текущей парольной политики для пользователя
             */
            get("/policy") {
                try {
                    val userId = call.getUserId()
                        ?: return@get call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )

                    logger.debug("Запрос парольной политики для пользователя: $userId")

                    val response = passwordService.getPasswordPolicy(userId)
                    call.respond(HttpStatusCode.OK, response)

                } catch (e: Exception) {
                    logger.error("Ошибка получения политики: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.InternalServerError,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INTERNAL_ERROR",
                                message = "Ошибка получения парольной политики",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }

            /**
             * GET /password/status
             * Получение статуса пароля текущего пользователя
             */
            get("/status") {
                try {
                    val userId = call.getUserId()
                        ?: return@get call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    logger.debug("Запрос статуса пароля для пользователя: $userId")
                    val result = passwordService.getPasswordStatus(userId)

                    result.fold(
                        onSuccess = { response ->
                            call.respond(HttpStatusCode.OK, response)
                        },
                        onFailure = { error ->
                            call.respond(
                                HttpStatusCode.NotFound,
                                ErrorResponse(
                                    error = ErrorDetail(
                                        code = "PASSWORD_NOT_FOUND",
                                        message = error.message ?: "Пароль не найден",
                                        timestamp = Instant.now().toString()
                                    )
                                )
                            )
                        }
                    )
                } catch (e: Exception) {
                    logger.error("Ошибка получения статуса пароля: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.InternalServerError,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INTERNAL_ERROR",
                                message = "Ошибка получения статуса пароля",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }

            /**
             * POST /password/check-history
             * Проверка пароля на использование в истории
             */
            post("/check-history") {
                try {
                    val userId = call.getUserId()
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

                    val request = call.receive<CheckPasswordHistoryRequest>()

                    logger.debug("Запрос проверки истории паролей для пользователя: $userId")

                    val response = passwordService.checkPasswordHistory(userId, request)
                    call.respond(HttpStatusCode.OK, response)

                } catch (e: Exception) {
                    logger.error("Ошибка проверки истории паролей: ${e.message}", e)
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
             * POST /password/check-breach-auth
             * Проверка пароля через HIBP с аудитом (для авторизованных пользователей)
             */
            post("/check-breach-auth") {
                try {
                    val userId = call.getUserId()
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

                    val request = call.receive<CheckBreachRequest>()
                    val requestContext = call.extractRequestContext()

                    logger.debug("Запрос на проверку HIBP с аудитом для пользователя: $userId")

                    val response = passwordService.checkPasswordBreachWithAudit(
                        userId = userId,
                        password = request.password,
                        requestContext = requestContext
                    )
                    call.respond(HttpStatusCode.OK, response)

                } catch (e: Exception) {
                    logger.error("Ошибка проверки HIBP с аудитом: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.BadRequest,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "HIBP_CHECK_FAILED",
                                message = "Ошибка проверки: ${e.message}",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }
        }
    }
}
