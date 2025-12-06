package com.supp.plugins

import com.supp.dto.ErrorDetail
import com.supp.dto.ErrorResponse
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.plugins.callloging.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.plugins.cors.routing.*
import io.ktor.server.plugins.doublereceive.*
import io.ktor.server.plugins.ratelimit.*
import io.ktor.server.plugins.requestvalidation.*
import io.ktor.server.plugins.statuspages.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import org.slf4j.event.Level
import java.time.Instant
import kotlin.time.Duration.Companion.seconds

private val logger = LoggerFactory.getLogger("HTTP")

/**
 * Настройка HTTP плагинов: сериализация, CORS, логирование, обработка ошибок.
 */
fun Application.configureHTTP() {
    // Сериализация JSON
    install(ContentNegotiation) {
        json(Json {
            prettyPrint = true
            isLenient = true
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
        })
    }

    // CORS - Cross-Origin Resource Sharing
    install(CORS) {
        // Разрешённые методы
        allowMethod(HttpMethod.Options)
        allowMethod(HttpMethod.Get)
        allowMethod(HttpMethod.Post)
        allowMethod(HttpMethod.Put)
        allowMethod(HttpMethod.Patch)
        allowMethod(HttpMethod.Delete)

        // Разрешённые заголовки
        allowHeader(HttpHeaders.Authorization)
        allowHeader(HttpHeaders.ContentType)
        allowHeader(HttpHeaders.Accept)
        allowHeader(HttpHeaders.AcceptLanguage)
        allowHeader("X-Requested-With")
        allowHeader("X-Device-ID")
        allowHeader("X-Device-Type")
        allowHeader("X-Device-Name")
        allowHeader("X-App-Version")
        allowHeader("X-Location")
        allowHeader("X-Request-ID")

        // Заголовки, которые могут быть прочитаны клиентом
        exposeHeader(HttpHeaders.Authorization)
        exposeHeader("X-Request-ID")
        exposeHeader("X-RateLimit-Limit")
        exposeHeader("X-RateLimit-Remaining")
        exposeHeader("X-RateLimit-Reset")

        // Разрешить credentials (cookies, authorization headers)
        allowCredentials = true

        // Разрешённые origins (в production нужно ограничить)
        anyHost() // TODO: В production заменить на конкретные домены
        // allowHost("example.com", schemes = listOf("https"))
        // allowHost("*.example.com", schemes = listOf("https"))

        // Максимальное время кэширования preflight запросов
        maxAgeInSeconds = 3600
    }

    // Логирование запросов
    install(CallLogging) {
        level = Level.INFO

        // Формат лога
        format { call ->
            val status = call.response.status()
            val httpMethod = call.request.httpMethod.value
            val uri = call.request.uri
            val userAgent = call.request.userAgent() ?: "Unknown"
            val remoteHost = call.request.header("X-Forwarded-For")
                ?: call.request.header("X-Real-IP")
                ?: call.request.local.remoteAddress
            val duration = call.processingTimeMillis()

            "$remoteHost - \"$httpMethod $uri\" $status ${duration}ms - $userAgent"
        }

        // Фильтрация логов (не логируем health checks)
        filter { call ->
            !call.request.path().startsWith("/health") &&
                    !call.request.path().startsWith("/ready") &&
                    !call.request.path().startsWith("/live")
        }

        // Добавляем MDC для трассировки
        mdc("requestId") { call ->
            call.request.header("X-Request-ID") ?: java.util.UUID.randomUUID().toString()
        }
    }

    // Обработка ошибок и исключений
    install(StatusPages) {
        // Обработка HTTP статусов
        status(HttpStatusCode.NotFound) { call, status ->
            call.respond(
                status,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "NOT_FOUND",
                        message = "Запрошенный ресурс не найден",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        status(HttpStatusCode.MethodNotAllowed) { call, status ->
            call.respond(
                status,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "METHOD_NOT_ALLOWED",
                        message = "Метод не поддерживается для данного ресурса",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        status(HttpStatusCode.TooManyRequests) { call, status ->
            call.respond(
                status,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "TOO_MANY_REQUESTS",
                        message = "Превышен лимит запросов. Пожалуйста, подождите.",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        // Обработка исключений
        exception<Throwable> { call, cause ->
            logger.error("Необработанное исключение: ${cause.message}", cause)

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

        exception<IllegalArgumentException> { call, cause ->
            logger.warn("Некорректный аргумент: ${cause.message}")

            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "BAD_REQUEST",
                        message = cause.message ?: "Некорректный запрос",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        exception<IllegalStateException> { call, cause ->
            logger.warn("Некорректное состояние: ${cause.message}")

            call.respond(
                HttpStatusCode.Conflict,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "CONFLICT",
                        message = cause.message ?: "Конфликт состояния",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        exception<kotlinx.serialization.SerializationException> { call, cause ->
            logger.warn("Ошибка сериализации: ${cause.message}")

            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "INVALID_JSON",
                        message = "Некорректный формат JSON данных",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        exception<io.ktor.server.plugins.BadRequestException> { call, cause ->
            logger.warn("Bad request: ${cause.message}")

            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "BAD_REQUEST",
                        message = "Некорректный запрос: ${cause.message}",
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }

        exception<RequestValidationException> { call, cause ->
            val reasons = cause.reasons.joinToString(", ")
            logger.warn("Ошибка валидации: $reasons")

            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse(
                    error = ErrorDetail(
                        code = "VALIDATION_ERROR",
                        message = reasons,
                        timestamp = Instant.now().toString()
                    )
                )
            )
        }
    }

    // Разрешаем повторное чтение тела запроса
    install(DoubleReceive)

    // Rate Limiting
    install(RateLimit) {
        // Глобальный лимит для всех запросов
        global {
            rateLimiter(limit = 100, refillPeriod = 60.seconds)
        }

        // Более строгий лимит для аутентификации
        register(RateLimitName("auth")) {
            rateLimiter(limit = 10, refillPeriod = 60.seconds)
        }

        // Лимит для смены пароля
        register(RateLimitName("password-change")) {
            rateLimiter(limit = 5, refillPeriod = 60.seconds)
        }
    }

    // Валидация запросов
    install(RequestValidation) {
        // Здесь можно добавить кастомные валидаторы для DTO
        // validate<RegisterRequest> { request ->
        //     if (request.email.isBlank()) {
        //         ValidationResult.Invalid("Email не может быть пустым")
        //     } else {
        //         ValidationResult.Valid
        //     }
        // }
    }
}

/**
 * Получение времени обработки запроса.
 */
private fun ApplicationCall.processingTimeMillis(): Long {
    val startTime = attributes.getOrNull(io.ktor.util.AttributeKey<Long>("startTime"))
    return if (startTime != null) {
        System.currentTimeMillis() - startTime
    } else {
        0
    }
}
