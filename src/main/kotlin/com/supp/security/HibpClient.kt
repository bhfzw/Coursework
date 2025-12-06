package com.supp.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.MessageDigest
import java.time.Duration

/**
 * Клиент для интеграции с Have I Been Pwned API.
 * Проверяет пароли на наличие в базах данных утёкших учётных записей.
 *
 * Использует k-Anonymity модель: отправляется только первые 5 символов SHA-1 хеша,
 * что обеспечивает приватность - полный пароль никогда не покидает сервер.
 *
 * @see <a href="https://haveibeenpwned.com/API/v3#PwnedPasswords">HIBP API Documentation</a>
 */
class HibpClient(
    private val apiBaseUrl: String = DEFAULT_API_URL,
    private val timeoutSeconds: Long = DEFAULT_TIMEOUT_SECONDS,
    private val userAgent: String = DEFAULT_USER_AGENT,
    private val enabled: Boolean = true
) {
    companion object {
        private val logger = LoggerFactory.getLogger(HibpClient::class.java)

        // API URL для проверки паролей
        const val DEFAULT_API_URL = "https://api.pwnedpasswords.com/range/"

        // Таймаут запроса в секундах
        const val DEFAULT_TIMEOUT_SECONDS = 10L

        // User-Agent для запросов (рекомендуется HIBP)
        const val DEFAULT_USER_AGENT = "SUPP-PasswordManager/1.0"

        // Длина префикса SHA-1 хеша для k-Anonymity
        private const val HASH_PREFIX_LENGTH = 5
    }

    private val httpClient: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(timeoutSeconds))
        .followRedirects(HttpClient.Redirect.NORMAL)
        .build()

    /**
     * Проверка пароля на наличие в базе утёкших данных.
     *
     * @param password Пароль для проверки (в открытом виде)
     * @return Результат проверки с количеством утечек
     */
    suspend fun checkPassword(password: String): HibpCheckResult {
        if (!enabled) {
            logger.debug("HIBP проверка отключена")
            return HibpCheckResult(
                isCompromised = false,
                breachCount = 0,
                checked = false,
                message = "Проверка HIBP отключена"
            )
        }

        if (password.isBlank()) {
            return HibpCheckResult(
                isCompromised = false,
                breachCount = 0,
                checked = false,
                message = "Пустой пароль"
            )
        }

        return try {
            // Вычисляем SHA-1 хеш пароля
            val sha1Hash = sha1Hash(password).uppercase()
            val hashPrefix = sha1Hash.take(HASH_PREFIX_LENGTH)
            val hashSuffix = sha1Hash.drop(HASH_PREFIX_LENGTH)

            logger.debug("Проверка HIBP для хеша с префиксом: $hashPrefix...")

            // Запрашиваем все хеши с данным префиксом
            val response = queryHibpApi(hashPrefix)

            if (response == null) {
                return HibpCheckResult(
                    isCompromised = false,
                    breachCount = 0,
                    checked = false,
                    message = "Не удалось связаться с HIBP API"
                )
            }

            // Ищем наш суффикс в ответе
            val breachCount = findBreachCount(response, hashSuffix)

            if (breachCount > 0) {
                logger.warn("Пароль найден в $breachCount утечках!")
                HibpCheckResult(
                    isCompromised = true,
                    breachCount = breachCount,
                    checked = true,
                    message = "Пароль обнаружен в $breachCount утечках данных"
                )
            } else {
                logger.debug("Пароль не найден в базе утечек")
                HibpCheckResult(
                    isCompromised = false,
                    breachCount = 0,
                    checked = true,
                    message = "Пароль не найден в известных утечках"
                )
            }
        } catch (e: Exception) {
            logger.error("Ошибка при проверке HIBP: ${e.message}", e)
            HibpCheckResult(
                isCompromised = false,
                breachCount = 0,
                checked = false,
                error = e.message,
                message = "Ошибка при проверке: ${e.message}"
            )
        }
    }

    /**
     * Пакетная проверка нескольких паролей.
     *
     * @param passwords Список паролей для проверки
     * @return Map с результатами для каждого пароля
     */
    suspend fun checkPasswords(passwords: List<String>): Map<String, HibpCheckResult> {
        return passwords.associateWith { password ->
            checkPassword(password)
        }
    }

    /**
     * Проверка, доступен ли HIBP API.
     *
     * @return true если API доступен
     */
    suspend fun isApiAvailable(): Boolean {
        return try {
            // Проверяем доступность API запросом с тестовым префиксом
            val response = queryHibpApi("00000")
            response != null
        } catch (e: Exception) {
            logger.warn("HIBP API недоступен: ${e.message}")
            false
        }
    }

    /**
     * Запрос к HIBP API для получения хешей по префиксу.
     */
    private suspend fun queryHibpApi(hashPrefix: String): String? = withContext(Dispatchers.IO) {
        try {
            val request = HttpRequest.newBuilder()
                .uri(URI.create("$apiBaseUrl$hashPrefix"))
                .header("User-Agent", userAgent)
                .header("Add-Padding", "true") // Добавляет padding для дополнительной приватности
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .GET()
                .build()

            val response = httpClient.send(request, HttpResponse.BodyHandlers.ofString())

            when (response.statusCode()) {
                200 -> response.body()
                404 -> {
                    // Хеши не найдены (маловероятно с k-Anonymity)
                    logger.debug("HIBP вернул 404 для префикса $hashPrefix")
                    ""
                }
                429 -> {
                    // Rate limit
                    logger.warn("HIBP rate limit превышен")
                    null
                }
                503 -> {
                    // Сервис недоступен
                    logger.warn("HIBP сервис временно недоступен")
                    null
                }
                else -> {
                    logger.warn("HIBP вернул неожиданный статус: ${response.statusCode()}")
                    null
                }
            }
        } catch (e: java.net.http.HttpTimeoutException) {
            logger.warn("Таймаут запроса к HIBP")
            null
        } catch (e: java.io.IOException) {
            logger.warn("Ошибка сети при запросе к HIBP: ${e.message}")
            null
        }
    }

    /**
     * Поиск суффикса хеша в ответе HIBP API.
     * Формат ответа: SUFFIX:COUNT\r\n
     *
     * @param response Ответ от API
     * @param hashSuffix Суффикс хеша для поиска
     * @return Количество утечек или 0 если не найден
     */
    private fun findBreachCount(response: String, hashSuffix: String): Int {
        // Формат каждой строки: ХЕШ_СУФФИКС:КОЛИЧЕСТВО
        // Пример: 0018A45C4D1DEF81644B54AB7F969B88D65:1
        return response.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { line ->
                val parts = line.split(":")
                if (parts.size == 2) {
                    val suffix = parts[0].uppercase()
                    val count = parts[1].toIntOrNull() ?: 0
                    if (suffix == hashSuffix.uppercase()) count else null
                } else {
                    null
                }
            }
            .firstOrNull() ?: 0
    }

    /**
     * Вычисление SHA-1 хеша строки.
     */
    private fun sha1Hash(input: String): String {
        val md = MessageDigest.getInstance("SHA-1")
        val hashBytes = md.digest(input.toByteArray(Charsets.UTF_8))
        return hashBytes.joinToString("") { "%02x".format(it) }
    }
}

/**
 * Результат проверки пароля через HIBP.
 */
data class HibpCheckResult(
    /** Найден ли пароль в утечках */
    val isCompromised: Boolean,

    /** Количество утечек, в которых найден пароль */
    val breachCount: Int,

    /** Была ли выполнена проверка (false если API недоступен) */
    val checked: Boolean,

    /** Сообщение об ошибке (если есть) */
    val error: String? = null,

    /** Человекочитаемое сообщение */
    val message: String
) {
    /**
     * Уровень риска на основе количества утечек.
     */
    val riskLevel: HibpRiskLevel
        get() = when {
            !checked -> HibpRiskLevel.UNKNOWN
            breachCount == 0 -> HibpRiskLevel.SAFE
            breachCount < 10 -> HibpRiskLevel.LOW
            breachCount < 100 -> HibpRiskLevel.MEDIUM
            breachCount < 1000 -> HibpRiskLevel.HIGH
            else -> HibpRiskLevel.CRITICAL
        }

    /**
     * Рекомендация для пользователя.
     */
    val recommendation: String
        get() = when (riskLevel) {
            HibpRiskLevel.UNKNOWN -> "Не удалось проверить пароль. Рекомендуется использовать надёжный уникальный пароль."
            HibpRiskLevel.SAFE -> "Пароль не найден в известных утечках."
            HibpRiskLevel.LOW -> "Пароль найден в нескольких утечках. Рекомендуется сменить пароль."
            HibpRiskLevel.MEDIUM -> "Пароль найден в десятках утечек. Настоятельно рекомендуется сменить пароль."
            HibpRiskLevel.HIGH -> "Пароль найден в сотнях утечек. Необходимо немедленно сменить пароль!"
            HibpRiskLevel.CRITICAL -> "Пароль найден в тысячах утечек! Немедленно смените пароль!"
        }
}

/**
 * Уровень риска пароля на основе данных HIBP.
 */
enum class HibpRiskLevel(val value: String, val score: Int) {
    UNKNOWN("unknown", 0),
    SAFE("safe", 0),
    LOW("low", 25),
    MEDIUM("medium", 50),
    HIGH("high", 75),
    CRITICAL("critical", 100)
}
