package com.supp.security

import at.favre.lib.crypto.bcrypt.BCrypt
import org.slf4j.LoggerFactory

/**
 * Сервис для хеширования и проверки паролей.
 * Использует bcrypt с настраиваемым cost factor.
 */
class PasswordHasher(
    private val cost: Int = DEFAULT_COST
) {
    companion object {
        private val logger = LoggerFactory.getLogger(PasswordHasher::class.java)

        // Cost factor по умолчанию (12 - хороший баланс безопасности и производительности)
        const val DEFAULT_COST = 12

        // Минимальный и максимальный cost
        const val MIN_COST = 10
        const val MAX_COST = 31
    }

    init {
        require(cost in MIN_COST..MAX_COST) {
            "Cost factor должен быть в диапазоне $MIN_COST..$MAX_COST, получено: $cost"
        }
        logger.info("PasswordHasher инициализирован с cost factor: $cost")
    }

    /**
     * Хеширование пароля с использованием bcrypt.
     *
     * @param plainPassword Пароль в открытом виде
     * @return Хеш пароля в формате bcrypt
     */
    fun hash(plainPassword: String): String {
        require(plainPassword.isNotEmpty()) { "Пароль не может быть пустым" }

        return try {
            BCrypt.withDefaults().hashToString(cost, plainPassword.toCharArray())
        } catch (e: Exception) {
            logger.error("Ошибка при хешировании пароля: ${e.message}")
            throw PasswordHashingException("Не удалось хешировать пароль", e)
        }
    }

    /**
     * Проверка пароля на соответствие хешу.
     *
     * @param plainPassword Пароль в открытом виде для проверки
     * @param hashedPassword Хеш пароля из базы данных
     * @return true если пароль соответствует хешу
     */
    fun verify(plainPassword: String, hashedPassword: String): Boolean {
        if (plainPassword.isEmpty() || hashedPassword.isEmpty()) {
            return false
        }

        return try {
            val result = BCrypt.verifyer().verify(plainPassword.toCharArray(), hashedPassword)
            result.verified
        } catch (e: Exception) {
            logger.error("Ошибка при проверке пароля: ${e.message}")
            false
        }
    }

    /**
     * Проверка, нужно ли перехешировать пароль.
     * Это может быть необходимо если изменился cost factor.
     *
     * @param hashedPassword Текущий хеш пароля
     * @return true если пароль нужно перехешировать
     */
    fun needsRehash(hashedPassword: String): Boolean {
        return try {
            // Извлекаем cost factor из хеша
            val hashData = BCrypt.Version.VERSION_2A.parser.parse(hashedPassword.toByteArray())
            val currentCost = hashData.cost

            // Перехеширование нужно если текущий cost меньше требуемого
            currentCost < cost
        } catch (e: Exception) {
            logger.warn("Не удалось определить cost factor хеша: ${e.message}")
            // В случае ошибки парсинга - рекомендуем перехешировать
            true
        }
    }

    /**
     * Генерация случайной соли.
     * Обычно не требуется, так как bcrypt генерирует соль автоматически.
     * Но может быть полезно для дополнительных целей.
     *
     * @param length Длина соли в байтах
     * @return Соль в виде hex-строки
     */
    fun generateSalt(length: Int = 16): String {
        val salt = ByteArray(length)
        java.security.SecureRandom().nextBytes(salt)
        return salt.joinToString("") { "%02x".format(it) }
    }

    /**
     * Оценка времени хеширования для текущего cost factor.
     * Полезно для тестирования и настройки.
     *
     * @return Время хеширования в миллисекундах
     */
    fun benchmarkHashTime(): Long {
        val testPassword = "BenchmarkPassword123!"
        val startTime = System.currentTimeMillis()
        hash(testPassword)
        return System.currentTimeMillis() - startTime
    }

    /**
     * Проверка формата хеша bcrypt.
     *
     * @param hash Строка для проверки
     * @return true если строка является валидным bcrypt хешем
     */
    fun isValidBcryptHash(hash: String): Boolean {
        // Bcrypt хеш имеет формат: $2a$XX$... или $2b$XX$... где XX - cost
        val bcryptPattern = Regex("^\\\$2[aby]?\\\$\\d{2}\\\$[./A-Za-z0-9]{53}$")
        return bcryptPattern.matches(hash)
    }
}

/**
 * Исключение при ошибке хеширования пароля.
 */
class PasswordHashingException(
    message: String,
    cause: Throwable? = null
) : RuntimeException(message, cause)
