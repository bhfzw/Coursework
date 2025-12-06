package com.supp.security

import com.supp.config.PasswordPolicyConfig
import com.supp.models.PasswordPolicy
import com.supp.models.PasswordStrength
import com.supp.models.PasswordValidationError
import com.supp.models.PasswordValidationResult
import org.slf4j.LoggerFactory

/**
 * Валидатор паролей.
 * Проверяет пароли на соответствие парольной политике и оценивает их надёжность.
 */
class PasswordValidator(
    private val defaultPolicyConfig: PasswordPolicyConfig
) {
    companion object {
        private val logger = LoggerFactory.getLogger(PasswordValidator::class.java)

        // Список распространённых слабых паролей
        private val COMMON_PASSWORDS = setOf(
            "password", "123456", "12345678", "qwerty", "abc123",
            "monkey", "1234567", "letmein", "trustno1", "dragon",
            "baseball", "iloveyou", "master", "sunshine", "ashley",
            "bailey", "passw0rd", "shadow", "123123", "654321",
            "superman", "qazwsx", "michael", "football", "password1",
            "password123", "welcome", "welcome1", "p@ssw0rd", "admin",
            "admin123", "root", "toor", "guest", "test", "test123",
            "qwerty123", "1q2w3e4r", "zaq12wsx", "qweasdzxc"
        )

        // Последовательности, которые нужно запретить
        private val SEQUENTIAL_PATTERNS = listOf(
            "0123456789",
            "9876543210",
            "abcdefghijklmnopqrstuvwxyz",
            "zyxwvutsrqponmlkjihgfedcba",
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm"
        )

        // Повторяющиеся символы (минимальная длина для детекции)
        private const val MAX_REPEATING_CHARS = 3

        // Специальные символы
        private const val SPECIAL_CHARS = "!@#\$%^&*()_+-=[]{}|;':\",./<>?"
    }

    /**
     * Валидация пароля по политике.
     *
     * @param password Пароль для проверки
     * @param policy Парольная политика (если null, используется политика по умолчанию)
     * @param userInfo Информация о пользователе для проверки (email, имя и т.д.)
     * @param passwordHistory Хеши предыдущих паролей для проверки повторного использования
     * @param passwordHasher Хешер для проверки истории паролей
     * @return Результат валидации
     */
    fun validate(
        password: String,
        policy: PasswordPolicy? = null,
        userInfo: UserInfo? = null,
        passwordHistory: List<String>? = null,
        passwordHasher: PasswordHasher? = null
    ): PasswordValidationResult {
        val errors = mutableListOf<PasswordValidationError>()

        // Определяем параметры политики
        val minLength = policy?.minLength ?: defaultPolicyConfig.minLength
        val maxLength = defaultPolicyConfig.maxLength
        val requireUppercase = policy?.requireUppercase ?: defaultPolicyConfig.requireUppercase
        val requireLowercase = policy?.requireLowercase ?: defaultPolicyConfig.requireLowercase
        val requireNumbers = policy?.requireNumbers ?: defaultPolicyConfig.requireNumbers
        val requireSpecialChars = policy?.requireSpecialChars ?: defaultPolicyConfig.requireSpecialChars
        val preventCommonPasswords = policy?.preventCommonPasswords ?: defaultPolicyConfig.preventCommonPasswords
        val historySize = policy?.historySize ?: defaultPolicyConfig.historySize

        // Проверка длины
        if (password.length < minLength) {
            errors.add(
                PasswordValidationError(
                    code = "MIN_LENGTH",
                    message = "Пароль должен содержать минимум $minLength символов"
                )
            )
        }

        if (password.length > maxLength) {
            errors.add(
                PasswordValidationError(
                    code = "MAX_LENGTH",
                    message = "Пароль не должен превышать $maxLength символов"
                )
            )
        }

        // Проверка наличия заглавных букв
        if (requireUppercase && !password.any { it.isUpperCase() }) {
            errors.add(
                PasswordValidationError(
                    code = "REQUIRE_UPPERCASE",
                    message = "Пароль должен содержать хотя бы одну заглавную букву"
                )
            )
        }

        // Проверка наличия строчных букв
        if (requireLowercase && !password.any { it.isLowerCase() }) {
            errors.add(
                PasswordValidationError(
                    code = "REQUIRE_LOWERCASE",
                    message = "Пароль должен содержать хотя бы одну строчную букву"
                )
            )
        }

        // Проверка наличия цифр
        if (requireNumbers && !password.any { it.isDigit() }) {
            errors.add(
                PasswordValidationError(
                    code = "REQUIRE_NUMBERS",
                    message = "Пароль должен содержать хотя бы одну цифру"
                )
            )
        }

        // Проверка наличия специальных символов
        if (requireSpecialChars && !password.any { it in SPECIAL_CHARS }) {
            errors.add(
                PasswordValidationError(
                    code = "REQUIRE_SPECIAL_CHARS",
                    message = "Пароль должен содержать хотя бы один специальный символ ($SPECIAL_CHARS)"
                )
            )
        }

        // Проверка на распространённые пароли
        if (preventCommonPasswords && isCommonPassword(password)) {
            errors.add(
                PasswordValidationError(
                    code = "COMMON_PASSWORD",
                    message = "Этот пароль слишком распространён и легко угадываем"
                )
            )
        }

        // Проверка на последовательности
        if (containsSequentialPattern(password)) {
            errors.add(
                PasswordValidationError(
                    code = "SEQUENTIAL_PATTERN",
                    message = "Пароль не должен содержать последовательности символов (например, 12345, qwerty)"
                )
            )
        }

        // Проверка на повторяющиеся символы
        if (hasRepeatingCharacters(password)) {
            errors.add(
                PasswordValidationError(
                    code = "REPEATING_CHARS",
                    message = "Пароль не должен содержать более $MAX_REPEATING_CHARS одинаковых символов подряд"
                )
            )
        }

        // Проверка на использование персональной информации
        userInfo?.let { info ->
            if (containsUserInfo(password, info)) {
                errors.add(
                    PasswordValidationError(
                        code = "CONTAINS_USER_INFO",
                        message = "Пароль не должен содержать ваше имя, email или другую персональную информацию"
                    )
                )
            }
        }

        // Проверка истории паролей
        if (passwordHistory != null && passwordHasher != null && historySize > 0) {
            val recentPasswords = passwordHistory.take(historySize)
            val isReused = recentPasswords.any { hash ->
                passwordHasher.verify(password, hash)
            }
            if (isReused) {
                errors.add(
                    PasswordValidationError(
                        code = "PASSWORD_REUSED",
                        message = "Этот пароль использовался ранее. Выберите другой пароль"
                    )
                )
            }
        }

        // Оценка надёжности пароля
        val strength = calculateStrength(password)

        return PasswordValidationResult(
            isValid = errors.isEmpty(),
            errors = errors,
            strength = strength
        )
    }

    /**
     * Проверка, является ли пароль распространённым.
     */
    private fun isCommonPassword(password: String): Boolean {
        val lowerPassword = password.lowercase()

        // Прямое совпадение
        if (lowerPassword in COMMON_PASSWORDS) {
            return true
        }

        // Проверка вариаций (например, password1, password!)
        for (common in COMMON_PASSWORDS) {
            if (lowerPassword.startsWith(common) || lowerPassword.endsWith(common)) {
                return true
            }
        }

        return false
    }

    /**
     * Проверка на последовательные паттерны.
     */
    private fun containsSequentialPattern(password: String, minLength: Int = 4): Boolean {
        val lowerPassword = password.lowercase()

        for (pattern in SEQUENTIAL_PATTERNS) {
            // Проверяем все подстроки паттерна
            for (i in 0..pattern.length - minLength) {
                val subPattern = pattern.substring(i, i + minLength)
                if (lowerPassword.contains(subPattern)) {
                    return true
                }
            }
        }

        return false
    }

    /**
     * Проверка на повторяющиеся символы.
     */
    private fun hasRepeatingCharacters(password: String): Boolean {
        var count = 1
        var prevChar: Char? = null

        for (char in password) {
            if (char == prevChar) {
                count++
                if (count > MAX_REPEATING_CHARS) {
                    return true
                }
            } else {
                count = 1
                prevChar = char
            }
        }

        return false
    }

    /**
     * Проверка на использование персональной информации пользователя.
     */
    private fun containsUserInfo(password: String, userInfo: UserInfo): Boolean {
        val lowerPassword = password.lowercase()

        // Проверяем email
        userInfo.email?.let { email ->
            val emailParts = email.lowercase().split("@")[0].split(".", "_", "-")
            for (part in emailParts) {
                if (part.length >= 3 && lowerPassword.contains(part)) {
                    return true
                }
            }
        }

        // Проверяем имя
        userInfo.firstName?.let { firstName ->
            if (firstName.length >= 3 && lowerPassword.contains(firstName.lowercase())) {
                return true
            }
        }

        // Проверяем фамилию
        userInfo.lastName?.let { lastName ->
            if (lastName.length >= 3 && lowerPassword.contains(lastName.lowercase())) {
                return true
            }
        }

        // Проверяем табельный номер
        userInfo.employeeId?.let { employeeId ->
            if (employeeId.length >= 3 && lowerPassword.contains(employeeId.lowercase())) {
                return true
            }
        }

        return false
    }

    /**
     * Расчёт надёжности пароля.
     * Оценка от 0 (очень слабый) до 4 (очень надёжный).
     */
    fun calculateStrength(password: String): PasswordStrength {
        var score = 0

        // Базовые очки за длину
        when {
            password.length < 6 -> return PasswordStrength.VERY_WEAK
            password.length < 8 -> score = 0
            password.length < 10 -> score = 1
            password.length < 12 -> score = 2
            password.length < 16 -> score = 3
            else -> score = 4
        }

        // Очки за разнообразие символов
        var charTypeCount = 0
        if (password.any { it.isUpperCase() }) charTypeCount++
        if (password.any { it.isLowerCase() }) charTypeCount++
        if (password.any { it.isDigit() }) charTypeCount++
        if (password.any { it in SPECIAL_CHARS }) charTypeCount++

        // Корректируем score на основе разнообразия
        if (charTypeCount < 3) {
            score = (score - 1).coerceAtLeast(0)
        }

        // Штрафы
        if (isCommonPassword(password)) score = (score - 2).coerceAtLeast(0)
        if (containsSequentialPattern(password)) score = (score - 1).coerceAtLeast(0)
        if (hasRepeatingCharacters(password)) score = (score - 1).coerceAtLeast(0)

        // Нормализуем score к диапазону 0-4
        val normalizedScore = score.coerceIn(0, 4)

        return PasswordStrength.fromScore(normalizedScore)
    }

    /**
     * Генерация рекомендаций по улучшению пароля.
     */
    fun getSuggestions(password: String, policy: PasswordPolicy? = null): List<String> {
        val suggestions = mutableListOf<String>()

        val minLength = policy?.minLength ?: defaultPolicyConfig.minLength

        if (password.length < minLength + 4) {
            suggestions.add("Увеличьте длину пароля минимум до ${minLength + 4} символов для большей надёжности")
        }

        if (!password.any { it.isUpperCase() }) {
            suggestions.add("Добавьте заглавные буквы")
        }

        if (!password.any { it.isLowerCase() }) {
            suggestions.add("Добавьте строчные буквы")
        }

        if (!password.any { it.isDigit() }) {
            suggestions.add("Добавьте цифры")
        }

        if (!password.any { it in SPECIAL_CHARS }) {
            suggestions.add("Добавьте специальные символы (!@#\$%^&* и т.д.)")
        }

        if (isCommonPassword(password)) {
            suggestions.add("Избегайте использования распространённых слов и паролей")
        }

        if (suggestions.isEmpty() && calculateStrength(password).score < 3) {
            suggestions.add("Попробуйте использовать парольную фразу из нескольких случайных слов")
        }

        return suggestions
    }

    /**
     * Расчёт энтропии пароля в битах.
     * Чем выше энтропия, тем сложнее угадать пароль.
     */
    fun calculateEntropy(password: String): Double {
        if (password.isEmpty()) return 0.0

        var charsetSize = 0

        if (password.any { it.isLowerCase() }) charsetSize += 26
        if (password.any { it.isUpperCase() }) charsetSize += 26
        if (password.any { it.isDigit() }) charsetSize += 10
        if (password.any { it in SPECIAL_CHARS }) charsetSize += SPECIAL_CHARS.length

        // Для других символов (Unicode и т.д.)
        if (password.any { it !in 'a'..'z' && it !in 'A'..'Z' && !it.isDigit() && it !in SPECIAL_CHARS }) {
            charsetSize += 32 // Приблизительное значение для других символов
        }

        if (charsetSize == 0) charsetSize = 1

        return password.length * kotlin.math.log2(charsetSize.toDouble())
    }
}

/**
 * Информация о пользователе для проверки пароля.
 */
data class UserInfo(
    val email: String? = null,
    val firstName: String? = null,
    val lastName: String? = null,
    val employeeId: String? = null
)
