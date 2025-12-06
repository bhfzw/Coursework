package com.supp.security

import com.supp.config.PasswordPolicyConfig
import com.supp.models.PasswordStrength
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Assertions.*

class PasswordValidatorTest {

    private lateinit var validator: PasswordValidator
    private lateinit var defaultPolicy: PasswordPolicyConfig

    @BeforeEach
    fun setup() {
        defaultPolicy = PasswordPolicyConfig(
            minLength = 8,
            maxLength = 128,
            requireUppercase = true,
            requireLowercase = true,
            requireNumbers = true,
            requireSpecialChars = true,
            maxAgeDays = 90,
            historySize = 5,
            preventCommonPasswords = true
        )
        validator = PasswordValidator(defaultPolicy)
    }

    @Test
    fun `validate should return valid for strong password`() {
        val password = "StrongPass123!@#"
        val result = validator.validate(password)
        assertTrue(result.isValid)
        assertTrue(result.errors.isEmpty())
    }

    @Test
    fun `validate should fail for too short password`() {
        val password = "Ps1!"
        val result = validator.validate(password)
        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "MIN_LENGTH" })
    }
    @Test
    fun `validate should fail for password without uppercase`() {
        val password = "password123!"
        val result = validator.validate(password)
        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "REQUIRE_UPPERCASE" })
    }
    @Test
    fun `validate should fail for password without lowercase`() {
        val password = "PASSWORD123!"
        val result = validator.validate(password)
        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "REQUIRE_LOWERCASE" })
    }
    @Test
    fun `validate should fail for password without numbers`() {
        val password = "PasswordPass!"
        val result = validator.validate(password)
        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "REQUIRE_NUMBERS" })
    }
    @Test
    fun `validate should fail for password without special characters`() {
        val password = "Password123"
        val result = validator.validate(password)
        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "REQUIRE_SPECIAL_CHARS" })
    }

    @Test
    fun `validate should fail for common password`() {
        val password = "password123"

        val result = validator.validate(password)

        assertFalse(result.isValid)
        assertTrue(result.errors.any { it.code == "COMMON_PASSWORD" })
    }

    @Test
    fun `validate should return multiple errors for weak password`() {
        val password = "weak"

        val result = validator.validate(password)

        assertFalse(result.isValid)
        assertTrue(result.errors.size > 1)
    }

    @Test
    fun `calculateStrength should return VERY_WEAK for short password`() {
        val password = "Pa5s1!"

        val strength = validator.calculateStrength(password)

        assertEquals(PasswordStrength.VERY_WEAK, strength)
    }
    @Test
    fun `calculateStrength should return WEAK for basic password`() {
        val password = "Pa5sword1"

        val strength = validator.calculateStrength(password)

        assertEquals(PasswordStrength.WEAK, strength)
    }
    @Test
    fun `calculateStrength should return STRONG for decent password`() {
        val password = "Pa5sword#9Rt"

        val strength = validator.calculateStrength(password)

        assertEquals(PasswordStrength.STRONG, strength)
    }
    @Test
    fun `calculateStrength should return VERY_STRONG for good password`() {
        val password = "MyV3ry\$tr0ng&Pa5sw0rd!"

        val strength = validator.calculateStrength(password)

        assertEquals(PasswordStrength.VERY_STRONG, strength)
    }

    @Test
    fun `validate should accept password with various special chars`() {
        val password = "Pa5sword!9#"
        val result = validator.validate(password)
        assertTrue(result.isValid)
    }

    @Test
    fun `validate should handle password at minimum length boundary`() {
        val password = "Pa5s#9Rt"

        val result = validator.validate(password)

        assertTrue(result.isValid)
    }

    @Test
    fun `validate should fail for empty password`() {
        val password = ""

        val result = validator.validate(password)

        assertFalse(result.isValid)
    }

    @Test
    fun `validate should accept long complex password`() {
        val password = "ThisIsAVeryLongAndComplexPassword123!@#$%^&*()"

        val result = validator.validate(password)

        assertTrue(result.isValid)
    }
}
