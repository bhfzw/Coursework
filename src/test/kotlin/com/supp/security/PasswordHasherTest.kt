package com.supp.security

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Assertions.*

class PasswordHasherTest {

    private lateinit var passwordHasher: PasswordHasher

    @BeforeEach
    fun setup() {
        passwordHasher = PasswordHasher(cost = 10)
    }

    @Test
    fun `hash should return non-empty string`() {
        val password = "TestPassword123!"
        val hash = passwordHasher.hash(password)

        assertNotNull(hash)
        assertTrue(hash.isNotEmpty())
    }

    @Test
    fun `hash should not return plain password`() {
        val password = "TestPassword123!"
        val hash = passwordHasher.hash(password)

        assertNotEquals(password, hash)
    }

    @Test
    fun `verify should return true for correct password`() {
        val password = "TestPassword123!"
        val hash = passwordHasher.hash(password)

        val result = passwordHasher.verify(password, hash)

        assertTrue(result)
    }

    @Test
    fun `verify should return false for incorrect password`() {
        val password = "TestPassword123!"
        val wrongPassword = "WrongPassword456!"
        val hash = passwordHasher.hash(password)

        val result = passwordHasher.verify(wrongPassword, hash)

        assertFalse(result)
    }

    @Test
    fun `verify should return false for empty password`() {
        val hash = passwordHasher.hash("TestPassword123!")

        val result = passwordHasher.verify("", hash)

        assertFalse(result)
    }

    @Test
    fun `isValidBcryptHash should return true for valid hash`() {
        val password = "TestPassword123!"
        val hash = passwordHasher.hash(password)

        val result = passwordHasher.isValidBcryptHash(hash)

        assertTrue(result)
    }

    @Test
    fun `isValidBcryptHash should return false for invalid hash`() {
        val invalidHash = "not_a_valid_hash"

        val result = passwordHasher.isValidBcryptHash(invalidHash)

        assertFalse(result)
    }

    @Test
    fun `generateSalt should return non-empty string`() {
        val salt = passwordHasher.generateSalt()

        assertNotNull(salt)
        assertTrue(salt.isNotEmpty())
    }
}
