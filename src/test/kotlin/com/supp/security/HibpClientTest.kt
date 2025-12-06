package com.supp.security

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Assertions.*

class HibpClientTest {

    private lateinit var hibpClient: HibpClient
    private lateinit var disabledHibpClient: HibpClient

    @BeforeEach
    fun setup() {
        hibpClient = HibpClient(enabled = true)
        disabledHibpClient = HibpClient(enabled = false)
    }

    @Test
    fun `checkPassword should return not compromised for disabled client`() = runBlocking {
        val password = "TestPassword123!"

        val result = disabledHibpClient.checkPassword(password)

        assertFalse(result.isCompromised)
        assertFalse(result.checked)
        assertEquals(0, result.breachCount)
    }

    @Test
    fun `checkPassword should return not compromised for empty password`() = runBlocking {
        val password = ""

        val result = hibpClient.checkPassword(password)

        assertFalse(result.isCompromised)
        assertFalse(result.checked)
        assertEquals(0, result.breachCount)
    }

    @Test
    fun `checkPassword should return not compromised for blank password`() = runBlocking {
        val password = "   "

        val result = hibpClient.checkPassword(password)

        assertFalse(result.isCompromised)
        assertFalse(result.checked)
        assertEquals(0, result.breachCount)
    }

    @Test
    fun `checkPassword should return result for strong unique password`() = runBlocking {
        val password = "VeryUniqueP@ssw0rd!2024#XyZ987"

        val result = hibpClient.checkPassword(password)

        assertNotNull(result)
        assertTrue(result.checked)
    }

    @Test
    fun `checkPassword should detect commonly breached password`() = runBlocking {
        val password = "password"

        val result = hibpClient.checkPassword(password)

        if (result.checked) {
            assertTrue(result.isCompromised)
            assertTrue(result.breachCount > 0)
        }
    }

    @Test
    fun `checkPassword should detect another common password`() = runBlocking {
        val password = "123456"

        val result = hibpClient.checkPassword(password)

        if (result.checked) {
            assertTrue(result.isCompromised)
            assertTrue(result.breachCount > 0)
        }
    }

    @Test
    fun `checkPasswords should check multiple passwords`() = runBlocking {
        val passwords = listOf(
            "password",
            "VeryUniqueP@ssw0rd!2024#",
            "123456"
        )

        val results = hibpClient.checkPasswords(passwords)

        assertEquals(3, results.size)
        assertTrue(results.containsKey("password"))
        assertTrue(results.containsKey("VeryUniqueP@ssw0rd!2024#"))
        assertTrue(results.containsKey("123456"))
    }

    @Test
    fun `isApiAvailable should return result`() = runBlocking {
        val result = hibpClient.isApiAvailable()

        assertNotNull(result)
    }

    @Test
    fun `disabled client should always return not compromised`() = runBlocking {
        val passwords = listOf("password", "123456", "qwerty")

        passwords.forEach { password ->
            val result = disabledHibpClient.checkPassword(password)
            assertFalse(result.isCompromised)
            assertFalse(result.checked)
        }
    }

    @Test
    fun `checkPassword should handle special characters in password`() = runBlocking {
        val password = "P@ssw0rd!#$%^&*()"

        val result = hibpClient.checkPassword(password)

        assertNotNull(result)
    }

    @Test
    fun `checkPassword should handle unicode characters`() = runBlocking {
        val password = "Пароль123!Test"

        val result = hibpClient.checkPassword(password)

        assertNotNull(result)
        assertFalse(result.isCompromised)
    }

    @Test
    fun `checkPassword should return same result for same password`() = runBlocking {
        val password = "TestPassword123!"

        val result1 = hibpClient.checkPassword(password)
        val result2 = hibpClient.checkPassword(password)

        assertEquals(result1.isCompromised, result2.isCompromised)
        assertEquals(result1.breachCount, result2.breachCount)
    }

    @Test
    fun `HibpCheckResult should have correct fields`() = runBlocking {
        val password = "TestPassword123!"

        val result = hibpClient.checkPassword(password)

        assertNotNull(result.message)
        assertTrue(result.breachCount >= 0)
    }
}
