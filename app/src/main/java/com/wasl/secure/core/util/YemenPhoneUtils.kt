package com.wasl.secure.core.util

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import androidx.core.content.ContextCompat

/**
 * Utility functions for handling, normalizing, classifying, and looking up Yemeni phone numbers.
 * Enforces the strict +967xxxxxxxxx format.
 */
object YemenPhoneUtils {

    const val COUNTRY_CODE = "+967"
    private const val PREFIX_WITH_PLUS = "+967"
    private const val PREFIX_WITH_ZEROS = "00967"

    /**
     * Normalizes an input phone number string into the strict Yemeni format: +967xxxxxxxxx
     */
    fun normalize(input: String): String {
        val trimmed = input.trim().replace(" ", "").replace("-", "").replace("(", "").replace(")", "")
        if (trimmed.isEmpty()) return ""

        val digitsOnly = trimmed.replace("+", "")

        return when {
            // Already starts with +967
            trimmed.startsWith(PREFIX_WITH_PLUS) -> {
                val sub = digitsOnly.substring(3)
                PREFIX_WITH_PLUS + sub.take(9)
            }
            // Starts with 00967
            trimmed.startsWith(PREFIX_WITH_ZEROS) -> {
                val sub = digitsOnly.substring(5)
                PREFIX_WITH_PLUS + sub.take(9)
            }
            // Starts with 07xxxxxxx (10 digits)
            digitsOnly.startsWith("07") && digitsOnly.length >= 10 -> {
                PREFIX_WITH_PLUS + digitsOnly.substring(1).take(9)
            }
            // Starts with 7xxxxxxx (9 digits)
            digitsOnly.startsWith("7") && digitsOnly.length >= 9 -> {
                PREFIX_WITH_PLUS + digitsOnly.take(9)
            }
            // Fallback: if already starts with +, keep it; otherwise prepend +967
            trimmed.startsWith("+") -> trimmed
            else -> PREFIX_WITH_PLUS + digitsOnly.take(9)
        }
    }

    /**
     * Extracts the last 9 digits to ensure matching incoming SMS numbers from any carrier.
     */
    fun extractComparableKey(phone: String): String {
        val digits = phone.filter { it.isDigit() }
        return if (digits.length >= 9) {
            digits.takeLast(9)
        } else {
            digits
        }
    }

    /**
     * Checks if the number is a valid 9-digit Yemeni mobile number (+967xxxxxxxxx).
     */
    fun isValidYemenMobile(phone: String): Boolean {
        val norm = normalize(phone)
        val regex = Regex("""^\+967[7][0-9]{8}$""")
        return regex.matches(norm)
    }

    /**
     * Classifies a Yemeni mobile number into its carrier display label based on normalized prefix.
     * Used strictly for local UI display; never as cryptographic identity proof.
     */
    fun classifyYemeniCarrier(phone: String): String? {
        val norm = normalize(phone)
        val localNine = when {
            norm.startsWith(PREFIX_WITH_PLUS) && norm.length == 13 -> norm.substring(4)
            else -> {
                val digits = phone.filter { it.isDigit() }
                if (digits.length == 9 && digits.startsWith("7")) digits else return null
            }
        }
        return when (localNine.take(2)) {
            "77", "78" -> "Yemen Mobile"
            "73" -> "YOU"
            "71" -> "Sabafon"
            "70" -> "Y"
            else -> null
        }
    }

    /**
     * Looks up a contact display name in Android Contacts via [ContactsContract.PhoneLookup]
     * using existing READ_CONTACTS permission without adding new permissions.
     */
    fun lookupContactDisplayName(context: Context, phone: String): String? {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return null
        }
        val normalized = normalize(phone)
        val comparable = extractComparableKey(normalized)
        if (comparable.isBlank()) return null

        val candidates = linkedSetOf(normalized, comparable, "0$comparable", phone.trim())
            .filter { it.isNotBlank() }

        for (candidate in candidates) {
            val uri = Uri.withAppendedPath(
                ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                Uri.encode(candidate)
            )
            try {
                context.contentResolver.query(
                    uri,
                    arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME),
                    null,
                    null,
                    null
                )?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(ContactsContract.PhoneLookup.DISPLAY_NAME)
                        if (nameIdx >= 0) {
                            val name = cursor.getString(nameIdx)?.trim()
                            if (!name.isNullOrBlank()) return name
                        }
                    }
                }
            } catch (_: Exception) {
                // Ignore provider errors and try remaining normalized formats
            }
        }
        return null
    }
}
