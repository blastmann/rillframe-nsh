package com.longbridge.nsh

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.io.IOException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Encrypts the app's Jellyfin session with a non-exportable Android Keystore key. */
object SessionCredentialStore {
    private const val TAG = "StreamyfinSessionStore"
    private const val KEY_ALIAS = "streamyfin.session.v1"
    private const val PREFERENCES = "streamyfin.secure-session.v1"
    private const val CIPHERTEXT = "ciphertext"
    private const val MAX_BYTES = 5120
    private const val IV_BYTES = 12

    @JvmStatic
    fun save(context: Context?, plaintext: ByteArray?): Boolean {
        if (context == null || plaintext == null || plaintext.isEmpty() || plaintext.size > MAX_BYTES) {
            return false
        }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key())
            val encrypted = cipher.doFinal(plaintext)
            val iv = cipher.iv
            if (iv == null || iv.size != IV_BYTES) return false

            val payload = ByteBuffer.allocate(IV_BYTES + encrypted.size)
                .put(iv)
                .put(encrypted)
                .array()
            val saved = preferences(context).edit()
                .putString(CIPHERTEXT, Base64.encodeToString(payload, Base64.NO_WRAP))
                .commit()
            if (!saved) Log.w(TAG, "encrypted session write failed")
            saved
        } catch (error: GeneralSecurityException) {
            Log.w(TAG, "session encryption failed (${error.javaClass.simpleName})")
            false
        } catch (error: IOException) {
            Log.w(TAG, "session encryption failed (${error.javaClass.simpleName})")
            false
        } catch (error: RuntimeException) {
            Log.w(TAG, "session storage failed (${error.javaClass.simpleName})")
            false
        }
    }

    @JvmStatic
    @Throws(GeneralSecurityException::class, IOException::class)
    fun load(context: Context?): ByteArray? {
        if (context == null) return null
        val encoded = preferences(context).getString(CIPHERTEXT, null) ?: return null
        return try {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            if (payload.size <= IV_BYTES || payload.size > MAX_BYTES + 64) {
                clear(context)
                return null
            }

            val buffer = ByteBuffer.wrap(payload)
            val iv = ByteArray(IV_BYTES)
            buffer.get(iv)
            val encrypted = ByteArray(buffer.remaining())
            buffer.get(encrypted)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
            val plaintext = cipher.doFinal(encrypted)
            if (plaintext.isEmpty() || plaintext.size > MAX_BYTES) {
                clear(context)
                null
            } else {
                plaintext
            }
        } catch (error: IllegalArgumentException) {
            clear(context)
            null
        } catch (error: AEADBadTagException) {
            clear(context)
            null
        }
    }

    @JvmStatic
    fun clear(context: Context?): Boolean {
        if (context == null) return true
        val cleared = preferences(context).edit().remove(CIPHERTEXT).commit()
        if (!cleared) Log.w(TAG, "encrypted session removal failed")
        return cleared
    }

    private fun preferences(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)

    @Throws(GeneralSecurityException::class, IOException::class)
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        val existing = store.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }
}
