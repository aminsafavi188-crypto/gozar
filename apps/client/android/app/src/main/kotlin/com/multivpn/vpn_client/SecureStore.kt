package com.multivpn.vpn_client

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts app secrets (profiles, settings, auth tokens) at rest with an
 * AES-256-GCM key stored in Android Keystore (hardware-backed when available).
 *
 * File layout: `MAGIC("MVS1") | ivLen(1) | iv | ciphertext+tag`.
 * Legacy plaintext files are transparently migrated on first read.
 */
object SecureStore {
    private const val TAG = "SecureStore"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "multivpn_secure_store_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128
    private val MAGIC = byteArrayOf(0x4D, 0x56, 0x53, 0x31) // "MVS1"

    private fun storeDir(context: Context): File =
        File(context.applicationContext.filesDir, "multivpn").apply { mkdirs() }

    private fun fileFor(context: Context, name: String): File {
        require(
            name.isNotEmpty() &&
                !name.contains('/') &&
                !name.contains('\\') &&
                name != "." &&
                name != "..",
        ) { "invalid secure store name" }
        return File(storeDir(context), name)
    }

    private fun secretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    @Synchronized
    fun write(context: Context, name: String, plaintext: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val out = ByteArray(MAGIC.size + 1 + iv.size + ciphertext.size)
        var off = 0
        MAGIC.copyInto(out, off)
        off += MAGIC.size
        out[off++] = iv.size.toByte()
        iv.copyInto(out, off)
        off += iv.size
        ciphertext.copyInto(out, off)

        val f = fileFor(context, name)
        val tmp = File(f.parentFile, "${f.name}.tmp")
        tmp.writeBytes(out)
        if (!tmp.renameTo(f)) {
            f.writeBytes(out)
            tmp.delete()
        }
    }

    @Synchronized
    fun read(context: Context, name: String): String? {
        val f = fileFor(context, name)
        if (!f.exists()) return null
        val raw = runCatching { f.readBytes() }.getOrNull() ?: return null
        if (!isEncrypted(raw)) {
            // Legacy plaintext file: migrate to Keystore-encrypted storage in place.
            val text = String(raw, Charsets.UTF_8)
            runCatching { write(context, name, text) }
                .onFailure { Log.w(TAG, "failed to migrate $name to encrypted storage", it) }
            return text
        }
        return runCatching {
            var off = MAGIC.size
            val ivLen = raw[off++].toInt() and 0xff
            require(ivLen in 1..32 && off + ivLen < raw.size) { "invalid encrypted file header" }
            val iv = raw.copyOfRange(off, off + ivLen)
            off += ivLen
            val ciphertext = raw.copyOfRange(off, raw.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }.onFailure { Log.e(TAG, "decrypt failed for $name", it) }.getOrNull()
    }

    fun exists(context: Context, name: String): Boolean = fileFor(context, name).exists()

    fun delete(context: Context, name: String) {
        val f = fileFor(context, name)
        if (f.exists()) f.delete()
    }

    private fun isEncrypted(raw: ByteArray): Boolean {
        if (raw.size < MAGIC.size + 1) return false
        for (i in MAGIC.indices) if (raw[i] != MAGIC[i]) return false
        return true
    }
}
