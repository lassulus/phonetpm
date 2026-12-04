package dev.phonetpm.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import uniffi.phonetpm_mobile.KeyInfo
import uniffi.phonetpm_mobile.KeyKind
import uniffi.phonetpm_mobile.ed25519PublicKey
import uniffi.phonetpm_mobile.ed25519Sign
import uniffi.phonetpm_mobile.mldsa44Ed25519Message
import uniffi.phonetpm_mobile.mldsa44PublicKey
import uniffi.phonetpm_mobile.mldsa44Sign

data class KeyMeta(
    val id: String,
    val label: String,
    val kind: KeyKind,
    val createdAt: Long,
    /** EC keys: the key; composite keys: the seal key is in StrongBox. */
    val strongBox: Boolean,
    /** Composite keys: ML-DSA-44 public key || Ed25519 public key. */
    val publicKey: ByteArray? = null,
    /** Composite keys: GCM IV || sealed ML-DSA-44 seed (|| Ed25519 seed unless [ed25519Tee]). */
    val sealed: ByteArray? = null,
    /** Composite keys: the Ed25519 half is a TEE Keystore key under the key id. */
    val ed25519Tee: Boolean = false,
)

/**
 * Biometric-bound keys in Android Keystore. EC P-256 keys and the Ed25519
 * half of composite keys use the key id as alias; seeds of composite keys
 * that Keystore cannot hold are AES-GCM sealed under `<id>.seal`. Metadata
 * lives in SharedPreferences.
 */
class KeyStoreRepo(ctx: Context) {
    private val prefs = ctx.getSharedPreferences("keys", Context.MODE_PRIVATE)
    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    private val hasStrongBox = ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    private val state = MutableStateFlow(load())
    val all: StateFlow<List<KeyMeta>> = state

    fun find(id: String): KeyMeta? = state.value.firstOrNull { it.id == id }

    /**
     * SPKI DER of an EC key's public half, or the raw composite public key;
     * null if the Keystore entry is gone.
     */
    fun publicKey(id: String): ByteArray? {
        val m = find(id)
        if (m?.kind == KeyKind.SSH_MLDSA44_ED25519) return m.publicKey?.takeIf { keyStore.containsAlias(sealAlias(id)) }
        return keyStore.getCertificate(id)?.publicKey?.encoded
    }

    fun privateKey(id: String): PrivateKey? = keyStore.getKey(id, null) as? PrivateKey

    /**
     * The ECDH peer key from [spki] if it is a P-256 SPKI with an uncompressed
     * point on the curve of key [id]; else null (also if the key is gone).
     */
    fun ecdhPeerKey(id: String, spki: ByteArray): ECPublicKey? {
        val params = (keyStore.getCertificate(id)?.publicKey as? ECPublicKey)?.params ?: return null
        return p256PeerKey(spki, params)
    }

    fun keyInfos(): List<KeyInfo> = state.value.mapNotNull { m ->
        publicKey(m.id)?.let { KeyInfo(m.id, m.label, m.kind, it, storage(m)) }
    }

    /** Where the private key (halves) live, for display. */
    fun storage(m: KeyMeta): String {
        val where = if (m.strongBox) "StrongBox" else "TEE"
        return when {
            m.kind != KeyKind.SSH_MLDSA44_ED25519 -> where
            m.ed25519Tee -> "Ed25519: TEE, ML-DSA-44: software, seed sealed by $where AES"
            else -> "Ed25519 + ML-DSA-44: software, seeds sealed by $where AES"
        }
    }

    /** Blocking; StrongBox key generation can take a while. */
    @Synchronized
    fun create(label: String, kind: KeyKind): KeyMeta {
        val id = newId()
        val meta = if (kind == KeyKind.SSH_MLDSA44_ED25519) {
            createComposite(id, label)
        } else {
            KeyMeta(id, label, kind, System.currentTimeMillis(), generate(id, kind))
        }
        save(state.value + meta)
        return meta
    }

    @Synchronized
    fun delete(id: String) {
        for (alias in listOf(id, sealAlias(id))) if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        save(state.value.filterNot { it.id == id })
    }

    /**
     * Decrypt cipher for the sealed seeds of composite key [m], or null if the
     * seal key is gone. With a TEE Ed25519 half the seal key has an auth
     * window, so this needs a fresh authentication.
     */
    fun unsealCipher(m: KeyMeta): Cipher? {
        val key = keyStore.getKey(sealAlias(m.id), null) as? SecretKey ?: return null
        val sealed = m.sealed ?: return null
        return Cipher.getInstance(AES_GCM).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, sealed, 0, GCM_IV_BYTES))
        }
    }

    /**
     * ML-DSA-44 || Ed25519 signature of composite key [m] over the composite
     * message of [data]. [ed25519] is the authenticated TEE Signature, else
     * the Ed25519 seed is sealed too; [cipher] is an initialised [unsealCipher].
     * The seeds are zeroed before returning.
     */
    fun signComposite(m: KeyMeta, ed25519: Signature?, cipher: Cipher, data: ByteArray): ByteArray {
        val sealed = m.sealed ?: error("no sealed seed")
        val message = mldsa44Ed25519Message(data)
        val seeds = cipher.doFinal(sealed, GCM_IV_BYTES, sealed.size - GCM_IV_BYTES)
        val mldsaSeed = seeds.copyOfRange(0, SEED_BYTES)
        val ed25519Seed = if (ed25519 == null) seeds.copyOfRange(SEED_BYTES, 2 * SEED_BYTES) else null
        try {
            val ed25519Sig = if (ed25519 != null) {
                ed25519.update(message)
                ed25519.sign()
            } else {
                ed25519Sign(ed25519Seed!!, message)
            }
            return mldsa44Sign(mldsaSeed, message) + ed25519Sig
        } finally {
            seeds.fill(0)
            mldsaSeed.fill(0)
            ed25519Seed?.fill(0)
        }
    }

    /**
     * Ed25519 in the TEE where Keystore offers it (Android 13+ with KeyMint
     * curve 25519 support; StrongBox has none), else in software. Keystore
     * has no ML-DSA-44, so that seed is always software. Software seeds are
     * sealed by an AES key with the same biometric binding.
     */
    private fun createComposite(id: String, label: String): KeyMeta {
        val ed25519Tee = generateEd25519Tee(id)
        val seeds = ByteArray(if (ed25519Tee) SEED_BYTES else 2 * SEED_BYTES).also { SecureRandom().nextBytes(it) }
        val mldsaSeed = seeds.copyOfRange(0, SEED_BYTES)
        val ed25519Seed = if (ed25519Tee) null else seeds.copyOfRange(SEED_BYTES, 2 * SEED_BYTES)
        try {
            val ed25519Public = if (ed25519Seed != null) {
                ed25519PublicKey(ed25519Seed)
            } else {
                val spki = keyStore.getCertificate(id).publicKey.encoded
                check(spki.size == ED25519_SPKI_PREFIX.size + 32 && spki.copyOfRange(0, ED25519_SPKI_PREFIX.size).contentEquals(ED25519_SPKI_PREFIX))
                spki.copyOfRange(ED25519_SPKI_PREFIX.size, spki.size)
            }
            val publicKey = mldsa44PublicKey(mldsaSeed) + ed25519Public
            // A TEE Ed25519 key is the prompt's CryptoObject, so the seal key
            // gets a window; with both seeds sealed, the seal key's Cipher is
            // the CryptoObject and bound per operation.
            val sealed = seal(id, seeds, if (ed25519Tee) SEAL_AUTH_WINDOW_SECONDS else 0)
            return KeyMeta(
                id, label, KeyKind.SSH_MLDSA44_ED25519, System.currentTimeMillis(), hasStrongBox,
                publicKey, sealed, ed25519Tee,
            )
        } catch (e: Exception) {
            for (alias in listOf(id, sealAlias(id))) if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
            throw e
        } finally {
            seeds.fill(0)
            mldsaSeed.fill(0)
            ed25519Seed?.fill(0)
        }
    }

    /** Generates the Ed25519 half under [alias]; false (and nothing kept) unless it is in the TEE. */
    private fun generateEd25519Tee(alias: String): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        try {
            generate(alias, KeyKind.SSH_MLDSA44_ED25519, strongBox = false)
            // KeyMint v1 TEEs lack curve 25519; Keystore then emulates it in software.
            val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                .getKeySpec(privateKey(alias), android.security.keystore.KeyInfo::class.java)
            if (info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) return true
        } catch (_: Exception) {
            // No Keystore Ed25519 on this device.
        }
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        return false
    }

    /**
     * Encrypts [plain] under a fresh AES-256 key and imports that key as
     * decrypt-only and biometric-bound (StrongBox if present) under the
     * seal alias. Importing avoids a prompt at creation, as encrypting with
     * an auth-bound key would need one. Returns IV || ciphertext.
     */
    private fun seal(id: String, plain: ByteArray, authSeconds: Int): ByteArray {
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        try {
            val key = SecretKeySpec(raw, KeyProperties.KEY_ALGORITHM_AES)
            val cipher = Cipher.getInstance(AES_GCM).apply { init(Cipher.ENCRYPT_MODE, key) }
            val sealed = cipher.iv + cipher.doFinal(plain)
            check(cipher.iv.size == GCM_IV_BYTES)
            val protection = KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .setUserAuthenticationParameters(authSeconds, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setIsStrongBoxBacked(hasStrongBox)
                .build()
            keyStore.setEntry(sealAlias(id), KeyStore.SecretKeyEntry(key), protection)
            return sealed
        } finally {
            raw.fill(0)
        }
    }

    /** Returns whether the key ended up in StrongBox. */
    private fun generate(alias: String, kind: KeyKind): Boolean {
        try {
            generate(alias, kind, strongBox = true)
            return true
        } catch (_: StrongBoxUnavailableException) {
            generate(alias, kind, strongBox = false)
            return false
        }
    }

    private fun generate(alias: String, kind: KeyKind, strongBox: Boolean) {
        val purposes = when (kind) {
            KeyKind.SSH, KeyKind.SSH_MLDSA44_ED25519 -> KeyProperties.PURPOSE_SIGN
            KeyKind.AGE -> KeyProperties.PURPOSE_AGREE_KEY
        }
        // SSH_MLDSA44_ED25519: its Ed25519 half.
        val curve = if (kind == KeyKind.SSH_MLDSA44_ED25519) "ed25519" else "secp256r1"
        val spec = KeyGenParameterSpec.Builder(alias, purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec(curve))
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                when (kind) {
                    KeyKind.SSH, KeyKind.SSH_MLDSA44_ED25519 -> {
                        setDigests(if (kind == KeyKind.SSH) KeyProperties.DIGEST_SHA256 else KeyProperties.DIGEST_NONE)
                        // Per-operation auth via BiometricPrompt CryptoObject.
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    }
                    KeyKind.AGE -> {
                        // A KeyAgreement CryptoObject needs API 36 and
                        // androidx.biometric 1.4.0-alpha06+; with compileSdk 35
                        // and biometric 1.1.0, a short post-auth window is the
                        // tightest option.
                        setUserAuthenticationParameters(AGE_AUTH_WINDOW_SECONDS, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    }
                }
                if (strongBox) setIsStrongBoxBacked(true)
            }
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    private fun save(keys: List<KeyMeta>) {
        val arr = JSONArray()
        for (k in keys) {
            arr.put(
                JSONObject()
                    .put("id", k.id)
                    .put("label", k.label)
                    .put("kind", k.kind.name)
                    .put("createdAt", k.createdAt)
                    .put("strongBox", k.strongBox)
                    .apply {
                        k.publicKey?.let { put("publicKey", Base64.encodeToString(it, Base64.NO_WRAP)) }
                        k.sealed?.let { put("sealed", Base64.encodeToString(it, Base64.NO_WRAP)) }
                        if (k.ed25519Tee) put("ed25519Tee", true)
                    }
            )
        }
        prefs.edit().putString(KEY, arr.toString()).apply()
        state.value = keys
    }

    private fun load(): List<KeyMeta> {
        val raw = prefs.getString(KEY, null) ?: return emptyList()
        val arr = JSONArray(raw)
        return List(arr.length()) { i ->
            val o = arr.getJSONObject(i)
            KeyMeta(
                id = o.getString("id"),
                label = o.getString("label"),
                kind = KeyKind.valueOf(o.getString("kind")),
                createdAt = o.getLong("createdAt"),
                strongBox = o.optBoolean("strongBox", false),
                publicKey = o.optString("publicKey").takeIf { it.isNotEmpty() }?.let { Base64.decode(it, Base64.NO_WRAP) },
                sealed = o.optString("sealed").takeIf { it.isNotEmpty() }?.let { Base64.decode(it, Base64.NO_WRAP) },
                ed25519Tee = o.optBoolean("ed25519Tee", false),
            )
        }
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val AGE_AUTH_WINDOW_SECONDS = 10
        /**
         * Auth window of the seal key next to a TEE Ed25519 key: a prompt has
         * one CryptoObject, which is the Ed25519 Signature.
         */
        private const val SEAL_AUTH_WINDOW_SECONDS = 10
        private const val SEED_BYTES = 32
        private const val AES_GCM = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        /** DER of an Ed25519 SPKI up to the 32-byte public key. */
        private val ED25519_SPKI_PREFIX = "302a300506032b6570032100"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        private fun sealAlias(id: String) = "$id.seal"
        private const val KEY = "keys"
        private const val HEX = "0123456789abcdef"

        private fun newId(): String {
            val rnd = ByteArray(8).also { SecureRandom().nextBytes(it) }
            return buildString(16) {
                for (b in rnd) {
                    append(HEX[(b.toInt() shr 4) and 0xf])
                    append(HEX[b.toInt() and 0xf])
                }
            }
        }

        /** DER of a named-curve P-256 SPKI up to and including the uncompressed-point tag 0x04. */
        private val P256_SPKI_PREFIX = "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        private const val COORDINATE_BYTES = 32

        /**
         * Parses [spki] as `P256_SPKI_PREFIX || X || Y` and checks the point lies
         * on the curve of [params] (y² = x³ + ax + b mod p), so that no
         * invalid-curve point reaches the Keystore's ECDH.
         */
        fun p256PeerKey(spki: ByteArray, params: ECParameterSpec): ECPublicKey? {
            val n = P256_SPKI_PREFIX.size
            if (spki.size != n + 2 * COORDINATE_BYTES || !spki.copyOfRange(0, n).contentEquals(P256_SPKI_PREFIX)) {
                return null
            }
            val x = BigInteger(1, spki.copyOfRange(n, n + COORDINATE_BYTES))
            val y = BigInteger(1, spki.copyOfRange(n + COORDINATE_BYTES, spki.size))
            val curve = params.curve
            val p = (curve.field as? ECFieldFp)?.p ?: return null
            if (x >= p || y >= p) return null
            val rhs = x.pow(3).add(curve.a.multiply(x)).add(curve.b).mod(p)
            if (y.multiply(y).mod(p) != rhs) return null
            return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), params)) as ECPublicKey
        }

        /** OpenSSH-style `SHA256:<base64 without padding>` fingerprint of SPKI DER. */
        fun fingerprint(spki: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(spki)
            return "SHA256:" + android.util.Base64.encodeToString(digest, android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        }
    }
}
