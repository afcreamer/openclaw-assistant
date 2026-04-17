package com.openclaw.assistant.gateway

import com.google.crypto.tink.proto.Ed25519PublicKey
import com.google.crypto.tink.proto.Ed25519PrivateKey
import com.google.crypto.tink.proto.KeyData
import com.google.crypto.tink.proto.KeyStatusType
import com.google.crypto.tink.proto.Keyset
import com.google.crypto.tink.proto.OutputPrefixType
import com.google.crypto.tink.shaded.protobuf.ByteString
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DeviceIdentityTest {

    @Test
    fun `extractRawPublicKey returns primary ed25519 key bytes`() {
        val firstKey = ByteArray(32) { 0x11 }
        val secondKey = ByteArray(32) { 0x22 }
        val keyset = Keyset.newBuilder()
            .setPrimaryKeyId(202)
            .addKey(buildKey(id = 101, rawKey = firstKey))
            .addKey(buildKey(id = 202, rawKey = secondKey))
            .build()

        val extracted = DeviceIdentity.extractRawPublicKey(keyset.toByteArray())

        assertArrayEquals(secondKey, extracted)
    }

    @Test
    fun `extractRawPublicKey returns null when no ed25519 key is present`() {
        val keyset = Keyset.newBuilder()
            .setPrimaryKeyId(303)
            .addKey(
                Keyset.Key.newBuilder()
                    .setKeyId(303)
                    .setStatus(KeyStatusType.ENABLED)
                    .setOutputPrefixType(OutputPrefixType.RAW)
                    .setKeyData(
                        KeyData.newBuilder()
                            .setTypeUrl("type.googleapis.com/google.crypto.tink.AesGcmKey")
                            .setValue(ByteString.copyFromUtf8("not-an-ed25519-key"))
                            .setKeyMaterialType(KeyData.KeyMaterialType.SYMMETRIC)
                            .build()
                    )
                    .build()
            )
            .build()

        val extracted = DeviceIdentity.extractRawPublicKey(keyset.toByteArray())

        assertNull(extracted)
    }

    @Test
    fun `extractRawPublicKey returns embedded public key from private ed25519 key`() {
        val publicKey = ByteArray(32) { 0x33 }
        val privateKey = ByteArray(32) { 0x44 }
        val keyset = Keyset.newBuilder()
            .setPrimaryKeyId(404)
            .addKey(
                Keyset.Key.newBuilder()
                    .setKeyId(404)
                    .setStatus(KeyStatusType.ENABLED)
                    .setOutputPrefixType(OutputPrefixType.RAW)
                    .setKeyData(
                        KeyData.newBuilder()
                            .setTypeUrl("type.googleapis.com/google.crypto.tink.Ed25519PrivateKey")
                            .setValue(
                                Ed25519PrivateKey.newBuilder()
                                    .setVersion(0)
                                    .setKeyValue(ByteString.copyFrom(privateKey))
                                    .setPublicKey(
                                        Ed25519PublicKey.newBuilder()
                                            .setVersion(0)
                                            .setKeyValue(ByteString.copyFrom(publicKey))
                                            .build()
                                    )
                                    .build()
                                    .toByteString()
                            )
                            .setKeyMaterialType(KeyData.KeyMaterialType.ASYMMETRIC_PRIVATE)
                            .build()
                    )
                    .build()
            )
            .build()

        val extracted = DeviceIdentity.extractRawPublicKey(keyset.toByteArray())

        assertArrayEquals(publicKey, extracted)
    }

    private fun buildKey(id: Int, rawKey: ByteArray): Keyset.Key {
        val publicKey = Ed25519PublicKey.newBuilder()
            .setVersion(0)
            .setKeyValue(ByteString.copyFrom(rawKey))
            .build()

        return Keyset.Key.newBuilder()
            .setKeyId(id)
            .setStatus(KeyStatusType.ENABLED)
            .setOutputPrefixType(OutputPrefixType.RAW)
            .setKeyData(
                KeyData.newBuilder()
                    .setTypeUrl("type.googleapis.com/google.crypto.tink.Ed25519PublicKey")
                    .setValue(publicKey.toByteString())
                    .setKeyMaterialType(KeyData.KeyMaterialType.ASYMMETRIC_PUBLIC)
                    .build()
            )
            .build()
    }
}
