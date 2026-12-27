package app.umbera.communities.crypto

import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign

/**
 * Anonymous passes: the phone half of an RSA blind signature (server: internal/passes).
 *
 * The phone picks a nonce, blinds the hash with a random r and sends it for signing together with the account
 * token. The server signs without seeing what it signed. The phone unblinds and stores the pass;
 * it spends the pass later, without the account token, when creating a pseudonym. Issuance and redemption cannot be linked.
 */
object BlindPass {
    private const val DOMAIN = "UMBERA-COMM-PASS-v1"

    /** Contact-request tokens: own key and own domain, like passes.ContactDomain on the server. */
    const val CONTACT_DOMAIN = "UMBERA-COMM-CONTACT-v1"

    /** Premium tokens: each period has its own denomination (exponent) and domain, as on the server (passes/premium.go). */
    private const val PREMIUM_DOMAIN = "UMBERA-COMM-PREMIUM-v1"
    private const val PREMIUM_EPOCH_SECONDS = 604800L
    private const val PREMIUM_BASE_EXP = 65537L
    private const val PREMIUM_EXP_STEP = 512L

    fun premiumEpoch(unixSeconds: Long): Long = unixSeconds / PREMIUM_EPOCH_SECONDS

    fun premiumEpochStartMs(epoch: Long): Long = epoch * PREMIUM_EPOCH_SECONDS * 1000

    fun premiumDomain(epoch: Long): String = "$PREMIUM_DOMAIN:$epoch"

    /** First prime in the period window. Windows do not overlap: two periods can never share an exponent. */
    fun premiumExponent(epoch: Long): Long {
        var c = PREMIUM_BASE_EXP + PREMIUM_EXP_STEP * epoch
        while (!isSmallPrime(c)) c++
        return c
    }

    private fun isSmallPrime(n: Long): Boolean {
        if (n < 2) return false
        if (n % 2 == 0L) return n == 2L
        var d = 3L
        while (d * d <= n) {
            if (n % d == 0L) return false
            d += 2
        }
        return true
    }

    fun premiumKey(keyId: String, n: BigInteger, epoch: Long) = PublicKey(keyId, n, BigInteger(premiumExponent(epoch)))

    class PublicKey(val keyId: String, val n: BigInteger, val e: BigInteger)

    class Pending(val nonce: ByteArray, val r: BigInteger, val blinded: ByteArray)

    class Pass(val keyId: String, val nonce: ByteArray, val sig: ByteArray)

    fun publicKey(keyId: String, n: ByteArray, e: Int) =
        PublicKey(keyId, BigInteger.fromByteArray(n, Sign.POSITIVE), BigInteger(e))

    /** FDH: SHA-256 with a counter to (k+32) bytes, then mod n, like passes.FDH on the server. */
    fun fdh(pk: PublicKey, nonce: ByteArray, domain: String = DOMAIN): BigInteger {
        val k = (pk.n.bitLength() + 7) / 8
        var out = ByteArray(0)
        var ctr = 0
        while (out.size < k + 32) {
            out += CommCrypto.sha256(
                domain.encodeToByteArray() + byteArrayOf(0) + pk.keyId.encodeToByteArray() + byteArrayOf(0) + nonce + CommCrypto.be32(ctr),
            )
            ctr++
        }
        return BigInteger.fromByteArray(out.copyOfRange(0, k + 32), Sign.POSITIVE).mod(pk.n)
    }

    fun blind(pk: PublicKey, domain: String = DOMAIN): Pending {
        val nonce = CommCrypto.random(32)
        val m = fdh(pk, nonce, domain)
        val r = blindingFactor(pk.n, CommCrypto::random)
        val b = (m * modPow(r, pk.e, pk.n)).mod(pk.n)
        return Pending(nonce, r, b.toByteArray().stripSign())
    }

    /**
     * Blinding factor, uniform modulo n: k+32 bytes before mod n, as in FDH. With k bytes
     * residues of small values occur noticeably more often (for n = 3/4 * 2^k: 50% instead of 33%), and the server could
     * check an "issuance and spend" pair by the range of r' = sigma/s mod n.
     */
    internal fun blindingFactor(n: BigInteger, random: (Int) -> ByteArray): BigInteger {
        val k = (n.bitLength() + 7) / 8
        while (true) {
            val r = BigInteger.fromByteArray(random(k + 32), Sign.POSITIVE).mod(n)
            if (r > BigInteger.ONE && r.gcd(n) == BigInteger.ONE) return r
        }
    }

    /** Removes the blinding and verifies the signature (protects against key substitution by the server). */
    fun finish(pk: PublicKey, p: Pending, blindSig: ByteArray, domain: String = DOMAIN): Pass {
        val s = (BigInteger.fromByteArray(blindSig, Sign.POSITIVE) * p.r.modInverse(pk.n)).mod(pk.n)
        check(modPow(s, pk.e, pk.n) == fdh(pk, p.nonce, domain)) { "pass signature invalid" }
        return Pass(pk.keyId, p.nonce, s.toByteArray().stripSign())
    }

    /** Modular exponentiation (square-and-multiply). */
    fun modPow(base: BigInteger, exp: BigInteger, mod: BigInteger): BigInteger {
        var result = BigInteger.ONE
        var b = base.mod(mod)
        var e = exp
        val two = BigInteger.TWO
        while (e > BigInteger.ZERO) {
            if (e.mod(two) == BigInteger.ONE) result = (result * b).mod(mod)
            b = (b * b).mod(mod)
            e = e / two
        }
        return result
    }

    // toByteArray of a bignum may add a leading zero for the sign; the server expects an unsigned number.
    private fun ByteArray.stripSign(): ByteArray {
        var i = 0
        while (i < size - 1 && this[i] == 0.toByte()) i++
        return copyOfRange(i, size)
    }
}
