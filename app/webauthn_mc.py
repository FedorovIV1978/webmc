"""Minimal platform-authenticator WebAuthn (Face ID / fingerprint / Windows Hello).

Implements the subset needed for mc-web device binding: registration with
attestation:'none' and assertion verification for ES256 / RS256, requiring
user presence + user verification. No third-party CBOR/WebAuthn packages.
"""
import base64
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils as asym_utils


class WebAuthnError(Exception):
    pass


def b64u_decode(s):
    if not isinstance(s, str) or not s:
        raise WebAuthnError("empty base64url")
    pad = "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s + pad)
    except Exception as e:
        raise WebAuthnError("bad base64url") from e


def b64u_encode(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


# --- tiny CBOR decoder (definite-length items used by WebAuthn) ---

class _CBOR:
    def __init__(self, data):
        self.d = data
        self.i = 0

    def _take(self, n):
        if n < 0 or self.i + n > len(self.d):
            raise WebAuthnError("truncated CBOR")
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def read(self):
        ib = self._take(1)[0]
        major = ib >> 5
        ai = ib & 0x1f
        if ai < 24:
            val = ai
        elif ai == 24:
            val = self._take(1)[0]
        elif ai == 25:
            val = int.from_bytes(self._take(2), "big")
        elif ai == 26:
            val = int.from_bytes(self._take(4), "big")
        elif ai == 27:
            val = int.from_bytes(self._take(8), "big")
        elif ai == 31:
            if major in (2, 3, 4, 5):
                return self._read_indefinite(major)
            raise WebAuthnError("unsupported indefinite CBOR")
        else:
            raise WebAuthnError("bad CBOR additional info")

        if major == 0:
            return val
        if major == 1:
            return -1 - val
        if major == 2:
            return self._take(val)
        if major == 3:
            try:
                return self._take(val).decode("utf-8")
            except Exception as e:
                raise WebAuthnError("bad CBOR text") from e
        if major == 4:
            return [self.read() for _ in range(val)]
        if major == 5:
            out = {}
            for _ in range(val):
                k = self.read()
                out[k] = self.read()
            return out
        if major == 6:
            return self.read()
        if major == 7:
            if val == 20:
                return False
            if val == 21:
                return True
            if val == 22:
                return None
            return val
        raise WebAuthnError("bad CBOR major type")

    def _read_indefinite(self, major):
        items = []
        while True:
            if self.i >= len(self.d):
                raise WebAuthnError("unterminated indefinite CBOR")
            if self.d[self.i] == 0xff:
                self.i += 1
                break
            items.append(self.read())
        if major == 2:
            return b"".join(items)
        if major == 3:
            return "".join(items)
        if major == 4:
            return items
        if major == 5:
            if len(items) % 2:
                raise WebAuthnError("odd indefinite map")
            return {items[i]: items[i + 1] for i in range(0, len(items), 2)}
        raise WebAuthnError("bad indefinite CBOR")


def cbor_loads(data):
    d = _CBOR(data)
    val = d.read()
    return val


def _cose_to_public_key(cose):
    if not isinstance(cose, dict):
        raise WebAuthnError("bad COSE key")
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2 and alg == -7:
        if cose.get(-1) != 1:
            raise WebAuthnError("unsupported EC curve")
        x = int.from_bytes(cose.get(-2, b""), "big")
        y = int.from_bytes(cose.get(-3, b""), "big")
        pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        return pub
    if kty == 3 and alg == -257:
        n = int.from_bytes(cose.get(-1, b""), "big")
        e = int.from_bytes(cose.get(-2, b""), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    raise WebAuthnError(f"unsupported COSE kty={kty} alg={alg}")


def _public_key_from_pem(pem):
    return serialization.load_pem_public_key(pem.encode("utf-8"))


def _public_key_to_pem(pub):
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def _check_client_data(b64_cd, expected_challenge, expected_origin, expected_type):
    raw = b64u_decode(b64_cd)
    try:
        cd = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise WebAuthnError("bad clientDataJSON") from e
    if cd.get("type") != expected_type:
        raise WebAuthnError("wrong clientData type")
    if cd.get("challenge") != expected_challenge:
        raise WebAuthnError("challenge mismatch")
    if cd.get("origin") != expected_origin:
        raise WebAuthnError("origin mismatch")
    if cd.get("crossOrigin"):
        raise WebAuthnError("cross-origin not allowed")
    return raw


def verify_registration(response, challenge, rp_id, origin):
    """Verify navigator.credentials.create result; return cred_id, pubkey_pem, sign_count."""
    cd_raw = _check_client_data(response.get("clientDataJSON"), challenge, origin, "webauthn.create")
    att = cbor_loads(b64u_decode(response.get("attestationObject")))
    auth_data = att.get("authData")
    if not isinstance(auth_data, bytes) or len(auth_data) < 37:
        raise WebAuthnError("short authData")
    if auth_data[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise WebAuthnError("rpIdHash mismatch")
    flags = auth_data[32]
    if not (flags & 0x01) or not (flags & 0x04) or not (flags & 0x40):
        raise WebAuthnError("user presence / verification / attested credential required")
    sign_count = int.from_bytes(auth_data[33:37], "big")
    pos = 37 + 16  # skip aaguid
    if pos + 2 > len(auth_data):
        raise WebAuthnError("short attestedCredentialData")
    cred_len = int.from_bytes(auth_data[pos:pos + 2], "big")
    pos += 2
    if pos + cred_len > len(auth_data):
        raise WebAuthnError("short credential id")
    cred_id = auth_data[pos:pos + cred_len]
    pos += cred_len
    cose = cbor_loads(auth_data[pos:])
    pub = _cose_to_public_key(cose)
    return b64u_encode(cred_id), _public_key_to_pem(pub), sign_count


def verify_assertion(response, challenge, rp_id, origin, cred_id_b64, pubkey_pem, prev_sign_count=0):
    """Verify navigator.credentials.get result (Face ID / fingerprint assertion)."""
    cd_raw = _check_client_data(response.get("clientDataJSON"), challenge, origin, "webauthn.get")
    auth_data = b64u_decode(response.get("authenticatorData"))
    if len(auth_data) < 37:
        raise WebAuthnError("short authData")
    if auth_data[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise WebAuthnError("rpIdHash mismatch")
    flags = auth_data[32]
    if not (flags & 0x01) or not (flags & 0x04):
        raise WebAuthnError("user presence / verification required")
    sign_count = int.from_bytes(auth_data[33:37], "big")
    if prev_sign_count and sign_count and sign_count <= prev_sign_count:
        raise WebAuthnError("signCount rollback")
    if b64u_decode(response.get("rawId") or response.get("id") or "") != b64u_decode(cred_id_b64):
        raise WebAuthnError("credential id mismatch")
    sig = b64u_decode(response.get("signature"))
    signed = auth_data + hashlib.sha256(cd_raw).digest()
    pub = _public_key_from_pem(pubkey_pem)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        # WebAuthn ES256 signatures are raw r||s (64 bytes); cryptography wants DER.
        if len(sig) == 64:
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            sig = asym_utils.encode_dss_signature(r, s)
        pub.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
    elif isinstance(pub, rsa.RSAPublicKey):
        pub.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise WebAuthnError("unsupported public key")
    return sign_count
