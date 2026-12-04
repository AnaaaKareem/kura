"""Kura package initialization and cryptography-based JWT shim.

Replaces python-jose in sys.modules before django-mfa2 imports jose.jwt so all
JWT signing and verification runs through the cryptography library instead of
python-jose and ecdsa.

Security:
    Mitigates CVE-2026-85394 (python-jose) and CVE-2024-23342 (ecdsa) by
    intercepting jose, jose.jwt, and jose.exceptions imports at package load.
"""
import sys as _sys
import time as _time

# Install the cryptography-backed jose shim only when jose is not already loaded in sys.modules.
if "jose" not in _sys.modules:
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature as _decode_dss_signature,
        encode_dss_signature as _encode_dss_signature,
    )
    import base64 as _base64
    import json as _json

    def _b64url_decode(data):
        """Decode unpadded Base64URL data into raw bytes.

        Restores missing Base64 padding before calling base64.urlsafe_b64decode
        for JWT header, payload, and signature segments.

        Args:
            data: Base64URL-encoded string or bytes.

        Returns:
            Decoded bytes.
        """
        if isinstance(data, str):
            data = data.encode("ascii")
        padding = b"=" * (4 - len(data) % 4)
        return _base64.urlsafe_b64decode(data + padding)

    def _b64url_encode(data):
        """Encode raw bytes as an unpadded Base64URL ASCII string.

        Produces compact JWS segments expected by RFC 7515 and django-mfa2.

        Args:
            data: Raw bytes to encode.

        Returns:
            Base64URL-encoded ASCII string without trailing '=' characters.
        """
        return _base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    def _load_key(key, algorithm):
        """Load a PEM-encoded public key for RSA or ECDSA JWT verification.

        Parses PEM input through cryptography.hazmat.primitives.serialization
        for RS* and ES* algorithms and returns raw bytes for other values.

        Args:
            key: PEM public key string or bytes.
            algorithm: JWS algorithm name such as RS256 or ES256.

        Returns:
            A cryptography public key object or the original key bytes.
        """
        if isinstance(key, str):
            key = key.encode()
        if algorithm.startswith("RS"):
            return _serialization.load_pem_public_key(key)
        if algorithm.startswith("ES"):
            return _serialization.load_pem_public_key(key)
        return key

    def _load_private_key(key, algorithm):
        """Load an unencrypted PEM private key for RSA or ECDSA JWT signing.

        Parses PEM input through cryptography.hazmat.primitives.serialization
        for RS* and ES* algorithms and returns raw bytes for other values.

        Args:
            key: PEM private key string or bytes.
            algorithm: JWS algorithm name such as RS256 or ES256.

        Returns:
            A cryptography private key object or the original key bytes.
        """
        if isinstance(key, str):
            key = key.encode()
        if algorithm.startswith("RS"):
            return _serialization.load_pem_private_key(key, password=None)
        if algorithm.startswith("ES"):
            return _serialization.load_pem_private_key(key, password=None)
        return key

    def _int_to_bytes(i, length):
        """Convert a non-negative integer to fixed-width big-endian bytes.

        Formats ECDSA signature coordinates for IEEE P1363 raw r||s encoding.

        Args:
            i: Integer coordinate value.
            length: Target byte width for the curve field size.

        Returns:
            Big-endian bytes of exact length.
        """
        return i.to_bytes(length, byteorder="big")

    def _raw_rs_to_der(r, s, curve):
        """Encode raw JWS ECDSA (r, s) integers into ASN.1 DER format.

        Converts IEEE P1363 signature coordinates so cryptography's ECDSA
        verify method can validate the signature.

        Args:
            r: Signature r integer.
            s: Signature s integer.
            curve: NIST curve name (P-256, P-384, or P-521).

        Returns:
            DER-encoded signature bytes.

        Raises:
            ValueError: If curve is not P-256, P-384, or P-521.
        """
        # Reject unsupported curves before encoding the ASN.1 DSS signature.
        if curve not in ("P-256", "P-384", "P-521"):
            raise ValueError(f"Unsupported curve: {curve}")
        return _encode_dss_signature(r, s)

    def _der_to_raw_rs(sig_der, field_size):
        """Decode an ASN.1 DER ECDSA signature into raw JWS r||s bytes.

        Splits the DER signature returned by cryptography into fixed-width
        big-endian r and s coordinates required by RFC 7515.

        Args:
            sig_der: DER-encoded ECDSA signature bytes.
            field_size: Coordinate byte width for the curve.

        Returns:
            Concatenated raw r and s bytes.
        """
        r, s = _decode_dss_signature(sig_der)
        return _int_to_bytes(r, field_size) + _int_to_bytes(s, field_size)

    def jwt_decode(token, key, algorithms=None, audience=None, issuer=None, options=None):
        """Verify a JWT signature and validate its claims using cryptography.

        Called through the sys.modules['jose.jwt'] shim by django-mfa2.
        Verifies asymmetric RS* or ES* signatures before checking RFC 7519
        claims (exp, nbf, aud, iss) and returns the decoded payload dictionary.

        Who can use it:
            Internal JWT verification helper invoked by django-mfa2.
        Security:
            Signature verification; explicitly rejects alg=none, symmetric HS*
            algorithms, unlisted algorithms, and expired or invalid claims.

        Args:
            token: Compact JWS string with three dot-separated segments.
            key: PEM-encoded public key string or bytes.
            algorithms: Allowed asymmetric algorithm names. Defaults to ["RS256"].
            audience: Expected aud claim value when aud validation is enabled.
            issuer: Expected iss claim value when iss validation is enabled.
            options: Optional claim-verification flags dict.

        Returns:
            Decoded JWT payload dictionary.

        Raises:
            ValueError: If the token format, algorithm, signature, or claims are invalid.
        """
        if algorithms is None:
            algorithms = ["RS256"]
        if options is None:
            options = {}

        # Split the compact JWS into header, payload, and signature segments.
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token format")
        header = _json.loads(_b64url_decode(parts[0]))
        payload = _json.loads(_b64url_decode(parts[1]))
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        signature = _b64url_decode(parts[2])

        # Enforce an explicit allowlist of asymmetric algorithms and block alg=none and HS* confusion attacks.
        alg = header.get("alg")
        if alg is None:
            raise ValueError("Missing algorithm")
        if alg == "none":
            raise ValueError("Algorithm 'none' not allowed")
        if alg.startswith("HS"):
            raise ValueError(f"Algorithm {alg} not supported (symmetric)")
        if alg not in algorithms:
            raise ValueError(f"Algorithm {alg} not allowed")

        # Verify the cryptographic signature with cryptography before reading any payload claims.
        pub_key = _load_key(key, alg)
        if alg.startswith("RS"):
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding

            hash_alg = (
                hashes.SHA256() if alg == "RS256"
                else hashes.SHA384() if alg == "RS384"
                else hashes.SHA512()
            )
            try:
                pub_key.verify(signature, signing_input, padding.PKCS1v15(), hash_alg)
            except Exception:
                raise ValueError("Invalid signature")
        elif alg.startswith("ES"):
            from cryptography.hazmat.primitives import hashes

            hash_alg = (
                hashes.SHA256() if alg == "ES256"
                else hashes.SHA384() if alg == "ES384"
                else hashes.SHA512()
            )
            # Convert raw JWS r||s signature bytes to ASN.1 DER for cryptography ECDSA verification.
            curve = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg]
            sig_der = _raw_rs_to_der(
                int.from_bytes(signature[: len(signature) // 2], "big"),
                int.from_bytes(signature[len(signature) // 2:], "big"),
                curve,
            )
            try:
                pub_key.verify(sig_der, signing_input, _ec.ECDSA(hash_alg))
            except Exception:
                raise ValueError("Invalid signature")
        else:
            raise ValueError(f"Unsupported algorithm: {alg}")

        # Validate RFC 7519 time, audience, and issuer claims against the caller's options.
        now = _time.time()

        # Check token expiration (exp) when present or required.
        if "exp" in payload:
            exp = payload["exp"]
            if options.get("verify_exp", True) and now >= exp:
                raise ValueError("Token expired")
        if options.get("require_exp", False) and "exp" not in payload:
            raise ValueError("Missing required claim: exp")

        # Check not-before timestamp (nbf) when present or required.
        if "nbf" in payload:
            nbf = payload["nbf"]
            if options.get("verify_nbf", True) and now < nbf:
                raise ValueError("Token not yet valid")
        if options.get("require_nbf", False) and "nbf" not in payload:
            raise ValueError("Missing required claim: nbf")

        # Check audience claim (aud) against the expected audience value.
        if "aud" in payload:
            if options.get("verify_aud", True):
                if audience is None:
                    raise ValueError("Audience required but not provided")
                if isinstance(payload["aud"], list):
                    if audience not in payload["aud"]:
                        raise ValueError("Invalid audience")
                elif payload["aud"] != audience:
                    raise ValueError("Invalid audience")
        elif options.get("require_aud", False) and audience is not None:
            raise ValueError("Missing required claim: aud")

        # Check issuer claim (iss) against the expected issuer string.
        if "iss" in payload:
            if options.get("verify_iss", True):
                if issuer is None:
                    raise ValueError("Issuer required but not provided")
                if payload["iss"] != issuer:
                    raise ValueError("Invalid issuer")
        elif options.get("require_iss", False) and issuer is not None:
            raise ValueError("Missing required claim: iss")

        return payload

    def jwt_encode(payload, key, algorithm="HS256", headers=None):
        """Sign and encode a JWT payload using cryptography.

        Called through the sys.modules['jose.jwt'] shim by django-mfa2.
        Supports asymmetric RS256, RS384, RS512, ES256, ES384, and ES512
        algorithms and returns a compact JWS string.

        Who can use it:
            Internal JWT signing helper invoked by django-mfa2.
        Security:
            Rejects symmetric algorithms and signs tokens with cryptography.

        Args:
            payload: JSON-serializable JWT claims dictionary.
            key: PEM-encoded private key string or bytes.
            algorithm: Asymmetric JWS algorithm name.
            headers: Optional extra JWS header fields dictionary.

        Returns:
            Compact three-segment JWS string.

        Raises:
            ValueError: If algorithm is not an RS* or ES* asymmetric algorithm.
        """
        header = {"typ": "JWT", "alg": algorithm}
        if headers:
            header.update(headers)

        header_b64 = _b64url_encode(_json.dumps(header, separators=(",", ":")).encode())
        payload_b64 = _b64url_encode(_json.dumps(payload, separators=(",", ":")).encode())
        signing_input = f"{header_b64}.{payload_b64}".encode()

        priv_key = _load_private_key(key, algorithm)
        if algorithm.startswith("RS"):
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding

            hash_alg = (
                hashes.SHA256() if algorithm == "RS256"
                else hashes.SHA384() if algorithm == "RS384"
                else hashes.SHA512()
            )
            signature = priv_key.sign(signing_input, padding.PKCS1v15(), hash_alg)
        elif algorithm.startswith("ES"):
            from cryptography.hazmat.primitives import hashes

            hash_alg = (
                hashes.SHA256() if algorithm == "ES256"
                else hashes.SHA384() if algorithm == "ES384"
                else hashes.SHA512()
            )
            curve = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[algorithm]
            sig_der = priv_key.sign(signing_input, _ec.ECDSA(hash_alg))
            # Convert the ASN.1 DER signature from cryptography to raw r||s JWS bytes.
            field_size = {"P-256": 32, "P-384": 48, "P-521": 66}[curve]
            signature = _der_to_raw_rs(sig_der, field_size)
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    class _JoseModule:
        """Minimal shim module exposing jwt.decode and jwt.encode for sys.modules['jose'].

        Provides the interface expected by django-mfa2 without loading the
        python-jose package.
        """

        jwt = type("JWT", (), {
            "decode": staticmethod(jwt_decode),
            "encode": staticmethod(jwt_encode),
        })()

    # Register the shim modules in sys.modules so subsequent imports of jose use this implementation.
    _sys.modules["jose"] = _JoseModule()
    _sys.modules["jose.jwt"] = _JoseModule().jwt
    _sys.modules["jose.exceptions"] = type("Exceptions", (), {
        "JWTError": ValueError,
        "ExpiredSignatureError": ValueError,
        "JWTClaimsError": ValueError,
    })()

# Point Django at KuraConfig for app initialization.
default_app_config = "kura.apps.KuraConfig"
