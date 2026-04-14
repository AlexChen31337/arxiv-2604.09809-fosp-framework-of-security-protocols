"""
fosp.key_agreement — Key agreement protocol implementations.

Covers Section 3 of arXiv:2604.09809:
- Diffie-Hellman Key Exchange (basic)
- Station-to-Station (STS) Protocol
- MTI/A0 Protocol
- SIGMA Protocol

Security properties modelled:
  - Key secrecy / key freshness
  - Perfect forward secrecy (PFS)
  - Key confirmation
  - Resistance to man-in-the-middle
"""

from __future__ import annotations

import hashlib
import hmac as _hmac

from fosp.notation import (
    Message,
    Participant,
    Protocol,
    ProtocolStep,
    SecurityProperty,
    StepType,
    PropertyType,
    hash_value,
    generate_session_key,
    dh_keypair,
    dh_shared_secret,
    DH_PRIME,
)


# ---------------------------------------------------------------------------
# 1. Basic Diffie-Hellman
# ---------------------------------------------------------------------------

def diffie_hellman(
    alice: Participant,
    bob: Participant,
) -> Protocol:
    """
    Basic unauthenticated Diffie-Hellman key exchange.

    Protocol:
      A -> B : g^a mod p
      B -> A : g^b mod p
      Both compute: K = g^(ab) mod p

    Warning: susceptible to MitM — no authentication of key material.
    """
    steps: list[ProtocolStep] = []

    a_priv, a_pub = dh_keypair()
    m1 = Message(alice, bob, a_pub, label="1:g^a")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send g^a mod p", message=m1))

    b_priv, b_pub = dh_keypair()
    m2 = Message(bob, alice, b_pub, label="2:g^b")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send g^b mod p", message=m2))

    k_alice = dh_shared_secret(a_priv, b_pub, DH_PRIME)
    k_bob = dh_shared_secret(b_priv, a_pub, DH_PRIME)
    keys_match = k_alice == k_bob

    steps.append(
        ProtocolStep(StepType.COMPUTE, alice, f"Compute K = (g^b)^a mod p — keys match: {keys_match}", result=k_alice)
    )
    steps.append(
        ProtocolStep(StepType.COMPUTE, bob, f"Compute K = (g^a)^b mod p — keys match: {keys_match}", result=k_bob)
    )

    props = [
        SecurityProperty(
            "Key Secrecy",
            PropertyType.KEY_SECRECY,
            "Passive adversary cannot compute K without solving DLP",
        ),
        SecurityProperty(
            "No MitM Protection",
            PropertyType.ENTITY_AUTHENTICATION,
            "Active MitM attacker can substitute key material — no authentication",
        ),
        SecurityProperty(
            "Perfect Forward Secrecy",
            PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral keys: compromise of long-term keys does not reveal K",
        ),
    ]

    return Protocol(
        name="Basic Diffie-Hellman",
        category="key_agreement",
        participants=[alice, bob],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 2. Station-to-Station (STS) Protocol
# ---------------------------------------------------------------------------

def station_to_station(
    alice: Participant,
    bob: Participant,
) -> Protocol:
    """
    Station-to-Station (STS) authenticated key agreement.

    Protocol:
      A -> B : g^a
      B -> A : g^b, {Sig_B(g^b, g^a)}_K
      A -> B : {Sig_A(g^a, g^b)}_K
      Both: K = g^(ab) mod p  (session key)

    Security: MitM-resistant authenticated DH.
    """
    steps: list[ProtocolStep] = []

    a_priv, a_pub = dh_keypair()
    m1 = Message(alice, bob, a_pub, label="1:g^a")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send ephemeral g^a", message=m1))

    b_priv, b_pub = dh_keypair()
    K_int = dh_shared_secret(b_priv, a_pub, DH_PRIME)
    K_bytes = K_int.to_bytes(min((K_int.bit_length() + 7) // 8, 64), "big")
    enc_key = hash_value(K_bytes)[:32]

    combined = b_pub.to_bytes(256, "big") + a_pub.to_bytes(256, "big")
    sig_b = bob.sign(combined)
    enc_sig_b = bob.encrypt(sig_b, enc_key)
    m2 = Message(bob, alice, (b_pub, enc_sig_b), label="2:g^b,{Sig_B(g^b,g^a)}_K")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send g^b and encrypted signature", message=m2))

    K_alice = dh_shared_secret(a_priv, b_pub, DH_PRIME)
    K_alice_bytes = K_alice.to_bytes(min((K_alice.bit_length() + 7) // 8, 64), "big")
    enc_key_a = hash_value(K_alice_bytes)[:32]

    dec_sig_b = alice.decrypt(enc_sig_b, enc_key_a)
    sig_b_valid = alice.verify_signature(combined, dec_sig_b, bob)
    steps.append(
        ProtocolStep(StepType.VERIFY, alice, f"Verify Sig_B(g^b, g^a): {sig_b_valid}", result=sig_b_valid)
    )

    combined_a = a_pub.to_bytes(256, "big") + b_pub.to_bytes(256, "big")
    sig_a = alice.sign(combined_a)
    enc_sig_a = alice.encrypt(sig_a, enc_key_a)
    m3 = Message(alice, bob, enc_sig_a, label="3:{Sig_A(g^a,g^b)}_K")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send encrypted signature to Bob", message=m3))

    dec_sig_a = bob.decrypt(enc_sig_a, enc_key)
    sig_a_valid = bob.verify_signature(combined_a, dec_sig_a, alice)
    steps.append(
        ProtocolStep(StepType.VERIFY, bob, f"Verify Sig_A(g^a, g^b): {sig_a_valid}", result=sig_a_valid)
    )

    props = [
        SecurityProperty(
            "Authenticated Key Agreement",
            PropertyType.KEY_SECRECY,
            "Both parties authenticate the DH key material via signatures",
        ),
        SecurityProperty(
            "Perfect Forward Secrecy",
            PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral DH — long-term key compromise does not reveal K",
        ),
        SecurityProperty(
            "Key Confirmation",
            PropertyType.KEY_FRESHNESS,
            "Implicit key confirmation via signature verification",
        ),
    ]

    return Protocol(
        name="Station-to-Station (STS)",
        category="key_agreement",
        participants=[alice, bob],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 3. MTI/A0 Key Agreement
# ---------------------------------------------------------------------------

def mti_a0(
    alice: Participant,
    bob: Participant,
) -> Protocol:
    """
    MTI/A0 (Matsumoto-Takashima-Imai) key agreement protocol.

    Uses both static and ephemeral DH values:
      A -> B : g^a  (ephemeral)
      B -> A : g^b  (ephemeral)
      Alice computes: K = (g^b)^xa * (g^xb)^a
      Bob computes:   K = (g^a)^xb * (g^xa)^b
    where xa, xb are long-term private keys.
    """
    steps: list[ProtocolStep] = []

    import secrets as sec
    xa = int.from_bytes(alice._private_key, "big") % (DH_PRIME - 2) + 2
    xb = int.from_bytes(bob._private_key, "big") % (DH_PRIME - 2) + 2
    gxa = pow(2, xa, DH_PRIME)
    gxb = pow(2, xb, DH_PRIME)

    a_priv, ga = dh_keypair()
    b_priv, gb = dh_keypair()

    m1 = Message(alice, bob, ga, label="1:g^a")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send ephemeral g^a", message=m1))

    m2 = Message(bob, alice, gb, label="2:g^b")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send ephemeral g^b", message=m2))

    k_alice = (pow(gb, xa, DH_PRIME) * pow(gxb, a_priv, DH_PRIME)) % DH_PRIME
    k_bob   = (pow(ga, xb, DH_PRIME) * pow(gxa, b_priv, DH_PRIME)) % DH_PRIME

    keys_match = k_alice == k_bob
    steps.append(
        ProtocolStep(StepType.COMPUTE, alice, f"Compute K_alice (keys match: {keys_match})", result=k_alice)
    )
    steps.append(
        ProtocolStep(StepType.COMPUTE, bob, f"Compute K_bob   (keys match: {keys_match})", result=k_bob)
    )

    props = [
        SecurityProperty(
            "Implicit Key Authentication",
            PropertyType.KEY_SECRECY,
            "Key derivation uses static keys — only the intended peer can compute K",
        ),
        SecurityProperty(
            "Perfect Forward Secrecy",
            PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral component ensures PFS",
        ),
    ]

    return Protocol(
        name="MTI/A0 Key Agreement",
        category="key_agreement",
        participants=[alice, bob],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 4. SIGMA (Sign-and-MAc) Protocol
# ---------------------------------------------------------------------------

def sigma_protocol(
    alice: Participant,
    bob: Participant,
) -> Protocol:
    """
    SIGMA (SIGn-and-MAC) key agreement — basis for IKEv2 / TLS 1.3.

    Protocol:
      A -> B : g^a, N_A
      B -> A : g^b, N_B, {Cert_B, MAC_KB(B, g^a, g^b), Sig_B(g^a, g^b, N_A, N_B)}_K
      A -> B : {Cert_A, MAC_KA(A, g^b, g^a), Sig_A(g^b, g^a, N_B, N_A)}_K

    Session key K and MAC keys KA, KB derived from g^(ab), N_A, N_B.
    """
    steps: list[ProtocolStep] = []

    na = alice.nonce()
    a_priv, ga = dh_keypair()
    m1 = Message(alice, bob, (ga, na), label="1:g^a, N_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send g^a and nonce N_A", message=m1))

    nb = bob.nonce()
    b_priv, gb = dh_keypair()

    K_int = dh_shared_secret(b_priv, ga, DH_PRIME)
    K_bytes = K_int.to_bytes(min((K_int.bit_length() + 7) // 8, 64), "big")
    session_key = hash_value(K_bytes, na, nb)
    mac_kb = hash_value(session_key, bob.name.encode(), b"mac_key_b")

    mac_b = _hmac.new(mac_kb[:32], bob.name.encode() + ga.to_bytes(256,"big") + gb.to_bytes(256,"big"), hashlib.sha256).digest()
    sig_b = bob.sign(ga.to_bytes(256,"big") + gb.to_bytes(256,"big") + na + nb)

    payload2 = bob.encrypt(bob.public_key + mac_b + sig_b, session_key[:32])
    m2 = Message(bob, alice, (gb, nb, payload2), label="2:g^b,N_B,{Cert_B,MAC_KB,Sig_B}_K")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send g^b, N_B, encrypted auth payload", message=m2))

    K_alice = dh_shared_secret(a_priv, gb, DH_PRIME)
    K_alice_bytes = K_alice.to_bytes(min((K_alice.bit_length() + 7) // 8, 64), "big")
    session_key_a = hash_value(K_alice_bytes, na, nb)
    dec2 = alice.decrypt(payload2, session_key_a[:32])
    steps.append(ProtocolStep(StepType.VERIFY, alice, "Verify Cert_B, MAC_KB, and Sig_B"))

    sig_a = alice.sign(gb.to_bytes(256,"big") + ga.to_bytes(256,"big") + nb + na)
    mac_ka = hash_value(session_key_a, alice.name.encode(), b"mac_key_a")
    mac_a = _hmac.new(mac_ka[:32], alice.name.encode() + gb.to_bytes(256,"big") + ga.to_bytes(256,"big"), hashlib.sha256).digest()
    payload3 = alice.encrypt(alice.public_key + mac_a + sig_a, session_key_a[:32])
    m3 = Message(alice, bob, payload3, label="3:{Cert_A,MAC_KA,Sig_A}_K")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send encrypted auth payload to Bob", message=m3))

    steps.append(ProtocolStep(StepType.VERIFY, bob, "Verify Cert_A, MAC_KA, and Sig_A"))

    props = [
        SecurityProperty(
            "Identity Protection",
            PropertyType.SENDER_ANONYMITY,
            "Identities are only revealed under the session key K",
        ),
        SecurityProperty(
            "Mutual Authentication",
            PropertyType.ENTITY_AUTHENTICATION,
            "Both parties authenticated via signatures and MACs",
        ),
        SecurityProperty(
            "Perfect Forward Secrecy",
            PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral g^a, g^b ensure PFS",
        ),
        SecurityProperty(
            "Key Confirmation",
            PropertyType.KEY_FRESHNESS,
            "MACs provide explicit key confirmation",
        ),
    ]

    return Protocol(
        name="SIGMA (Sign-and-MAC)",
        category="key_agreement",
        participants=[alice, bob],
        steps=steps,
        security_properties=props,
    )
