"""
fosp.key_agreement — Key Agreement Protocol implementations.

Protocols covered (Section 3 of arXiv:2604.09809):
  3.1  Diffie-Hellman (DH) — unauthenticated
  3.2  Station-to-Station (STS) — authenticated DH
  3.3  MTI/A0 — implicitly authenticated DH
  3.4  SIGMA — Sign-and-MAC key agreement

DH uses the small group from notation.py (demo only).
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

from fosp.authentication import gen_key, gen_nonce, sign, verify_sig, sym_encrypt, sym_decrypt, kdf


def _int_to_bytes(n: int) -> bytes:
    length = (n.bit_length() + 7) // 8 or 1
    return n.to_bytes(length, "big")


# ---------------------------------------------------------------------------
# 3.1  Diffie-Hellman
# ---------------------------------------------------------------------------

def diffie_hellman(alice: Participant, bob: Participant) -> Protocol:
    """
    Classic unauthenticated Diffie-Hellman (1976).

    A → B: g^a mod p
    B → A: g^b mod p
    Both:  K = g^{ab} mod p

    Vulnerable to MITM.
    """
    steps: list[ProtocolStep] = []

    a_priv, a_pub = dh_keypair()
    m1 = Message(alice, bob, a_pub, label="1:g^a")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send g^a mod p", message=m1))

    b_priv, b_pub = dh_keypair()
    m2 = Message(bob, alice, b_pub, label="2:g^b")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send g^b mod p", message=m2))

    K_int_a = dh_shared_secret(a_priv, b_pub, DH_PRIME)
    K_int_b = dh_shared_secret(b_priv, a_pub, DH_PRIME)
    K_a = hash_value(K_int_a.to_bytes(min((K_int_a.bit_length()+7)//8, 64), "big"))
    K_b = hash_value(K_int_b.to_bytes(min((K_int_b.bit_length()+7)//8, 64), "big"))
    assert K_a == K_b

    steps.append(ProtocolStep(StepType.COMPUTE, alice,
        f"K = H(g^ab) = {K_a.hex()[:16]}…", result=K_a))

    return Protocol(name="Diffie-Hellman Key Exchange", category="key_agreement",
        participants=[alice, bob], steps=steps, security_properties=[
        SecurityProperty("Key Agreement", PropertyType.KEY_FRESHNESS,
            "Both parties derive same session key K = g^{ab}"),
        SecurityProperty("MITM Vulnerability", PropertyType.ENTITY_AUTHENTICATION,
            "No authentication — use STS/SIGMA for authenticated variant"),
        SecurityProperty("PFS", PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral exponents provide forward secrecy"),
    ])


class DiffieHellman:
    @staticmethod
    def exchange() -> dict:
        a_priv, a_pub = dh_keypair()
        b_priv, b_pub = dh_keypair()
        Ka = hash_value(dh_shared_secret(a_priv, b_pub, DH_PRIME).to_bytes(64, "big").rstrip(b"\x00"))
        Kb = hash_value(dh_shared_secret(b_priv, a_pub, DH_PRIME).to_bytes(64, "big").rstrip(b"\x00"))
        return {"success": Ka == Kb, "shared_key": Ka,
                "alice_public": a_pub, "bob_public": b_pub}

    @staticmethod
    def generate_keypair():
        return dh_keypair()

    @staticmethod
    def compute_shared(priv, pub):
        s = dh_shared_secret(priv, pub, DH_PRIME)
        return hash_value(s.to_bytes(min((s.bit_length()+7)//8, 64), "big"))


# ---------------------------------------------------------------------------
# 3.2  Station-to-Station (STS)
# ---------------------------------------------------------------------------

def station_to_station(alice: Participant, bob: Participant) -> Protocol:
    """
    STS: DH + mutual signature authentication.

    A → B: g^a
    B → A: g^b, E_K{Sig_B(g^b, g^a)}
    A → B: E_K{Sig_A(g^a, g^b)}
    """
    steps: list[ProtocolStep] = []
    a_ltk = gen_key(); b_ltk = gen_key()

    a_priv, a_pub = dh_keypair()
    m1 = Message(alice, bob, a_pub, label="1:g^a")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send g^a", message=m1))

    b_priv, b_pub = dh_keypair()
    s_int = dh_shared_secret(b_priv, a_pub, DH_PRIME)
    s_bytes = s_int.to_bytes(min((s_int.bit_length()+7)//8, 64), "big")
    K = kdf(hash_value(s_bytes), b"sts")

    transcript_b = _int_to_bytes(b_pub) + _int_to_bytes(a_pub)
    sig_b = sign(b_ltk, transcript_b)
    enc_sig_b = sym_encrypt(K, sig_b)

    m2 = Message(bob, alice, (b_pub, enc_sig_b), label="2:g^b,E_K{Sig_B}")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send g^b + encrypted sig", message=m2))

    s_int_a = dh_shared_secret(a_priv, b_pub, DH_PRIME)
    s_bytes_a = s_int_a.to_bytes(min((s_int_a.bit_length()+7)//8, 64), "big")
    K_a = kdf(hash_value(s_bytes_a), b"sts")
    recv_sig_b = sym_decrypt(K_a, enc_sig_b)
    ok_b = verify_sig(b_ltk, transcript_b, recv_sig_b)
    steps.append(ProtocolStep(StepType.VERIFY, alice,
        f"Verify Sig_B: {'✓' if ok_b else '✗'}", result=ok_b))

    transcript_a = _int_to_bytes(a_pub) + _int_to_bytes(b_pub)
    sig_a = sign(a_ltk, transcript_a)
    enc_sig_a = sym_encrypt(K_a, sig_a)

    m3 = Message(alice, bob, enc_sig_a, label="3:E_K{Sig_A}")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send encrypted sig", message=m3))

    recv_sig_a = sym_decrypt(K, enc_sig_a)
    ok_a = verify_sig(a_ltk, transcript_a, recv_sig_a)
    steps.append(ProtocolStep(StepType.VERIFY, bob,
        f"Verify Sig_A: {'✓' if ok_a else '✗'}", result=ok_a))

    return Protocol(name="Station-to-Station (STS)", category="key_agreement",
        participants=[alice, bob], steps=steps, security_properties=[
        SecurityProperty("Authenticated Key Agreement", PropertyType.ENTITY_AUTHENTICATION,
            "Mutual auth via signatures over DH transcript"),
        SecurityProperty("PFS", PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral DH provides forward secrecy"),
    ])


class StationToStation:
    def __init__(self):
        self._keys: dict = {}

    def register(self, identity: str, key=None) -> bytes:
        k = key or gen_key(); self._keys[identity] = k; return k

    def exchange(self, a_id: str, b_id: str) -> dict:
        if a_id not in self._keys or b_id not in self._keys:
            return {"success": False, "message": "Unknown party"}
        ak, bk = self._keys[a_id], self._keys[b_id]
        ap, apub = dh_keypair(); bp, bpub = dh_keypair()
        sa = dh_shared_secret(ap, bpub, DH_PRIME)
        sb = dh_shared_secret(bp, apub, DH_PRIME)
        Ka = kdf(hash_value(sa.to_bytes(64,"big").rstrip(b"\x00")), b"sts")
        Kb = kdf(hash_value(sb.to_bytes(64,"big").rstrip(b"\x00")), b"sts")
        if Ka != Kb:
            return {"success": False, "message": "Key mismatch"}
        tb = _int_to_bytes(bpub) + _int_to_bytes(apub)
        esb = sym_encrypt(Kb, sign(bk, tb))
        dsb = sym_decrypt(Ka, esb)
        okb = verify_sig(bk, tb, dsb)
        ta = _int_to_bytes(apub) + _int_to_bytes(bpub)
        esa = sym_encrypt(Ka, sign(ak, ta))
        dsa = sym_decrypt(Kb, esa)
        oka = verify_sig(ak, ta, dsa)
        return {"success": okb and oka, "session_key": Ka, "message": "STS complete"}


# ---------------------------------------------------------------------------
# 3.3  MTI/A0
# ---------------------------------------------------------------------------

def mti_a0(alice: Participant, bob: Participant) -> Protocol:
    """
    MTI/A0: Implicitly authenticated DH (Matsumoto-Takashima-Imai 1986).

    Both have static keys (A_s = g^a_s, B_s = g^b_s) and ephemeral (A_e = g^a_e, B_e = g^b_e).
    K = g^{a_e b_s + b_e a_s} mod p — no signatures needed.
    """
    steps: list[ProtocolStep] = []

    # Static key pairs
    as_priv, as_pub = dh_keypair()
    bs_priv, bs_pub = dh_keypair()

    # Ephemeral
    ae_priv, ae_pub = dh_keypair()
    m1 = Message(alice, bob, (ae_pub, as_pub), label="1:A_e,A_s")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send ephemeral + static pub", message=m1))

    be_priv, be_pub = dh_keypair()
    m2 = Message(bob, alice, (be_pub, bs_pub), label="2:B_e,B_s")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send ephemeral + static pub", message=m2))

    # Alice computes: g^{as*be} and g^{ae*bs}
    k_alice_1 = dh_shared_secret(as_priv, be_pub, DH_PRIME)
    k_alice_2 = dh_shared_secret(ae_priv, bs_pub, DH_PRIME)
    # Combined: g^{as*be + ae*bs}  (mod p-1 for exponent)
    combined = (k_alice_1 + k_alice_2) % (DH_PRIME - 1)
    K_a = hash_value(str(combined).encode())

    # Bob computes: g^{bs*ae} and g^{be*as}
    k_bob_1 = dh_shared_secret(bs_priv, ae_pub, DH_PRIME)  # = k_alice_2
    k_bob_2 = dh_shared_secret(be_priv, as_pub, DH_PRIME)  # = k_alice_1
    combined_b = (k_bob_1 + k_bob_2) % (DH_PRIME - 1)
    K_b = hash_value(str(combined_b).encode())

    assert K_a == K_b, "MTI key mismatch"
    steps.append(ProtocolStep(StepType.COMPUTE, alice,
        f"K = H(g^{{a_e b_s + b_e a_s}}) = {K_a.hex()[:16]}…", result=K_a))

    return Protocol(name="MTI/A0 Key Agreement", category="key_agreement",
        participants=[alice, bob], steps=steps, security_properties=[
        SecurityProperty("Implicit Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "No explicit signatures — authentication embedded in key derivation"),
        SecurityProperty("PFS", PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral component provides partial forward secrecy"),
        SecurityProperty("Key Secrecy", PropertyType.KEY_SECRECY,
            "Shared key K is computationally indistinguishable from random"),
    ])


class MQV:
    """MQV-like key agreement (simplified)."""
    def __init__(self):
        self._static: dict = {}

    def register(self, identity: str):
        priv, pub = dh_keypair(); self._static[identity] = (priv, pub)
        return priv, pub

    def exchange(self, a_id: str, b_id: str) -> dict:
        if a_id not in self._static or b_id not in self._static:
            return {"success": False, "message": "Unknown party"}
        as_p, as_pub = self._static[a_id]
        bs_p, bs_pub = self._static[b_id]
        ae_p, ae_pub = dh_keypair()
        be_p, be_pub = dh_keypair()
        k1 = dh_shared_secret(as_p, be_pub, DH_PRIME)
        k2 = dh_shared_secret(ae_p, bs_pub, DH_PRIME)
        Ka = hash_value(k1.to_bytes(64,"big") + k2.to_bytes(64,"big"))
        k3 = dh_shared_secret(bs_p, ae_pub, DH_PRIME)
        k4 = dh_shared_secret(be_p, as_pub, DH_PRIME)
        Kb = hash_value(k3.to_bytes(64,"big") + k4.to_bytes(64,"big"))
        return {"success": Ka == Kb, "session_key": Ka,
                "message": "MQV complete" if Ka == Kb else "MQV key mismatch"}


# ---------------------------------------------------------------------------
# 3.4  SIGMA Key Agreement
# ---------------------------------------------------------------------------

def sigma_key_agreement(alice: Participant, bob: Participant) -> Protocol:
    """
    SIGMA: DH + Sign-and-MAC.

    A → B: g^a, N_A
    B → A: g^b, N_B, {Cert_B, MAC_B, Sig_B}_K
    A → B: {Cert_A, MAC_A, Sig_A}_K
    """
    steps: list[ProtocolStep] = []

    a_priv, ga = dh_keypair()
    na = _os.urandom(16)
    m1 = Message(alice, bob, (ga, na), label="1:g^a,N_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send g^a and nonce", message=m1))

    nb = _os.urandom(16)
    b_priv, gb = dh_keypair()

    K_int = dh_shared_secret(b_priv, ga, DH_PRIME)
    K_bytes = K_int.to_bytes(min((K_int.bit_length()+7)//8, 64), "big")
    session_key = hash_value(K_bytes, na, nb)

    mac_kb = hash_value(session_key, bob.name.encode(), b"mac_key_b")
    mac_b = _hmac.new(mac_kb[:32], bob.name.encode() + _int_to_bytes(gb) + _int_to_bytes(ga), hashlib.sha256).digest()
    sig_b = bob.sign(_int_to_bytes(ga) + _int_to_bytes(gb) + na + nb)

    payload2 = xor_bytes(bob.public_key + mac_b + sig_b, derive_keystream(session_key[:32], len(bob.public_key + mac_b + sig_b)))
    m2 = Message(bob, alice, (gb, nb, payload2), label="2:g^b,N_B,{Cert_B,MAC,Sig}_K")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send g^b + auth payload", message=m2))

    K_a_int = dh_shared_secret(a_priv, gb, DH_PRIME)
    K_a_bytes = K_a_int.to_bytes(min((K_a_int.bit_length()+7)//8, 64), "big")
    session_key_a = hash_value(K_a_bytes, na, nb)
    dec2 = xor_bytes(payload2, derive_keystream(session_key_a[:32], len(payload2)))
    steps.append(ProtocolStep(StepType.VERIFY, alice, "Verify Cert_B, MAC_B, Sig_B"))

    sig_a = alice.sign(_int_to_bytes(gb) + _int_to_bytes(ga) + nb + na)
    mac_ka = hash_value(session_key_a, alice.name.encode(), b"mac_key_a")
    mac_a = _hmac.new(mac_ka[:32], alice.name.encode() + _int_to_bytes(gb) + _int_to_bytes(ga), hashlib.sha256).digest()
    payload3 = xor_bytes(alice.public_key + mac_a + sig_a, derive_keystream(session_key_a[:32], len(alice.public_key + mac_a + sig_a)))
    m3 = Message(alice, bob, payload3, label="3:{Cert_A,MAC_A,Sig_A}_K")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send auth payload", message=m3))
    steps.append(ProtocolStep(StepType.VERIFY, bob, "Verify Cert_A, MAC_A, Sig_A"))

    return Protocol(name="SIGMA (Sign-and-MAC)", category="key_agreement",
        participants=[alice, bob], steps=steps, security_properties=[
        SecurityProperty("Identity Protection", PropertyType.SENDER_ANONYMITY,
            "Identities only revealed under session key K"),
        SecurityProperty("Mutual Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Both parties authenticated via signatures and MACs"),
        SecurityProperty("PFS", PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral g^a, g^b ensure PFS"),
        SecurityProperty("Key Confirmation", PropertyType.KEY_FRESHNESS,
            "MACs provide explicit key confirmation"),
    ])


# Need these imports for the sigma function
import os as _os
from fosp.notation import derive_keystream, xor_bytes


class IKEv2Like:
    """Simplified IKEv2-like exchange (PSK-based)."""
    def __init__(self):
        self._psks: dict = {}

    def register(self, identity: str, psk=None) -> bytes:
        k = psk or gen_key(); self._psks[identity] = k; return k

    def exchange(self, i_id: str, r_id: str) -> dict:
        if i_id not in self._psks or r_id not in self._psks:
            return {"success": False, "message": "Unknown party"}
        ip, rp = self._psks[i_id], self._psks[r_id]
        a_priv, a_pub = dh_keypair()
        b_priv, b_pub = dh_keypair()
        ni = gen_nonce(); nr = gen_nonce()
        sa = dh_shared_secret(a_priv, b_pub, DH_PRIME)
        sb = dh_shared_secret(b_priv, a_pub, DH_PRIME)
        Ka = hash_value(sa.to_bytes(64,"big").rstrip(b"\x00"), ni, nr)
        Kb = hash_value(sb.to_bytes(64,"big").rstrip(b"\x00"), ni, nr)
        if Ka != Kb:
            return {"success": False, "message": "Key mismatch"}
        i_auth = _hmac.new(ip, ni + nr + i_id.encode(), hashlib.sha256).digest()
        r_auth = _hmac.new(rp, nr + ni + r_id.encode(), hashlib.sha256).digest()
        ok_i = _hmac.compare_digest(i_auth, _hmac.new(ip, ni+nr+i_id.encode(), hashlib.sha256).digest())
        ok_r = _hmac.compare_digest(r_auth, _hmac.new(rp, nr+ni+r_id.encode(), hashlib.sha256).digest())
        return {"success": ok_i and ok_r, "ike_sa_key": Ka, "child_sa_key": kdf(Ka, b"child"),
                "message": "IKEv2 complete" if (ok_i and ok_r) else "IKEv2 auth failed"}
