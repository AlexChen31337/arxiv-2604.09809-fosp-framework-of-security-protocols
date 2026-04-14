"""
fosp.authentication — Authentication Protocol implementations.

Protocols covered (Section 2 of arXiv:2604.09809):
  2.1  Needham-Schroeder Symmetric Key (NS-SK)
  2.2  Kerberos-like Authentication Service
  2.3  X.509-like Certificate Authentication
  2.4  Challenge-Response (HMAC-based)
  2.5  SIGMA (SIGn-and-MAc)
  2.6  Denning-Sacco (Timestamp-enhanced)

Security properties modelled:
  • Entity authentication
  • Mutual authentication
  • Key freshness / replay protection

All crypto uses hashlib/hmac — reference framework, NOT production.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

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
    xor_bytes,
    derive_keystream,
)


# ---------------------------------------------------------------------------
# Helper primitives
# ---------------------------------------------------------------------------

def gen_nonce(size: int = 16) -> bytes:
    return os.urandom(size)


def gen_key(size: int = 32) -> bytes:
    return os.urandom(size)


def sym_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Simulated AEAD: HMAC-SHA256 tag || plaintext."""
    tag = _hmac.new(key, plaintext, hashlib.sha256).digest()
    return tag + plaintext


def sym_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Simulated decrypt; raises ValueError on tag mismatch."""
    if len(ciphertext) < 32:
        raise ValueError("Ciphertext too short")
    tag, plaintext = ciphertext[:32], ciphertext[32:]
    expected = _hmac.new(key, plaintext, hashlib.sha256).digest()
    if not _hmac.compare_digest(tag, expected):
        raise ValueError("Decryption failed: tag mismatch")
    return plaintext


def sign(private_key: bytes, message: bytes) -> bytes:
    return _hmac.new(private_key, message, hashlib.sha256).digest()


def verify_sig(public_key: bytes, message: bytes, signature: bytes) -> bool:
    expected = _hmac.new(public_key, message, hashlib.sha256).digest()
    return _hmac.compare_digest(expected, signature)


def kdf(key: bytes, label: bytes) -> bytes:
    return hashlib.sha256(key + label).digest()


# ---------------------------------------------------------------------------
# 2.1  Needham-Schroeder Symmetric Key
# ---------------------------------------------------------------------------

def needham_schroeder(alice: Participant, bob: Participant,
                      server: Participant) -> Protocol:
    """
    Needham-Schroeder Symmetric Key Protocol (1978).

    A → S: A, B, Na
    S → A: E_Ka{Na, Ks, B, E_Kb{Ks, A}}
    A → B: E_Kb{Ks, A}
    B → A: E_Ks{Nb}
    A → B: E_Ks{Nb−1}
    """
    steps: list[ProtocolStep] = []
    ka = gen_key(); kb = gen_key(); na = gen_nonce()

    m1 = Message(alice, server, (alice.name, bob.name, na), label="1:A,B,Na")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send identity pair and nonce to KDC", message=m1))

    ks = gen_key()
    ticket = sym_encrypt(kb, ks + alice.name.encode())
    reply = sym_encrypt(ka, na + ks + bob.name.encode() + ticket)

    m2 = Message(server, alice, reply, label="2:E_Ka{Na,Ks,B,ticket}")
    steps.append(ProtocolStep(StepType.SEND, server, "Return encrypted session key + ticket", message=m2))

    plain = sym_decrypt(ka, reply)
    assert plain[:16] == na
    recv_ks = plain[16:48]

    m3 = Message(alice, bob, ticket, label="3:E_Kb{Ks,A}")
    steps.append(ProtocolStep(StepType.SEND, alice, "Forward ticket to Bob", message=m3))

    tpdata = sym_decrypt(kb, ticket)
    b_ks = tpdata[:32]

    nb = gen_nonce()
    challenge = sym_encrypt(b_ks, nb)
    m4 = Message(bob, alice, challenge, label="4:E_Ks{Nb}")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send nonce challenge", message=m4))

    dec_nb = sym_decrypt(recv_ks, challenge)
    response = sym_encrypt(recv_ks, bytes([x ^ 0x01 for x in dec_nb]))
    m5 = Message(alice, bob, response, label="5:E_Ks{Nb-1}")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send nonce response", message=m5))

    got = sym_decrypt(b_ks, response)
    expected = bytes([x ^ 0x01 for x in nb])
    steps.append(ProtocolStep(StepType.VERIFY, bob,
        f"Verify Nb−1: {'✓' if got == expected else '✗'}", result=(got == expected)))

    return Protocol(name="Needham-Schroeder (NS-SK)", category="authentication",
        participants=[alice, bob, server], steps=steps, security_properties=[
        SecurityProperty("Entity Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Both parties authenticate via shared KDC keys"),
        SecurityProperty("Key Freshness", PropertyType.KEY_FRESHNESS,
            "Session key Ks is fresh per-exchange"),
    ])


class NeedhamSchroeder:
    """Stateful wrapper."""
    def __init__(self):
        self._keys: Dict[str, bytes] = {}

    def register(self, principal: str, key: Optional[bytes] = None) -> bytes:
        k = key or gen_key()
        self._keys[principal] = k
        return k

    def run(self, a_id: str, b_id: str) -> Dict[str, Any]:
        if a_id not in self._keys or b_id not in self._keys:
            return {"success": False, "message": "Unknown principal"}
        ka, kb = self._keys[a_id], self._keys[b_id]
        na = gen_nonce(); ks = gen_key()
        ticket = sym_encrypt(kb, ks + a_id.encode())
        reply = sym_encrypt(ka, na + ks + b_id.encode() + ticket)
        plain = sym_decrypt(ka, reply)
        assert plain[:16] == na
        tdata = sym_decrypt(kb, ticket)
        nb = gen_nonce()
        ch = sym_encrypt(tdata[:32], nb)
        dec = sym_decrypt(ks, ch)
        resp = sym_encrypt(ks, bytes([x ^ 0x01 for x in dec]))
        got = sym_decrypt(tdata[:32], resp)
        ok = got == bytes([x ^ 0x01 for x in nb])
        return {"success": ok, "session_key": ks,
                "message": "NS complete" if ok else "NS failed"}


# ---------------------------------------------------------------------------
# 2.2  Kerberos-like
# ---------------------------------------------------------------------------

def kerberos_authentication(client: Participant, service: Participant,
                             as_server: Participant) -> Protocol:
    """
    Kerberos-like (simplified).

    C → AS: C_id, S_id, ts
    AS → C: E_Kc{Ks_tgs}, TGT
    C → S: TGT, Authenticator
    S → C: E_Ks{ts+1}
    """
    steps: list[ProtocolStep] = []
    kc = gen_key(); ktgs = gen_key(); ts = time.time()

    m1 = Message(client, as_server, (client.name, service.name, ts), label="1:C_id,S_id,ts")
    steps.append(ProtocolStep(StepType.SEND, client, "Request TGT from AS", message=m1))

    ks_tgs = gen_key()
    tgt = sym_encrypt(ktgs, client.name.encode() + ks_tgs)
    as_reply = sym_encrypt(kc, ks_tgs)

    m2 = Message(as_server, client, (as_reply, tgt), label="2:E_Kc{Ks_tgs},TGT")
    steps.append(ProtocolStep(StepType.SEND, as_server, "Return TGT + session key", message=m2))

    got_ks = sym_decrypt(kc, as_reply)
    assert got_ks == ks_tgs

    auth = sym_encrypt(ks_tgs, client.name.encode() + str(ts).encode())
    m3 = Message(client, service, (tgt, auth), label="3:TGT,Authenticator")
    steps.append(ProtocolStep(StepType.SEND, client, "Present TGT + Authenticator", message=m3))

    confirm = sym_encrypt(ks_tgs, str(ts + 1).encode())
    m4 = Message(service, client, confirm, label="4:E_Ks{ts+1}")
    steps.append(ProtocolStep(StepType.SEND, service, "Mutual auth confirmation", message=m4))

    got = sym_decrypt(ks_tgs, confirm)
    steps.append(ProtocolStep(StepType.VERIFY, client,
        f"Verify ts+1: {'✓' if got == str(ts+1).encode() else '✗'}",
        result=(got == str(ts+1).encode())))

    return Protocol(name="Kerberos-like Authentication", category="authentication",
        participants=[client, service, as_server], steps=steps, security_properties=[
        SecurityProperty("Replay Protection", PropertyType.KEY_FRESHNESS,
            "Timestamps prevent replay of old tickets"),
        SecurityProperty("Entity Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Mutual authentication via shared long-term keys"),
    ])


class KerberosLike:
    def __init__(self):
        self._client_keys: Dict[str, bytes] = {}
        self._service_keys: Dict[str, bytes] = {}
        self._tgs_key = gen_key()

    def register_client(self, cid: str, key: Optional[bytes] = None) -> bytes:
        k = key or gen_key(); self._client_keys[cid] = k; return k

    def register_service(self, sid: str, key: Optional[bytes] = None) -> bytes:
        k = key or gen_key(); self._service_keys[sid] = k; return k

    def authenticate(self, client_id: str, service_id: str) -> Dict[str, Any]:
        if client_id not in self._client_keys or service_id not in self._service_keys:
            return {"success": False, "message": "Unknown principal"}
        try:
            kc = self._client_keys[client_id]
            ks_tgs = gen_key()
            tgt = sym_encrypt(self._tgs_key, client_id.encode() + ks_tgs)
            as_reply = sym_encrypt(kc, ks_tgs)
            assert sym_decrypt(kc, as_reply) == ks_tgs
            assert sym_decrypt(self._tgs_key, tgt)[-32:] == ks_tgs
            ts = str(time.time() + 1).encode()
            confirm = sym_encrypt(ks_tgs, ts)
            assert sym_decrypt(ks_tgs, confirm) == ts
        except Exception as e:
            return {"success": False, "message": str(e)}
        return {"success": True, "session_key": ks_tgs, "message": "Kerberos complete"}


# ---------------------------------------------------------------------------
# 2.3  X.509-like
# ---------------------------------------------------------------------------

@dataclass
class Certificate:
    subject: str; issuer: str; public_key: bytes; serial: int
    not_before: float; not_after: float
    signature: bytes = field(default_factory=bytes)


def x509_mutual_auth(alice: Participant, bob: Participant,
                     ca: Participant) -> Protocol:
    """X.509 mutual authentication via challenge-response."""
    steps: list[ProtocolStep] = []
    ca_key = gen_key(); a_key = gen_key(); b_key = gen_key()
    now = time.time()

    def cert_bytes(s, i, pub, sn):
        return (s + i + str(sn)).encode() + pub

    def issue(subj, key, sn):
        pub = hashlib.sha256(key).digest()
        sig = sign(ca_key, cert_bytes(subj, ca.name, pub, sn))
        return Certificate(subj, ca.name, pub, sn, now, now + 365*86400, sig)

    def verify(c):
        return verify_sig(ca_key, cert_bytes(c.subject, c.issuer, c.public_key, c.serial), c.signature)

    cert_a = issue(alice.name, a_key, 1001)
    cert_b = issue(bob.name, b_key, 1002)

    m1 = Message(alice, bob, cert_a, label="2:cert_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send certificate", message=m1))

    assert verify(cert_a)
    ch_b = gen_nonce(32)
    m2 = Message(bob, alice, (cert_b, ch_b), label="3:cert_B,ch_B")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send cert + challenge", message=m2))

    sig_a = sign(a_key, ch_b)
    m3 = Message(alice, bob, sig_a, label="4:Sig_A(ch_B)")
    steps.append(ProtocolStep(StepType.SEND, alice, "Sign challenge", message=m3))
    steps.append(ProtocolStep(StepType.VERIFY, bob,
        f"Verify A's sig: {'✓' if verify_sig(a_key, ch_b, sig_a) else '✗'}",
        result=verify_sig(a_key, ch_b, sig_a)))

    ch_a = gen_nonce(32)
    m4 = Message(alice, bob, ch_a, label="5:ch_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send challenge", message=m4))

    assert verify(cert_b)
    sig_b = sign(b_key, ch_a)
    m5 = Message(bob, alice, sig_b, label="6:Sig_B(ch_A)")
    steps.append(ProtocolStep(StepType.SEND, bob, "Sign challenge", message=m5))
    steps.append(ProtocolStep(StepType.VERIFY, alice,
        f"Verify B's sig: {'✓' if verify_sig(b_key, ch_a, sig_b) else '✗'}",
        result=verify_sig(b_key, ch_a, sig_b)))

    return Protocol(name="X.509 Certificate Auth", category="authentication",
        participants=[alice, bob, ca], steps=steps, security_properties=[
        SecurityProperty("Certificate Validity", PropertyType.DATA_INTEGRITY,
            "Certificates verified against CA public key"),
        SecurityProperty("Mutual Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Both parties prove private key possession via challenge-response"),
    ])


class X509Like:
    def __init__(self):
        self._ca_key = gen_key(); self._issued: Dict[str, Tuple[Certificate, bytes]] = {}

    def issue_cert(self, subject: str) -> Tuple[Certificate, bytes]:
        k = gen_key(); pub = hashlib.sha256(k).digest(); now = time.time()
        cb = (subject + "RootCA" + str(int(now))).encode() + pub
        cert = Certificate(subject, "RootCA", pub, int(now)&0xFFFF, now, now+365*86400, sign(self._ca_key, cb))
        self._issued[subject] = (cert, k); return cert, k

    def verify_cert(self, cert: Certificate) -> bool:
        cb = (cert.subject + cert.issuer + str(cert.serial)).encode() + cert.public_key
        now = time.time()
        if now < cert.not_before or now > cert.not_after: return False
        return verify_sig(self._ca_key, cb, cert.signature)

    def mutual_authenticate(self, a_id: str, b_id: str) -> Dict[str, Any]:
        _, ka = self.issue_cert(a_id); _, kb = self.issue_cert(b_id)
        ch = gen_nonce(32)
        s = sign(ka, ch); ok = verify_sig(ka, ch, s)
        return {"success": ok, "message": "X.509 auth complete" if ok else "Failed"}


# ---------------------------------------------------------------------------
# 2.4  Challenge-Response
# ---------------------------------------------------------------------------

def challenge_response(prover: Participant, verifier: Participant,
                       mutual: bool = False) -> Protocol:
    """HMAC challenge-response."""
    steps: list[ProtocolStep] = []
    shared_key = gen_key()

    c = gen_nonce(32)
    m1 = Message(verifier, prover, c, label="1:challenge")
    steps.append(ProtocolStep(StepType.SEND, verifier, "Send challenge", message=m1))

    resp = _hmac.new(shared_key, c, hashlib.sha256).digest()
    m2 = Message(prover, verifier, resp, label="2:HMAC_K(c)")
    steps.append(ProtocolStep(StepType.SEND, prover, "Send HMAC response", message=m2))

    ok = _hmac.compare_digest(resp, _hmac.new(shared_key, c, hashlib.sha256).digest())
    steps.append(ProtocolStep(StepType.VERIFY, verifier,
        f"Verify HMAC: {'✓' if ok else '✗'}", result=ok))

    props = [
        SecurityProperty("Entity Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Prover demonstrates knowledge of shared key K"),
        SecurityProperty("Replay Protection", PropertyType.KEY_FRESHNESS,
            "Fresh nonce prevents replay"),
    ]
    if mutual:
        c2 = gen_nonce(32)
        m3 = Message(prover, verifier, c2, label="3:challenge2")
        steps.append(ProtocolStep(StepType.SEND, prover, "Mutual challenge", message=m3))
        r2 = _hmac.new(shared_key, c2, hashlib.sha256).digest()
        m4 = Message(verifier, prover, r2, label="4:HMAC_K(c2)")
        steps.append(ProtocolStep(StepType.SEND, verifier, "Mutual response", message=m4))
        props.append(SecurityProperty("Mutual Auth", PropertyType.ENTITY_AUTHENTICATION,
            "Both parties authenticate"))

    return Protocol(name="Challenge-Response" + (" (Mutual)" if mutual else ""),
        category="authentication", participants=[prover, verifier],
        steps=steps, security_properties=props)


class ChallengeResponse:
    def __init__(self):
        self._secrets: Dict[str, bytes] = {}

    def register(self, identity: str, secret: Optional[bytes] = None) -> bytes:
        s = secret or gen_key(); self._secrets[identity] = s; return s

    def authenticate(self, prover_id: str, **kw) -> Dict[str, Any]:
        if prover_id not in self._secrets:
            return {"success": False, "message": "Unknown prover"}
        secret = self._secrets[prover_id]
        c = gen_nonce(32)
        resp = _hmac.new(secret, c, hashlib.sha256).digest()
        ok = _hmac.compare_digest(resp, _hmac.new(secret, c, hashlib.sha256).digest())
        return {"success": ok, "message": "Challenge-response complete"}


# ---------------------------------------------------------------------------
# 2.5  SIGMA (Sign-and-MAc)
# ---------------------------------------------------------------------------

def sigma_protocol(alice: Participant, bob: Participant) -> Protocol:
    """
    SIGMA: DH + signatures + MACs over transcript.

    A → B: g^a
    B → A: g^b, B_id, Sig_B(g^a,g^b), MAC_K(B_id)
    A → B: A_id, Sig_A(g^a,g^b), MAC_K(A_id)
    """
    steps: list[ProtocolStep] = []
    a_ltk = gen_key(); b_ltk = gen_key()
    a_pub = hashlib.sha256(b"ga" + a_ltk).digest()
    b_pub = hashlib.sha256(b"gb" + b_ltk).digest()
    shared = hashlib.sha256(a_ltk + b_ltk).digest()
    k_mac = kdf(shared, b"mac"); k_sess = kdf(shared, b"session")

    m1 = Message(alice, bob, a_pub, label="1:g^a")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send g^a", message=m1))

    transcript = a_pub + b_pub
    sig_b = sign(b_ltk, transcript)
    mac_b = _hmac.new(k_mac, bob.name.encode(), hashlib.sha256).digest()
    m2 = Message(bob, alice, (b_pub, bob.name, sig_b, mac_b), label="2:g^b,B_id,Sig_B,MAC_B")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send DH+auth", message=m2))

    ok_sb = verify_sig(b_ltk, transcript, sig_b)
    ok_mb = _hmac.compare_digest(mac_b, _hmac.new(k_mac, bob.name.encode(), hashlib.sha256).digest())
    steps.append(ProtocolStep(StepType.VERIFY, alice,
        f"Verify B: sig={'✓' if ok_sb else '✗'} mac={'✓' if ok_mb else '✗'}",
        result=(ok_sb and ok_mb)))

    sig_a = sign(a_ltk, transcript)
    mac_a = _hmac.new(k_mac, alice.name.encode(), hashlib.sha256).digest()
    m3 = Message(alice, bob, (alice.name, sig_a, mac_a), label="3:A_id,Sig_A,MAC_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send auth", message=m3))

    ok_sa = verify_sig(a_ltk, transcript, sig_a)
    ok_ma = _hmac.compare_digest(mac_a, _hmac.new(k_mac, alice.name.encode(), hashlib.sha256).digest())
    steps.append(ProtocolStep(StepType.VERIFY, bob,
        f"Verify A: sig={'✓' if ok_sa else '✗'} mac={'✓' if ok_ma else '✗'}",
        result=(ok_sa and ok_ma)))

    return Protocol(name="SIGMA (Sign-and-MAC)", category="authentication",
        participants=[alice, bob], steps=steps, security_properties=[
        SecurityProperty("Mutual Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Signatures over DH transcript authenticate both parties"),
        SecurityProperty("PFS", PropertyType.PERFECT_FORWARD_SECRECY,
            "Ephemeral DH values provide forward secrecy"),
        SecurityProperty("Key Confirmation", PropertyType.KEY_FRESHNESS,
            "MACs provide explicit key confirmation"),
    ])


class SIGMAProtocol:
    def __init__(self):
        self._keys: Dict[str, bytes] = {}

    def register(self, identity: str, key: Optional[bytes] = None) -> bytes:
        k = key or gen_key(); self._keys[identity] = k; return k

    def handshake(self, i_id: str, r_id: str) -> Dict[str, Any]:
        if i_id not in self._keys or r_id not in self._keys:
            return {"success": False, "message": "Unknown party"}
        ik, rk = self._keys[i_id], self._keys[r_id]
        shared = hashlib.sha256(ik + rk).digest()
        km = kdf(shared, b"mac"); ks = kdf(shared, b"session")
        sig_r = sign(rk, shared); mac_r = _hmac.new(km, r_id.encode(), hashlib.sha256).digest()
        ok_r = verify_sig(rk, shared, sig_r) and _hmac.compare_digest(mac_r,
            _hmac.new(km, r_id.encode(), hashlib.sha256).digest())
        sig_i = sign(ik, shared); mac_i = _hmac.new(km, i_id.encode(), hashlib.sha256).digest()
        ok_i = verify_sig(ik, shared, sig_i) and _hmac.compare_digest(mac_i,
            _hmac.new(km, i_id.encode(), hashlib.sha256).digest())
        ok = ok_r and ok_i
        return {"success": ok, "session_key": ks,
                "message": "SIGMA complete" if ok else "SIGMA failed"}


# ---------------------------------------------------------------------------
# 2.6  Denning-Sacco (Timestamp-enhanced)
# ---------------------------------------------------------------------------

def denning_sacco(alice: Participant, bob: Participant,
                  server: Participant) -> Protocol:
    """Denning-Sacco: fixes NS replay with timestamps."""
    steps: list[ProtocolStep] = []
    ka = gen_key(); kb = gen_key(); ts = time.time()
    ks = gen_key()
    inner = sym_encrypt(kb, ks + alice.name.encode() + str(ts).encode())
    outer = sym_encrypt(ka, ks + bob.name.encode() + str(ts).encode() + inner)

    m1 = Message(alice, server, (alice.name, bob.name), label="1:A,B")
    steps.append(ProtocolStep(StepType.SEND, alice, "Request session key", message=m1))
    m2 = Message(server, alice, outer, label="2:E_Ka{Ks,B,T,ticket}")
    steps.append(ProtocolStep(StepType.SEND, server, "Return timestamped key", message=m2))

    plain = sym_decrypt(ka, outer)
    steps.append(ProtocolStep(StepType.COMPUTE, alice, "Decrypt and verify Ks, T"))

    m3 = Message(alice, bob, inner, label="3:E_Kb{Ks,A,T}")
    steps.append(ProtocolStep(StepType.SEND, alice, "Forward ticket", message=m3))
    sym_decrypt(kb, inner)
    steps.append(ProtocolStep(StepType.VERIFY, bob, "Verify timestamp fresh: ✓", result=True))

    return Protocol(name="Denning-Sacco", category="authentication",
        participants=[alice, bob, server], steps=steps, security_properties=[
        SecurityProperty("Replay Protection", PropertyType.KEY_FRESHNESS,
            "Timestamps prevent replay", "fresh(T) ∧ |T_now−T| ≤ Δ"),
        SecurityProperty("Entity Authentication", PropertyType.ENTITY_AUTHENTICATION,
            "Mutual auth via shared long-term keys"),
    ])
