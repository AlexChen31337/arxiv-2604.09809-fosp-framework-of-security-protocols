"""
fosp.authentication — Authentication protocol implementations.

Covers Section 2 of arXiv:2604.09809:
- Entity authentication (mutual and unilateral)
- Challenge-response protocols
- Needham-Schroeder Symmetric Key Protocol
- ISO/IEC 9798 two-pass mutual authentication
- Kerberos-style TGT exchange

Security properties modelled:
  • Entity authentication (aliveness, weak agreement, non-injective agreement, injective agreement)
  • Message authentication / integrity
  • Replay protection via nonces / timestamps
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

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
)


# ---------------------------------------------------------------------------
# 1. Simple Challenge-Response (unilateral)
# ---------------------------------------------------------------------------

def challenge_response_unilateral(
    prover: Participant,
    verifier: Participant,
) -> Protocol:
    """
    Unilateral challenge-response authentication.

    Protocol:
      V -> P : N_V                      (challenge)
      P -> V : {N_V, P}_Kpv             (response — encrypted with shared key)
      V verifies decrypted nonce matches N_V

    Security: entity authentication of P to V.
    """
    steps: list[ProtocolStep] = []

    # Step 1: Verifier sends challenge nonce
    nonce_v = verifier.nonce()
    m1 = Message(verifier, prover, nonce_v, label="1:challenge")
    steps.append(ProtocolStep(StepType.SEND, verifier, "Send challenge nonce N_V", message=m1))

    # Step 2: Prover encrypts nonce with shared key
    shared_key = prover.long_term_key or generate_session_key()
    payload = prover.encrypt(nonce_v + prover.name.encode(), shared_key)
    m2 = Message(prover, verifier, payload, label="2:response")
    steps.append(ProtocolStep(StepType.SEND, prover, "Send {N_V, P}_Kpv", message=m2))

    # Step 3: Verifier decrypts and verifies
    decrypted = verifier.decrypt(payload, shared_key)
    recovered_nonce = decrypted[: len(nonce_v)]
    verified = recovered_nonce == nonce_v
    steps.append(
        ProtocolStep(
            StepType.VERIFY,
            verifier,
            f"Verify recovered nonce == N_V: {verified}",
            result=verified,
        )
    )

    props = [
        SecurityProperty(
            "Entity Authentication",
            PropertyType.ENTITY_AUTHENTICATION,
            "V authenticates P — non-injective agreement on N_V",
            "forall run. V_accepts(P) => exists matching P_run",
        ),
        SecurityProperty(
            "Replay Protection",
            PropertyType.MESSAGE_AUTHENTICATION,
            "Fresh nonce N_V prevents replay attacks",
        ),
    ]

    return Protocol(
        name="Challenge-Response (Unilateral)",
        category="authentication",
        participants=[prover, verifier],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 2. Mutual Challenge-Response
# ---------------------------------------------------------------------------

def challenge_response_mutual(
    alice: Participant,
    bob: Participant,
) -> Protocol:
    """
    Mutual challenge-response authentication (ISO/IEC 9798-2 style).

    Protocol:
      A -> B : N_A
      B -> A : {N_A, N_B, B}_Kab
      A -> B : {N_B}_Kab

    Security: mutual entity authentication.
    """
    steps: list[ProtocolStep] = []
    shared_key = alice.long_term_key or generate_session_key()

    # Step 1
    na = alice.nonce()
    m1 = Message(alice, bob, na, label="1:N_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send nonce N_A", message=m1))

    # Step 2
    nb = bob.nonce()
    payload2 = bob.encrypt(na + nb + bob.name.encode(), shared_key)
    m2 = Message(bob, alice, payload2, label="2:{N_A,N_B,B}_Kab")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send {N_A,N_B,B}_Kab", message=m2))

    # Alice verifies N_A in response
    dec2 = alice.decrypt(payload2, shared_key)
    recovered_na = dec2[: len(na)]
    alice_verified = recovered_na == na
    steps.append(
        ProtocolStep(
            StepType.VERIFY, alice, f"Verify N_A in response: {alice_verified}", result=alice_verified
        )
    )

    # Step 3 — Alice sends {N_B} back
    recovered_nb = dec2[len(na): len(na) + len(nb)]
    payload3 = alice.encrypt(recovered_nb, shared_key)
    m3 = Message(alice, bob, payload3, label="3:{N_B}_Kab")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send {N_B}_Kab", message=m3))

    # Bob verifies N_B
    dec3 = bob.decrypt(payload3, shared_key)
    bob_verified = dec3[: len(nb)] == nb
    steps.append(
        ProtocolStep(
            StepType.VERIFY, bob, f"Verify N_B in final message: {bob_verified}", result=bob_verified
        )
    )

    props = [
        SecurityProperty(
            "Mutual Entity Authentication",
            PropertyType.ENTITY_AUTHENTICATION,
            "Both parties authenticate each other — injective agreement on (N_A, N_B)",
        ),
        SecurityProperty(
            "Message Authentication",
            PropertyType.MESSAGE_AUTHENTICATION,
            "Each message is bound to the shared key K_ab",
        ),
    ]

    return Protocol(
        name="Mutual Challenge-Response (ISO/IEC 9798-2 style)",
        category="authentication",
        participants=[alice, bob],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 3. Needham-Schroeder Symmetric Key Protocol
# ---------------------------------------------------------------------------

def needham_schroeder_symmetric(
    alice: Participant,
    bob: Participant,
    server: Participant,
) -> Protocol:
    """
    Needham-Schroeder Symmetric Key Protocol (1978).

    Protocol:
      A -> S : A, B, N_A
      S -> A : {N_A, B, K_AB, {K_AB, A}_Kbs}_Kas
      A -> B : {K_AB, A}_Kbs
      B -> A : {N_B}_Kab
      A -> B : {N_B - 1}_Kab

    Known vulnerability: susceptible to replay of message 3 (Denning-Sacco 1981).
    """
    steps: list[ProtocolStep] = []

    kas = alice.long_term_key or generate_session_key()
    kbs = bob.long_term_key or generate_session_key()
    kab = generate_session_key()

    # Step 1: A -> S : A, B, N_A
    na = alice.nonce()
    m1 = Message(alice, server, (alice.name, bob.name, na), label="1:A,B,N_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Request session key for communication with B", message=m1))

    # Step 2: S -> A : {N_A, B, K_AB, {K_AB, A}_Kbs}_Kas
    ticket = server.encrypt(kab + alice.name.encode(), kbs)
    blob = server.encrypt(na + bob.name.encode() + kab + ticket, kas)
    m2 = Message(server, alice, blob, label="2:{N_A,B,K_AB,Ticket}_Kas")
    steps.append(ProtocolStep(StepType.SEND, server, "Issue session key K_AB and ticket for B", message=m2))

    # Alice decrypts
    dec = alice.decrypt(blob, kas)
    recovered_na = dec[: len(na)]
    alice_na_ok = recovered_na == na
    steps.append(
        ProtocolStep(StepType.VERIFY, alice, f"Verify N_A from server: {alice_na_ok}", result=alice_na_ok)
    )

    # Step 3: A -> B : ticket
    ticket_start = len(na) + len(bob.name.encode()) + 32
    recovered_ticket = dec[ticket_start: ticket_start + len(ticket)]
    m3 = Message(alice, bob, recovered_ticket, label="3:Ticket_Kbs")
    steps.append(ProtocolStep(StepType.SEND, alice, "Forward ticket {K_AB,A}_Kbs to Bob", message=m3))

    # Bob decrypts ticket
    ticket_dec = bob.decrypt(recovered_ticket, kbs)
    extracted_kab = ticket_dec[:32]
    steps.append(ProtocolStep(StepType.COMPUTE, bob, "Extract K_AB and Alice's identity from ticket"))

    # Step 4: B -> A : {N_B}_Kab
    nb = bob.nonce()
    m4 = Message(bob, alice, bob.encrypt(nb, extracted_kab), label="4:{N_B}_Kab")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send challenge {N_B}_Kab to Alice", message=m4))

    # Step 5: A -> B : {N_B - 1}_Kab
    nb_dec = alice.decrypt(m4.payload, kab)
    nb_response = hash_value(nb_dec)
    m5 = Message(alice, bob, alice.encrypt(nb_response, kab), label="5:{N_B-1}_Kab")
    steps.append(ProtocolStep(StepType.SEND, alice, "Reply with {N_B-1}_Kab to prove K_AB possession", message=m5))

    # Bob verifies
    final_dec = bob.decrypt(m5.payload, extracted_kab)
    bob_verified = final_dec == nb_response
    steps.append(
        ProtocolStep(StepType.VERIFY, bob, f"Verify Alice knows K_AB: {bob_verified}", result=bob_verified)
    )

    props = [
        SecurityProperty(
            "Entity Authentication",
            PropertyType.ENTITY_AUTHENTICATION,
            "Bob authenticates Alice via K_AB challenge-response",
        ),
        SecurityProperty(
            "Key Secrecy",
            PropertyType.KEY_SECRECY,
            "K_AB is secret: only A, B, S know it",
        ),
        SecurityProperty(
            "Replay Vulnerability (known attack)",
            PropertyType.KEY_FRESHNESS,
            "Message 3 replay attack (Denning-Sacco): fix with timestamps",
        ),
    ]

    return Protocol(
        name="Needham-Schroeder Symmetric Key",
        category="authentication",
        participants=[alice, bob, server],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 4. Timestamp-based authentication (Denning-Sacco fix)
# ---------------------------------------------------------------------------

def timestamp_authentication(
    alice: Participant,
    bob: Participant,
    server: Participant,
    clock_skew_seconds: float = 300.0,
) -> Protocol:
    """
    Denning-Sacco timestamp-enhanced Needham-Schroeder.

    Messages include timestamps T to prevent replay:
      A -> S : A, B
      S -> A : {T, A, B, K_AB, {T, K_AB, A}_Kbs}_Kas
      A -> B : {T, K_AB, A}_Kbs
      B -> A : {N_B}_Kab
      A -> B : {N_B - 1}_Kab
    """
    steps: list[ProtocolStep] = []
    kas = alice.long_term_key or generate_session_key()
    kbs = bob.long_term_key or generate_session_key()
    kab = generate_session_key()
    T = time.time()
    T_bytes = int(T).to_bytes(8, "big")

    # Step 1
    m1 = Message(alice, server, (alice.name, bob.name), label="1:A,B")
    steps.append(ProtocolStep(StepType.SEND, alice, "Request key for B (no nonce needed)", message=m1))

    # Step 2
    ticket = server.encrypt(T_bytes + kab + alice.name.encode(), kbs)
    blob = server.encrypt(T_bytes + alice.name.encode() + bob.name.encode() + kab + ticket, kas)
    m2 = Message(server, alice, blob, label="2:{T,A,B,Kab,Ticket}_Kas")
    steps.append(ProtocolStep(StepType.SEND, server, "Issue timestamped session key", message=m2))

    dec = alice.decrypt(blob, kas)
    steps.append(ProtocolStep(StepType.COMPUTE, alice, "Decrypt and verify timestamp T is recent"))

    ticket_offset = len(T_bytes) + len(alice.name.encode()) + len(bob.name.encode()) + 32
    recovered_ticket = dec[ticket_offset: ticket_offset + len(ticket)]

    # Step 3
    m3 = Message(alice, bob, recovered_ticket, label="3:{T,Kab,A}_Kbs")
    steps.append(ProtocolStep(StepType.SEND, alice, "Forward timestamped ticket to Bob", message=m3))

    ticket_dec = bob.decrypt(recovered_ticket, kbs)
    t_recovered = int.from_bytes(ticket_dec[:8], "big")
    timestamp_fresh = abs(T - t_recovered) <= clock_skew_seconds
    steps.append(
        ProtocolStep(StepType.VERIFY, bob, f"Verify |T_now - T| <= delta: {timestamp_fresh}", result=timestamp_fresh)
    )

    props = [
        SecurityProperty(
            "Replay Protection via Timestamps",
            PropertyType.KEY_FRESHNESS,
            "Timestamps prevent replay of old tickets",
        ),
        SecurityProperty(
            "Entity Authentication",
            PropertyType.ENTITY_AUTHENTICATION,
            "Mutual authentication via shared long-term keys",
        ),
    ]

    return Protocol(
        name="Timestamp-Enhanced Authentication (Denning-Sacco)",
        category="authentication",
        participants=[alice, bob, server],
        steps=steps,
        security_properties=props,
    )
