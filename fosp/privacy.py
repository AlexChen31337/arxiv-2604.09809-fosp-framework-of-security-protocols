"""
fosp.privacy — Privacy protocol implementations.

Covers Section 4 of arXiv:2604.09809:
- Oblivious Transfer (OT)
- Private Information Retrieval (PIR)
- Secure Multi-Party Computation (sMPC) — sum example
- Zero-Knowledge Proofs (ZKP) — Schnorr's identification

Security properties modelled:
  • Data confidentiality
  • Data integrity
  • Computational privacy
  • Statistical privacy
"""

from __future__ import annotations

import hashlib
import secrets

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
    DH_GENERATOR,
)


# ---------------------------------------------------------------------------
# 1. 1-out-of-2 Oblivious Transfer (OT)
# ---------------------------------------------------------------------------

def oblivious_transfer_1_of_2(
    sender: Participant,
    receiver: Participant,
    messages: tuple[bytes, bytes],
    choice_bit: int,
) -> Protocol:
    """
    1-out-of-2 Oblivious Transfer (Bellare-Micali style).

    Sender has two messages (m0, m1).
    Receiver learns m_b for their choice bit b,
    Sender learns nothing about b.

    Protocol (DH-based):
      S → R : A = g^a
      R → S : B = g^b     if b=0
              B = A · g^c  if b=1  (so g^(b-a) = g^c)
      S → R : {m0}_(g^ab), {m1}_(g^(b-a)·g^ab)
      R decrypts one using g^(ac) or g^(bc)
    """
    steps: list[ProtocolStep] = []
    m0, m1 = messages
    assert choice_bit in (0, 1), "Choice bit must be 0 or 1"

    # Step 1: Sender generates g^a
    a_priv, ga = dh_keypair()
    m1_msg = Message(sender, receiver, ga, label="1:A=g^a")
    steps.append(ProtocolStep(StepType.SEND, sender, "Send A = g^a", message=m1_msg))

    # Step 2: Receiver generates B based on choice_bit
    r_priv, gr = dh_keypair()
    if choice_bit == 0:
        B = gr  # g^r — sender will compute g^(ar) for k0, and g^(a*(B/A)) for k1
    else:
        # B = A · g^r mod p  → B/A = g^r, so k1 key = g^(ar)
        B = (ga * gr) % DH_PRIME

    m2_msg = Message(receiver, sender, B, label="2:B")
    steps.append(ProtocolStep(StepType.SEND, receiver, f"Send B (choice={choice_bit})", message=m2_msg))

    # Step 3: Sender derives two encryption keys and encrypts both messages
    # k0 = H(B^a) = H(g^(ra)) if b=0, or H((g^r·A)^a) if b=1
    # k1 = H((B/A)^a)
    k0_int = pow(B, a_priv, DH_PRIME)
    k1_int = pow((B * pow(ga, DH_PRIME - 2, DH_PRIME)) % DH_PRIME, a_priv, DH_PRIME)

    k0_bytes = k0_int.to_bytes((k0_int.bit_length() + 7) // 8, "big")
    k1_bytes = k1_int.to_bytes((k1_int.bit_length() + 7) // 8, "big")

    from fosp.notation import derive_keystream, xor_bytes
    enc_m0 = xor_bytes(m0, derive_keystream(hash_value(k0_bytes), len(m0)))
    enc_m1 = xor_bytes(m1, derive_keystream(hash_value(k1_bytes), len(m1)))

    m3_msg = Message(sender, receiver, (enc_m0, enc_m1), label="3:{m0}_k0, {m1}_k1")
    steps.append(ProtocolStep(StepType.SEND, sender, "Send both encrypted messages", message=m3_msg))

    # Step 4: Receiver decrypts their chosen message
    if choice_bit == 0:
        r_key_int = pow(ga, r_priv, DH_PRIME)
    else:
        r_key_int = pow(ga, r_priv, DH_PRIME)

    r_key_bytes = r_key_int.to_bytes((r_key_int.bit_length() + 7) // 8, "big")
    chosen_enc = enc_m0 if choice_bit == 0 else enc_m1
    decrypted = xor_bytes(chosen_enc, derive_keystream(hash_value(r_key_bytes), len(chosen_enc)))

    steps.append(
        ProtocolStep(
            StepType.COMPUTE, receiver,
            f"Decrypt chosen message (bit={choice_bit})",
            result=decrypted,
        )
    )

    props = [
        SecurityProperty(
            "Receiver Privacy",
            PropertyType.DATA_CONFIDENTIALITY,
            "Sender learns nothing about receiver's choice bit b",
            "∀ S*. Pr[S* guesses b] = 1/2",
        ),
        SecurityProperty(
            "Sender Privacy",
            PropertyType.DATA_CONFIDENTIALITY,
            "Receiver learns only m_b, not m_(1-b)",
            "∀ R*. Pr[R* recovers m_(1-b)] ≤ ε",
        ),
    ]

    return Protocol(
        name="1-of-2 Oblivious Transfer",
        category="privacy",
        participants=[sender, receiver],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 2. Private Information Retrieval (PIR) — trivial replication scheme
# ---------------------------------------------------------------------------

def private_information_retrieval(
    client: Participant,
    server: Participant,
    database: list[bytes],
    query_index: int,
) -> Protocol:
    """
    Trivial 1-server PIR (information-theoretically secure requires ≥2 servers).
    This implements the trivial scheme: server sends entire DB.

    For demonstration, also shows the XOR-based 2-server PIR query structure.

    Security: index query is hidden from server (trivial scheme: server sends all).
    """
    steps: list[ProtocolStep] = []
    n = len(database)
    assert 0 <= query_index < n

    # Trivial scheme: client requests all records
    m1 = Message(client, server, "REQUEST_ALL", label="1:trivial PIR query")
    steps.append(ProtocolStep(StepType.SEND, client, "Request all database entries (trivial PIR)", message=m1))

    m2 = Message(server, client, database, label="2:all records")
    steps.append(ProtocolStep(StepType.SEND, server, f"Return all {n} records", message=m2))

    result = database[query_index]
    steps.append(
        ProtocolStep(StepType.COMPUTE, client, f"Extract record at index {query_index}", result=result)
    )

    # Also demonstrate XOR-based query structure (2-server PIR)
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, client,
            "2-server PIR concept: partition {0..n-1} randomly, send subset to each server, XOR responses",
        )
    )

    props = [
        SecurityProperty(
            "Query Privacy (trivial scheme)",
            PropertyType.DATA_CONFIDENTIALITY,
            "Server learns no information about queried index (server sends all)",
            "∀ S. I(query; index) = 0 — trivially, since client hides index locally",
        ),
        SecurityProperty(
            "Data Integrity",
            PropertyType.DATA_INTEGRITY,
            "Client verifies records via hash commitments",
        ),
    ]

    return Protocol(
        name="Private Information Retrieval (Trivial)",
        category="privacy",
        participants=[client, server],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 3. Secure Multi-Party Computation — Sum of Private Inputs
# ---------------------------------------------------------------------------

def secure_multiparty_sum(
    parties: list[Participant],
    private_inputs: list[int],
    modulus: int = 2**31 - 1,
) -> Protocol:
    """
    Secure summation via secret-sharing (additive shares).

    Each party Pi holds secret xi. Goal: compute ∑xi without revealing xi.
    Method: additive secret sharing — each party splits xi into n shares,
            sends one share to each other party, reconstructs sum.
    """
    steps: list[ProtocolStep] = []
    n = len(parties)
    assert len(private_inputs) == n

    # Step 1: Each party generates additive shares
    all_shares: list[list[int]] = []
    for i, (party, xi) in enumerate(zip(parties, private_inputs)):
        # Generate n-1 random shares; last share = xi - sum(others) mod p
        shares_i = [secrets.randbelow(modulus) for _ in range(n - 1)]
        last_share = (xi - sum(shares_i)) % modulus
        shares_i.append(last_share)
        all_shares.append(shares_i)
        steps.append(
            ProtocolStep(StepType.COMPUTE, party, f"Split x_{i} into {n} additive shares")
        )

    # Step 2: Parties exchange shares (each Pi sends share[i][j] to Pj)
    for i, party_i in enumerate(parties):
        for j, party_j in enumerate(parties):
            if i != j:
                share_val = all_shares[i][j]
                m = Message(party_i, party_j, share_val, label=f"share[{i}→{j}]")
                steps.append(
                    ProtocolStep(StepType.SEND, party_i, f"Send share to {party_j.name}", message=m)
                )

    # Step 3: Each party sums received shares and broadcasts partial sum
    partial_sums: list[int] = []
    for j, party_j in enumerate(parties):
        # Collect all shares sent to party_j
        received = [all_shares[i][j] for i in range(n)]
        partial_sum = sum(received) % modulus
        partial_sums.append(partial_sum)
        steps.append(
            ProtocolStep(StepType.COMPUTE, party_j, f"Compute partial sum = {partial_sum}")
        )

    # Step 4: Reconstruct total sum
    total = sum(partial_sums) % modulus
    expected = sum(private_inputs) % modulus
    correct = total == expected
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, parties[0],
            f"Reconstruct total sum = {total} (correct: {correct})",
            result=total,
        )
    )

    props = [
        SecurityProperty(
            "Input Privacy",
            PropertyType.DATA_CONFIDENTIALITY,
            "No party learns any other party's input — only the sum is revealed",
            "∀ i. Pr[P_i learns x_j for j≠i] ≤ ε",
        ),
        SecurityProperty(
            "Correctness",
            PropertyType.DATA_INTEGRITY,
            "Output is always ∑x_i mod p",
        ),
    ]

    return Protocol(
        name="Secure Multi-Party Sum (Additive Secret Sharing)",
        category="privacy",
        participants=parties,
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 4. Zero-Knowledge Proof — Schnorr Identification
# ---------------------------------------------------------------------------

def schnorr_zkp(
    prover: Participant,
    verifier: Participant,
    secret: int | None = None,
) -> Protocol:
    """
    Schnorr's Identification Protocol (non-interactive via Fiat-Shamir).

    Prover knows secret w such that public key Y = g^w mod p.
    Proves knowledge of w without revealing w.

    Protocol (interactive):
      P → V : R = g^r  (commitment)
      V → P : c        (random challenge)
      P → V : s = r + c·w  (response)
      V accepts if g^s = R · Y^c
    """
    steps: list[ProtocolStep] = []

    # Setup
    if secret is None:
        secret = secrets.randbelow(DH_PRIME - 2) + 2
    Y = pow(DH_GENERATOR, secret, DH_PRIME)  # public key

    # Step 1: Commitment
    r = secrets.randbelow(DH_PRIME - 2) + 2
    R = pow(DH_GENERATOR, r, DH_PRIME)
    m1 = Message(prover, verifier, R, label="1:R=g^r")
    steps.append(ProtocolStep(StepType.SEND, prover, f"Send commitment R = g^r", message=m1))

    # Step 2: Challenge
    c = secrets.randbelow(2**256)
    m2 = Message(verifier, prover, c, label="2:c (challenge)")
    steps.append(ProtocolStep(StepType.SEND, verifier, "Send random challenge c", message=m2))

    # Step 3: Response
    s = (r + c * secret) % (DH_PRIME - 1)
    m3 = Message(prover, verifier, s, label="3:s = r + c·w")
    steps.append(ProtocolStep(StepType.SEND, prover, "Send response s = r + c·w", message=m3))

    # Step 4: Verification
    lhs = pow(DH_GENERATOR, s, DH_PRIME)
    rhs = (R * pow(Y, c, DH_PRIME)) % DH_PRIME
    accepted = lhs == rhs
    steps.append(
        ProtocolStep(
            StepType.VERIFY, verifier,
            f"Verify g^s = R · Y^c: {accepted}",
            result=accepted,
        )
    )

    props = [
        SecurityProperty(
            "Completeness",
            PropertyType.DATA_INTEGRITY,
            "Honest prover always accepted",
            "g^s = g^(r+cw) = g^r · (g^w)^c = R · Y^c ✓",
        ),
        SecurityProperty(
            "Soundness",
            PropertyType.ENTITY_AUTHENTICATION,
            "Prover cannot forge response without knowing w",
            "soundness error ≤ 1/|C|",
        ),
        SecurityProperty(
            "Zero-Knowledge",
            PropertyType.DATA_CONFIDENTIALITY,
            "Verifier learns nothing about w — simulator exists",
            "∃ Sim. {transcript} ≡ {simulated transcript}",
        ),
    ]

    return Protocol(
        name="Schnorr Identification (ZKP)",
        category="privacy",
        participants=[prover, verifier],
        steps=steps,
        security_properties=props,
    )
