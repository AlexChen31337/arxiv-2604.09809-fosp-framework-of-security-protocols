"""
fosp.fairness — Fairness protocol implementations.

Covers Section 5 of arXiv:2604.09809:
- Optimistic Fair Exchange (OFE)
- Certified Email Protocol (CEP)
- Contract Signing Protocol (CSP)
- Non-Repudiation Protocol (NRP)

Security properties modelled:
  • Strong fairness
  • Optimistic fairness
  • Timeliness
  • Non-repudiation of origin / receipt
"""

from __future__ import annotations

import hashlib
import secrets
import time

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
    derive_keystream,
    xor_bytes,
)


# ---------------------------------------------------------------------------
# 5.1 Optimistic Fair Exchange (OFE)
# ---------------------------------------------------------------------------

def optimistic_fair_exchange(
    alice: Participant,
    bob: Participant,
    ttp: Participant,
    alice_item: bytes,
    bob_item: bytes,
) -> Protocol:
    """
    Optimistic Fair Exchange with Trusted Third Party (TTP).

    Alice and Bob exchange items. TTP is only involved if a dispute occurs.
    Uses a "two-phase commit" approach:

    Phase 1 (optimistic — no TTP):
      A → B : Enc_A(item_A), Sig_A(Enc_A(item_A))
      B → A : item_B, Sig_B(item_B)
      A → B : Dec_key_A

    Phase 2 (abort / resolve with TTP if needed):
      A → TTP : abort OR resolve request
      TTP → A,B : resolve evidence
    """
    steps: list[ProtocolStep] = []

    key_a = generate_session_key()
    enc_item_a = alice.encrypt(alice_item, key_a)
    sig_a = alice.sign(enc_item_a)

    # Step 1: A → B : encrypted item + signature
    m1 = Message(alice, bob, (enc_item_a, sig_a), label="1:{item_A}_Ka, Sig_A")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send encrypted item_A and signature", message=m1))

    # Bob verifies Alice's signature
    sig_valid = bob.verify_signature(enc_item_a, sig_a, alice)
    steps.append(
        ProtocolStep(StepType.VERIFY, bob, f"Verify Alice's signature: {sig_valid}", result=sig_valid)
    )

    # Step 2: B → A : item_B + signature
    sig_b = bob.sign(bob_item)
    m2 = Message(bob, alice, (bob_item, sig_b), label="2:item_B, Sig_B")
    steps.append(ProtocolStep(StepType.SEND, bob, "Send item_B and signature", message=m2))

    # Alice verifies Bob's signature and checks item
    sig_b_valid = alice.verify_signature(bob_item, sig_b, bob)
    steps.append(
        ProtocolStep(StepType.VERIFY, alice, f"Verify Bob's signature: {sig_b_valid}", result=sig_b_valid)
    )

    # Step 3: A → B : decryption key
    m3 = Message(alice, bob, key_a, label="3:K_A (decryption key)")
    steps.append(ProtocolStep(StepType.SEND, alice, "Send decryption key K_A", message=m3))

    # Bob decrypts
    dec_item_a = bob.decrypt(enc_item_a, key_a)
    exchange_ok = dec_item_a == alice_item
    steps.append(
        ProtocolStep(
            StepType.VERIFY, bob,
            f"Decrypt item_A — exchange successful: {exchange_ok}",
            result=exchange_ok,
        )
    )

    # Simulate TTP resolution path (not triggered in happy path)
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, ttp,
            "TTP not invoked (optimistic path succeeded)",
        )
    )

    props = [
        SecurityProperty(
            "Optimistic Fairness",
            PropertyType.OPTIMISTIC_FAIRNESS,
            "TTP not involved in normal operation; both parties receive items or neither does",
            "fair(A,B) ∨ (abort(A) ∧ ¬fair(B))",
        ),
        SecurityProperty(
            "Timeliness",
            PropertyType.TIMELINESS,
            "Protocol always terminates in finite time",
        ),
        SecurityProperty(
            "Non-Repudiation of Origin",
            PropertyType.STRONG_FAIRNESS,
            "Signatures provide evidence of item origin",
        ),
    ]

    return Protocol(
        name="Optimistic Fair Exchange (OFE)",
        category="fairness",
        participants=[alice, bob, ttp],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 5.2 Certified Email Protocol (CEP)
# ---------------------------------------------------------------------------

def certified_email(
    sender: Participant,
    receiver: Participant,
    ttp: Participant,
    email_content: bytes,
) -> Protocol:
    """
    Certified Email Protocol with TTP.

    Sender delivers email to receiver with certified proof of delivery.

    Protocol:
      S → R : H(email), {email}_K, Sig_S(H(email), {email}_K)
      R → S : Sig_R(H(email))
      S → TTP : K, Sig_S(K, H(email))
      TTP publishes K (or sends to both)

    Receiver gets email content; sender gets proof of receipt.
    """
    steps: list[ProtocolStep] = []

    key = generate_session_key()
    h_email = hash_value(email_content)
    enc_email = sender.encrypt(email_content, key)

    # Step 1: Sender sends encrypted email + hash + signature
    sig_s = sender.sign(h_email + enc_email)
    m1 = Message(sender, receiver, (h_email, enc_email, sig_s), label="1:H(m), {m}_K, Sig_S")
    steps.append(
        ProtocolStep(StepType.SEND, sender, "Send hash, encrypted email, and signature", message=m1)
    )

    # Receiver verifies signature and sends receipt
    sig_s_valid = receiver.verify_signature(h_email + enc_email, sig_s, sender)
    steps.append(
        ProtocolStep(StepType.VERIFY, receiver, f"Verify sender's signature: {sig_s_valid}", result=sig_s_valid)
    )

    # Step 2: Receiver signs receipt
    receipt = receiver.sign(h_email)
    m2 = Message(receiver, sender, receipt, label="2:receipt_Sig_R(H(m))")
    steps.append(
        ProtocolStep(StepType.SEND, receiver, "Send signed receipt (proof of delivery)", message=m2)
    )

    # Step 3: Sender provides key to TTP
    sig_key = sender.sign(key + h_email)
    m3 = Message(sender, ttp, (key, sig_key), label="3:K, Sig_S(K, H(m))")
    steps.append(
        ProtocolStep(StepType.SEND, sender, "Send decryption key to TTP", message=m3)
    )

    # TTP verifies and publishes key
    ttp_verified = ttp.verify_signature(key + h_email, sig_key, sender)
    steps.append(
        ProtocolStep(StepType.VERIFY, ttp, f"TTP verifies key submission: {ttp_verified}", result=ttp_verified)
    )

    # Receiver decrypts email
    dec_email = receiver.decrypt(enc_email, key)
    email_ok = dec_email == email_content
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, receiver,
            f"Decrypt email — content matches: {email_ok}",
            result=email_ok,
        )
    )

    props = [
        SecurityProperty(
            "Strong Fairness",
            PropertyType.STRONG_FAIRNESS,
            "Sender gets proof of delivery iff receiver gets email content",
        ),
        SecurityProperty(
            "Non-Repudiation of Receipt",
            PropertyType.STRONG_FAIRNESS,
            "Receiver's signed receipt is non-repudiable evidence",
        ),
        SecurityProperty(
            "Timeliness",
            PropertyType.TIMELINESS,
            "TTP ensures protocol completes — no indefinite blocking",
        ),
    ]

    return Protocol(
        name="Certified Email Protocol",
        category="fairness",
        participants=[sender, receiver, ttp],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 5.3 Contract Signing Protocol
# ---------------------------------------------------------------------------

def contract_signing(
    alice: Participant,
    bob: Participant,
    ttp: Participant,
    contract: bytes,
) -> Protocol:
    """
    Contract Signing Protocol with TTP (gradual secret release).

    Alice and Bob want to simultaneously sign a contract.
    Uses a "commit-then-open" approach with TTP as fallback.

    Protocol:
      A → B : C_A = H(sig_A, r_A)         (commitment to Alice's signature)
      B → A : C_B = H(sig_B, r_B)         (commitment to Bob's signature)
      A → B : sig_A, r_A                   (open Alice's commitment)
      B → A : sig_B, r_B                   (open Bob's commitment)

    If either party aborts after receiving the other's commitment:
      Disputer → TTP : evidence
      TTP → both : arbitration decision
    """
    steps: list[ProtocolStep] = []

    # Generate signatures and random nonces
    r_a = secrets.token_bytes(32)
    r_b = secrets.token_bytes(32)
    sig_a = alice.sign(contract)
    sig_b = bob.sign(contract)

    # Step 1: Alice commits
    c_a = hash_value(sig_a, r_a)
    m1 = Message(alice, bob, c_a, label="1:C_A = H(Sig_A, r_A)")
    steps.append(ProtocolStep(StepType.SEND, alice, "Commit to Alice's signature", message=m1))

    # Step 2: Bob commits
    c_b = hash_value(sig_b, r_b)
    m2 = Message(bob, alice, c_b, label="2:C_B = H(Sig_B, r_B)")
    steps.append(ProtocolStep(StepType.SEND, bob, "Commit to Bob's signature", message=m2))

    # Step 3: Alice opens commitment
    m3 = Message(alice, bob, (sig_a, r_a), label="3:Sig_A, r_A (open)")
    steps.append(ProtocolStep(StepType.SEND, alice, "Open Alice's commitment", message=m3))

    bob_verify_a = hash_value(sig_a, r_a) == c_a
    steps.append(
        ProtocolStep(StepType.VERIFY, bob, f"Verify Alice's commitment opens: {bob_verify_a}", result=bob_verify_a)
    )

    # Step 4: Bob opens commitment
    m4 = Message(bob, alice, (sig_b, r_b), label="4:Sig_B, r_B (open)")
    steps.append(ProtocolStep(StepType.SEND, bob, "Open Bob's commitment", message=m4))

    alice_verify_b = hash_value(sig_b, r_b) == c_b
    steps.append(
        ProtocolStep(StepType.VERIFY, alice, f"Verify Bob's commitment opens: {alice_verify_b}", result=alice_verify_b)
    )

    # Verify both signatures on the contract
    sig_a_on_contract = alice.verify_signature(contract, sig_a, alice)
    sig_b_on_contract = bob.verify_signature(contract, sig_b, bob)
    fully_signed = sig_a_on_contract and sig_b_on_contract
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, ttp,
            f"Contract fully signed by both parties: {fully_signed}",
            result=fully_signed,
        )
    )

    props = [
        SecurityProperty(
            "Strong Fairness",
            PropertyType.STRONG_FAIRNESS,
            "Both parties obtain valid signatures, or neither does",
            "fair(A,B) ∧ (signed(A) ⟺ signed(B))",
        ),
        SecurityProperty(
            "Non-Repudiation",
            PropertyType.STRONG_FAIRNESS,
            "Neither party can deny signing — signatures are verifiable",
        ),
        SecurityProperty(
            "Abuse-Free",
            PropertyType.OPTIMISTIC_FAIRNESS,
            "Commitment phase prevents either party from proving to a third party that they can validate the contract unilaterally",
        ),
    ]

    return Protocol(
        name="Contract Signing Protocol",
        category="fairness",
        participants=[alice, bob, ttp],
        steps=steps,
        security_properties=props,
    )


# ---------------------------------------------------------------------------
# 5.4 Non-Repudiation Protocol
# ---------------------------------------------------------------------------

def non_repudiation_protocol(
    sender: Participant,
    receiver: Participant,
    ttp: Participant,
    message_content: bytes,
) -> Protocol:
    """
    Non-Repudiation Protocol (Zhou-Gollmann style).

    Provides non-repudiation of origin (NRO) and non-repudiation of receipt (NRR).

    Protocol:
      A → B : f_NRO, B, L, C, {A, B, L, C}_K, NRO
      B → A : f_NRR, A, L, NRR
      A → TTP : f_SUB, B, L, K, sub_K
      B ← TTP : f_CON, A, B, L, K, con_K  (via publication/fetch)
      A ← TTP : f_CON, A, B, L, K, con_K

    Where C = {m}_K (committed message), NRO/NRR are signed evidence tokens.
    """
    steps: list[ProtocolStep] = []

    label = secrets.token_bytes(16)  # L: unique label for this run
    key = generate_session_key()
    committed = sender.encrypt(message_content, key)  # C = {m}_K

    # NRO = Sig_A(A, B, L, C)
    nro_payload = sender.name.encode() + receiver.name.encode() + label + committed
    nro = sender.sign(nro_payload)

    # Step 1: A → B : NRO evidence
    m1 = Message(sender, receiver, (label, committed, nro), label="1:NRO, C")
    steps.append(
        ProtocolStep(StepType.SEND, sender, "Send committed message and NRO evidence", message=m1)
    )

    # B verifies NRO
    nro_valid = receiver.verify_signature(nro_payload, nro, sender)
    steps.append(
        ProtocolStep(StepType.VERIFY, receiver, f"Verify NRO (non-repudiation of origin): {nro_valid}", result=nro_valid)
    )

    # NRR = Sig_B(A, B, L, hash(C))
    nrr_payload = sender.name.encode() + receiver.name.encode() + label + hash_value(committed)
    nrr = receiver.sign(nrr_payload)

    # Step 2: B → A : NRR evidence
    m2 = Message(receiver, sender, (label, nrr), label="2:NRR")
    steps.append(
        ProtocolStep(StepType.SEND, receiver, "Send NRR (non-repudiation of receipt)", message=m2)
    )

    # A verifies NRR
    nrr_valid = sender.verify_signature(nrr_payload, nrr, receiver)
    steps.append(
        ProtocolStep(StepType.VERIFY, sender, f"Verify NRR (non-repudiation of receipt): {nrr_valid}", result=nrr_valid)
    )

    # Step 3: A → TTP : submit key
    sub_payload = key + label
    sub_sig = sender.sign(sub_payload)
    m3 = Message(sender, ttp, (label, key, sub_sig), label="3:K, sub_K")
    steps.append(
        ProtocolStep(StepType.SEND, sender, "Submit decryption key to TTP", message=m3)
    )

    # TTP verifies and publishes confirmation
    ttp_verified = ttp.verify_signature(sub_payload, sub_sig, sender)
    con_payload = sender.name.encode() + receiver.name.encode() + label + key
    con_sig = ttp.sign(con_payload)
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, ttp,
            f"TTP verifies submission and publishes con_K: {ttp_verified}",
            result=(key, con_sig),
        )
    )

    # Both parties fetch con_K from TTP
    dec_message = receiver.decrypt(committed, key)
    message_ok = dec_message == message_content
    steps.append(
        ProtocolStep(
            StepType.COMPUTE, receiver,
            f"Decrypt message — content recovered: {message_ok}",
            result=message_ok,
        )
    )

    props = [
        SecurityProperty(
            "Non-Repudiation of Origin (NRO)",
            PropertyType.STRONG_FAIRNESS,
            "Sender cannot deny having sent the message — NRO is verifiable",
        ),
        SecurityProperty(
            "Non-Repudiation of Receipt (NRR)",
            PropertyType.STRONG_FAIRNESS,
            "Receiver cannot deny having received the message — NRR is verifiable",
        ),
        SecurityProperty(
            "Fairness (TTP-assisted)",
            PropertyType.OPTIMISTIC_FAIRNESS,
            "TTP ensures both parties eventually receive complete evidence",
        ),
        SecurityProperty(
            "Timeliness",
            PropertyType.TIMELINESS,
            "Protocol completes with TTP publication — no indefinite wait",
        ),
    ]

    return Protocol(
        name="Non-Repudiation Protocol (Zhou-Gollmann)",
        category="fairness",
        participants=[sender, receiver, ttp],
        steps=steps,
        security_properties=props,
    )
