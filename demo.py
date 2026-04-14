#!/usr/bin/env python3
"""
FoSP Demo — Demonstrates all protocol categories from arXiv:2604.09809.

Run with: uv run python demo.py
"""

from fosp.notation import Participant

# Authentication
from fosp.authentication import (
    challenge_response_unilateral,
    challenge_response_mutual,
    needham_schroeder_symmetric,
    timestamp_authentication,
)

# Key Agreement
from fosp.key_agreement import (
    diffie_hellman,
    station_to_station,
    mti_a0,
    sigma_protocol,
)

# Privacy
from fosp.privacy import (
    oblivious_transfer_1_of_2,
    private_information_retrieval,
    secure_multiparty_sum,
    schnorr_zkp,
)

# Anonymity
from fosp.anonymity import (
    onion_routing,
    mix_network,
    dc_net,
    ring_signature,
)

# Fairness
from fosp.fairness import (
    optimistic_fair_exchange,
    certified_email,
    contract_signing,
    non_repudiation_protocol,
)


def separator(title: str) -> None:
    width = 70
    print()
    print("═" * width)
    print(f"  {title}")
    print("═" * width)


def main() -> None:
    # ── Create Participants ───────────────────────────────────────────
    alice = Participant("Alice", "Initiator")
    bob = Participant("Bob", "Responder")
    trent = Participant("Trent", "TTP")

    # ── 1. AUTHENTICATION ─────────────────────────────────────────────
    separator("AUTHENTICATION PROTOCOLS")

    print("\n▸ Challenge-Response (Unilateral)")
    p = challenge_response_unilateral(alice, bob)
    print(p.summary())

    print("\n▸ Mutual Challenge-Response (ISO/IEC 9798-2)")
    p = challenge_response_mutual(alice, bob)
    print(p.summary())

    print("\n▸ Needham-Schroeder Symmetric Key")
    p = needham_schroeder_symmetric(alice, bob, trent)
    print(p.summary())

    print("\n▸ Timestamp Authentication (Denning-Sacco)")
    p = timestamp_authentication(alice, bob, trent)
    print(p.summary())

    # ── 2. KEY AGREEMENT ──────────────────────────────────────────────
    separator("KEY AGREEMENT PROTOCOLS")

    print("\n▸ Basic Diffie-Hellman")
    p = diffie_hellman(alice, bob)
    print(p.summary())

    print("\n▸ Station-to-Station (STS)")
    p = station_to_station(alice, bob)
    print(p.summary())

    print("\n▸ MTI/A0 Key Agreement")
    p = mti_a0(alice, bob)
    print(p.summary())

    print("\n▸ SIGMA (Sign-and-MAC)")
    p = sigma_protocol(alice, bob)
    print(p.summary())

    # ── 3. PRIVACY ────────────────────────────────────────────────────
    separator("PRIVACY PROTOCOLS")

    print("\n▸ 1-of-2 Oblivious Transfer")
    m0 = b"Message Zero"
    m1 = b"Message One"
    p = oblivious_transfer_1_of_2(alice, bob, (m0, m1), choice_bit=1)
    print(p.summary())

    print("\n▸ Private Information Retrieval (Trivial)")
    db = [b"record_0", b"record_1", b"record_2", b"record_3", b"record_4"]
    p = private_information_retrieval(alice, bob, db, query_index=3)
    print(p.summary())

    print("\n▸ Secure Multi-Party Sum")
    carol = Participant("Carol", "Party")
    dave = Participant("Dave", "Party")
    p = secure_multiparty_sum([alice, bob, carol], [10, 25, 37])
    print(p.summary())

    print("\n▸ Schnorr Identification (ZKP)")
    p = schnorr_zkp(alice, bob)
    print(p.summary())

    # ── 4. ANONYMITY ──────────────────────────────────────────────────
    separator("ANONYMITY PROTOCOLS")

    relay1 = Participant("Relay1", "Relay")
    relay2 = Participant("Relay2", "Relay")
    relay3 = Participant("Relay3", "Relay")

    print("\n▸ Onion Routing (Tor-style)")
    p = onion_routing(alice, bob, [relay1, relay2, relay3], b"Secret message through Tor")
    print(p.summary())

    print("\n▸ Mix Network (Chaum Mixes)")
    mix1 = Participant("Mix1", "Mix")
    mix2 = Participant("Mix2", "Mix")
    p = mix_network(alice, bob, [mix1, mix2], b"Anonymous message via mixnet")
    print(p.summary())

    print("\n▸ DC-Net (Dining Cryptographers)")
    p = dc_net([alice, bob, carol], sender_index=1, message_bit=1)
    print(p.summary())

    print("\n▸ Ring Signature")
    p = ring_signature(alice, [bob, carol], b"Anonymous statement")
    print(p.summary())

    # ── 5. FAIRNESS ───────────────────────────────────────────────────
    separator("FAIRNESS PROTOCOLS")

    print("\n▸ Optimistic Fair Exchange (OFE)")
    p = optimistic_fair_exchange(alice, bob, trent, b"Alice's digital item", b"Bob's digital item")
    print(p.summary())

    print("\n▸ Certified Email Protocol")
    p = certified_email(alice, bob, trent, b"Important certified email content")
    print(p.summary())

    print("\n▸ Contract Signing Protocol")
    p = contract_signing(alice, bob, trent, b"Contract: Alice pays Bob 100 USD for services")
    print(p.summary())

    print("\n▸ Non-Repudiation Protocol (Zhou-Gollmann)")
    p = non_repudiation_protocol(alice, bob, trent, b"Non-repudiable message content")
    print(p.summary())

    # ── Summary ───────────────────────────────────────────────────────
    separator("SUMMARY")
    protocols = [
        ("Authentication", 4),
        ("Key Agreement", 4),
        ("Privacy", 4),
        ("Anonymity", 4),
        ("Fairness", 4),
    ]
    print(f"\n  Total protocols demonstrated: {sum(c for _, c in protocols)}")
    print("  Categories:")
    for cat, count in protocols:
        print(f"    • {cat}: {count} protocols")
    print(f"\n  Reference: arXiv:2604.09809")
    print()


if __name__ == "__main__":
    main()
