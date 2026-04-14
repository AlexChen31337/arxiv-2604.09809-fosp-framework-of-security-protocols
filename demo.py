#!/usr/bin/env python3
"""
FoSP Demo — Framework of Security Protocols

Demonstrates all five protocol categories from arXiv:2604.09809.
"""

import fosp
from fosp.notation import Participant


def section(title: str) -> None:
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


def demo_authentication():
    section("1. Authentication Protocols")
    alice = Participant("Alice", "Initiator")
    bob = Participant("Bob", "Responder")
    trent = Participant("Trent", "KDC")

    for name, fn in [
        ("Needham-Schroeder", lambda: fosp.authentication.needham_schroeder(alice, bob, trent)),
        ("Kerberos-like", lambda: fosp.authentication.kerberos_authentication(alice, bob, trent)),
        ("X.509 Cert Auth", lambda: fosp.authentication.x509_mutual_auth(alice, bob, trent)),
        ("Challenge-Response", lambda: fosp.authentication.challenge_response(alice, bob, mutual=True)),
        ("SIGMA", lambda: fosp.authentication.sigma_protocol(alice, bob)),
        ("Denning-Sacco", lambda: fosp.authentication.denning_sacco(alice, bob, trent)),
    ]:
        p = fn()
        print(f"\n--- {name} ({len(p.steps)} steps) ---")
        for prop in p.security_properties:
            print(f"  • {prop}")


def demo_key_agreement():
    section("2. Key Agreement Protocols")
    alice = Participant("Alice", "Initiator")
    bob = Participant("Bob", "Responder")

    for name, fn in [
        ("Diffie-Hellman", lambda: fosp.key_agreement.diffie_hellman(alice, bob)),
        ("Station-to-Station", lambda: fosp.key_agreement.station_to_station(alice, bob)),
        ("MTI/A0", lambda: fosp.key_agreement.mti_a0(alice, bob)),
        ("SIGMA Key Agreement", lambda: fosp.key_agreement.sigma_key_agreement(alice, bob)),
    ]:
        p = fn()
        print(f"\n--- {name} ({len(p.steps)} steps) ---")
        for prop in p.security_properties:
            print(f"  • {prop}")


def demo_privacy():
    section("3. Privacy Protocols")
    sender = Participant("Sender")
    receiver = Participant("Receiver")

    p1 = fosp.privacy.oblivious_transfer_1_of_2(sender, receiver, (b"Msg0", b"Msg1"), choice_bit=1)
    print(f"\n--- Oblivious Transfer ({len(p1.steps)} steps) ---")

    p2 = fosp.privacy.private_information_retrieval(
        Participant("Client"), Participant("Server"),
        [b"R0", b"R1", b"R2", b"R3"], query_index=2)
    print(f"--- PIR ({len(p2.steps)} steps) ---")

    p3 = fosp.privacy.secure_multiparty_sum(
        [Participant(f"P{i+1}") for i in range(4)], [10, 20, 30, 40])
    print(f"--- Secure MPC Sum ({len(p3.steps)} steps) ---")

    p4 = fosp.privacy.schnorr_zkp(Participant("Prover"), Participant("Verifier"))
    print(f"--- Schnorr ZKP ({len(p4.steps)} steps) ---")
    for prop in p4.security_properties:
        print(f"  • {prop}")


def demo_anonymity():
    section("4. Anonymity Protocols")
    alice = Participant("Alice", "Sender")
    bob = Participant("Bob", "Recipient")

    relays = [Participant(f"Relay{i+1}") for i in range(3)]
    p1 = fosp.anonymity.onion_routing(alice, bob, relays, b"Hello through Tor!")
    print(f"\n--- Onion Routing ({len(p1.steps)} steps) ---")

    mixes = [Participant(f"Mix{i+1}") for i in range(3)]
    p2 = fosp.anonymity.mix_network(alice, bob, mixes, b"Anonymous message")
    print(f"--- Mix Network ({len(p2.steps)} steps) ---")

    participants = [Participant(f"P{i+1}") for i in range(4)]
    p3 = fosp.anonymity.dc_net(participants, sender_index=1, message_bit=1)
    print(f"--- DC-Net ({len(p3.steps)} steps) ---")

    ring = [Participant(f"Member{i+1}") for i in range(5)]
    signer = Participant("Signer")
    p4 = fosp.anonymity.ring_signature(signer, ring, b"Anonymous message")
    print(f"--- Ring Signature ({len(p4.steps)} steps) ---")
    for prop in p4.security_properties:
        print(f"  • {prop}")


def demo_fairness():
    section("5. Fairness Protocols")
    alice = Participant("Alice", "Signer")
    bob = Participant("Bob", "Verifier")
    ttp = Participant("Trent", "TTP")

    p1 = fosp.fairness.optimistic_fair_exchange(alice, bob, ttp, b"Contract v1.0", b"Payment")
    print(f"\n--- Optimistic Fair Exchange ({len(p1.steps)} steps) ---")

    p2 = fosp.fairness.certified_email(
        Participant("Sender"), Participant("Recipient"), ttp,
        b"Certified email content.")
    print(f"--- Certified Email ({len(p2.steps)} steps) ---")

    p3 = fosp.fairness.contract_signing(
        Participant("PartyA"), Participant("PartyB"), ttp,
        b"Service Agreement 2026")
    print(f"--- Contract Signing ({len(p3.steps)} steps) ---")

    p4 = fosp.fairness.non_repudiation_protocol(
        Participant("Sender"), Participant("Recipient"), ttp,
        b"Non-repudiable message")
    print(f"--- Non-Repudiation ({len(p4.steps)} steps) ---")
    for prop in p4.security_properties:
        print(f"  • {prop}")


def main():
    print(f"FoSP v{fosp.__version__} — Framework of Security Protocols")
    print(f"Paper: {fosp.__paper__}")

    demo_authentication()
    demo_key_agreement()
    demo_privacy()
    demo_anonymity()
    demo_fairness()

    print(f"\n{'='*70}")
    print("  All demos completed successfully!")
    print(f"{'='*70}")


if __name__ == "__main__":
    main()
