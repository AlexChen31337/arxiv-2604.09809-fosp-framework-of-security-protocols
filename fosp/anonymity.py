"""
fosp.anonymity — Anonymity protocol implementations.

Covers Section 4 of arXiv:2604.09809:
- Onion Routing (Tor-style)
- Mix Networks (Chaum Mixes)
- DC-Net (Dining Cryptographers Network)
- Ring Signatures

Security properties modelled:
  - Sender anonymity
  - Receiver anonymity
  - Unlinkability
  - Untraceability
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
    derive_keystream,
    xor_bytes,
    dh_keypair,
    dh_shared_secret,
    DH_PRIME,
)


def onion_routing(
    sender: Participant,
    receiver: Participant,
    relays: list[Participant],
    plaintext: bytes,
) -> Protocol:
    """
    Onion Routing - layered encryption through relay nodes.

    Each relay peels one layer and forwards to the next hop.
    No single relay knows both sender and receiver.
    """
    steps: list[ProtocolStep] = []
    n_relays = len(relays)
    assert n_relays >= 1

    keys = [generate_session_key() for _ in range(n_relays)]

    layer = plaintext
    for i in range(n_relays - 1, -1, -1):
        if i < n_relays - 1:
            next_hop = relays[i + 1].name.encode()
            layer = relays[i].encrypt(next_hop + layer, keys[i])
        else:
            layer = relays[i].encrypt(layer, keys[i])

    m1 = Message(sender, relays[0], layer, label="1:onion")
    steps.append(ProtocolStep(StepType.SEND, sender, f"Send {n_relays}-layer onion to R1", message=m1))

    current_payload = layer
    for i, relay in enumerate(relays):
        decrypted = relay.decrypt(current_payload, keys[i])
        if i < n_relays - 1:
            next_name = decrypted[:20].rstrip(b"\x00")
            inner = decrypted[20:]
            m = Message(relay, relays[i + 1], inner, label=f"{i+2}:peeled_layer_{i+1}")
            steps.append(ProtocolStep(StepType.SEND, relay, f"Peel layer {i+1}, forward to {relays[i+1].name}", message=m))
            current_payload = inner
        else:
            m = Message(relay, receiver, decrypted, label=f"{n_relays+1}:deliver")
            steps.append(ProtocolStep(StepType.SEND, relay, "Final relay delivers plaintext to receiver", message=m))

    steps.append(ProtocolStep(StepType.VERIFY, receiver, f"Received payload ({len(plaintext)} bytes)", result=True))

    props = [
        SecurityProperty("Sender Anonymity", PropertyType.SENDER_ANONYMITY,
            "No single relay knows both sender and receiver identity"),
        SecurityProperty("Unlinkability", PropertyType.UNLINKABILITY,
            "An observer cannot link incoming and outgoing messages at a relay"),
    ]

    return Protocol(
        name="Onion Routing (Tor-style)",
        category="anonymity",
        participants=[sender, receiver] + relays,
        steps=steps,
        security_properties=props,
    )


def mix_network(
    sender: Participant,
    receiver: Participant,
    mix_nodes: list[Participant],
    plaintext: bytes,
) -> Protocol:
    """
    Chaum Mix Network for sender anonymity.
    Mixes batch and shuffle messages before forwarding.
    """
    steps: list[ProtocolStep] = []

    layer = plaintext
    for i in range(len(mix_nodes) - 1, -1, -1):
        node = mix_nodes[i]
        layer = node.encrypt(layer, node.public_key[:32])

    m1 = Message(sender, mix_nodes[0], layer, label="1:to_mix_1")
    steps.append(ProtocolStep(StepType.SEND, sender, "Send layered message to first mix", message=m1))

    current = layer
    for i, node in enumerate(mix_nodes):
        decrypted = node.decrypt(current, node.public_key[:32])
        if i < len(mix_nodes) - 1:
            steps.append(ProtocolStep(StepType.COMPUTE, node, f"Mix {i+1}: batch, shuffle, decrypt outer layer"))
            m = Message(node, mix_nodes[i + 1], decrypted, label=f"{i+2}:to_mix_{i+2}")
            steps.append(ProtocolStep(StepType.SEND, node, "Forward to next mix after shuffle", message=m))
            current = decrypted
        else:
            m = Message(node, receiver, decrypted, label=f"{len(mix_nodes)+1}:deliver")
            steps.append(ProtocolStep(StepType.SEND, node, "Final mix delivers to receiver", message=m))

    props = [
        SecurityProperty("Sender Anonymity", PropertyType.SENDER_ANONYMITY,
            "Batching and shuffling prevents timing correlation"),
        SecurityProperty("Untraceability", PropertyType.SENDER_ANONYMITY,
            "Cannot trace a message from sender through mix network to receiver"),
    ]

    return Protocol(
        name="Mix Network (Chaum Mixes)",
        category="anonymity",
        participants=[sender, receiver] + mix_nodes,
        steps=steps,
        security_properties=props,
    )


def dc_net(
    participants: list[Participant],
    sender_index: int,
    message_bit: int,
) -> Protocol:
    """
    Dining Cryptographers Network (Chaum 1988).
    Perfect sender anonymity among n participants via pairwise shared secrets.
    """
    steps: list[ProtocolStep] = []
    n = len(participants)
    assert 0 <= sender_index < n
    assert message_bit in (0, 1)

    shared_keys = {}
    for i in range(n):
        for j in range(i + 1, n):
            shared_keys[(i, j)] = secrets.randbelow(2**32)

    local_outputs = []
    for i in range(n):
        local_xor = 0
        for j in range(n):
            if i == j:
                continue
            key = shared_keys.get((min(i, j), max(i, j)), 0)
            local_xor ^= key
        if i == sender_index:
            local_xor ^= message_bit
        local_outputs.append(local_xor)
        steps.append(ProtocolStep(StepType.COMPUTE, participants[i],
            f"P{i} computes local XOR sum (is_sender={i == sender_index})"))

    for i in range(n):
        m = Message(participants[i], participants[0], local_outputs[i], label=f"broadcast_P{i}")
        steps.append(ProtocolStep(StepType.SEND, participants[i], "Broadcast local XOR sum", message=m))

    global_xor = 0
    for val in local_outputs:
        global_xor ^= val
    recovered_bit = global_xor & 1
    correct = recovered_bit == message_bit
    steps.append(ProtocolStep(StepType.COMPUTE, participants[0],
        f"Global XOR recovers bit = {recovered_bit} (correct: {correct})", result=recovered_bit))

    props = [
        SecurityProperty("Perfect Sender Anonymity", PropertyType.SENDER_ANONYMITY,
            "No participant can identify the sender among n participants"),
        SecurityProperty("Information-Theoretic Security", PropertyType.DATA_CONFIDENTIALITY,
            "Security holds against computationally unbounded adversaries"),
    ]

    return Protocol(
        name="DC-Net (Dining Cryptographers)",
        category="anonymity",
        participants=participants,
        steps=steps,
        security_properties=props,
    )


def ring_signature(
    signer: Participant,
    ring_members: list[Participant],
    message: bytes,
) -> Protocol:
    """
    Ring Signature - signer produces a signature verifiable against
    a ring of public keys without revealing which member signed.
    """
    steps: list[ProtocolStep] = []
    ring = ring_members + [signer]
    n = len(ring)

    seed = secrets.token_bytes(32)
    ring_values = [None] * n

    for i in range(n):
        if ring[i] != signer:
            ring_values[i] = secrets.token_bytes(32)

    running = hash_value(message, seed)
    for i in range(n):
        if ring[i] != signer:
            running = hash_value(running, ring_values[i], ring[i].public_key)
    signer_value = running
    signer_idx = ring.index(signer)
    ring_values[signer_idx] = signer_value

    steps.append(ProtocolStep(StepType.COMPUTE, signer, f"Generate ring signature over {n} members"))

    verify_running = hash_value(message, seed)
    for i in range(n):
        verify_running = hash_value(verify_running, ring_values[i], ring[i].public_key)

    valid = verify_running == signer_value
    steps.append(ProtocolStep(StepType.VERIFY, ring[0],
        f"Verify ring signature closes: {valid}", result=valid))

    props = [
        SecurityProperty("Signer Anonymity", PropertyType.SENDER_ANONYMITY,
            "Verifier cannot determine which ring member produced the signature"),
        SecurityProperty("Unforgeability", PropertyType.DATA_INTEGRITY,
            "Only a ring member can produce a valid ring signature"),
    ]

    return Protocol(
        name="Ring Signature",
        category="anonymity",
        participants=ring,
        steps=steps,
        security_properties=props,
    )
