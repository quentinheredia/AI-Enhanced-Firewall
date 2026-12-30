# Deliverable 2: End-to-End Sequence Diagram

Solid arrows are synchronous calls; dashed arrows are replies or asynchronous results. The packet path ends in the first block. Everything after it is out of band.

```mermaid
sequenceDiagram
    autonumber
    actor C as LAN client
    participant K as Data plane kernel
    participant S as sensord Tier 1
    participant D as Suricata Tier 2
    participant A as Control API
    participant P as PostgreSQL
    actor H as Analyst HITL
    participant E as EDR or SIEM
    participant M as ML worker
    participant G as Signer
    participant R as AI reporting agent

    rect rgba(100, 150, 220, 0.15)
        Note over C,S: Data plane, inline, target under 2 ms
        C->>K: First packets of a flow
        K->>K: Blocked flows, then signed ACLs
        K-->>C: Forward while undecided (open zone)
        K->>S: Feature event at checkpoint
        S->>S: Integer GBDT score
        S->>K: Write verdict to flow map
        alt Benign
            K-->>C: Forward, stop mirroring
        else Known malicious
            K->>K: Drop and add to blocked flows
        else Suspicious
            K-->>C: Forward without waiting
            K-)D: Mirror clone, rate limited
        end
    end

    S-)A: Telemetry batch over mTLS
    A->>P: Insert flow decisions, ignore duplicates

    rect rgba(220, 170, 90, 0.15)
        Note over D,P: Tier 2, non-blocking
        alt DPI has capacity
            D-)P: Findings and PCAP path via dpi-worker
            opt Payload confirmed malicious
                A->>G: Request 5-tuple block
                G-->>A: Signed, 1 hour maximum
                A-->>S: Signed flow verdict
                S->>K: Block flow
            end
        else DPI overloaded
            D-)P: Mark event as shed
        end
    end

    rect rgba(130, 190, 130, 0.15)
        Note over H,E: Triage and delayed ground truth
        P-->>H: Suspicious queue and sampled blocks
        H->>A: Label malicious, benign or inconclusive
        A->>P: Store label
        E-)A: Alert webhook, hours or days later
        A->>P: Insert with idempotency key
        alt New key
            P->>P: Match flow and store label
        else Duplicate key
            P-->>A: No change
        end
        P->>P: After 72 h recompute TP, FP, TN, FN
    end

    rect rgba(170, 130, 200, 0.15)
        Note over P,G: Shadow-mode retraining
        M->>P: Read matured labels
        M->>M: Batch train and test on golden set
        M->>P: Register candidate, status shadow
        loop At least 7 days
            M->>P: Score live feature vectors, compare
        end
        alt Gate passed
            H->>A: Approve candidate, then activate
            A->>P: Record who approved it
            G->>P: Check approval and file, store signed bundle
            A-->>S: Signed bundle
            S->>S: Verify signature, sequence, hash, self-test
            alt Valid
                S->>S: Atomic swap
            else Invalid
                S-)A: Rejected, keep current model
            end
        else Gate failed
            M->>P: Mark rejected
        end
        opt One-click rollback
            H->>A: Roll back
            A->>P: Reactivate previous model
            G->>P: Store it signed, higher sequence
            A-->>S: Signed bundle
        end
    end

    rect rgba(200, 120, 120, 0.15)
        Note over P,R: Reporting, read-only on firewall data
        R->>P: Read redacted views
        R->>R: Rules set severity, dedup, route, rate limit
        R->>R: LLM writes summary only
        R-)H: Email, Slack or Teams with idempotency key
        Note over R: No path to ACLs, models, signer or sensors
    end
```
